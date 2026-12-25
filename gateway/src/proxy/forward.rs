use std::{
    collections::HashSet,
    error::Error,
    fmt,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    response::{IntoResponse, Response},
    Json,
};
use futures_util::{stream, StreamExt};
use http::{
    header::{self, CONTENT_LENGTH, CONTENT_TYPE},
    HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode,
};
use serde_json::json;

use super::{retry, MatchedUpstream, ProxyState, RequestBodyMode, RouteRequestHeaderPolicy};
use crate::{
    audit, auth,
    connections::{
        caller_assertion::{AttestedCaller, CallerAssertionError},
        http::{ConnectionHttpError, ConnectionHttpTarget, IssuedCallerAssertion},
    },
    egress, middleware, upstream_route,
};

pub(super) const REQUEST_ID_HEADER: &str = "x-request-id";
const STREAMING_DISCOVERY_CAPTURE_MAX_BYTES: usize = 64 * 1024;
const X_FORWARDED_FOR_HEADER: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP_HEADER: HeaderName = HeaderName::from_static("x-real-ip");
const COMMON_CLIENT_IP_FORWARDING_HEADERS: &[&str] = &[
    "cf-connecting-ip",
    "client-ip",
    "fastly-client-ip",
    "fly-client-ip",
    "forwarded",
    "forwarded-for",
    "forwarded-for-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-envoy-external-address",
    "x-forwarded",
    "x-original-forwarded-for",
    "x-proxyuser-ip",
    "x-real-ip",
];

#[derive(Debug)]
struct RedactedProxyBodyError(&'static str);

impl fmt::Display for RedactedProxyBodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "proxied upstream body error: {}", self.0)
    }
}

impl Error for RedactedProxyBodyError {}

struct ResponseTailDemand {
    response: tokio::sync::oneshot::Sender<ResponseTailEvent>,
}

enum ResponseTailEvent {
    Chunk(bytes::Bytes),
    Error(&'static str),
    Eof,
}

#[derive(Clone, Copy)]
enum ResponseTailTerminal {
    Active,
    Error(&'static str),
    Eof,
}

struct ResponseStreamTelemetry {
    audit: audit::AuditLog,
    lifecycle: crate::lifecycle::GatewayLifecycle,
    request_id: String,
    source_ip: String,
    pool_id: Arc<str>,
    endpoint_id: Arc<str>,
    mode: &'static str,
    status: u16,
    attempt_count: usize,
    request_started: Instant,
    time_to_headers: Duration,
    time_to_first_byte: Option<Duration>,
    bytes_received: u64,
    bytes_sent: u64,
}

impl ResponseStreamTelemetry {
    fn observe_received(&mut self, chunk: &bytes::Bytes) {
        let chunk_bytes = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.bytes_received = self.bytes_received.saturating_add(chunk_bytes);
        self.time_to_first_byte
            .get_or_insert_with(|| self.request_started.elapsed());
    }

    fn observe_received_total(&mut self, total: usize) {
        let total = u64::try_from(total).unwrap_or(u64::MAX);
        self.bytes_received = self.bytes_received.max(total);
        if total > 0 {
            self.time_to_first_byte
                .get_or_insert_with(|| self.request_started.elapsed());
        }
    }

    fn observe_sent(&mut self, chunk: &bytes::Bytes) {
        self.bytes_sent = self
            .bytes_sent
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
    }

    fn finish(self, outcome: &'static str) {
        let labels = [
            ("pool_id", self.pool_id.to_string()),
            ("endpoint_id", self.endpoint_id.to_string()),
            ("mode", self.mode.to_owned()),
            ("outcome", outcome.to_owned()),
        ];
        let duration = self.request_started.elapsed();
        ::metrics::counter!(crate::metrics::PROXY_STREAM_TERMINATIONS_TOTAL, &labels).increment(1);
        ::metrics::histogram!(crate::metrics::PROXY_STREAM_DURATION_SECONDS, &labels)
            .record(duration.as_secs_f64());
        ::metrics::histogram!(
            crate::metrics::PROXY_STREAM_TIME_TO_HEADERS_SECONDS,
            &labels
        )
        .record(self.time_to_headers.as_secs_f64());
        if let Some(time_to_first_byte) = self.time_to_first_byte {
            ::metrics::histogram!(
                crate::metrics::PROXY_STREAM_TIME_TO_FIRST_BYTE_SECONDS,
                &labels
            )
            .record(time_to_first_byte.as_secs_f64());
        }
        ::metrics::histogram!(crate::metrics::PROXY_STREAM_BYTES_RECEIVED, &labels)
            .record(self.bytes_received as f64);
        ::metrics::histogram!(crate::metrics::PROXY_STREAM_BYTES_SENT, &labels)
            .record(self.bytes_sent as f64);

        self.audit.emit(audit::AuditEvent::new(
            audit::event::UPSTREAM_STREAM_TERMINATED,
            self.request_id,
            self.source_ip,
            None::<audit::Actor>,
            json!({
                "pool_id": self.pool_id,
                "endpoint_id": self.endpoint_id,
                "mode": self.mode,
                "status": self.status,
                "outcome": outcome,
                "bytes_received": self.bytes_received,
                "bytes_sent": self.bytes_sent,
                "time_to_headers_ms": crate::duration_millis(self.time_to_headers),
                "time_to_first_byte_ms": self.time_to_first_byte.map(crate::duration_millis),
                "duration_ms": crate::duration_millis(duration),
                "attempt_count": self.attempt_count,
            }),
        ));
    }
}

struct ResponsePumpCompletion(Option<tokio::sync::oneshot::Sender<()>>);

struct ResponseTailOptions {
    circuit_permit: Option<super::circuit::CircuitPermit>,
    pump_completed: Option<tokio::sync::oneshot::Sender<()>>,
    telemetry: Option<ResponseStreamTelemetry>,
    timeout_outcome: &'static str,
    registration: Option<tokio_util::task::task_tracker::TaskTrackerToken>,
}

impl Drop for ResponsePumpCompletion {
    fn drop(&mut self) {
        if let Some(completed) = self.0.take() {
            let _ = completed.send(());
        }
    }
}

struct ResponseTailPump {
    pending_chunk: Option<bytes::Bytes>,
    upstream_body: egress::EgressBodyStream,
    demand_receiver: tokio::sync::mpsc::Receiver<ResponseTailDemand>,
    terminal_sender: tokio::sync::watch::Sender<ResponseTailTerminal>,
    admission_permit: super::admission::PoolAdmissionPermit,
    retry_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    deadline: Option<tokio::time::Instant>,
    passive_health: Option<(
        super::health::UpstreamHealthState,
        Arc<crate::config::UpstreamHealthCheckConfig>,
    )>,
    circuit_permit: Option<super::circuit::CircuitPermit>,
    telemetry: Option<ResponseStreamTelemetry>,
    timeout_outcome: &'static str,
    shutdown: tokio_util::sync::CancellationToken,
    registration: Option<tokio_util::task::task_tracker::TaskTrackerToken>,
    completion: ResponsePumpCompletion,
}

pub(super) async fn forward_request(
    proxy: &ProxyState,
    request: Request<Body>,
    source_ip: &str,
) -> Response {
    let Some(upstream) = proxy.upstream_for_request(request.uri(), request.headers()) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    forward_to_upstream(proxy, request, upstream, source_ip).await
}

async fn forward_to_upstream(
    proxy: &ProxyState,
    request: Request<Body>,
    upstream: MatchedUpstream,
    source_ip: &str,
) -> Response {
    let (parts, body) = request.into_parts();
    let delegated_cookie = match upstream.request_header_policy.cookie_session.as_ref() {
        None => None,
        Some(policy) => match super::cookie_session::delegated_cookie(&parts, policy) {
            Ok(cookie) => {
                emit_cookie_session_decision(
                    proxy,
                    &parts,
                    source_ip,
                    &upstream.pool.id,
                    "accepted",
                    "validated_session",
                );
                Some(cookie)
            }
            Err(reason) => {
                emit_cookie_session_decision(
                    proxy,
                    &parts,
                    source_ip,
                    &upstream.pool.id,
                    "rejected",
                    reason,
                );
                return cookie_session_rejected(reason);
            }
        },
    };
    // The WebSocket data plane hooks in here, after the whole middleware chain
    // -- authentication, rate limiting, RBAC, direct policy, route
    // classification, CSRF -- has already run and after the route has been
    // matched, so an upgrade is subject to exactly the decisions an ordinary
    // request is. A request that is not upgrade-shaped, or a route without a
    // WebSocket policy, continues down the ordinary path unchanged.
    if let Some(websocket) = upstream.websocket.clone() {
        if super::websocket::is_websocket_upgrade(&parts) {
            // An upgrade request carries no body, and none is forwarded.
            drop(body);
            return super::websocket::handle_upgrade(
                proxy, parts, &upstream, &websocket, source_ip,
            )
            .await;
        }
    }
    let research_operation = upstream.research_transport.as_ref().and_then(|_| {
        upstream_route::greenpm_research_operation(&upstream.pool.id, &parts.method, &parts.uri)
    });
    let research_client =
        upstream
            .research_transport
            .as_ref()
            .and_then(|transport| match research_operation {
                Some(upstream_route::GreenPmResearchOperation::Upload) => Some(&transport.upload),
                Some(upstream_route::GreenPmResearchOperation::Export) => Some(&transport.export),
                None => None,
            });
    let max_request_body_bytes = research_client.map_or(proxy.max_request_body_bytes, |client| {
        client.max_request_body_bytes()
    });
    let request_id = parts.headers.get(REQUEST_ID_HEADER).cloned();
    let export_buffer_permit = if research_operation
        == Some(upstream_route::GreenPmResearchOperation::Export)
    {
        let Some(transport) = upstream.research_transport.as_ref() else {
            return admission_unavailable_response(&upstream.pool.id, request_id);
        };
        match Arc::clone(&transport.export_buffers).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                proxy.audit.emit(audit::AuditEvent::new(
                    "upstream.research_export_admission",
                    request_id.as_ref().and_then(|value| value.to_str().ok()).unwrap_or("unknown"),
                    source_ip,
                    parts.extensions.get::<auth::Principal>().map(auth::actor_from_principal),
                    json!({"route_id": upstream.pool.id.as_ref(), "outcome": "rejected", "reason": "buffer_busy"}),
                ));
                let mut response = admission_unavailable_response(&upstream.pool.id, request_id);
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                return response;
            }
        }
    } else {
        None
    };
    let Some(response_stream_registration) = proxy.lifecycle.try_register_response_stream() else {
        tracing::info!(
            pool_id = upstream.pool.id.as_ref(),
            error_category = "shutdown",
            "proxied request rejected because gateway shutdown has closed admission"
        );
        return admission_unavailable_response(&upstream.pool.id, request_id);
    };
    let mut response_stream_registration = Some(response_stream_registration);
    let forced_shutdown = proxy.lifecycle.response_stream_cancellation();
    let payload_capture = parts
        .extensions
        .get::<middleware::observation::PayloadCaptureHandle>()
        .cloned();
    let known_length = match known_request_body_length(&parts.headers) {
        Ok(length) => length,
        Err(()) => return invalid_request_body(),
    };
    if known_length.is_some_and(|size| size > max_request_body_bytes as u64) {
        if let Some(payload_capture) = payload_capture.as_ref() {
            payload_capture.mark_body_capture_incomplete();
        }
        return crate::payload_too_large(max_request_body_bytes);
    }
    if proxy.lifecycle.admission_closed() {
        tracing::info!(
            pool_id = upstream.pool.id.as_ref(),
            error_category = "shutdown",
            "proxied request rejected because gateway shutdown has closed admission"
        );
        return admission_unavailable_response(&upstream.pool.id, request_id);
    }
    let shutdown = proxy.lifecycle.background_cancellation();
    let admission_result = tokio::select! {
        biased;
        () = shutdown.cancelled_owned() => {
            tracing::info!(
                pool_id = upstream.pool.id.as_ref(),
                error_category = "shutdown",
                "queued proxied request cancelled because gateway shutdown began"
            );
            return admission_unavailable_response(&upstream.pool.id, request_id);
        }
        result = upstream.pool.admission.acquire() => result,
    };
    let admission_permit = match admission_result {
        Ok(permit) => permit.retaining(export_buffer_permit),
        Err(error) => {
            let reason = match error {
                super::admission::PoolAdmissionError::QueueFull => "queue_full",
                super::admission::PoolAdmissionError::QueueTimeout => "queue_timeout",
            };
            tracing::warn!(
                pool_id = upstream.pool.id.as_ref(),
                error_category = reason,
                "proxied request rejected by bounded admission"
            );
            return admission_unavailable_response(&upstream.pool.id, request_id);
        }
    };
    if proxy.lifecycle.admission_closed() {
        drop(admission_permit);
        tracing::info!(
            pool_id = upstream.pool.id.as_ref(),
            error_category = "shutdown",
            "proxied request rejected after admission because gateway shutdown began"
        );
        return admission_unavailable_response(&upstream.pool.id, request_id);
    }
    // The Connection target is built before the body is read, from the same
    // snapshot the request was admitted under, because an assertion that
    // binds the request covers the exact body sent: on a route that streams
    // bodies, such a request is held in full, within the route's size limit,
    // before anything is signed, and one over the limit is refused rather
    // than signed in part.
    let connection_target = proxy_connection_target(proxy, &upstream, &parts);
    if let Err(error @ ConnectionHttpError::CallerAssertionNotEnforced) = &connection_target {
        // There can be no signed request. Refuse before reading a mutation body
        // or making it available to payload discovery.
        if let Some(capture) = payload_capture.as_ref() {
            capture.mark_body_capture_incomplete();
        }
        emit_caller_assertion_decision(
            proxy,
            &parts,
            source_ip,
            &upstream,
            None,
            Err(error.safe_reason()),
        );
        return connection_failure_response(
            *error,
            &upstream.pool.id,
            request_id,
            Vec::new(),
            Duration::ZERO,
        );
    }
    let request_body_mode = match &connection_target {
        Ok(Some(target)) if target.caller_assertion_binds_request_body() => {
            RequestBodyMode::Buffered
        }
        _ => upstream.request_body_mode,
    };
    let mut body = match request_body_mode {
        RequestBodyMode::Buffered => {
            // The admission permit is already held here, so an unbounded read let a
            // client that opens a request and then stops writing pin pool capacity for
            // as long as it kept the socket open. Bound the read with the route's own
            // request timeout; the streaming mode already inherits that bound from the
            // egress send.
            let body_read_deadline = tokio::time::Instant::now() + upstream.pool.request_timeout();
            let buffered = tokio::select! {
                biased;
                () = forced_shutdown.cancelled() => {
                    return admission_unavailable_response(&upstream.pool.id, request_id);
                }
                buffered = tokio::time::timeout_at(
                    body_read_deadline,
                    read_buffered_request_body(body, max_request_body_bytes),
                ) => buffered,
            };
            match buffered {
                Ok(Ok(body)) => {
                    if let Some(payload_capture) = payload_capture.as_ref() {
                        payload_capture.capture_json_body(&parts.headers, &body);
                    }
                    if body.is_empty() {
                        PreparedRequestBody::Empty
                    } else {
                        PreparedRequestBody::Buffered(Arc::from(body))
                    }
                }
                Ok(Err(error)) => {
                    if let Some(payload_capture) = payload_capture.as_ref() {
                        payload_capture.mark_body_capture_incomplete();
                    }
                    // A stream failure and a size-limit violation are different client
                    // errors; reporting a truncated upload as 413 tells the client to
                    // shrink a payload that was never too large.
                    match error {
                        BufferedRequestBodyError::TooLarge => {
                            tracing::warn!(
                                error_category = "request_body_too_large",
                                max = max_request_body_bytes,
                                "proxied request body exceeded the configured limit"
                            );
                            return crate::payload_too_large(max_request_body_bytes);
                        }
                        BufferedRequestBodyError::ReadFailed => {
                            tracing::warn!(
                                error_category = "request_body_read_failed",
                                max = max_request_body_bytes,
                                "failed to read proxied request body"
                            );
                            return invalid_request_body();
                        }
                    }
                }
                Err(_) => {
                    if let Some(payload_capture) = payload_capture.as_ref() {
                        payload_capture.mark_body_capture_incomplete();
                    }
                    tracing::warn!(
                        pool_id = upstream.pool.id.as_ref(),
                        error_category = "request_body_read_timeout",
                        "proxied request body was not received before the route deadline"
                    );
                    return request_body_timeout_response(request_id);
                }
            }
        }
        RequestBodyMode::Stream => {
            PreparedRequestBody::Streaming(Some(egress::EgressRequestBody::streaming(
                streamed_request_body(body, &parts.headers, payload_capture),
                known_length,
            )))
        }
    };
    let connection_target = match connection_target {
        Ok(target) => target,
        Err(error) => {
            return connection_failure_response(
                error,
                &upstream.pool.id,
                request_id,
                Vec::new(),
                Duration::ZERO,
            );
        }
    };
    if let Some(target) = connection_target.as_ref() {
        if parts.method == Method::TRACE && target.is_credentialed() {
            emit_connection_unsafe_method_rejected(
                proxy,
                &parts,
                source_ip,
                &upstream.pool.id,
                target,
            );
            return unsafe_connection_method_response(
                &upstream.pool.id,
                request_id,
                "unsafe_trace_method",
            );
        }
    }
    let request_started = Instant::now();
    let request_timeout = connection_target.as_ref().map_or_else(
        || upstream.pool.request_timeout(),
        |target| target.preflight_client().request_timeout(),
    );
    let deadline = tokio::time::Instant::now() + request_timeout;
    let (prepared_connection_transport, connection_headers) =
        if let Some(target) = connection_target.as_ref() {
            // `proxy_connection_target` builds a target only through the
            // runtime, so this holds; were that to change, it fails closed.
            let Some(runtime) = proxy.connection_http.as_ref() else {
                return connection_failure_response(
                    ConnectionHttpError::TransportUnavailable,
                    &upstream.pool.id,
                    request_id,
                    Vec::new(),
                    Duration::ZERO,
                );
            };
            // Who an attesting Connection names: the authenticated principal,
            // never anything the request carries. `None` for an anonymous
            // request or a service token, which such a Connection refuses.
            let caller = if target.attests_caller() {
                parts
                    .extensions
                    .get::<auth::Principal>()
                    .and_then(AttestedCaller::from_principal)
            } else {
                None
            };
            // A Connection that attests its caller refuses a request that
            // names nobody, and one whose keys no upstream could verify,
            // before the egress preflight resolves anything or any credential
            // is read.
            if target.attests_caller() {
                let admitted = tokio::select! {
                    biased;
                    () = forced_shutdown.cancelled() => {
                        return admission_unavailable_response(&upstream.pool.id, request_id);
                    }
                    admitted = tokio::time::timeout_at(
                        deadline,
                        runtime.admit_caller_assertion(target, caller.as_ref()),
                    ) => admitted,
                };
                match admitted {
                    Err(_) => {
                        return connection_failure_response(
                            ConnectionHttpError::TransportUnavailable,
                            &upstream.pool.id,
                            request_id,
                            Vec::new(),
                            request_started.elapsed(),
                        );
                    }
                    Ok(Err(error)) => {
                        emit_caller_assertion_decision(
                            proxy,
                            &parts,
                            source_ip,
                            &upstream,
                            Some(target),
                            Err(error.safe_reason()),
                        );
                        return caller_assertion_failure_response(
                            error,
                            &upstream.pool.id,
                            request_id,
                            request_started.elapsed(),
                        );
                    }
                    Ok(Ok(())) => {}
                }
            }
            let checked = tokio::select! {
                biased;
                () = forced_shutdown.cancelled() => {
                    return admission_unavailable_response(&upstream.pool.id, request_id);
                }
                checked = tokio::time::timeout_at(
                    deadline,
                    target.preflight_client().checked_destination(target.url()),
                ) => checked,
            };
            let checked = match checked {
                Err(_) => {
                    return connection_failure_response(
                        ConnectionHttpError::TransportUnavailable,
                        &upstream.pool.id,
                        request_id,
                        Vec::new(),
                        request_started.elapsed(),
                    );
                }
                Ok(Err(error)) => {
                    return error_response_with_outcome(
                        &error,
                        request_started.elapsed(),
                        request_id,
                        &upstream.pool.id,
                        "primary",
                        Vec::new(),
                        false,
                    );
                }
                Ok(Ok(checked)) => checked,
            };

            let prepared = tokio::select! {
                biased;
                () = forced_shutdown.cancelled() => {
                    return admission_unavailable_response(&upstream.pool.id, request_id);
                }
                prepared = tokio::time::timeout_at(
                    deadline,
                    runtime.prepare_transport(target, &checked),
                ) => prepared,
            };
            let prepared = match prepared {
                Err(_) => {
                    return connection_failure_response(
                        ConnectionHttpError::TransportUnavailable,
                        &upstream.pool.id,
                        request_id,
                        Vec::new(),
                        request_started.elapsed(),
                    );
                }
                Ok(Err(error)) => {
                    if error.is_secret_resolution_failure() {
                        emit_connection_secret_resolution_failed(
                            proxy,
                            &parts,
                            source_ip,
                            &upstream.pool.id,
                            target,
                            error.safe_reason(),
                        );
                    }
                    return connection_failure_response(
                        error,
                        &upstream.pool.id,
                        request_id,
                        Vec::new(),
                        request_started.elapsed(),
                    );
                }
                Ok(Ok(prepared)) => prepared,
            };
            // The assertion's signing key is read and loaded before the
            // credential, so a key that cannot sign refuses the request before
            // any token endpoint is asked for a token. It signs once the
            // request is final, below.
            let assertion_signer = if target.attests_caller() {
                let loaded = tokio::select! {
                    biased;
                    () = forced_shutdown.cancelled() => {
                        return admission_unavailable_response(&upstream.pool.id, request_id);
                    }
                    loaded = tokio::time::timeout_at(
                        deadline,
                        runtime.caller_assertion_signer(target),
                    ) => loaded,
                };
                match loaded {
                    Err(_) => {
                        return connection_failure_response(
                            ConnectionHttpError::TransportUnavailable,
                            &upstream.pool.id,
                            request_id,
                            Vec::new(),
                            request_started.elapsed(),
                        );
                    }
                    Ok(Err(error)) => {
                        if error.is_key_resolution_failure() {
                            emit_connection_secret_resolution_failed(
                                proxy,
                                &parts,
                                source_ip,
                                &upstream.pool.id,
                                target,
                                error.safe_reason(),
                            );
                        }
                        emit_caller_assertion_decision(
                            proxy,
                            &parts,
                            source_ip,
                            &upstream,
                            Some(target),
                            Err(error.safe_reason()),
                        );
                        return caller_assertion_failure_response(
                            error,
                            &upstream.pool.id,
                            request_id,
                            request_started.elapsed(),
                        );
                    }
                    Ok(Ok(signer)) => signer,
                }
            } else {
                None
            };
            // No caller is named: a proxied request is never served by a
            // credential that belongs to the caller. `proxy_route_target()`
            // refuses such a Connection with `caller_assertion_not_enforced`
            // before this, and were that lifted, resolution would still refuse
            // with `delegated_token_no_principal` rather than exchange for
            // nobody.
            let resolution = runtime.resolve_credential_before(target, None, deadline);
            let credential = tokio::select! {
                biased;
                () = forced_shutdown.cancelled() => {
                    return admission_unavailable_response(&upstream.pool.id, request_id);
                }
                credential = resolution => credential,
            };
            let credential = match credential {
                Err(error) => {
                    if error.is_secret_resolution_failure() {
                        emit_connection_secret_resolution_failed(
                            proxy,
                            &parts,
                            source_ip,
                            &upstream.pool.id,
                            target,
                            error.safe_reason(),
                        );
                    }
                    return connection_failure_response(
                        error,
                        &upstream.pool.id,
                        request_id,
                        Vec::new(),
                        request_started.elapsed(),
                    );
                }
                Ok(credential) => credential,
            };
            let mut headers = attempt_headers(
                &parts.headers,
                source_ip,
                &upstream.request_header_policy,
                &connection_owned_headers(target),
            );
            if let Some(credential) = credential.as_ref() {
                if let Err(error) = credential.inject(&mut headers) {
                    emit_connection_secret_resolution_failed(
                        proxy,
                        &parts,
                        source_ip,
                        &upstream.pool.id,
                        target,
                        error.safe_reason(),
                    );
                    return connection_failure_response(
                        error,
                        &upstream.pool.id,
                        request_id,
                        Vec::new(),
                        request_started.elapsed(),
                    );
                }
            }
            // The assertion is signed last, once, over the request exactly as
            // it is about to be sent, and written as the last header so
            // nothing after it can replace or repeat it. Every attempt sends
            // these same headers, so a retry carries the same assertion and
            // the same `jti`, which is how an upstream recognises a retry.
            if let Some(signer) = assertion_signer {
                let jti = request_id
                    .as_ref()
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                let signed = match bound_request_body(&body) {
                    Some(bytes) => signer.sign(caller.as_ref(), jti, &parts.method, bytes),
                    // A binding target's body was held in full above. Were
                    // that to change, this refuses rather than sign an
                    // assertion over part of a body.
                    None if signer.binds_request_body() => {
                        Err(CallerAssertionError::InvalidClaim("request_binding"))
                    }
                    None => signer.sign(caller.as_ref(), jti, &parts.method, &[]),
                };
                let decision = signed.and_then(|signed| signed.inject(&mut headers));
                emit_caller_assertion_decision(
                    proxy,
                    &parts,
                    source_ip,
                    &upstream,
                    Some(target),
                    decision.as_ref().map_err(|error| error.safe_reason()),
                );
                if let Err(error) = decision {
                    return caller_assertion_failure_response(
                        error,
                        &upstream.pool.id,
                        request_id,
                        request_started.elapsed(),
                    );
                }
            }
            (Some(prepared), Some((headers, credential)))
        } else {
            (None, None)
        };
    let max_attempts = upstream
        .pool
        .retry_policy
        .max_attempts_for(&parts.method, body.is_replayable());
    let mut attempted_endpoint_ids = HashSet::new();
    let mut attempts = Vec::with_capacity(usize::from(max_attempts));
    let mut active_retry_permit = None;

    for attempt_number in 1..=max_attempts {
        let Some(selected) = upstream
            .pool
            .select_endpoint_avoiding(&attempted_endpoint_ids)
        else {
            let retry_exhausted = !attempts.is_empty();
            if retry_exhausted {
                emit_retry_exhausted(
                    proxy,
                    request_id.as_ref(),
                    source_ip,
                    &upstream.pool.id,
                    &attempts,
                    "no_eligible_endpoint",
                );
            }
            tracing::warn!(
                pool_id = upstream.pool.id.as_ref(),
                error_category = "no_healthy_endpoint",
                "proxied request found no healthy upstream endpoint"
            );
            return unavailable_response_with_outcome(
                &upstream.pool.id,
                request_id,
                attempts,
                retry_exhausted,
                request_started.elapsed(),
            );
        };
        let endpoint = selected.endpoint;
        let mut circuit_permit = selected.circuit_permit;
        attempted_endpoint_ids.insert(Arc::clone(&endpoint.id));
        ::metrics::counter!(
            crate::metrics::PROXY_ENDPOINT_SELECTIONS_TOTAL,
            "pool_id" => Arc::clone(&upstream.pool.id),
            "endpoint_id" => Arc::clone(&endpoint.id)
        )
        .increment(1);
        tracing::debug!(
            pool_id = upstream.pool.id.as_ref(),
            endpoint_id = endpoint.id.as_ref(),
            attempt = attempt_number,
            "selected configured upstream endpoint"
        );

        let Some(attempt_body) = body.next_attempt() else {
            tracing::error!(
                pool_id = upstream.pool.id.as_ref(),
                error_category = "non_replayable_body",
                "retry planner attempted to replay a non-replayable request body"
            );
            return unavailable_response_with_outcome(
                &upstream.pool.id,
                request_id,
                attempts,
                true,
                request_started.elapsed(),
            );
        };
        let target_url = connection_target.as_ref().map_or_else(
            || proxy_target_url(&endpoint.upstream_origin, &parts.uri),
            |target| target.url().to_owned(),
        );
        let mut headers = connection_headers.as_ref().map_or_else(
            || {
                attempt_headers(
                    &parts.headers,
                    source_ip,
                    &upstream.request_header_policy,
                    &[],
                )
            },
            |(headers, _credential)| headers.clone(),
        );
        if let Some(cookie) = delegated_cookie.as_ref() {
            super::cookie_session::inject(&mut headers, cookie);
        }
        let egress_client = prepared_connection_transport.as_ref().map_or(
            research_client.unwrap_or(&endpoint.egress_client),
            |prepared| prepared.client(),
        );
        let attempt_started = Instant::now();
        let send = async {
            let result = if let Some(sse) = upstream.sse {
                let max_response_bytes = sse
                    .max_response_bytes
                    .unwrap_or_else(|| Some(egress_client.max_response_bytes()));
                match prepared_connection_transport.as_ref() {
                    Some(prepared) => {
                        egress_client
                            .stream_request_with_body_for_sse_at_checked_destination(
                                prepared.destination(),
                                parts.method.clone(),
                                &target_url,
                                headers,
                                attempt_body,
                                max_response_bytes,
                            )
                            .await
                    }
                    None => {
                        egress_client
                            .stream_request_with_body_for_sse(
                                parts.method.clone(),
                                &target_url,
                                headers,
                                attempt_body,
                                max_response_bytes,
                            )
                            .await
                    }
                }
            } else {
                match prepared_connection_transport.as_ref() {
                    Some(prepared) => {
                        egress_client
                            .stream_request_with_body_at_checked_destination(
                                prepared.destination(),
                                parts.method.clone(),
                                &target_url,
                                headers,
                                attempt_body,
                            )
                            .await
                    }
                    None => {
                        egress_client
                            .stream_request_with_body(
                                parts.method.clone(),
                                &target_url,
                                headers,
                                attempt_body,
                            )
                            .await
                    }
                }
            };
            let response = result?;
            if research_operation == Some(upstream_route::GreenPmResearchOperation::Export) {
                buffer_research_export(response).await
            } else {
                Ok(response)
            }
        };
        let sent = tokio::select! {
            biased;
            () = forced_shutdown.cancelled() => {
                return admission_unavailable_response(&upstream.pool.id, request_id);
            }
            sent = tokio::time::timeout_at(deadline, send) => sent,
        };

        let mut upstream_response = match sent {
            Err(_) => {
                record_circuit_failure(&mut circuit_permit, "request_timeout");
                if let Some(config) = endpoint.health_config.as_deref() {
                    endpoint.health.record_passive_timeout(config).await;
                }
                let duration = attempt_started.elapsed();
                record_attempt(&upstream.pool.id, &endpoint.id, "request_timeout", duration);
                attempts.push(attempt_outcome(&endpoint.id, "request_timeout", duration));
                let retry_exhausted = max_attempts > 1;
                if retry_exhausted {
                    emit_retry_exhausted(
                        proxy,
                        request_id.as_ref(),
                        source_ip,
                        &upstream.pool.id,
                        &attempts,
                        "request_timeout",
                    );
                }
                return gateway_timeout_response(
                    request_id,
                    &upstream.pool.id,
                    &endpoint.id,
                    attempts,
                    retry_exhausted,
                    request_started.elapsed(),
                );
            }
            Ok(Err(error)) => {
                if upstream.pool.retry_policy.retries_error(&error) {
                    record_circuit_failure(&mut circuit_permit, circuit_failure_reason(&error));
                }
                if let Some(config) = endpoint.health_config.as_deref() {
                    endpoint
                        .health
                        .record_passive_proxy_error(&error, config)
                        .await;
                }
                let duration = attempt_started.elapsed();
                let category = proxy_error_category(&error);
                record_attempt(&upstream.pool.id, &endpoint.id, category, duration);
                attempts.push(attempt_outcome(&endpoint.id, category, duration));
                tracing::warn!(
                    error_category = category,
                    attempt = attempt_number,
                    "proxied upstream request attempt failed"
                );
                let can_retry = attempt_number < max_attempts
                    && upstream.pool.retry_policy.retries_error(&error);
                if can_retry {
                    drop(active_retry_permit.take());
                    match reserve_retry(
                        &upstream,
                        &proxy.lifecycle,
                        request_id.as_ref(),
                        attempt_number,
                        deadline,
                        "transport",
                    )
                    .await
                    {
                        Ok(permit) => {
                            active_retry_permit = Some(permit);
                            continue;
                        }
                        Err(reason) => {
                            emit_retry_exhausted(
                                proxy,
                                request_id.as_ref(),
                                source_ip,
                                &upstream.pool.id,
                                &attempts,
                                reason,
                            );
                            return error_response_with_outcome(
                                &error,
                                request_started.elapsed(),
                                request_id,
                                &upstream.pool.id,
                                &endpoint.id,
                                attempts,
                                true,
                            );
                        }
                    }
                }
                let retry_exhausted =
                    upstream.pool.retry_policy.retries_error(&error) && max_attempts > 1;
                if retry_exhausted {
                    emit_retry_exhausted(
                        proxy,
                        request_id.as_ref(),
                        source_ip,
                        &upstream.pool.id,
                        &attempts,
                        "max_attempts",
                    );
                }
                return error_response_with_outcome(
                    &error,
                    request_started.elapsed(),
                    request_id,
                    &upstream.pool.id,
                    &endpoint.id,
                    attempts,
                    retry_exhausted,
                );
            }
            Ok(Ok(response)) => response,
        };

        let upstream_status = upstream_response.status;
        if delegated_cookie.is_some()
            && matches!(upstream_status.as_u16(), 301 | 302 | 303 | 307 | 308)
        {
            emit_cookie_session_decision(
                proxy,
                &parts,
                source_ip,
                &upstream.pool.id,
                "rejected",
                "upstream_redirect_rejected",
            );
            return cookie_session_rejected("upstream_redirect_rejected");
        }
        let authentication_kind = connection_target
            .as_ref()
            .map(ConnectionHttpTarget::authentication_kind);
        let oauth_unauthorized =
            oauth_unauthorized_forbids_retry(upstream_status, authentication_kind);
        let authentication_rejected = connection_authentication_rejected(
            upstream_status,
            connection_target
                .as_ref()
                .map(ConnectionHttpTarget::is_credentialed),
        );
        if oauth_unauthorized {
            if let Some(credential) = connection_headers
                .as_ref()
                .and_then(|(_, credential)| credential.as_ref())
            {
                credential.invalidate_after_unauthorized().await;
            }
        }
        let retryable_status =
            !oauth_unauthorized && upstream.pool.retry_policy.retries_status(upstream_status);
        if endpoint
            .circuit
            .as_ref()
            .is_some_and(|circuit| circuit.is_failure_status(upstream_status.as_u16()))
        {
            record_circuit_failure(&mut circuit_permit, "retryable_status");
        }
        let passive_status_failed = endpoint.health_config.as_deref().is_some_and(|config| {
            config
                .passive_failure_statuses
                .contains(&upstream_status.as_u16())
        });
        if passive_status_failed {
            if let Some(config) = endpoint.health_config.as_deref() {
                endpoint
                    .health
                    .record_passive_status(upstream_status.as_u16(), config)
                    .await;
            }
        }
        if authentication_rejected {
            let duration = attempt_started.elapsed();
            record_attempt(&upstream.pool.id, &endpoint.id, "auth_failed", duration);
            attempts.push(attempt_outcome(&endpoint.id, "auth_failed", duration));
            return connection_failure_response(
                ConnectionHttpError::UpstreamAuthenticationRejected,
                &upstream.pool.id,
                request_id,
                attempts,
                request_started.elapsed(),
            );
        }
        let mut retry_stop_reason = None;
        if retryable_status && attempt_number < max_attempts {
            let duration = attempt_started.elapsed();
            drop(active_retry_permit.take());
            match reserve_retry(
                &upstream,
                &proxy.lifecycle,
                request_id.as_ref(),
                attempt_number,
                deadline,
                "status",
            )
            .await
            {
                Ok(permit) => {
                    record_attempt(
                        &upstream.pool.id,
                        &endpoint.id,
                        "retryable_status",
                        duration,
                    );
                    attempts.push(attempt_outcome(&endpoint.id, "retryable_status", duration));
                    active_retry_permit = Some(permit);
                    continue;
                }
                Err(reason) => {
                    retry_stop_reason = Some(reason);
                }
            }
        }

        let upstream_headers = strip_hop_by_hop_headers(&upstream_response.headers);
        let time_to_headers = request_started.elapsed();
        let first_chunk = if upstream.sse.is_some() {
            None
        } else {
            let first = tokio::select! {
                biased;
                () = forced_shutdown.cancelled() => {
                    return admission_unavailable_response(&upstream.pool.id, request_id);
                }
                first = tokio::time::timeout_at(deadline, upstream_response.body.next()) => first,
            };
            match first {
                Err(_) => {
                    record_circuit_failure(&mut circuit_permit, "request_timeout");
                    if let Some(config) = endpoint
                        .health_config
                        .as_deref()
                        .filter(|_| !passive_status_failed)
                    {
                        endpoint.health.record_passive_timeout(config).await;
                    }
                    let duration = attempt_started.elapsed();
                    record_attempt(&upstream.pool.id, &endpoint.id, "request_timeout", duration);
                    attempts.push(attempt_outcome(&endpoint.id, "request_timeout", duration));
                    let retry_exhausted = max_attempts > 1;
                    if retry_exhausted {
                        emit_retry_exhausted(
                            proxy,
                            request_id.as_ref(),
                            source_ip,
                            &upstream.pool.id,
                            &attempts,
                            "request_timeout",
                        );
                    }
                    return gateway_timeout_response(
                        request_id,
                        &upstream.pool.id,
                        &endpoint.id,
                        attempts,
                        retry_exhausted,
                        request_started.elapsed(),
                    );
                }
                Ok(Some(Err(error))) => {
                    if upstream.pool.retry_policy.retries_error(&error) {
                        record_circuit_failure(&mut circuit_permit, circuit_failure_reason(&error));
                    }
                    if let Some(config) = endpoint
                        .health_config
                        .as_deref()
                        .filter(|_| !passive_status_failed)
                    {
                        endpoint
                            .health
                            .record_passive_proxy_error(&error, config)
                            .await;
                    }
                    let duration = attempt_started.elapsed();
                    let category = proxy_error_category(&error);
                    record_attempt(&upstream.pool.id, &endpoint.id, category, duration);
                    attempts.push(attempt_outcome(&endpoint.id, category, duration));
                    let can_retry = attempt_number < max_attempts
                        && retry_stop_reason.is_none()
                        && upstream.pool.retry_policy.retries_error(&error);
                    if can_retry {
                        drop(active_retry_permit.take());
                        match reserve_retry(
                            &upstream,
                            &proxy.lifecycle,
                            request_id.as_ref(),
                            attempt_number,
                            deadline,
                            "response",
                        )
                        .await
                        {
                            Ok(permit) => {
                                active_retry_permit = Some(permit);
                                continue;
                            }
                            Err(reason) => {
                                emit_retry_exhausted(
                                    proxy,
                                    request_id.as_ref(),
                                    source_ip,
                                    &upstream.pool.id,
                                    &attempts,
                                    reason,
                                );
                                return error_response_with_outcome(
                                    &error,
                                    request_started.elapsed(),
                                    request_id,
                                    &upstream.pool.id,
                                    &endpoint.id,
                                    attempts,
                                    true,
                                );
                            }
                        }
                    }
                    let retry_exhausted = retry_stop_reason.is_some()
                        || (upstream.pool.retry_policy.retries_error(&error) && max_attempts > 1);
                    if retry_exhausted {
                        emit_retry_exhausted(
                            proxy,
                            request_id.as_ref(),
                            source_ip,
                            &upstream.pool.id,
                            &attempts,
                            retry_stop_reason.unwrap_or("max_attempts"),
                        );
                    }
                    return error_response_with_outcome(
                        &error,
                        request_started.elapsed(),
                        request_id,
                        &upstream.pool.id,
                        &endpoint.id,
                        attempts,
                        retry_exhausted,
                    );
                }
                Ok(Some(Ok(chunk))) => Some(chunk),
                Ok(None) => None,
            }
        };
        let duration = attempt_started.elapsed();
        let result = if retryable_status {
            "retryable_status"
        } else {
            "response"
        };
        record_attempt(&upstream.pool.id, &endpoint.id, result, duration);
        attempts.push(attempt_outcome(&endpoint.id, result, duration));
        let retry_exhausted = retry_stop_reason.is_some() || (retryable_status && max_attempts > 1);
        if retry_exhausted {
            emit_retry_exhausted(
                proxy,
                request_id.as_ref(),
                source_ip,
                &upstream.pool.id,
                &attempts,
                retry_stop_reason.unwrap_or("max_attempts"),
            );
        }
        if upstream.sse.is_some() {
            drop(active_retry_permit.take());
        }
        let prefetched_bytes = first_chunk
            .as_ref()
            .map_or(0, |chunk| u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        let telemetry = ResponseStreamTelemetry {
            audit: proxy.audit.clone(),
            lifecycle: proxy.lifecycle.clone(),
            request_id: request_id
                .as_ref()
                .and_then(|value| value.to_str().ok())
                .unwrap_or("unknown")
                .to_owned(),
            source_ip: source_ip.to_owned(),
            pool_id: Arc::clone(&upstream.pool.id),
            endpoint_id: Arc::clone(&endpoint.id),
            mode: if upstream.sse.is_some() {
                "sse"
            } else {
                "standard"
            },
            status: upstream_status.as_u16(),
            attempt_count: attempts.len(),
            request_started,
            time_to_headers,
            time_to_first_byte: first_chunk.as_ref().map(|_| request_started.elapsed()),
            bytes_received: prefetched_bytes,
            bytes_sent: 0,
        };
        let stream_terminal_pending = upstream.sse.is_some() || first_chunk.is_some();
        let response_body = if stream_terminal_pending {
            let passive_health = endpoint
                .health_config
                .as_ref()
                .filter(|_| !passive_status_failed)
                .map(|config| (endpoint.health.clone(), Arc::clone(config)));
            let stream_deadline = upstream.sse.map_or(Some(deadline), |sse| {
                sse.max_duration
                    .map(|duration| tokio::time::Instant::now() + duration)
            });
            redacted_response_body_inner(
                first_chunk,
                upstream_response.body,
                admission_permit,
                active_retry_permit.take(),
                stream_deadline,
                passive_health,
                ResponseTailOptions {
                    circuit_permit: circuit_permit.take(),
                    pump_completed: None,
                    telemetry: Some(telemetry),
                    timeout_outcome: if upstream.sse.is_some() {
                        "duration_limit"
                    } else {
                        "request_timeout"
                    },
                    registration: response_stream_registration.take(),
                },
            )
        } else {
            if !passive_status_failed {
                if let Some(config) = endpoint.health_config.as_deref() {
                    endpoint
                        .health
                        .record_passive_status(upstream_status.as_u16(), config)
                        .await;
                }
            }
            record_circuit_success(&mut circuit_permit);
            Body::empty()
        };
        let mut response = Response::new(response_body);
        *response.status_mut() = upstream_status;
        *response.headers_mut() = upstream_headers;
        response
            .extensions_mut()
            .insert(middleware::decision::UpstreamOutcome {
                latency_ms: crate::duration_millis(request_started.elapsed()),
                status: Some(upstream_status.as_u16()),
                pool_id: Some(upstream.pool.id.to_string()),
                endpoint_id: Some(endpoint.id.to_string()),
                attempts,
                retry_exhausted,
                stream_terminal_pending,
            });
        if let Some(request_id) = request_id {
            response
                .headers_mut()
                .insert(request_id_header(), request_id);
        }
        return response;
    }

    unavailable_response_with_outcome(
        &upstream.pool.id,
        request_id,
        attempts,
        true,
        request_started.elapsed(),
    )
}

enum PreparedRequestBody {
    Empty,
    Buffered(Arc<[u8]>),
    Streaming(Option<egress::EgressRequestBody>),
}

impl PreparedRequestBody {
    fn is_replayable(&self) -> bool {
        !matches!(self, Self::Streaming(_))
    }

    fn next_attempt(&mut self) -> Option<egress::EgressRequestBody> {
        match self {
            Self::Empty => Some(egress::EgressRequestBody::Empty),
            Self::Buffered(bytes) => {
                Some(egress::EgressRequestBody::Buffered(bytes.as_ref().to_vec()))
            }
            Self::Streaming(body) => body.take(),
        }
    }
}

pub(super) fn attempt_headers(
    inbound: &HeaderMap,
    source_ip: &str,
    policy: &RouteRequestHeaderPolicy,
    credential_headers: &[HeaderName],
) -> HeaderMap {
    let mut headers = strip_hop_by_hop_headers(inbound);
    strip_gateway_credentials(&mut headers);
    strip_respelled_headers(&mut headers, policy, credential_headers);
    headers.remove(REQUEST_ID_HEADER);
    for credential_header in credential_headers {
        headers.remove(credential_header);
    }
    set_upstream_client_ip(&mut headers, source_ip);
    apply_route_request_header_policy(&mut headers, policy);
    headers
}

fn emit_cookie_session_decision(
    proxy: &ProxyState,
    parts: &http::request::Parts,
    source_ip: &str,
    route_id: &str,
    outcome: &'static str,
    reason: &'static str,
) {
    let request_id = parts
        .headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown");
    let actor = parts
        .extensions
        .get::<auth::Principal>()
        .map(auth::actor_from_principal);
    proxy.audit.emit(audit::AuditEvent::new(
        "upstream.cookie_session_delegation",
        request_id,
        source_ip,
        actor,
        json!({"route_id": route_id, "outcome": outcome, "reason": reason}),
    ));
}

pub(super) fn cookie_session_rejected(reason: &'static str) -> Response {
    let status = match reason {
        "validated_cookie_session_required" => StatusCode::UNAUTHORIZED,
        "session_delegation_method_rejected" => StatusCode::METHOD_NOT_ALLOWED,
        "upstream_redirect_rejected" => StatusCode::BAD_GATEWAY,
        _ => StatusCode::FORBIDDEN,
    };
    (status, Json(json!({"error": reason}))).into_response()
}

async fn reserve_retry(
    upstream: &MatchedUpstream,
    lifecycle: &crate::lifecycle::GatewayLifecycle,
    request_id: Option<&HeaderValue>,
    failed_attempt: u8,
    deadline: tokio::time::Instant,
    reason: &'static str,
) -> Result<tokio::sync::OwnedSemaphorePermit, &'static str> {
    if lifecycle.admission_closed() {
        return Err("shutdown");
    }
    let request_id = request_id.map_or(b"missing".as_slice(), HeaderValue::as_bytes);
    let delay = retry::retry_backoff(request_id, failed_attempt);
    if tokio::time::Instant::now()
        .checked_add(delay)
        .is_none_or(|after_backoff| after_backoff >= deadline)
    {
        return Err("request_timeout");
    }
    let Some(permit) = upstream.pool.retry_budget.try_acquire() else {
        ::metrics::counter!(
            crate::metrics::PROXY_RETRY_BUDGET_EXHAUSTED_TOTAL,
            "pool_id" => Arc::clone(&upstream.pool.id)
        )
        .increment(1);
        return Err("retry_budget_exhausted");
    };
    tokio::select! {
        () = tokio::time::sleep(delay) => {}
        () = lifecycle.background_cancellation().cancelled_owned() => return Err("shutdown"),
    }
    if lifecycle.admission_closed() {
        return Err("shutdown");
    }
    if tokio::time::Instant::now() >= deadline {
        return Err("request_timeout");
    }
    ::metrics::counter!(
        crate::metrics::PROXY_UPSTREAM_RETRIES_TOTAL,
        "pool_id" => Arc::clone(&upstream.pool.id),
        "reason" => reason
    )
    .increment(1);
    Ok(permit)
}

fn proxy_error_category(error: &egress::EgressError) -> &'static str {
    if error.is_timeout() {
        "request_timeout"
    } else {
        error.safe_category()
    }
}

fn oauth_unauthorized_forbids_retry(status: StatusCode, authentication_kind: Option<&str>) -> bool {
    status == StatusCode::UNAUTHORIZED && authentication_kind == Some("oauth2_client_credentials")
}

/// `credentialed` is `None` for a route that is not Connection-bound and
/// otherwise says whether the target injects any Connection-owned header.
fn connection_authentication_rejected(status: StatusCode, credentialed: Option<bool>) -> bool {
    matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) && credentialed == Some(true)
}

fn circuit_failure_reason(error: &egress::EgressError) -> &'static str {
    if error.is_timeout() {
        "request_timeout"
    } else {
        "transport_failure"
    }
}

pub(super) fn record_circuit_success(permit: &mut Option<super::circuit::CircuitPermit>) {
    if let Some(permit) = permit.take() {
        permit.success();
    }
}

pub(super) fn record_circuit_failure(
    permit: &mut Option<super::circuit::CircuitPermit>,
    reason: &'static str,
) {
    if let Some(permit) = permit.take() {
        permit.failure(reason);
    }
}

fn record_attempt(
    pool_id: &Arc<str>,
    endpoint_id: &Arc<str>,
    result: &'static str,
    duration: Duration,
) {
    ::metrics::counter!(
        crate::metrics::PROXY_UPSTREAM_ATTEMPTS_TOTAL,
        "pool_id" => Arc::clone(pool_id),
        "endpoint_id" => Arc::clone(endpoint_id),
        "result" => result
    )
    .increment(1);
    ::metrics::histogram!(
        crate::metrics::PROXY_UPSTREAM_ATTEMPT_DURATION_SECONDS,
        "pool_id" => Arc::clone(pool_id),
        "endpoint_id" => Arc::clone(endpoint_id),
        "result" => result
    )
    .record(duration.as_secs_f64());
}

fn attempt_outcome(
    endpoint_id: &Arc<str>,
    result: &'static str,
    duration: Duration,
) -> middleware::decision::UpstreamAttemptOutcome {
    middleware::decision::UpstreamAttemptOutcome {
        endpoint_id: endpoint_id.to_string(),
        result: result.to_owned(),
        duration_ms: crate::duration_millis(duration),
    }
}

fn emit_retry_exhausted(
    proxy: &ProxyState,
    request_id: Option<&HeaderValue>,
    source_ip: &str,
    pool_id: &str,
    attempts: &[middleware::decision::UpstreamAttemptOutcome],
    reason: &'static str,
) {
    proxy.audit.emit(audit::AuditEvent::new(
        audit::event::UPSTREAM_RETRY_EXHAUSTED,
        request_id
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unknown"),
        source_ip,
        None::<audit::Actor>,
        json!({
            "pool_id": pool_id,
            "reason": reason,
            "attempt_count": attempts.len(),
            "attempts": attempts
                .iter()
                .map(|attempt| json!({
                    "endpoint_id": attempt.endpoint_id,
                    "result": attempt.result,
                    "duration_ms": attempt.duration_ms,
                }))
                .collect::<Vec<_>>(),
        }),
    ));
}

fn redacted_response_body_inner(
    first_chunk: Option<bytes::Bytes>,
    upstream_body: egress::EgressBodyStream,
    admission_permit: super::admission::PoolAdmissionPermit,
    retry_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    deadline: Option<tokio::time::Instant>,
    passive_health: Option<(
        super::health::UpstreamHealthState,
        Arc<crate::config::UpstreamHealthCheckConfig>,
    )>,
    options: ResponseTailOptions,
) -> Body {
    let ResponseTailOptions {
        circuit_permit,
        pump_completed,
        telemetry,
        timeout_outcome,
        registration,
    } = options;
    let shutdown = telemetry
        .as_ref()
        .map_or_else(tokio_util::sync::CancellationToken::new, |telemetry| {
            telemetry.lifecycle.response_stream_cancellation()
        });
    let (demand_sender, demand_receiver) = tokio::sync::mpsc::channel(1);
    let (terminal_sender, terminal_receiver) =
        tokio::sync::watch::channel(ResponseTailTerminal::Active);
    let pump = pump_redacted_response_tail(ResponseTailPump {
        pending_chunk: first_chunk,
        upstream_body,
        demand_receiver,
        terminal_sender,
        admission_permit,
        retry_permit,
        deadline,
        passive_health,
        circuit_permit,
        telemetry,
        timeout_outcome,
        shutdown,
        registration,
        completion: ResponsePumpCompletion(pump_completed),
    });
    tokio::spawn(pump);
    let redacted_tail = stream::unfold(
        (demand_sender, terminal_receiver, false),
        |(demand_sender, terminal_receiver, done)| async move {
            if done {
                return None;
            }
            let terminal = *terminal_receiver.borrow();
            match terminal {
                ResponseTailTerminal::Active => {}
                ResponseTailTerminal::Error(category) => {
                    return Some((
                        Err(RedactedProxyBodyError(category)),
                        (demand_sender, terminal_receiver, true),
                    ));
                }
                ResponseTailTerminal::Eof => return None,
            }
            let (response_sender, response_receiver) = tokio::sync::oneshot::channel();
            if demand_sender
                .send(ResponseTailDemand {
                    response: response_sender,
                })
                .await
                .is_err()
            {
                let terminal = *terminal_receiver.borrow();
                return response_tail_terminal_item(terminal)
                    .map(|item| (item, (demand_sender, terminal_receiver, true)));
            }
            match response_receiver.await {
                Ok(ResponseTailEvent::Chunk(chunk)) => {
                    Some((Ok(chunk), (demand_sender, terminal_receiver, false)))
                }
                Ok(ResponseTailEvent::Error(category)) => Some((
                    Err(RedactedProxyBodyError(category)),
                    (demand_sender, terminal_receiver, true),
                )),
                Ok(ResponseTailEvent::Eof) => None,
                Err(_) => {
                    let terminal = *terminal_receiver.borrow();
                    response_tail_terminal_item(terminal)
                        .map(|item| (item, (demand_sender, terminal_receiver, true)))
                }
            }
        },
    );

    Body::from_stream(redacted_tail)
}

fn response_tail_terminal_item(
    terminal: ResponseTailTerminal,
) -> Option<Result<bytes::Bytes, RedactedProxyBodyError>> {
    match terminal {
        ResponseTailTerminal::Error(category) => Some(Err(RedactedProxyBodyError(category))),
        ResponseTailTerminal::Eof => None,
        ResponseTailTerminal::Active => Some(Err(RedactedProxyBodyError("response_body_failed"))),
    }
}

async fn pump_redacted_response_tail(pump: ResponseTailPump) {
    let ResponseTailPump {
        mut pending_chunk,
        mut upstream_body,
        mut demand_receiver,
        terminal_sender,
        admission_permit,
        retry_permit,
        deadline,
        passive_health,
        circuit_permit,
        mut telemetry,
        timeout_outcome,
        shutdown,
        registration: _registration,
        completion: _completion,
    } = pump;
    let mut admission_permit = Some(admission_permit);
    let mut retry_permit = retry_permit;
    let mut circuit_permit = circuit_permit;
    loop {
        let demand = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                finish_response_shutdown(
                    upstream_body,
                    &terminal_sender,
                    &mut admission_permit,
                    &mut retry_permit,
                    &mut circuit_permit,
                    &mut telemetry,
                    None,
                );
                return;
            }
            _ = sleep_until_optional(deadline) => {
                finish_response_timeout(
                    upstream_body,
                    ResponseTimeoutContext {
                        terminal_sender: &terminal_sender,
                        admission_permit: &mut admission_permit,
                        retry_permit: &mut retry_permit,
                        passive_health: passive_health.as_ref(),
                        circuit_permit: &mut circuit_permit,
                        telemetry: &mut telemetry,
                        timeout_outcome,
                    },
                    false,
                ).await;
                return;
            }
            demand = demand_receiver.recv() => demand,
        };
        let Some(mut demand) = demand else {
            release_response_permits(&mut admission_permit, &mut retry_permit);
            drop(circuit_permit.take());
            drop(upstream_body);
            if let Some(telemetry) = telemetry.take() {
                telemetry.finish("client_cancelled");
            }
            return;
        };
        let (result, already_received) = if let Some(chunk) = pending_chunk.take() {
            (Some(Ok(chunk)), true)
        } else {
            let result = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    finish_response_shutdown(
                        upstream_body,
                        &terminal_sender,
                        &mut admission_permit,
                        &mut retry_permit,
                        &mut circuit_permit,
                        &mut telemetry,
                        Some(demand.response),
                    );
                    return;
                }
                _ = sleep_until_optional(deadline) => {
                    finish_response_timeout(
                        upstream_body,
                        ResponseTimeoutContext {
                            terminal_sender: &terminal_sender,
                            admission_permit: &mut admission_permit,
                            retry_permit: &mut retry_permit,
                            passive_health: passive_health.as_ref(),
                            circuit_permit: &mut circuit_permit,
                            telemetry: &mut telemetry,
                            timeout_outcome,
                        },
                        true,
                    ).await;
                    return;
                }
                () = demand.response.closed() => continue,
                result = upstream_body.next() => result,
            };
            (result, false)
        };
        match result {
            Some(Ok(chunk)) => {
                if !already_received {
                    if let Some(telemetry) = telemetry.as_mut() {
                        telemetry.observe_received(&chunk);
                    }
                }
                let sent_chunk = chunk.clone();
                if demand
                    .response
                    .send(ResponseTailEvent::Chunk(chunk))
                    .is_ok()
                {
                    if let Some(telemetry) = telemetry.as_mut() {
                        telemetry.observe_sent(&sent_chunk);
                    }
                } else {
                    release_response_permits(&mut admission_permit, &mut retry_permit);
                    drop(circuit_permit.take());
                    drop(upstream_body);
                    if let Some(telemetry) = telemetry.take() {
                        telemetry.finish("client_cancelled");
                    }
                    return;
                }
            }
            Some(Err(error)) => {
                if let egress::EgressError::ResponseTooLarge { size, .. } = &error {
                    if let Some(telemetry) = telemetry.as_mut() {
                        telemetry.observe_received_total(*size);
                    }
                }
                let category = stream_body_error_category(&error);
                release_response_permits(&mut admission_permit, &mut retry_permit);
                if error.is_retryable_transport_failure() {
                    record_circuit_failure(&mut circuit_permit, circuit_failure_reason(&error));
                }
                drop(upstream_body);
                terminal_sender.send_replace(ResponseTailTerminal::Error(category));
                if let Some((health, config)) = passive_health.as_ref() {
                    health.record_passive_proxy_error(&error, config).await;
                }
                tracing::warn!(
                    error_category = category,
                    "proxied upstream response body failed after response commitment"
                );
                let _ = demand.response.send(ResponseTailEvent::Error(category));
                if let Some(telemetry) = telemetry.take() {
                    telemetry.finish(stream_error_outcome(&error));
                }
                return;
            }
            None => {
                release_response_permits(&mut admission_permit, &mut retry_permit);
                if let Some((health, config)) = passive_health.as_ref() {
                    // Only non-failing statuses reach this pump's passive
                    // accounting. A success requires the complete body.
                    let status = telemetry.as_ref().map_or(200, |event| event.status);
                    health.record_passive_status(status, config).await;
                }
                record_circuit_success(&mut circuit_permit);
                terminal_sender.send_replace(ResponseTailTerminal::Eof);
                let _ = demand.response.send(ResponseTailEvent::Eof);
                if let Some(telemetry) = telemetry.take() {
                    telemetry.finish("completed");
                }
                return;
            }
        }
    }
}

pub(super) async fn sleep_until_optional(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

fn stream_error_outcome(error: &egress::EgressError) -> &'static str {
    match error {
        egress::EgressError::ResponseTooLarge { .. } => "size_limit",
        egress::EgressError::ResponseIdleTimeout { .. } => "idle_timeout",
        _ => "upstream_error",
    }
}

fn stream_body_error_category(error: &egress::EgressError) -> &'static str {
    match error {
        egress::EgressError::ResponseTooLarge { .. } => "size_limit",
        egress::EgressError::ResponseIdleTimeout { .. } => "idle_timeout",
        _ => error.safe_category(),
    }
}

struct ResponseTimeoutContext<'a> {
    terminal_sender: &'a tokio::sync::watch::Sender<ResponseTailTerminal>,
    admission_permit: &'a mut Option<super::admission::PoolAdmissionPermit>,
    retry_permit: &'a mut Option<tokio::sync::OwnedSemaphorePermit>,
    passive_health: Option<&'a (
        super::health::UpstreamHealthState,
        Arc<crate::config::UpstreamHealthCheckConfig>,
    )>,
    circuit_permit: &'a mut Option<super::circuit::CircuitPermit>,
    telemetry: &'a mut Option<ResponseStreamTelemetry>,
    timeout_outcome: &'static str,
}

fn finish_response_shutdown(
    upstream_body: egress::EgressBodyStream,
    terminal_sender: &tokio::sync::watch::Sender<ResponseTailTerminal>,
    admission_permit: &mut Option<super::admission::PoolAdmissionPermit>,
    retry_permit: &mut Option<tokio::sync::OwnedSemaphorePermit>,
    circuit_permit: &mut Option<super::circuit::CircuitPermit>,
    telemetry: &mut Option<ResponseStreamTelemetry>,
    demand_response: Option<tokio::sync::oneshot::Sender<ResponseTailEvent>>,
) {
    release_response_permits(admission_permit, retry_permit);
    drop(circuit_permit.take());
    drop(upstream_body);
    terminal_sender.send_replace(ResponseTailTerminal::Error("shutdown"));
    if let Some(response) = demand_response {
        let _ = response.send(ResponseTailEvent::Error("shutdown"));
    }
    if let Some(telemetry) = telemetry.take() {
        telemetry.finish("shutdown");
    }
}

async fn finish_response_timeout(
    upstream_body: egress::EgressBodyStream,
    context: ResponseTimeoutContext<'_>,
    upstream_was_being_polled: bool,
) {
    release_response_permits(context.admission_permit, context.retry_permit);
    let upstream_timed_out =
        upstream_was_being_polled && context.timeout_outcome == "request_timeout";
    if upstream_timed_out {
        record_circuit_failure(context.circuit_permit, "request_timeout");
    } else {
        drop(context.circuit_permit.take());
    }
    drop(upstream_body);
    context
        .terminal_sender
        .send_replace(ResponseTailTerminal::Error(context.timeout_outcome));
    if upstream_timed_out {
        if let Some((health, config)) = context.passive_health {
            health.record_passive_timeout(config).await;
        }
    }
    tracing::warn!(
        error_category = context.timeout_outcome,
        "proxied upstream response body exceeded its stream deadline after response commitment"
    );
    if let Some(telemetry) = context.telemetry.take() {
        telemetry.finish(context.timeout_outcome);
    }
}

fn release_response_permits(
    admission_permit: &mut Option<super::admission::PoolAdmissionPermit>,
    retry_permit: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) {
    drop(admission_permit.take());
    drop(retry_permit.take());
}

fn error_response_with_outcome(
    error: &egress::EgressError,
    latency: Duration,
    request_id: Option<HeaderValue>,
    pool_id: &str,
    endpoint_id: &str,
    attempts: Vec<middleware::decision::UpstreamAttemptOutcome>,
    retry_exhausted: bool,
) -> Response {
    let mut response = proxy_error_response(error);
    response
        .extensions_mut()
        .insert(middleware::decision::UpstreamOutcome {
            latency_ms: crate::duration_millis(latency),
            status: None,
            pool_id: Some(pool_id.to_owned()),
            endpoint_id: Some(endpoint_id.to_owned()),
            attempts,
            retry_exhausted,
            stream_terminal_pending: false,
        });
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

fn connection_failure_response(
    error: ConnectionHttpError,
    pool_id: &str,
    request_id: Option<HeaderValue>,
    attempts: Vec<middleware::decision::UpstreamAttemptOutcome>,
    latency: Duration,
) -> Response {
    let status = match error {
        ConnectionHttpError::ConnectionDisabled
        | ConnectionHttpError::CredentialUnavailable
        | ConnectionHttpError::TlsUnavailable
        | ConnectionHttpError::OAuthTokenUnavailable
        | ConnectionHttpError::DelegatedTokenUnavailable
        | ConnectionHttpError::GoogleDelegation(
            crate::connections::google_delegation::GoogleDelegationError::Unavailable,
        )
        | ConnectionHttpError::TransportUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        ConnectionHttpError::InvalidConnectionId
        | ConnectionHttpError::ConnectionNotFound
        | ConnectionHttpError::WrongConnectionKind
        | ConnectionHttpError::UnsupportedAuthentication
        | ConnectionHttpError::CallerAssertionNotEnforced
        | ConnectionHttpError::TlsInvalid
        | ConnectionHttpError::InvalidTargetPath
        | ConnectionHttpError::CredentialHeaderConflict
        | ConnectionHttpError::CredentialInvalid
        | ConnectionHttpError::OAuthTokenEgressDenied
        | ConnectionHttpError::OAuthTokenRejected
        | ConnectionHttpError::OAuthTokenInvalidResponse
        | ConnectionHttpError::DelegatedTokenNoPrincipal
        | ConnectionHttpError::DelegatedTokenEgressDenied
        | ConnectionHttpError::DelegatedTokenDenied
        | ConnectionHttpError::DelegatedTokenExchangeFailed
        | ConnectionHttpError::GoogleDelegation(_)
        | ConnectionHttpError::UpstreamAuthenticationRejected => StatusCode::BAD_GATEWAY,
    };
    let code = if status == StatusCode::SERVICE_UNAVAILABLE {
        "service_unavailable"
    } else {
        "bad_gateway"
    };
    tracing::warn!(
        pool_id,
        error_category = error.safe_reason(),
        "connection-bound proxied request failed closed"
    );
    let mut response = (status, Json(json!({ "error": code }))).into_response();
    response
        .extensions_mut()
        .insert(middleware::decision::UpstreamOutcome {
            latency_ms: crate::duration_millis(latency),
            status: None,
            pool_id: Some(pool_id.to_owned()),
            endpoint_id: None,
            attempts,
            retry_exhausted: false,
            stream_terminal_pending: false,
        });
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

fn emit_connection_secret_resolution_failed(
    proxy: &ProxyState,
    parts: &http::request::Parts,
    source_ip: &str,
    route_id: &str,
    target: &ConnectionHttpTarget,
    reason: &'static str,
) {
    let request_id = parts
        .headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown");
    let actor = parts
        .extensions
        .get::<auth::Principal>()
        .map(auth::actor_from_principal);
    proxy.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_SECRET_RESOLUTION_FAILED,
        request_id,
        source_ip,
        actor,
        json!({
            "connection_id": target.connection_id(),
            "auth_type": target.authentication_kind(),
            "consumer_kind": "proxy_route",
            "consumer_id": route_id,
            "outcome": "failure",
            "reason": reason,
        }),
    ));
}

/// The Connection target a connection-bound route forwards this request to,
/// `None` for a route without a Connection, or the refusal to build one.
///
/// Reads only the in-memory snapshot the request was admitted under: no DNS,
/// secret read or egress happens here.
fn proxy_connection_target(
    proxy: &ProxyState,
    upstream: &MatchedUpstream,
    parts: &http::request::Parts,
) -> Result<Option<ConnectionHttpTarget>, ConnectionHttpError> {
    let Some(connection_id) = upstream.connection_id.as_deref() else {
        return Ok(None);
    };
    let runtime = proxy
        .connection_http
        .as_ref()
        .ok_or(ConnectionHttpError::TransportUnavailable)?;
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let target = runtime.proxy_route_target(connection_id, path_and_query)?;
    if super::validate_connection_header_policy(&upstream.request_header_policy, &target).is_err() {
        return Err(ConnectionHttpError::CredentialHeaderConflict);
    }
    Ok(Some(target))
}

/// Every header the Connection writes on a forwarded request, which is
/// stripped from what the caller sent before anything is injected: its
/// credential headers and, when it attests its caller, the assertion header.
fn connection_owned_headers(target: &ConnectionHttpTarget) -> std::borrow::Cow<'_, [HeaderName]> {
    match target.caller_assertion_header_name() {
        None => std::borrow::Cow::Borrowed(target.credential_header_names()),
        Some(assertion_header) => {
            let mut owned = target.credential_header_names().to_vec();
            owned.push(assertion_header.clone());
            std::borrow::Cow::Owned(owned)
        }
    }
}

/// The exact bytes a request sends, when the gateway holds them: empty for a
/// request without a body, `None` for a body that is streamed.
fn bound_request_body(body: &PreparedRequestBody) -> Option<&[u8]> {
    match body {
        PreparedRequestBody::Empty => Some(&[]),
        PreparedRequestBody::Buffered(bytes) => Some(bytes),
        PreparedRequestBody::Streaming(_) => None,
    }
}

/// Records one decision about the caller assertion of a proxied request: the
/// `kid` and `jti` of the assertion it carries, or why it carries none and was
/// refused. The attested caller, or whoever the request named, is the actor.
/// The token and the key are never recorded.
fn emit_caller_assertion_decision(
    proxy: &ProxyState,
    parts: &http::request::Parts,
    source_ip: &str,
    upstream: &MatchedUpstream,
    target: Option<&ConnectionHttpTarget>,
    decision: Result<&IssuedCallerAssertion, &'static str>,
) {
    let request_id = parts
        .headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown");
    let actor = parts
        .extensions
        .get::<auth::Principal>()
        .map(auth::actor_from_principal);
    let mut payload = json!({
        "connection_id": upstream.connection_id.as_deref(),
        "consumer_kind": "proxy_route",
        "consumer_id": upstream.pool.id.as_ref(),
    });
    if let Some(target) = target {
        payload["auth_type"] = json!(target.authentication_kind());
    }
    match decision {
        Ok(issued) => {
            payload["outcome"] = json!("success");
            payload["caller_assertion"] = json!(issued);
        }
        Err(reason) => {
            payload["outcome"] = json!("failure");
            payload["reason"] = json!(reason);
        }
    }
    proxy.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_CALLER_ASSERTION,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

/// The response to a proxied request refused because its caller assertion
/// could not be issued.
///
/// A request that names nobody is the caller's to fix, so it is answered
/// `403` with the reason; a signing key whose source could not be read is
/// `503`, as an unavailable credential is; everything else is a
/// configuration fault answered `502` with no detail, like every other
/// Connection failure on a proxy route.
fn caller_assertion_failure_response(
    error: CallerAssertionError,
    pool_id: &str,
    request_id: Option<HeaderValue>,
    latency: Duration,
) -> Response {
    let (status, code) = match error {
        CallerAssertionError::NoPrincipal => (StatusCode::FORBIDDEN, error.safe_reason()),
        CallerAssertionError::KeyUnavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable")
        }
        CallerAssertionError::InvalidClaim(_)
        | CallerAssertionError::InvalidLifetime
        | CallerAssertionError::KeyUnusable
        | CallerAssertionError::KeyNotPublished
        | CallerAssertionError::HeaderConflict
        | CallerAssertionError::ApprovalRequired
        | CallerAssertionError::SignatureFailed
        | CallerAssertionError::TokenTooLong => (StatusCode::BAD_GATEWAY, "bad_gateway"),
    };
    tracing::warn!(
        pool_id,
        error_category = error.safe_reason(),
        "connection-bound proxied request failed closed"
    );
    let mut response = (status, Json(json!({ "error": code }))).into_response();
    response
        .extensions_mut()
        .insert(middleware::decision::UpstreamOutcome {
            latency_ms: crate::duration_millis(latency),
            status: None,
            pool_id: Some(pool_id.to_owned()),
            endpoint_id: None,
            attempts: Vec::new(),
            retry_exhausted: false,
            stream_terminal_pending: false,
        });
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

fn emit_connection_unsafe_method_rejected(
    proxy: &ProxyState,
    parts: &http::request::Parts,
    source_ip: &str,
    route_id: &str,
    target: &ConnectionHttpTarget,
) {
    let request_id = parts
        .headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown");
    let actor = parts
        .extensions
        .get::<auth::Principal>()
        .map(auth::actor_from_principal);
    proxy.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_UNSAFE_METHOD_REJECTED,
        request_id,
        source_ip,
        actor,
        json!({
            "connection_id": target.connection_id(),
            "auth_type": target.authentication_kind(),
            "consumer_kind": "proxy_route",
            "consumer_id": route_id,
            "outcome": "failure",
            "reason": "unsafe_trace_method",
        }),
    ));
}

fn unsafe_connection_method_response(
    pool_id: &str,
    request_id: Option<HeaderValue>,
    reason: &'static str,
) -> Response {
    tracing::warn!(
        pool_id,
        error_category = reason,
        "credentialed Connection rejected an unsafe proxied method"
    );
    let mut response = (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "error": reason })),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(middleware::decision::UpstreamOutcome {
            latency_ms: 0,
            status: None,
            pool_id: Some(pool_id.to_owned()),
            endpoint_id: None,
            attempts: Vec::new(),
            retry_exhausted: false,
            stream_terminal_pending: false,
        });
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

fn gateway_timeout_response(
    request_id: Option<HeaderValue>,
    pool_id: &str,
    endpoint_id: &str,
    attempts: Vec<middleware::decision::UpstreamAttemptOutcome>,
    retry_exhausted: bool,
    latency: Duration,
) -> Response {
    let mut response = (
        StatusCode::GATEWAY_TIMEOUT,
        Json(json!({ "error": "gateway_timeout" })),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(middleware::decision::UpstreamOutcome {
            latency_ms: crate::duration_millis(latency),
            status: None,
            pool_id: Some(pool_id.to_owned()),
            endpoint_id: Some(endpoint_id.to_owned()),
            attempts,
            retry_exhausted,
            stream_terminal_pending: false,
        });
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

fn admission_unavailable_response(pool_id: &str, request_id: Option<HeaderValue>) -> Response {
    unavailable_response_with_outcome(pool_id, request_id, Vec::new(), false, Duration::ZERO)
}

fn unavailable_response_with_outcome(
    pool_id: &str,
    request_id: Option<HeaderValue>,
    attempts: Vec<middleware::decision::UpstreamAttemptOutcome>,
    retry_exhausted: bool,
    latency: Duration,
) -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "error": "service_unavailable" })),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(middleware::decision::UpstreamOutcome {
            latency_ms: crate::duration_millis(latency),
            status: None,
            pool_id: Some(pool_id.to_owned()),
            endpoint_id: None,
            attempts,
            retry_exhausted,
            stream_terminal_pending: false,
        });
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

pub(super) fn request_id_header() -> HeaderName {
    HeaderName::from_static(REQUEST_ID_HEADER)
}

pub(super) fn proxy_target_url(upstream_origin: &str, uri: &http::Uri) -> String {
    let path_and_query = uri.path_and_query().map_or("/", |value| value.as_str());
    format!("{upstream_origin}{path_and_query}")
}

fn strip_hop_by_hop_headers(headers: &HeaderMap) -> HeaderMap {
    let connection_named_headers = connection_named_headers(headers);
    let mut forwarded = HeaderMap::new();

    for (name, value) in headers {
        if is_hop_by_hop_header(name) || connection_named_headers.contains(name) {
            continue;
        }
        forwarded.append(name.clone(), value.clone());
    }

    forwarded
}

fn set_upstream_client_ip(headers: &mut HeaderMap, source_ip: &str) {
    let forwarding_headers = headers
        .keys()
        .filter(|name| is_client_forwarding_header(name))
        .cloned()
        .collect::<Vec<_>>();
    for name in forwarding_headers {
        headers.remove(name);
    }

    let Ok(source_ip) = source_ip.parse::<IpAddr>() else {
        return;
    };
    let source_ip = source_ip.to_string();
    let value = HeaderValue::from_bytes(source_ip.as_bytes())
        .expect("normalized IP address should be a valid header value");
    headers.insert(X_FORWARDED_FOR_HEADER, value.clone());
    headers.insert(X_REAL_IP_HEADER, value);
}

fn is_client_forwarding_header(name: &HeaderName) -> bool {
    let name = name.as_str();
    name.starts_with("x-forwarded-") || COMMON_CLIENT_IP_FORWARDING_HEADERS.contains(&name)
}

fn strip_gateway_credentials(headers: &mut HeaderMap) {
    headers.remove(header::AUTHORIZATION);
    headers.remove(header::COOKIE);
}

/// Removes a caller's header that differs only in `_` for `-` from one the
/// gateway removes or writes itself.
///
/// CGI, WSGI and similar upstreams read `X_Forwarded_For` and
/// `X-Forwarded-For` as the same variable, so a respelled header would reach
/// the application as the gateway's own word. Any other header with an
/// underscore is the application's and passes.
fn strip_respelled_headers(
    headers: &mut HeaderMap,
    policy: &RouteRequestHeaderPolicy,
    credential_headers: &[HeaderName],
) {
    let owned = credential_headers
        .iter()
        .chain(&policy.strip_request_headers)
        .chain(policy.add_request_headers.iter().map(|(name, _)| name))
        .collect::<Vec<_>>();
    let respelled = headers
        .keys()
        .filter(|name| {
            let dashed = name.as_str().replace('_', "-");
            let is_same_variable =
                |owned: &HeaderName| owned != *name && owned.as_str().replace('_', "-") == dashed;
            owned.iter().any(|owned| is_same_variable(owned))
                || dashed != name.as_str()
                    && HeaderName::from_bytes(dashed.as_bytes()).is_ok_and(|dashed| {
                        is_hop_by_hop_header(&dashed)
                            || is_client_forwarding_header(&dashed)
                            || dashed.as_str() == REQUEST_ID_HEADER
                    })
        })
        .cloned()
        .collect::<Vec<_>>();
    for name in respelled {
        headers.remove(name);
    }
}

fn apply_route_request_header_policy(headers: &mut HeaderMap, policy: &RouteRequestHeaderPolicy) {
    for name in &policy.strip_request_headers {
        if name.as_str() == REQUEST_ID_HEADER {
            continue;
        }
        headers.remove(name);
    }

    for (name, value) in &policy.add_request_headers {
        if is_hop_by_hop_header(name) || name.as_str() == REQUEST_ID_HEADER {
            continue;
        }
        headers.insert(name.clone(), value.clone());
    }
}

fn connection_named_headers(headers: &HeaderMap) -> HashSet<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect()
}

fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

/// Finish the bounded archive before sending any successful headers or bytes.
/// An oversized or failed chunked export therefore returns a normal 502 instead
/// of an apparently successful, partially downloaded ZIP. The caller wraps this
/// read in the existing total deadline and shutdown cancellation.
async fn buffer_research_export(
    mut response: egress::EgressStreamResponse,
) -> Result<egress::EgressStreamResponse, egress::EgressError> {
    const CHUNK_BYTES: usize = 64 * 1024;
    let mut chunks = Vec::new();
    let mut pending = Vec::with_capacity(CHUNK_BYTES);
    let mut size = 0usize;
    while let Some(chunk) = response.body.next().await {
        let chunk = chunk?;
        size = size.saturating_add(chunk.len());
        if size > upstream_route::GREENPM_RESEARCH_EXPORT_BYTES {
            return Err(egress::EgressError::ResponseTooLarge {
                size,
                max: upstream_route::GREENPM_RESEARCH_EXPORT_BYTES,
            });
        }
        // Coalesce tiny upstream frames as well as splitting large ones. At
        // most 352 independent allocations retain the archive; an emitted
        // chunk never keeps the rest alive after cancellation releases admission.
        let mut remaining = chunk.as_ref();
        while !remaining.is_empty() {
            let count = remaining.len().min(CHUNK_BYTES - pending.len());
            pending.extend_from_slice(&remaining[..count]);
            remaining = &remaining[count..];
            if pending.len() == CHUNK_BYTES {
                let complete = std::mem::replace(&mut pending, Vec::with_capacity(CHUNK_BYTES));
                chunks.push(Ok(bytes::Bytes::from(complete)));
            }
        }
    }
    if !pending.is_empty() {
        chunks.push(Ok(bytes::Bytes::from(pending)));
    }
    response.body = Box::pin(stream::iter(chunks));
    Ok(response)
}

fn proxy_error_response(error: &egress::EgressError) -> Response {
    let (status, code) = match error {
        egress::EgressError::RequestBodyTooLarge { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
        }
        egress::EgressError::RequestBodyReadFailed => {
            (StatusCode::BAD_REQUEST, "invalid_request_body")
        }
        _ if error.is_timeout() => (StatusCode::GATEWAY_TIMEOUT, "gateway_timeout"),
        _ => (StatusCode::BAD_GATEWAY, "bad_gateway"),
    };

    (status, Json(json!({ "error": code }))).into_response()
}

fn known_request_body_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let values = headers.get_all(CONTENT_LENGTH);
    let mut parsed = None;
    for value in values {
        let value = value.to_str().map_err(|_| ())?;
        for value in value.split(',') {
            let value = value.trim().parse::<u64>().map_err(|_| ())?;
            if parsed.is_some_and(|previous| previous != value) {
                return Err(());
            }
            parsed = Some(value);
        }
    }
    Ok(parsed)
}

fn invalid_request_body() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "invalid_request_body" })),
    )
        .into_response()
}

fn request_body_timeout_response(request_id: Option<HeaderValue>) -> Response {
    let mut response = (
        StatusCode::REQUEST_TIMEOUT,
        Json(json!({ "error": "request_timeout" })),
    )
        .into_response();
    if let Some(request_id) = request_id {
        response
            .headers_mut()
            .insert(request_id_header(), request_id);
    }
    response
}

/// Why a buffered client request body could not be read.
///
/// `axum::body::to_bytes` collapses both conditions into one opaque error, which made
/// the proxy answer a truncated or malformed upload with `413 payload_too_large`.
#[derive(Debug, PartialEq, Eq)]
enum BufferedRequestBodyError {
    TooLarge,
    ReadFailed,
}

/// Reads a client request body into memory, refusing anything longer than `limit`.
///
/// Matches `http_body_util::Limited`'s accounting (a body of exactly `limit` bytes is
/// accepted) while keeping the two failure modes distinguishable.
async fn read_buffered_request_body(
    body: Body,
    limit: usize,
) -> Result<Vec<u8>, BufferedRequestBodyError> {
    let mut chunks = body.into_data_stream();
    let mut collected = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| BufferedRequestBodyError::ReadFailed)?;
        if collected.len().saturating_add(chunk.len()) > limit {
            return Err(BufferedRequestBodyError::TooLarge);
        }
        collected.extend_from_slice(&chunk);
    }
    Ok(collected)
}

struct StreamingCapture {
    handle: Option<middleware::observation::PayloadCaptureHandle>,
    headers: HeaderMap,
    bytes: Vec<u8>,
    complete: bool,
    truncated: bool,
}

impl StreamingCapture {
    fn new(
        headers: &HeaderMap,
        handle: Option<middleware::observation::PayloadCaptureHandle>,
    ) -> Self {
        let mut capture_headers = HeaderMap::new();
        if let Some(content_type) = headers.get(CONTENT_TYPE) {
            capture_headers.insert(CONTENT_TYPE, content_type.clone());
        }
        Self {
            handle,
            headers: capture_headers,
            bytes: Vec::new(),
            complete: false,
            truncated: false,
        }
    }

    fn observe(&mut self, chunk: &bytes::Bytes) {
        if self.handle.is_none() || self.truncated {
            return;
        }
        let remaining = STREAMING_DISCOVERY_CAPTURE_MAX_BYTES.saturating_sub(self.bytes.len());
        if chunk.len() > remaining {
            self.bytes.extend_from_slice(&chunk[..remaining]);
            self.truncated = true;
            self.mark_incomplete();
        } else {
            self.bytes.extend_from_slice(chunk);
        }
    }

    fn finish(&mut self) {
        if let Some(handle) = &self.handle {
            if self.truncated {
                handle.mark_body_capture_incomplete();
            } else {
                handle.capture_json_body(&self.headers, &self.bytes);
            }
        }
        self.complete = true;
    }

    fn mark_incomplete(&self) {
        if let Some(handle) = &self.handle {
            handle.mark_body_capture_incomplete();
        }
    }
}

impl Drop for StreamingCapture {
    fn drop(&mut self) {
        if !self.complete {
            self.mark_incomplete();
        }
    }
}

fn streamed_request_body(
    body: Body,
    headers: &HeaderMap,
    payload_capture: Option<middleware::observation::PayloadCaptureHandle>,
) -> egress::EgressRequestBodyStream {
    let stream = body.into_data_stream();
    let capture = StreamingCapture::new(headers, payload_capture);
    Box::pin(stream::unfold(
        (stream, capture),
        |(mut stream, mut capture)| async move {
            match stream.next().await {
                Some(Ok(chunk)) => {
                    capture.observe(&chunk);
                    Some((Ok(chunk), (stream, capture)))
                }
                Some(Err(_)) => {
                    capture.mark_incomplete();
                    capture.complete = true;
                    Some((Err(egress::EgressRequestBodySourceError), (stream, capture)))
                }
                None => {
                    capture.finish();
                    None
                }
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        convert::Infallible,
        fs, io,
        net::SocketAddr,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    use axum::Router;
    use std::sync::Mutex;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::{
        audit::sink::tests::CaptureSink,
        config,
        connections::{
            control_plane::ConnectionControlPlane,
            http::ConnectionHttpRuntime,
            model::ConnectionWrite,
            secret::{OperatorSecretAliasConfig, OperatorSecretAliasSource, SecretRootConfig},
        },
        proxy::{health, ProxyEndpoint, ProxyRoute, ProxyRoutes, RequestBodyMode, UpstreamPool},
    };

    fn greenpm_research_proxy(address: SocketAddr, enabled: bool) -> ProxyState {
        let (mut proxy, _) = retry_proxy([address, address], None, Duration::from_secs(10));
        proxy.max_request_body_bytes = 1_048_576;
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("route");
        };
        let route = &mut routes[0];
        route.route_id = "greenpm-owned".into();
        route.path_prefix = Some("/api/greenpm-owned".into());
        Arc::get_mut(&mut route.pool).unwrap().id = Arc::from("greenpm-owned");
        if enabled {
            // Production validation pins HTTPS + cookie delegation. This isolated
            // transport fixture substitutes a loopback origin after that gate.
            let route_config = serde_json::from_value(serde_json::json!({
                "id":"greenpm-owned", "path_prefix":"/api/greenpm-owned",
                "upstream_url":"https://greenpm-api.fly.dev", "forward_cookie_session":true,
                "body_limit_profile":"greenpm_research_v1"
            }))
            .unwrap();
            let egress_config = egress::EgressConfig {
                allowed_hosts: HashSet::from(["127.0.0.1".into()]),
                deny_private_ips: false,
                timeout: Duration::from_secs(10),
                ..egress::EgressConfig::default()
            };
            route.research_transport = super::super::ResearchTransport::from_route(
                &route_config,
                &egress_config,
                &route.pool.endpoints[0].egress_client,
            )
            .unwrap();
        }
        proxy
    }

    #[tokio::test]
    async fn greenpm_research_profile_never_bypasses_cookie_delegation() {
        let mut proxy = greenpm_research_proxy("127.0.0.1:9".parse().unwrap(), true);
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("route");
        };
        routes[0].request_header_policy.cookie_session =
            Some(super::super::cookie_session::CookieSessionPolicy {
                session_cookie_name: "session".into(),
                csrf_cookie_name: "csrf_token".into(),
                upstream_csrf_cookie_name: "csrf_token".into(),
                csrf_header_name: "x-csrf-token".into(),
            });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/greenpm-owned/tasks/11111111-2222-4333-8444-aaaaaaaaaaaa/research/evidence")
            .header(CONTENT_TYPE, "application/json")
            .header("x-user-id", "forged-user")
            .header("x-org-id", "forged-org")
            .body(Body::from_stream(stream::pending::<
                Result<bytes::Bytes, io::Error>,
            >()))
            .unwrap();
        let response = tokio::time::timeout(
            Duration::from_millis(250),
            proxy.forward_request(request, "203.0.113.7"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn greenpm_research_upload_counts_actual_bytes_with_and_without_content_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&received);
        let app = axum::Router::new().fallback(move |request: Request<Body>| {
            let observed = Arc::clone(&observed);
            async move {
                let body = axum::body::to_bytes(request.into_body(), 2_000_000)
                    .await
                    .unwrap();
                observed.store(body.len(), Ordering::SeqCst);
                StatusCode::OK
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path =
            "/api/greenpm-owned/tasks/11111111-2222-4333-8444-aaaaaaaaaaaa/research/evidence";
        for declared in [true, false] {
            for (enabled, length, expected) in [
                (true, 1_572_864, StatusCode::OK),
                (true, 1_572_865, StatusCode::PAYLOAD_TOO_LARGE),
                (false, 1_048_577, StatusCode::PAYLOAD_TOO_LARGE),
                (false, 1_048_576, StatusCode::OK),
            ] {
                received.store(0, Ordering::SeqCst);
                let proxy = greenpm_research_proxy(address, enabled);
                let mut request = Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(CONTENT_TYPE, "application/json");
                if declared {
                    request = request.header(CONTENT_LENGTH, length);
                }
                let body = Body::from_stream(stream::iter([Ok::<_, io::Error>(
                    bytes::Bytes::from(vec![b' '; length]),
                )]));
                let response = proxy
                    .forward_request(request.body(body).unwrap(), "203.0.113.7")
                    .await;
                assert_eq!(
                    response.status(),
                    expected,
                    "enabled={enabled}, declared={declared}, length={length}"
                );
                if expected == StatusCode::OK {
                    axum::body::to_bytes(response.into_body(), 1024)
                        .await
                        .unwrap();
                    assert_eq!(received.load(Ordering::SeqCst), length);
                } else {
                    assert_eq!(
                        received.load(Ordering::SeqCst),
                        0,
                        "reject before origin I/O"
                    );
                }
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn greenpm_research_export_is_bounded_before_success_and_defaults_stay_unchanged() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let size = Arc::new(AtomicUsize::new(0));
        let source_size = Arc::clone(&size);
        let app = axum::Router::new().fallback(move || {
            let size = source_size.load(Ordering::SeqCst);
            async move {
                // Unknown length: exercise the actual counter, not a header.
                let chunks = (0..size).step_by(65_536).map(move |start| {
                    Ok::<_, io::Error>(bytes::Bytes::from(vec![b'z'; (size - start).min(65_536)]))
                });
                (
                    [
                        (CONTENT_TYPE, "application/zip"),
                        (
                            header::CONTENT_DISPOSITION,
                            "attachment; filename=research.zip",
                        ),
                        (
                            header::CONTENT_SECURITY_POLICY,
                            "default-src 'none'; sandbox",
                        ),
                        (
                            HeaderName::from_static("x-content-sha256"),
                            "synthetic-hash",
                        ),
                    ],
                    Body::from_stream(stream::iter(chunks)),
                )
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path =
            "/api/greenpm-owned/projects/11111111-2222-4333-8444-aaaaaaaaaaaa/research/export";
        for (enabled, length, success) in [
            (true, 6_291_456, true),
            (true, 23_068_672, true),
            (true, 23_068_673, false),
            (false, 6_291_456, false),
        ] {
            size.store(length, Ordering::SeqCst);
            let proxy = greenpm_research_proxy(address, enabled);
            let response = proxy
                .forward_request(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                    "203.0.113.7",
                )
                .await;
            if success {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers()[header::CONTENT_DISPOSITION],
                    "attachment; filename=research.zip"
                );
                assert_eq!(
                    response.headers()[header::CONTENT_SECURITY_POLICY],
                    "default-src 'none'; sandbox"
                );
                assert_eq!(response.headers()["x-content-sha256"], "synthetic-hash");
                assert_eq!(
                    axum::body::to_bytes(response.into_body(), 24_000_000)
                        .await
                        .unwrap()
                        .len(),
                    length
                );
            } else if enabled {
                assert_eq!(
                    response.status(),
                    StatusCode::BAD_GATEWAY,
                    "no successful partial archive"
                );
                assert!(!response.headers().contains_key(header::CONTENT_DISPOSITION));
            } else {
                assert!(
                    response.status() == StatusCode::BAD_GATEWAY
                        || axum::body::to_bytes(response.into_body(), 24_000_000)
                            .await
                            .is_err(),
                    "ordinary response cap is still 5 MiB"
                );
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn greenpm_research_export_buffer_admission_survives_handoff_and_releases() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let archive_size = Arc::new(AtomicUsize::new(6_291_456));
        let count = Arc::clone(&received);
        let current_size = Arc::clone(&archive_size);
        let app = axum::Router::new().fallback(move |request: Request<Body>| {
            count.fetch_add(1, Ordering::SeqCst);
            let size = if request.uri().path().ends_with("/export") {
                current_size.load(Ordering::SeqCst)
            } else {
                16
            };
            async move { Body::from(vec![b'z'; size]) }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let proxy = greenpm_research_proxy(address, true);
        let ProxyRoutes::RoutingTable { routes } = &proxy.routes else {
            panic!("route");
        };
        let budget = Arc::clone(
            &routes[0]
                .research_transport
                .as_ref()
                .unwrap()
                .export_buffers,
        );
        let path =
            "/api/greenpm-owned/projects/11111111-2222-4333-8444-aaaaaaaaaaaa/research/export";
        let request = |path: &str| {
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap()
        };
        let held = proxy.forward_request(request(path), "203.0.113.7").await;
        assert_eq!(held.status(), StatusCode::OK);
        assert_eq!(
            budget.available_permits(),
            0,
            "retain after complete upstream read"
        );
        let rejected = proxy.forward_request(request(path), "203.0.113.7").await;
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(rejected.headers()[header::RETRY_AFTER], "5");
        assert_eq!(
            received.load(Ordering::SeqCst),
            1,
            "busy export never contacts origin"
        );
        let ordinary = proxy
            .forward_request(
                request("/api/greenpm-owned/research/projects"),
                "203.0.113.7",
            )
            .await;
        assert_eq!(
            ordinary.status(),
            StatusCode::OK,
            "ordinary reads do not share export budget"
        );
        axum::body::to_bytes(ordinary.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(budget.available_permits(), 0);
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), async {
            while budget.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let consumed = proxy.forward_request(request(path), "203.0.113.7").await;
        assert_eq!(
            axum::body::to_bytes(consumed.into_body(), 24_000_000)
                .await
                .unwrap()
                .len(),
            6_291_456
        );
        assert_eq!(
            budget.available_permits(),
            1,
            "EOF releases the buffer budget"
        );
        archive_size.store(23_068_673, Ordering::SeqCst);
        let too_large = proxy.forward_request(request(path), "203.0.113.7").await;
        assert_eq!(too_large.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            budget.available_permits(),
            1,
            "read failure releases the buffer budget"
        );
        server.abort();
    }

    #[tokio::test]
    async fn greenpm_research_export_coalesces_tiny_origin_frames() {
        let response = egress::EgressStreamResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Box::pin(stream::iter(
                (0..131_073).map(|_| Ok(bytes::Bytes::from_static(b"x"))),
            )),
        };
        let buffered = buffer_research_export(response).await.unwrap();
        let chunks = buffered.body.collect::<Vec<_>>().await;
        assert_eq!(
            chunks.len(),
            3,
            "tiny frames cannot amplify retained chunk metadata"
        );
        assert_eq!(
            chunks
                .into_iter()
                .map(|chunk| chunk.unwrap().len())
                .collect::<Vec<_>>(),
            [65_536, 65_536, 1]
        );
    }

    #[tokio::test]
    async fn greenpm_research_export_refuses_upstream_body_errors() {
        let response = egress::EgressStreamResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Box::pin(stream::iter([
                Ok(bytes::Bytes::from_static(b"incomplete zip")),
                Err(egress::EgressError::ResponseTooLarge { size: 2, max: 1 }),
            ])),
        };
        assert!(buffer_research_export(response).await.is_err());
    }

    const TEST_ATTEMPT_KEY_HEADER: &str = "x-test-attempt-key";

    #[test]
    fn content_length_preflight_accepts_equal_duplicates_only() {
        let mut headers = HeaderMap::new();
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("4"));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("4"));
        assert_eq!(known_request_body_length(&headers), Ok(Some(4)));

        headers.append(CONTENT_LENGTH, HeaderValue::from_static("5"));
        assert_eq!(known_request_body_length(&headers), Err(()));
    }

    #[test]
    fn content_length_preflight_rejects_malformed_values() {
        let headers =
            HeaderMap::from_iter([(CONTENT_LENGTH, HeaderValue::from_static("not-a-length"))]);

        assert_eq!(known_request_body_length(&headers), Err(()));
    }

    #[test]
    fn request_body_failures_use_client_error_responses() {
        let oversized =
            proxy_error_response(&egress::EgressError::RequestBodyTooLarge { size: 5, max: 4 });
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let unreadable = proxy_error_response(&egress::EgressError::RequestBodyReadFailed);
        assert_eq!(unreadable.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn target_url_preserves_path_and_query_and_discards_configured_path() {
        let uri = "/items?cursor=next"
            .parse::<http::Uri>()
            .expect("URI should parse");

        assert_eq!(
            proxy_target_url("https://upstream.example.test", &uri),
            "https://upstream.example.test/items?cursor=next"
        );
    }

    #[test]
    fn request_header_boundary_removes_credentials_and_connection_named_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret"),
        );
        headers.insert(header::COOKIE, HeaderValue::from_static("session=secret"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("x-remove"));
        headers.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("keep-alive"),
        );
        headers.insert("x-remove", HeaderValue::from_static("private"));
        headers.insert("x-keep", HeaderValue::from_static("public"));

        let mut forwarded = strip_hop_by_hop_headers(&headers);
        strip_gateway_credentials(&mut forwarded);

        assert!(!forwarded.contains_key(header::AUTHORIZATION));
        assert!(!forwarded.contains_key(header::COOKIE));
        assert!(!forwarded.contains_key("x-remove"));
        assert!(!forwarded.contains_key("proxy-connection"));
        assert_eq!(
            forwarded.get("x-keep"),
            Some(&HeaderValue::from_static("public"))
        );
    }

    #[tokio::test]
    async fn cookie_session_delegation_rejects_before_body_or_origin_io_and_audits_without_secrets()
    {
        let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (mut proxy, sink) = retry_proxy([address, address], None, Duration::from_secs(1));
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("route fixture");
        };
        routes[0].request_header_policy.cookie_session =
            Some(super::super::cookie_session::CookieSessionPolicy {
                session_cookie_name: "session".into(),
                csrf_cookie_name: "csrf_token".into(),
                upstream_csrf_cookie_name: "csrf_token".into(),
                csrf_header_name: "x-csrf-token".into(),
            });
        let body = Body::from_stream(stream::pending::<Result<bytes::Bytes, std::io::Error>>());
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/project")
            .header(
                header::COOKIE,
                "session=private-cookie-canary; csrf_token=private-csrf-canary",
            )
            .header("x-request-id", "session-denial")
            .body(body)
            .unwrap();
        let response = tokio::time::timeout(
            Duration::from_millis(250),
            proxy.forward_request(request, "203.0.113.7"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let event = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(event) = sink
                    .events()
                    .into_iter()
                    .find(|event| event.event_type == "upstream.cookie_session_delegation")
                {
                    break event;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(event.payload["outcome"], "rejected");
        assert_eq!(event.payload["reason"], "validated_cookie_session_required");
        let encoded = serde_json::to_string(&event).unwrap();
        assert!(!encoded.contains("private-cookie-canary"));
        assert!(!encoded.contains("private-csrf-canary"));
    }

    #[test]
    fn a_header_respelled_with_underscores_cannot_stand_in_for_the_gateways_own() {
        let mut inbound = HeaderMap::new();
        for name in [
            "x_forwarded_for",
            "x_forwarded-proto",
            "x_real_ip",
            "cf_connecting_ip",
            "x_request_id",
            "transfer_encoding",
            "proxy_authorization",
            "x_api_key",
            "x_route_label",
            "x-internal-flag",
        ] {
            inbound.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static("caller"),
            );
        }
        inbound.insert("x_application", HeaderValue::from_static("kept"));
        let policy = RouteRequestHeaderPolicy {
            cookie_session: None,
            add_request_headers: vec![(
                HeaderName::from_static("x-route-label"),
                HeaderValue::from_static("billing"),
            )],
            strip_request_headers: vec![HeaderName::from_static("x_internal_flag")],
        };

        let forwarded = attempt_headers(
            &inbound,
            "203.0.113.8",
            &policy,
            &[HeaderName::from_static("x-api-key")],
        );

        let mut names = forwarded.keys().map(HeaderName::as_str).collect::<Vec<_>>();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "x-forwarded-for",
                "x-real-ip",
                "x-route-label",
                "x_application"
            ]
        );
    }

    #[test]
    fn connection_attempt_headers_strip_caller_credentials_before_route_transforms() {
        let mut inbound = HeaderMap::new();
        inbound.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer caller-token"),
        );
        inbound.insert(header::COOKIE, HeaderValue::from_static("session=caller"));
        inbound.insert("x-api-key", HeaderValue::from_static("caller-api-key"));
        inbound.insert(
            "cf-access-client-id",
            HeaderValue::from_static("caller-client-id"),
        );
        inbound.insert(
            "cf-access-client-secret",
            HeaderValue::from_static("caller-client-secret"),
        );
        inbound.insert("x-end-to-end", HeaderValue::from_static("caller-value"));
        inbound.insert(
            REQUEST_ID_HEADER,
            HeaderValue::from_static("caller-request-id"),
        );
        let policy = RouteRequestHeaderPolicy {
            cookie_session: None,
            add_request_headers: vec![(
                HeaderName::from_static("x-route-label"),
                HeaderValue::from_static("billing"),
            )],
            strip_request_headers: vec![HeaderName::from_static("x-end-to-end")],
        };

        let forwarded = attempt_headers(
            &inbound,
            "203.0.113.8",
            &policy,
            &[
                HeaderName::from_static("x-api-key"),
                HeaderName::from_static("cf-access-client-id"),
                HeaderName::from_static("cf-access-client-secret"),
            ],
        );

        assert!(!forwarded.contains_key(header::AUTHORIZATION));
        assert!(!forwarded.contains_key(header::COOKIE));
        assert!(!forwarded.contains_key("x-api-key"));
        assert!(!forwarded.contains_key("cf-access-client-id"));
        assert!(!forwarded.contains_key("cf-access-client-secret"));
        assert!(!forwarded.contains_key("x-end-to-end"));
        assert!(!forwarded.contains_key(REQUEST_ID_HEADER));
        assert_eq!(
            forwarded.get("x-route-label"),
            Some(&HeaderValue::from_static("billing"))
        );
    }

    #[tokio::test]
    async fn credentialed_connection_trace_is_rejected_before_secret_or_upstream_io() {
        let root =
            std::env::temp_dir().join(format!("greengateway-proxy-trace-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).expect("TRACE test secret root should create");
        for (file, value) in [
            ("primary", b"primary-secret-canary".as_slice()),
            ("proxy-client-id", b"client-id-secret-canary".as_slice()),
            (
                "proxy-client-secret",
                b"client-secret-secret-canary".as_slice(),
            ),
        ] {
            fs::write(root.join(file), value).expect("TRACE test secret should write");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .expect("TRACE test secret root permissions should set");
            for file in ["primary", "proxy-client-id", "proxy-client-secret"] {
                fs::set_permissions(root.join(file), fs::Permissions::from_mode(0o600))
                    .expect("TRACE test secret permissions should set");
            }
        }

        let mut connection_config = config::Config::test_defaults();
        connection_config.connections_sqlite_path =
            Some(root.join("connections.sqlite").display().to_string());
        connection_config.connection_secrets_root = Some(SecretRootConfig::new(root.clone()));
        connection_config.connection_secret_aliases = [
            ("primary", "Primary"),
            ("proxy-client-id", "Proxy client ID"),
            ("proxy-client-secret", "Proxy client secret"),
        ]
        .into_iter()
        .map(|(id, label)| OperatorSecretAliasConfig {
            id: id.to_owned(),
            label: label.to_owned(),
            source: OperatorSecretAliasSource::File { key: id.to_owned() },
        })
        .collect();
        let control_plane = ConnectionControlPlane::from_config(&connection_config)
            .expect("TRACE test control plane should build");
        let write: ConnectionWrite = serde_json::from_value(json!({
            "display_name": "TRACE guard",
            "enabled": true,
            "kind": "http_api",
            "endpoint": {
                "base_url": "https://billing.example.test",
                "base_path": "/"
            },
            "authentication": {
                "type": "header_api_key",
                "header_name": "x-api-key",
                "secret_id": "primary"
            },
            "additional_headers": [
                {
                    "header_name": "cf-access-client-id",
                    "secret_id": "proxy-client-id"
                },
                {
                    "header_name": "cf-access-client-secret",
                    "secret_id": "proxy-client-secret"
                }
            ]
        }))
        .expect("TRACE test Connection should deserialize");
        let initial = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                initial.collection_etag(),
                write,
                &crate::auth::change_actor::ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("TRACE test Connection should create");
        let connection_id = created.id.to_string();
        let egress_config = egress::EgressConfig {
            allowed_hosts: HashSet::from(["billing.example.test".to_owned()]),
            ..egress::EgressConfig::default()
        };
        let egress_client = Arc::new(
            egress::EgressClient::new(egress_config.clone())
                .expect("TRACE test egress client should build"),
        );
        let runtime = ConnectionHttpRuntime::new(control_plane, egress_config, egress_client);
        let target = runtime
            .target(&connection_id, "/trace")
            .expect("TRACE target should build");
        assert_eq!(
            target.credential_header_names(),
            &[
                HeaderName::from_static("x-api-key"),
                HeaderName::from_static("cf-access-client-id"),
                HeaderName::from_static("cf-access-client-secret"),
            ]
        );

        // If the guard regresses below resolution, these missing files turn
        // the result into a 503 and emit a secret-resolution event. No server
        // listens for the configured target, so reaching egress cannot pass
        // this test with the fixed response and audit asserted below either.
        for file in ["primary", "proxy-client-id", "proxy-client-secret"] {
            fs::remove_file(root.join(file)).expect("TRACE test secret should be removed");
        }

        let nowhere_a = SocketAddr::from(([127, 0, 0, 1], 9));
        let nowhere_b = SocketAddr::from(([127, 0, 0, 1], 10));
        let (mut proxy, sink) =
            retry_proxy([nowhere_a, nowhere_b], None, Duration::from_millis(100));
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("TRACE test proxy should use a routing table");
        };
        routes[0].connection_id = Some(connection_id.clone());
        proxy.connection_http = Some(runtime);

        let request = Request::builder()
            .method(Method::TRACE)
            .uri("/trace")
            .header(REQUEST_ID_HEADER, "trace-request")
            .body(Body::empty())
            .expect("TRACE request should build");
        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response.headers().get(REQUEST_ID_HEADER),
            Some(&HeaderValue::from_static("trace-request"))
        );
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("TRACE rejection should record a fixed upstream outcome");
        assert_eq!(outcome.status, None);
        assert_eq!(outcome.endpoint_id, None);
        assert!(outcome.attempts.is_empty());
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("TRACE rejection body should read");
        assert_eq!(body.as_ref(), br#"{"error":"unsafe_trace_method"}"#);

        let started = Instant::now();
        while !sink
            .events()
            .iter()
            .any(|event| event.event_type == audit::event::CONNECTION_UNSAFE_METHOD_REJECTED)
            && started.elapsed() < Duration::from_secs(1)
        {
            tokio::task::yield_now().await;
        }
        let events = sink.events();
        let rejection = events
            .iter()
            .find(|event| event.event_type == audit::event::CONNECTION_UNSAFE_METHOD_REJECTED)
            .expect("TRACE rejection should be audited");
        assert_eq!(rejection.request_id, "trace-request");
        assert_eq!(rejection.payload["connection_id"], json!(connection_id));
        assert_eq!(rejection.payload["auth_type"], json!("header_api_key"));
        assert_eq!(rejection.payload["consumer_kind"], json!("proxy_route"));
        assert_eq!(rejection.payload["consumer_id"], json!("payments"));
        assert_eq!(rejection.payload["reason"], json!("unsafe_trace_method"));
        assert!(events.iter().all(|event| {
            event.event_type != audit::event::CONNECTION_SECRET_RESOLUTION_FAILED
        }));
        let rendered = serde_json::to_string(&events).expect("TRACE audits should serialize");
        for secret in [
            "primary-secret-canary",
            "client-id-secret-canary",
            "client-secret-secret-canary",
        ] {
            assert!(!rendered.contains(secret), "TRACE audit leaked {secret}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unenforced_caller_assertion_is_refused_before_secret_or_upstream_io() {
        // A block only an earlier release accepted is honoured by no lane, the
        // proxy included. Both the audit record and the log must identify the
        // refusal before credential resolution or upstream I/O.
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        let _guard = crate::tracing_test_guard(subscriber);
        let root = std::env::temp_dir().join(format!(
            "greengateway-proxy-caller-assertion-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).expect("assertion test secret root should create");
        // A real key: it is loaded when the Connection is saved, and the
        // refusal must still come before anything would sign with it.
        let signing_key = crate::connections::test_support::generated_es256_pem();
        for (file, value) in [
            ("primary", b"primary-secret-canary".as_slice()),
            ("assertion-signing-key", signing_key.as_bytes()),
        ] {
            fs::write(root.join(file), value).expect("assertion test secret should write");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .expect("assertion test secret root permissions should set");
            for file in ["primary", "assertion-signing-key"] {
                fs::set_permissions(root.join(file), fs::Permissions::from_mode(0o600))
                    .expect("assertion test secret permissions should set");
            }
        }

        let mut connection_config = config::Config::test_defaults();
        connection_config.connections_sqlite_path =
            Some(root.join("connections.sqlite").display().to_string());
        connection_config.connection_secrets_root = Some(SecretRootConfig::new(root.clone()));
        connection_config.connection_secret_aliases = [
            ("primary", "Primary"),
            ("assertion-signing-key", "Assertion signing key"),
        ]
        .into_iter()
        .map(|(id, label)| OperatorSecretAliasConfig {
            id: id.to_owned(),
            label: label.to_owned(),
            source: OperatorSecretAliasSource::File { key: id.to_owned() },
        })
        .collect();
        let control_plane = ConnectionControlPlane::from_config(&connection_config)
            .expect("assertion test control plane should build");
        let write: ConnectionWrite = serde_json::from_value(json!({
            "display_name": "Attested API",
            "enabled": true,
            "kind": "http_api",
            "endpoint": {
                "base_url": "https://billing.example.test",
                "base_path": "/"
            },
            "authentication": {
                "type": "header_api_key",
                "header_name": "x-api-key",
                "secret_id": "primary"
            },
            "caller_assertion": {
                "signing_key_id": "assertion-signing-key",
                "kid": "gw-test-1",
                "algorithm": "es256",
                "issuer": "https://gateway.example.test",
                "audience": "https://billing.example.test",
                "token_type": "at+jwt",
                "header_name": "X-Caller-Assertion",
                "lifetime_seconds": 60
            }
        }))
        .expect("assertion test Connection should deserialize");
        let initial = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                initial.collection_etag(),
                write,
                &crate::auth::change_actor::ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("assertion test Connection should create");
        let connection_id = created.id.to_string();
        // An earlier release stored this block with `bind_approval: true`,
        // which no lane can honour: it still loads, and is refused.
        let mut legacy = created.clone();
        if let Some(assertion) = legacy.write.caller_assertion.as_mut() {
            assertion.bind_approval = true;
        }
        assert!(!legacy.write.caller_assertion_enforceable());
        control_plane
            .publish_authoritative_records(vec![legacy])
            .await
            .expect("a legacy document still loads");
        let egress_config = egress::EgressConfig {
            allowed_hosts: HashSet::from(["billing.example.test".to_owned()]),
            ..egress::EgressConfig::default()
        };
        let egress_client = Arc::new(
            egress::EgressClient::new(egress_config.clone())
                .expect("assertion test egress client should build"),
        );
        let runtime = ConnectionHttpRuntime::new(control_plane, egress_config, egress_client);

        // No server listens on either endpoint, so only the refusal can
        // produce the fixed response asserted below.
        let nowhere_a = SocketAddr::from(([127, 0, 0, 1], 9));
        let nowhere_b = SocketAddr::from(([127, 0, 0, 1], 10));
        let (mut proxy, sink) =
            retry_proxy([nowhere_a, nowhere_b], None, Duration::from_millis(100));
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("assertion test proxy should use a routing table");
        };
        routes[0].connection_id = Some(connection_id.clone());
        proxy.connection_http = Some(runtime);

        let request = Request::builder()
            .method(Method::POST)
            .uri("/charges")
            .header(REQUEST_ID_HEADER, "assertion-request")
            .header("x-approval-id", "untrusted-review")
            .extension(attested_principal("alice", auth::AuthMethod::Bearer))
            .body(Body::from_stream(stream::poll_fn(
                |_| -> std::task::Poll<Option<Result<bytes::Bytes, Infallible>>> {
                    panic!("a refused approval-bound mutation must leave its body unread")
                },
            )))
            .expect("assertion request should build");
        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("the refusal should record a fixed upstream outcome");
        assert_eq!(outcome.status, None);
        assert_eq!(outcome.endpoint_id, None);
        assert!(outcome.attempts.is_empty());
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("refusal body should read");
        assert_eq!(body.as_ref(), br#"{"error":"bad_gateway"}"#);
        drop(_guard);
        // Other target errors produce the same status and outcome. Match
        // that field on that line, so the reason appearing anywhere else in
        // the output, or a different category, cannot pass.
        let output = logs.contents();
        let failed_closed = output
            .lines()
            .filter(|line| line.contains("connection-bound proxied request failed closed"))
            .collect::<Vec<_>>();
        assert_eq!(
            failed_closed.len(),
            1,
            "the refusal should log exactly one fail-closed line:\n{output}"
        );
        assert!(
            failed_closed[0].contains(r#"error_category="caller_assertion_not_enforced""#),
            "the fail-closed line should name the refusal: {}",
            failed_closed[0]
        );

        let decisions = wait_for_caller_assertion_events(&sink, 1).await;
        assert_eq!(decisions.len(), 1);
        let decision = &decisions[0];
        assert_eq!(decision.request_id, "assertion-request");
        assert_eq!(decision.actor.as_ref().unwrap().user_id, "alice");
        assert_eq!(decision.payload["connection_id"], json!(connection_id));
        assert_eq!(decision.payload["consumer_kind"], "proxy_route");
        assert_eq!(decision.payload["outcome"], "failure");
        assert_eq!(decision.payload["reason"], "caller_assertion_not_enforced");
        assert!(decision.payload.get("caller_assertion").is_none());
        assert!(decision.payload.get("auth_type").is_none());
        let events = sink.events();
        assert!(events.iter().all(|event| {
            event.event_type != audit::event::CONNECTION_SECRET_RESOLUTION_FAILED
        }));
        let rendered = serde_json::to_string(&events).expect("audits should serialize");
        let mut secrets = vec!["primary-secret-canary", "untrusted-review"];
        secrets.extend(crate::connections::test_support::pem_body_lines(
            &signing_key,
        ));
        for secret in secrets {
            assert!(!rendered.contains(secret), "audit leaked {secret}");
            assert!(!output.contains(secret), "log leaked {secret}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    const ATTESTED_API_KEY: &str = "attested-route-api-key-canary";
    const ATTESTED_PROVIDER: &str = "https://idp.example.test";

    /// An HTTPS upstream on 127.0.0.1 that answers every request `200` and
    /// keeps what it received, and the PEM of the CA that signed its
    /// certificate.
    async fn spawn_capturing_tls_upstream() -> (
        SocketAddr,
        String,
        Arc<Mutex<Vec<CapturedTlsRequest>>>,
        tokio::task::JoinHandle<()>,
    ) {
        spawn_capturing_tls_upstream_answering(Vec::new()).await
    }

    /// As [`spawn_capturing_tls_upstream`], but answers the first requests
    /// with `statuses`, in order and without a body, before it answers `200`.
    async fn spawn_capturing_tls_upstream_answering(
        statuses: Vec<u16>,
    ) -> (
        SocketAddr,
        String,
        Arc<Mutex<Vec<CapturedTlsRequest>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt;

        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "GreenGateway Attested Route Test CA",
        );
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("test CA key should generate");
        let ca = ca_params
            .self_signed(&ca_key)
            .expect("test CA certificate should build");
        let mut server_params = rcgen::CertificateParams::default();
        server_params.distinguished_name = rcgen::DistinguishedName::new();
        server_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "127.0.0.1");
        server_params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        let server_key = rcgen::KeyPair::generate().expect("test server key should generate");
        let server = server_params
            .signed_by(
                &server_key,
                &rcgen::Issuer::from_params(&ca_params, &ca_key),
            )
            .expect("test server certificate should build");
        let server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![tokio_rustls::rustls::pki_types::CertificateDer::from(
                    server.der().as_ref().to_vec(),
                )],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                    tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
                        server_key.serialize_der(),
                    ),
                ),
            )
            .expect("test TLS server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("test TLS listener");
        let addr = listener.local_addr().expect("test TLS listener address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        let statuses = Arc::new(Mutex::new(std::collections::VecDeque::from(statuses)));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let captured = Arc::clone(&captured);
                let statuses = Arc::clone(&statuses);
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Some(request) = read_captured_tls_request(&mut stream).await else {
                        return;
                    };
                    captured
                        .lock()
                        .expect("captured requests should not be poisoned")
                        .push(request);
                    let status = statuses
                        .lock()
                        .expect("scripted statuses should not be poisoned")
                        .pop_front();
                    let response = match status {
                        Some(status) => format!(
                            "HTTP/1.1 {status} Scripted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes(),
                        None => b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                            .to_vec(),
                    };
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, ca.pem(), requests, task)
    }

    struct CapturedTlsRequest {
        method: String,
        target: String,
        /// Every header line in the order received, names lowercased, so a
        /// test can tell one value from two under the same name.
        header_lines: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl CapturedTlsRequest {
        fn headers_named(&self, name: &str) -> Vec<&str> {
            self.header_lines
                .iter()
                .filter(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.as_str())
                .collect()
        }
    }

    async fn read_captured_tls_request<S>(stream: &mut S) -> Option<CapturedTlsRequest>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;

        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        let (header_end, content_length) = loop {
            let count = stream.read(&mut buffer).await.ok()?;
            if count == 0 {
                return None;
            }
            bytes.extend_from_slice(&buffer[..count]);
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                break (end, length);
            }
        };
        while bytes.len() < header_end + 4 + content_length {
            let count = stream.read(&mut buffer).await.ok()?;
            if count == 0 {
                return None;
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        let head = String::from_utf8_lossy(&bytes[..header_end]).into_owned();
        let mut lines = head.lines();
        let mut request_line = lines.next()?.split_whitespace();
        let method = request_line.next()?.to_owned();
        let target = request_line.next()?.to_owned();
        let header_lines = lines
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            })
            .collect();
        Some(CapturedTlsRequest {
            method,
            target,
            header_lines,
            body: bytes[header_end + 4..header_end + 4 + content_length].to_vec(),
        })
    }

    /// One attested Connection on an HTTPS upstream, with its API key and a
    /// generated signing key behind operator aliases. Removed on drop.
    struct AttestedRouteFixture {
        root: std::path::PathBuf,
        connection_id: String,
        control_plane: ConnectionControlPlane,
        runtime: ConnectionHttpRuntime,
        signing_key: String,
    }

    impl Drop for AttestedRouteFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    async fn attested_route_fixture(
        addr: SocketAddr,
        ca_pem: &str,
        bind_request: bool,
    ) -> AttestedRouteFixture {
        let root = std::env::temp_dir().join(format!(
            "greengateway-proxy-attested-route-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).expect("attested route secret root should create");
        let signing_key = crate::connections::test_support::generated_es256_pem();
        for (file, value) in [
            ("primary", ATTESTED_API_KEY.as_bytes()),
            ("assertion-signing-key", signing_key.as_bytes()),
            ("test-ca.pem", ca_pem.as_bytes()),
        ] {
            fs::write(root.join(file), value).expect("attested route secret should write");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .expect("attested route secret root permissions should set");
            for file in ["primary", "assertion-signing-key", "test-ca.pem"] {
                fs::set_permissions(root.join(file), fs::Permissions::from_mode(0o600))
                    .expect("attested route secret permissions should set");
            }
        }
        let mut connection_config = config::Config::test_defaults();
        connection_config.connections_sqlite_path =
            Some(root.join("connections.sqlite").display().to_string());
        connection_config.connection_secrets_root = Some(SecretRootConfig::new(root.clone()));
        connection_config.connection_secret_aliases = [
            ("primary", "Primary"),
            ("assertion-signing-key", "Assertion signing key"),
        ]
        .into_iter()
        .map(|(id, label)| OperatorSecretAliasConfig {
            id: id.to_owned(),
            label: label.to_owned(),
            source: OperatorSecretAliasSource::File { key: id.to_owned() },
        })
        .collect();
        let control_plane = ConnectionControlPlane::from_config(&connection_config)
            .expect("attested route control plane should build");
        let write: ConnectionWrite = serde_json::from_value(json!({
            "display_name": "Attested route",
            "enabled": true,
            "kind": "http_api",
            "endpoint": {
                "base_url": format!("https://127.0.0.1:{}", addr.port()),
                "base_path": "/v1"
            },
            "authentication": {
                "type": "header_api_key",
                "header_name": "x-api-key",
                "secret_id": "primary"
            },
            "caller_assertion": {
                "signing_key_id": "assertion-signing-key",
                "kid": "gw-route-1",
                "algorithm": "es256",
                "issuer": "https://gateway.example.test",
                "audience": "https://billing.example.test",
                "token_type": "at+jwt",
                "header_name": "X-Caller-Assertion",
                "lifetime_seconds": 60,
                "claims": ["email"],
                "bind_request": bind_request
            }
        }))
        .expect("attested route Connection should deserialize");
        let initial = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                initial.collection_etag(),
                write,
                &crate::auth::change_actor::ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("attested route Connection should create");
        let mut egress_config = egress::EgressConfig {
            allowed_hosts: HashSet::from(["127.0.0.1".to_owned()]),
            deny_private_ips: false,
            timeout: Duration::from_secs(5),
            ..egress::EgressConfig::default()
        };
        egress_config
            .apply_tls_ca_bundle_path(root.join("test-ca.pem"))
            .expect("attested route test CA should configure");
        let egress_client = Arc::new(
            egress::EgressClient::new(egress_config.clone())
                .expect("attested route egress client should build"),
        );
        let runtime =
            ConnectionHttpRuntime::new(control_plane.clone(), egress_config, egress_client);
        AttestedRouteFixture {
            root,
            connection_id: created.id.to_string(),
            control_plane,
            runtime,
            signing_key,
        }
    }

    fn attested_route_proxy(
        fixture: &AttestedRouteFixture,
        request_body_mode: RequestBodyMode,
        retry: Option<config::UpstreamRetryConfig>,
    ) -> (ProxyState, CaptureSink) {
        // The pool's own endpoints are never used: a connection-bound route
        // sends every attempt to the Connection's target.
        let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
        let (mut proxy, sink, _) = retry_proxy_with_options(
            [nowhere, nowhere],
            RetryProxyOptions {
                retry,
                timeout: Duration::from_secs(5),
                request_body_mode,
                ..RetryProxyOptions::default()
            },
        );
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("attested route proxy should use a routing table");
        };
        routes[0].connection_id = Some(fixture.connection_id.clone());
        proxy.connection_http = Some(fixture.runtime.clone());
        (proxy, sink)
    }

    fn attested_principal(subject: &str, auth_method: auth::AuthMethod) -> auth::Principal {
        auth::Principal {
            user_id: subject.to_owned(),
            issuer: Some(ATTESTED_PROVIDER.to_owned()),
            email: Some(format!("{subject}@example.test")),
            org_id: None,
            roles: Vec::new(),
            session_id: format!("session-{subject}"),
            auth_method,
            scopes: None,
            verified_claims: Vec::new(),
        }
    }

    /// What an upstream does with the header it received: select the key by
    /// `kid` from the published set, and check the signature, `iss`, `aud`
    /// and `exp`.
    fn verified_route_assertion(token: &str, jwks: &str) -> serde_json::Value {
        let header = jsonwebtoken::decode_header(token).expect("the assertion header decodes");
        assert_eq!(header.typ.as_deref(), Some("at+jwt"));
        let set: jsonwebtoken::jwk::JwkSet =
            serde_json::from_str(jwks).expect("the JWKS is a standard JWK Set");
        let jwk = set
            .find(&header.kid.expect("the assertion names its key"))
            .expect("the signing key is published");
        let key = jsonwebtoken::DecodingKey::from_jwk(jwk).expect("the published key loads");
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        validation.set_issuer(&["https://gateway.example.test"]);
        validation.set_audience(&["https://billing.example.test"]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        jsonwebtoken::decode::<serde_json::Value>(token, &key, &validation)
            .expect("the assertion verifies against the published set")
            .claims
    }

    async fn wait_for_captured(requests: &Arc<Mutex<Vec<CapturedTlsRequest>>>, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while requests
                .lock()
                .expect("captured requests should not be poisoned")
                .len()
                < count
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the upstream should receive the expected requests");
    }

    fn caller_assertion_events(sink: &CaptureSink) -> Vec<audit::AuditEvent> {
        sink.events()
            .into_iter()
            .filter(|event| event.event_type == audit::event::CONNECTION_CALLER_ASSERTION)
            .collect()
    }

    /// Audit delivery is asynchronous, so wait for the events before counting them.
    async fn wait_for_caller_assertion_events(
        sink: &CaptureSink,
        count: usize,
    ) -> Vec<audit::AuditEvent> {
        tokio::time::timeout(Duration::from_secs(5), async {
            while caller_assertion_events(sink).len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the expected caller-assertion audit events should be recorded");
        caller_assertion_events(sink)
    }

    #[tokio::test]
    async fn an_attested_route_names_each_caller_and_never_forwards_a_supplied_assertion() {
        let (addr, ca_pem, requests, upstream) = spawn_capturing_tls_upstream().await;
        let fixture = attested_route_fixture(addr, &ca_pem, false).await;
        let (mut proxy, sink) = attested_route_proxy(&fixture, RequestBodyMode::Buffered, None);

        let callers = [("alice", "request-alice"), ("bob", "request-bob")];
        for (subject, request_id) in callers {
            let request = Request::builder()
                .method(Method::GET)
                .uri("/charges?limit=2")
                .header(REQUEST_ID_HEADER, request_id)
                // A caller cannot supply, replace or add to the assertion.
                .header("x-caller-assertion", "forged.assertion.value")
                .extension(attested_principal(subject, auth::AuthMethod::Bearer))
                .body(Body::empty())
                .expect("attested request should build");
            let response = proxy.forward_request(request, "203.0.113.8").await;
            assert_eq!(response.status(), StatusCode::OK);
            let _ = axum::body::to_bytes(response.into_body(), 1024).await;
        }
        wait_for_captured(&requests, 2).await;

        let jwks = fixture
            .control_plane
            .caller_assertion_jwks()
            .await
            .expect("the signing key is published");
        let mut tokens = Vec::new();
        {
            let captured = requests
                .lock()
                .expect("captured requests should not be poisoned");
            assert_eq!(captured.len(), 2);
            let mut subjects = Vec::new();
            for request in captured.iter() {
                assert_eq!(request.method, "GET");
                assert_eq!(request.target, "/v1/charges?limit=2");
                // The assertion rides beside the credential, arrives exactly
                // once, and is the gateway's.
                assert_eq!(request.headers_named("x-api-key"), vec![ATTESTED_API_KEY]);
                let assertions = request.headers_named("x-caller-assertion");
                assert_eq!(assertions.len(), 1, "exactly one assertion arrives");
                assert_ne!(assertions[0], "forged.assertion.value");
                let claims = verified_route_assertion(assertions[0], jwks.body());
                let subject = claims["caller_sub"]
                    .as_str()
                    .expect("caller_sub is a string")
                    .to_owned();
                assert_eq!(
                    claims["sub"],
                    json!(format!("{ATTESTED_PROVIDER}#{subject}"))
                );
                assert_eq!(claims["caller_iss"], json!(ATTESTED_PROVIDER));
                assert_eq!(claims["email"], json!(format!("{subject}@example.test")));
                assert_eq!(claims["jti"], json!(format!("request-{subject}")));
                // Not bound to the request unless the Connection asks.
                assert!(claims.get("request_sha256").is_none());
                subjects.push(subject);
                tokens.push(assertions[0].to_owned());
            }
            subjects.sort();
            assert_eq!(subjects, vec!["alice".to_owned(), "bob".to_owned()]);
        }

        let events = wait_for_caller_assertion_events(&sink, 2).await;
        assert_eq!(events.len(), 2);
        for (subject, request_id) in callers {
            let event = events
                .iter()
                .find(|event| event.request_id == request_id)
                .expect("each issued assertion is audited");
            assert_eq!(event.payload["outcome"], json!("success"));
            assert_eq!(
                event.payload["caller_assertion"],
                json!({ "kid": "gw-route-1", "jti": request_id })
            );
            assert_eq!(event.payload["connection_id"], json!(fixture.connection_id));
            assert_eq!(event.payload["consumer_kind"], json!("proxy_route"));
            assert_eq!(event.payload["consumer_id"], json!("payments"));
            assert_eq!(
                event.actor.as_ref().map(|actor| actor.user_id.as_str()),
                Some(subject)
            );
        }
        let rendered = serde_json::to_string(&sink.events()).expect("audits should serialize");
        let mut canaries = vec![ATTESTED_API_KEY];
        canaries.extend(crate::connections::test_support::pem_body_lines(
            &fixture.signing_key,
        ));
        canaries.extend(tokens.iter().map(String::as_str));
        for canary in canaries {
            assert!(!rendered.contains(canary), "the audit leaked {canary:?}");
        }

        // A route that would set the assertion header itself is refused
        // before anything is read or sent.
        let ProxyRoutes::RoutingTable { routes } = &mut proxy.routes else {
            panic!("attested route proxy should use a routing table");
        };
        routes[0].request_header_policy.add_request_headers = vec![(
            HeaderName::from_static("x-caller-assertion"),
            HeaderValue::from_static("route-value"),
        )];
        let request = Request::builder()
            .method(Method::GET)
            .uri("/charges")
            .header(REQUEST_ID_HEADER, "request-route-header")
            .extension(attested_principal("alice", auth::AuthMethod::Bearer))
            .body(Body::empty())
            .expect("route-header request should build");
        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            requests
                .lock()
                .expect("captured requests should not be poisoned")
                .len(),
            2,
            "the refused request reaches nothing"
        );
        upstream.abort();
    }

    #[tokio::test]
    async fn a_bound_assertion_holds_a_streamed_body_and_refuses_one_over_the_limit() {
        let (addr, ca_pem, requests, upstream) = spawn_capturing_tls_upstream().await;
        let fixture = attested_route_fixture(addr, &ca_pem, true).await;
        // The route streams bodies; an assertion over the body makes this
        // Connection's requests the exception.
        let (proxy, sink) = attested_route_proxy(&fixture, RequestBodyMode::Stream, None);
        let streamed = |bytes: Vec<u8>| {
            // No `Content-Length`: the length is known only once it is read.
            Body::from_stream(stream::iter(vec![Ok::<_, Infallible>(bytes::Bytes::from(
                bytes,
            ))]))
        };

        let sent = "{\"amount\":1250,\"memo\":\"caf\u{e9} \u{1f600}\"}"
            .as_bytes()
            .to_vec();
        let request = Request::builder()
            .method("Reindex")
            .uri("/charges?idempotency=key+1")
            .header(REQUEST_ID_HEADER, "request-bound")
            .header(CONTENT_TYPE, "application/json")
            .extension(attested_principal("alice", auth::AuthMethod::Bearer))
            .body(streamed(sent.clone()))
            .expect("bound request should build");
        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::OK);
        let _ = axum::body::to_bytes(response.into_body(), 1024).await;
        wait_for_captured(&requests, 1).await;

        let jwks = fixture
            .control_plane
            .caller_assertion_jwks()
            .await
            .expect("the signing key is published");
        {
            let captured = requests
                .lock()
                .expect("captured requests should not be poisoned");
            let request = &captured[0];
            assert_eq!(request.body, sent, "the upstream receives the whole body");
            let claims = verified_route_assertion(
                request.headers_named("x-caller-assertion")[0],
                jwks.body(),
            );
            // The upstream compares with the request line and the bytes it
            // received, never with a reconstruction of them.
            assert_eq!(
                request.method, "Reindex",
                "extension methods are case-sensitive"
            );
            assert!(claims.get("approval_id").is_none());
            assert_eq!(claims["method"], json!(request.method));
            assert_eq!(claims["path"], json!(request.target));
            assert_eq!(request.target, "/v1/charges?idempotency=key+1");
            assert_eq!(
                claims["request_sha256"],
                json!(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                    &request.body
                )))
            );
        }

        // A body over the route's limit is refused, never signed in part,
        // and nothing reaches the upstream.
        let request = Request::builder()
            .method(Method::POST)
            .uri("/charges")
            .header(REQUEST_ID_HEADER, "request-oversized")
            .extension(attested_principal("alice", auth::AuthMethod::Bearer))
            .body(streamed(vec![b'a'; proxy.max_request_body_bytes + 1]))
            .expect("oversized request should build");
        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            requests
                .lock()
                .expect("captured requests should not be poisoned")
                .len(),
            1
        );
        assert!(caller_assertion_events(&sink)
            .iter()
            .all(|event| event.request_id != "request-oversized"));
        upstream.abort();
    }

    #[tokio::test]
    async fn a_retry_carries_the_same_assertion_and_is_signed_once() {
        // The first attempt is answered `503`, which the route retries.
        let (addr, ca_pem, requests, upstream) =
            spawn_capturing_tls_upstream_answering(vec![503]).await;
        let fixture = attested_route_fixture(addr, &ca_pem, true).await;
        let (proxy, sink) = attested_route_proxy(
            &fixture,
            RequestBodyMode::Buffered,
            Some(config::UpstreamRetryConfig {
                max_attempts: 2,
                methods: vec!["GET".to_owned()],
                statuses: vec![503],
            }),
        );
        let request = Request::builder()
            .method(Method::GET)
            .uri("/charges/ch_1")
            .header(REQUEST_ID_HEADER, "request-retried")
            .extension(attested_principal("alice", auth::AuthMethod::Bearer))
            .body(Body::empty())
            .expect("retried request should build");
        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::OK);
        let _ = axum::body::to_bytes(response.into_body(), 1024).await;
        wait_for_captured(&requests, 2).await;

        let jwks = fixture
            .control_plane
            .caller_assertion_jwks()
            .await
            .expect("the signing key is published");
        {
            let captured = requests
                .lock()
                .expect("captured requests should not be poisoned");
            assert_eq!(captured.len(), 2, "the request was retried once");
            let first = captured[0].headers_named("x-caller-assertion");
            let second = captured[1].headers_named("x-caller-assertion");
            assert_eq!(first.len(), 1);
            // The same assertion, so the upstream can tell the retry for what
            // it is, and it still verifies and binds what was sent.
            assert_eq!(first, second);
            let claims = verified_route_assertion(second[0], jwks.body());
            assert_eq!(claims["jti"], json!("request-retried"));
            assert_eq!(claims["method"], json!("GET"));
            assert_eq!(claims["path"], json!("/v1/charges/ch_1"));
            assert_eq!(
                claims["request_sha256"],
                json!(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"")))
            );
        }
        let events = wait_for_caller_assertion_events(&sink, 1).await;
        assert_eq!(events.len(), 1, "one assertion was issued for the request");
        assert_eq!(events[0].payload["outcome"], json!("success"));
        upstream.abort();
    }

    #[tokio::test]
    async fn a_request_naming_nobody_is_refused_before_secret_or_upstream_io() {
        let (addr, ca_pem, requests, upstream) = spawn_capturing_tls_upstream().await;
        let fixture = attested_route_fixture(addr, &ca_pem, false).await;
        // If the refusal regressed below secret resolution, these missing
        // files would turn it into a different failure and a
        // secret-resolution event.
        for file in ["primary", "assertion-signing-key"] {
            fs::remove_file(fixture.root.join(file)).expect("route secret should be removed");
        }
        let (proxy, sink) = attested_route_proxy(&fixture, RequestBodyMode::Buffered, None);

        let mut issuerless = attested_principal("carol", auth::AuthMethod::Bearer);
        issuerless.issuer = None;
        let callers = [
            ("request-anonymous", None),
            (
                "request-service-token",
                Some(attested_principal(
                    "service-token:svc_1",
                    auth::AuthMethod::ServiceToken,
                )),
            ),
            ("request-issuerless", Some(issuerless)),
        ];
        for (request_id, principal) in callers {
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri("/charges")
                .header(REQUEST_ID_HEADER, request_id);
            if let Some(principal) = principal {
                builder = builder.extension(principal);
            }
            let response = proxy
                .forward_request(
                    builder.body(Body::empty()).expect("request should build"),
                    "203.0.113.8",
                )
                .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                response.headers().get(REQUEST_ID_HEADER),
                Some(&HeaderValue::from_static(request_id))
            );
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("refusal body should read");
            assert_eq!(
                body.as_ref(),
                br#"{"error":"caller_assertion_no_principal"}"#
            );
        }

        let events = wait_for_caller_assertion_events(&sink, 3).await;
        assert_eq!(events.len(), 3);
        for event in &events {
            assert_eq!(event.payload["outcome"], json!("failure"));
            assert_eq!(
                event.payload["reason"],
                json!("caller_assertion_no_principal")
            );
            assert!(event.payload.get("caller_assertion").is_none());
        }
        // The service token is still the event's actor: who was refused is
        // recorded even though nobody could be attested.
        assert_eq!(
            events
                .iter()
                .find(|event| event.request_id == "request-service-token")
                .and_then(|event| event.actor.as_ref())
                .map(|actor| actor.auth_mode.as_str()),
            Some("service_token")
        );
        assert!(sink.events().iter().all(|event| {
            event.event_type != audit::event::CONNECTION_SECRET_RESOLUTION_FAILED
        }));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(requests
            .lock()
            .expect("captured requests should not be poisoned")
            .is_empty());
        upstream.abort();
    }

    #[test]
    fn caller_assertion_refusals_use_safe_statuses() {
        let refused = |error| {
            caller_assertion_failure_response(error, "payments", None, Duration::ZERO).status()
        };
        // The caller's to fix: authenticate as a person.
        assert_eq!(
            refused(CallerAssertionError::NoPrincipal),
            StatusCode::FORBIDDEN
        );
        // A key source that could not be read may answer on a retry.
        assert_eq!(
            refused(CallerAssertionError::KeyUnavailable),
            StatusCode::SERVICE_UNAVAILABLE
        );
        // Configuration refusals that will not clear by retrying.
        for error in [
            CallerAssertionError::KeyUnusable,
            CallerAssertionError::KeyNotPublished,
            CallerAssertionError::HeaderConflict,
            CallerAssertionError::InvalidClaim("jti"),
            CallerAssertionError::SignatureFailed,
        ] {
            assert_eq!(refused(error), StatusCode::BAD_GATEWAY);
        }
    }

    #[test]
    fn an_unenforced_caller_assertion_uses_a_safe_gateway_status() {
        let refused = connection_failure_response(
            ConnectionHttpError::CallerAssertionNotEnforced,
            "payments",
            None,
            Vec::new(),
            Duration::ZERO,
        );
        // A configuration refusal that will not clear by retrying.
        assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn oauth_unauthorized_response_never_enters_proxy_retry_path() {
        assert!(oauth_unauthorized_forbids_retry(
            StatusCode::UNAUTHORIZED,
            Some("oauth2_client_credentials")
        ));
        assert!(!oauth_unauthorized_forbids_retry(
            StatusCode::BAD_GATEWAY,
            Some("oauth2_client_credentials")
        ));
        assert!(!oauth_unauthorized_forbids_retry(
            StatusCode::UNAUTHORIZED,
            Some("static_bearer")
        ));
        assert!(!oauth_unauthorized_forbids_retry(
            StatusCode::UNAUTHORIZED,
            None
        ));
        assert!(connection_authentication_rejected(
            StatusCode::UNAUTHORIZED,
            Some(true)
        ));
        assert!(connection_authentication_rejected(
            StatusCode::FORBIDDEN,
            Some(true)
        ));
        assert!(!connection_authentication_rejected(
            StatusCode::UNAUTHORIZED,
            Some(false)
        ));
        assert!(!connection_authentication_rejected(
            StatusCode::UNAUTHORIZED,
            None
        ));
    }

    #[tokio::test]
    async fn connection_auth_rejection_response_contains_no_upstream_challenge_or_body() {
        let endpoint_id = Arc::<str>::from("endpoint-a");
        let response = connection_failure_response(
            ConnectionHttpError::UpstreamAuthenticationRejected,
            "payments",
            Some(HeaderValue::from_static("request-123")),
            vec![attempt_outcome(
                &endpoint_id,
                "auth_failed",
                Duration::from_millis(5),
            )],
            Duration::from_millis(5),
        );

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
        let rendered_headers = format!("{:?}", response.headers());
        assert!(!rendered_headers.contains("challenge-canary"));
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("sanitized response body should read");
        assert_eq!(body.as_ref(), br#"{"error":"bad_gateway"}"#);
        assert!(!String::from_utf8_lossy(&body).contains("upstream-auth-body-canary"));
    }

    #[test]
    fn connection_tls_failures_use_safe_gateway_statuses() {
        let invalid = connection_failure_response(
            ConnectionHttpError::TlsInvalid,
            "payments",
            None,
            Vec::new(),
            Duration::ZERO,
        );
        assert_eq!(invalid.status(), StatusCode::BAD_GATEWAY);

        let unavailable = connection_failure_response(
            ConnectionHttpError::TlsUnavailable,
            "payments",
            None,
            Vec::new(),
            Duration::ZERO,
        );
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn response_header_boundary_removes_proxy_connection() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("keep-alive"),
        );
        headers.insert("x-keep", HeaderValue::from_static("public"));

        let forwarded = strip_hop_by_hop_headers(&headers);

        assert!(!forwarded.contains_key("proxy-connection"));
        assert_eq!(
            forwarded.get("x-keep"),
            Some(&HeaderValue::from_static("public"))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn committed_response_tail_errors_are_redacted() {
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        let _guard = crate::tracing_test_guard(subscriber);
        let upstream_body: egress::EgressBodyStream = Box::pin(stream::once(async {
            Err(egress::EgressError::DnsResolutionFailed(
                "https://secret.example/private?token=secret-query at 10.0.0.1".to_owned(),
            ))
        }));
        let admission = super::super::admission::PoolAdmission::new(
            Arc::from("test"),
            1,
            0,
            std::time::Duration::from_millis(10),
        );
        let permit = admission.acquire().await.expect("test admission");
        let body = redacted_response_body_inner(
            Some(bytes::Bytes::from_static(b"first")),
            upstream_body,
            permit,
            None,
            Some(tokio::time::Instant::now() + Duration::from_secs(1)),
            None,
            ResponseTailOptions {
                circuit_permit: None,
                pump_completed: None,
                telemetry: None,
                timeout_outcome: "request_timeout",
                registration: None,
            },
        );
        let mut body = body.into_data_stream();
        assert!(matches!(
            admission.acquire().await,
            Err(super::super::admission::PoolAdmissionError::QueueFull)
        ));

        assert_eq!(
            body.next()
                .await
                .expect("first chunk should exist")
                .expect("first chunk should be successful"),
            bytes::Bytes::from_static(b"first")
        );
        let error = body
            .next()
            .await
            .expect("tail error should exist")
            .expect_err("tail error should remain an error");
        let released = admission
            .acquire()
            .await
            .expect("terminal response error should release admission immediately");
        drop(released);
        drop(body);
        drop(_guard);

        let output = format!("{error} {}", logs.contents());
        assert!(output.contains("dns_resolution_failed"));
        for secret in [
            "secret.example",
            "private",
            "secret-query",
            "10.0.0.1",
            "https://",
        ] {
            assert!(
                !output.contains(secret),
                "committed response tail leaked {secret}: {output}"
            );
        }
    }

    #[tokio::test]
    async fn sse_commits_headers_before_first_event_and_reports_completion() {
        let (addr, server) = spawn_sse_upstream(SseTestBody::Chunks(vec![(
            Duration::from_secs(2),
            "data: ready\n\n",
        )]))
        .await;
        let (proxy, sink, _) = retry_proxy_with_options(
            [addr, addr],
            RetryProxyOptions {
                // The request deadline only guards pre-commit work for SSE. Leave
                // enough loopback setup headroom for a loaded parallel test run,
                // while the outer timeout still proves headers precede the event.
                timeout: Duration::from_millis(1_500),
                response_idle_timeout: Some(Duration::from_secs(3)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 4_000,
                    max_response_bytes: None,
                }),
                ..RetryProxyOptions::default()
            },
        );
        let request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-early-headers")
            .body(Body::empty())
            .expect("SSE request");

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            proxy.forward_request(request, "203.0.113.8"),
        )
        .await
        .expect("SSE headers must not wait for the first event");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE),
            Some(&HeaderValue::from_static("text/event-stream"))
        );
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("SSE upstream outcome");
        assert!(outcome.stream_terminal_pending);

        let mut body = response.into_body().into_data_stream();
        assert_eq!(
            body.next()
                .await
                .expect("SSE event")
                .expect("SSE event should be forwarded"),
            bytes::Bytes::from_static(b"data: ready\n\n")
        );
        assert!(body.next().await.is_none());

        let event = wait_for_stream_audit(&sink, "sse-early-headers").await;
        assert_eq!(event.payload["outcome"], json!("completed"));
        assert_eq!(event.payload["mode"], json!("sse"));
        assert_eq!(event.payload["bytes_received"], json!(13));
        assert_eq!(event.payload["bytes_sent"], json!(13));
        assert!(
            !event.payload.to_string().contains("data: ready"),
            "terminal audit must not contain SSE payloads"
        );
        server.abort();
    }

    #[tokio::test]
    async fn ordinary_stream_still_applies_precommit_first_byte_deadline() {
        let (addr, server) = spawn_sse_upstream(SseTestBody::Chunks(vec![(
            Duration::from_millis(200),
            "late",
        )]))
        .await;
        let (proxy, _, _) = retry_proxy_with_options(
            [addr, addr],
            RetryProxyOptions {
                timeout: Duration::from_millis(50),
                ..RetryProxyOptions::default()
            },
        );
        let request = Request::builder()
            .uri("/")
            .body(Body::empty())
            .expect("ordinary request");

        let response = proxy.forward_request(request, "203.0.113.8").await;

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(
            !response
                .extensions()
                .get::<middleware::decision::UpstreamOutcome>()
                .expect("ordinary timeout outcome")
                .stream_terminal_pending
        );
        server.abort();
    }

    #[tokio::test]
    async fn sse_idle_size_and_duration_limits_report_distinct_terminal_outcomes() {
        let cases = [
            (
                "sse-idle",
                SseTestBody::Pending,
                Duration::from_millis(40),
                config::UpstreamSseConfig {
                    max_duration_ms: 500,
                    max_response_bytes: None,
                },
                "idle_timeout",
            ),
            (
                "sse-size",
                SseTestBody::Chunks(vec![(Duration::ZERO, "123456")]),
                Duration::from_millis(500),
                config::UpstreamSseConfig {
                    max_duration_ms: 500,
                    max_response_bytes: Some(5),
                },
                "size_limit",
            ),
            (
                "sse-duration",
                SseTestBody::Pending,
                Duration::from_millis(500),
                config::UpstreamSseConfig {
                    max_duration_ms: 40,
                    max_response_bytes: None,
                },
                "duration_limit",
            ),
        ];

        for (request_id, plan, idle_timeout, sse, expected) in cases {
            let (addr, server) = spawn_sse_upstream(plan).await;
            let (proxy, sink, _) = retry_proxy_with_options(
                [addr, addr],
                RetryProxyOptions {
                    timeout: Duration::from_secs(1),
                    response_idle_timeout: Some(idle_timeout),
                    sse: Some(sse),
                    ..RetryProxyOptions::default()
                },
            );
            let request = Request::builder()
                .uri("/")
                .header(REQUEST_ID_HEADER, request_id)
                .body(Body::empty())
                .expect("limited SSE request");
            let response = proxy.forward_request(request, "203.0.113.8").await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body().into_data_stream();
            let error = body
                .next()
                .await
                .expect("limited SSE should terminate with a body error")
                .expect_err("limited SSE should return a redacted body error");
            assert!(
                error.to_string().contains(expected)
                    || (expected == "idle_timeout"
                        && error.to_string().contains("response_idle_timeout"))
                    || (expected == "size_limit"
                        && error.to_string().contains("response_too_large")),
                "unexpected {request_id} error: {error}"
            );
            let event = wait_for_stream_audit(&sink, request_id).await;
            assert_eq!(event.payload["outcome"], json!(expected));
            if expected == "size_limit" {
                assert_eq!(event.payload["bytes_received"], json!(6));
                assert!(
                    !event.payload["time_to_first_byte_ms"].is_null(),
                    "an over-limit first chunk still establishes time to first byte"
                );
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn sse_circuit_permit_stays_pending_until_stream_completion() {
        const OPEN_MS: u64 = 30;
        let clock = Arc::new(super::super::circuit::FakeClock::new());
        let (addr, server) = spawn_sse_upstream(SseTestBody::Pending).await;
        let (proxy, sink, _) = retry_proxy_with_options(
            [addr, addr],
            RetryProxyOptions {
                // This test targets the post-header idle failure below; leave
                // enough headroom for a loaded CI runner to establish the loopback request.
                timeout: Duration::from_secs(1),
                response_idle_timeout: Some(Duration::from_millis(30)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 1_000,
                    max_response_bytes: None,
                }),
                circuit_config: Some(config::UpstreamCircuitBreakerConfig {
                    failure_threshold: 1,
                    open_ms: OPEN_MS,
                    half_open_max_requests: 1,
                    recovery_threshold: 1,
                }),
                circuit_clock: clock.clone(),
                ..RetryProxyOptions::default()
            },
        );
        let pool = test_pool(&proxy);
        let circuit = pool.endpoints[0].circuit.clone().expect("test circuit");

        let first = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-circuit-open")
            .body(Body::empty())
            .expect("first SSE request");
        let first = proxy.forward_request(first, "203.0.113.8").await;
        let first_error = first
            .into_body()
            .into_data_stream()
            .next()
            .await
            .expect("idle stream error")
            .expect_err("idle stream should fail");
        assert!(first_error.to_string().contains("idle_timeout"));
        assert_eq!(
            wait_for_stream_audit(&sink, "sse-circuit-open")
                .await
                .payload["outcome"],
            json!("idle_timeout")
        );
        assert!(
            circuit.try_acquire().is_none(),
            "late SSE idle failure must open the endpoint circuit"
        );

        // Waiting for the audit sink must not age the circuit's open interval.
        clock.advance(Duration::from_millis(OPEN_MS));
        pool.next_selection.store(0, Ordering::Relaxed);
        let half_open = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-circuit-half-open")
            .body(Body::empty())
            .expect("half-open SSE request");
        let half_open = proxy.forward_request(half_open, "203.0.113.8").await;
        assert_eq!(half_open.status(), StatusCode::OK);
        assert!(
            circuit.try_acquire().is_none(),
            "receiving SSE headers must not recover or release a half-open permit"
        );
        let half_open_error = half_open
            .into_body()
            .into_data_stream()
            .next()
            .await
            .expect("half-open idle stream error")
            .expect_err("half-open idle stream should fail");
        assert!(half_open_error.to_string().contains("idle_timeout"));
        assert!(
            circuit.try_acquire().is_none(),
            "late half-open SSE failure must reopen the circuit"
        );
        server.abort();
    }

    #[tokio::test]
    async fn sse_duration_limit_is_neutral_to_health_and_circuit_state() {
        let (addr, server) = spawn_sse_upstream(SseTestBody::Pending).await;
        let (proxy, sink, health_states) = retry_proxy_with_options(
            [addr, addr],
            RetryProxyOptions {
                timeout: Duration::from_secs(1),
                response_idle_timeout: Some(Duration::from_millis(500)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 30,
                    max_response_bytes: None,
                }),
                health_config: Some(passive_health_config()),
                circuit_config: Some(config::UpstreamCircuitBreakerConfig {
                    failure_threshold: 1,
                    open_ms: 60_000,
                    half_open_max_requests: 1,
                    recovery_threshold: 1,
                }),
                ..RetryProxyOptions::default()
            },
        );
        let pool = test_pool(&proxy);
        let circuit = pool.endpoints[0].circuit.clone().expect("test circuit");
        let request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-duration-neutral")
            .body(Body::empty())
            .expect("duration-limited SSE request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let error = response
            .into_body()
            .into_data_stream()
            .next()
            .await
            .expect("duration stream error")
            .expect_err("duration-limited stream should fail");
        assert!(error.to_string().contains("duration_limit"));
        assert_eq!(
            wait_for_stream_audit(&sink, "sse-duration-neutral")
                .await
                .payload["outcome"],
            json!("duration_limit")
        );
        assert!(
            health_states[0].eligible(),
            "an intentional stream duration cap must not evict a healthy endpoint"
        );
        let neutral_permit = circuit
            .try_acquire()
            .expect("an intentional duration cap must not open the circuit");
        drop(neutral_permit);
        server.abort();
    }

    #[tokio::test]
    async fn sse_keepalives_reset_idle_timeout_and_cancellation_outcomes_are_explicit() {
        let (keepalive_addr, keepalive_server) = spawn_sse_upstream(SseTestBody::Chunks(vec![
            (Duration::from_millis(100), ":\n\n"),
            (Duration::from_millis(100), ":\n\n"),
            (Duration::from_millis(100), ":\n\n"),
            (Duration::from_millis(100), ":\n\n"),
            (Duration::from_millis(100), ":\n\n"),
            (Duration::from_millis(100), "data: done\n\n"),
        ]))
        .await;
        let (keepalive_proxy, keepalive_sink, _) = retry_proxy_with_options(
            [keepalive_addr, keepalive_addr],
            RetryProxyOptions {
                timeout: Duration::from_secs(1),
                response_idle_timeout: Some(Duration::from_millis(500)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 1_500,
                    max_response_bytes: None,
                }),
                ..RetryProxyOptions::default()
            },
        );
        let keepalive_request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-keepalive")
            .body(Body::empty())
            .expect("keepalive request");
        let keepalive_response = keepalive_proxy
            .forward_request(keepalive_request, "203.0.113.8")
            .await;
        let body = axum::body::to_bytes(keepalive_response.into_body(), 1024)
            .await
            .expect("keepalive SSE body");
        assert_eq!(
            body,
            bytes::Bytes::from_static(b":\n\n:\n\n:\n\n:\n\n:\n\ndata: done\n\n")
        );
        let keepalive_event = wait_for_stream_audit(&keepalive_sink, "sse-keepalive").await;
        assert_eq!(keepalive_event.payload["outcome"], json!("completed"));
        keepalive_server.abort();

        let (pending_addr, pending_server) = spawn_sse_upstream(SseTestBody::Pending).await;
        let (pending_proxy, pending_sink, _) = retry_proxy_with_options(
            [pending_addr, pending_addr],
            RetryProxyOptions {
                timeout: Duration::from_secs(1),
                response_idle_timeout: Some(Duration::from_secs(1)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 1_000,
                    max_response_bytes: None,
                }),
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 1,
                    queue_depth: 0,
                    queue_timeout_ms: 10,
                },
                ..RetryProxyOptions::default()
            },
        );
        let pool = test_pool(&pending_proxy);
        let pending_request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-client-cancelled")
            .body(Body::empty())
            .expect("pending SSE request");
        let pending_response = pending_proxy
            .forward_request(pending_request, "203.0.113.8")
            .await;
        drop(pending_response);
        let released = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(permit) = pool.admission.acquire().await {
                    return permit;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping the SSE body must promptly release admission");
        drop(released);
        let pending_event = wait_for_stream_audit(&pending_sink, "sse-client-cancelled").await;
        assert_eq!(pending_event.payload["outcome"], json!("client_cancelled"));

        let shutdown_request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-shutdown")
            .body(Body::empty())
            .expect("shutdown SSE request");
        let shutdown_response = pending_proxy
            .forward_request(shutdown_request, "203.0.113.8")
            .await;
        assert!(pending_proxy.lifecycle.begin_draining());
        pending_proxy.lifecycle.close_admission();
        drop(shutdown_response);
        let shutdown_event = wait_for_stream_audit(&pending_sink, "sse-shutdown").await;
        assert_eq!(
            shutdown_event.payload["outcome"],
            json!("client_cancelled"),
            "an independent disconnect during graceful drain is not a forced shutdown"
        );

        let (forced_proxy, forced_sink, _) = retry_proxy_with_options(
            [pending_addr, pending_addr],
            RetryProxyOptions {
                timeout: Duration::from_secs(1),
                response_idle_timeout: Some(Duration::from_secs(1)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 1_000,
                    max_response_bytes: None,
                }),
                ..RetryProxyOptions::default()
            },
        );
        let forced_request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-forced-shutdown")
            .body(Body::empty())
            .expect("forced shutdown SSE request");
        let forced_response = forced_proxy
            .forward_request(forced_request, "203.0.113.8")
            .await;
        assert!(forced_proxy.lifecycle.begin_draining());
        forced_proxy.lifecycle.close_admission();
        forced_proxy
            .lifecycle
            .force_shutdown_response_streams()
            .await;
        let forced_event = wait_for_stream_audit(&forced_sink, "sse-forced-shutdown").await;
        assert_eq!(forced_event.payload["outcome"], json!("shutdown"));
        drop(forced_response);
        pending_server.abort();
    }

    #[tokio::test]
    async fn forced_shutdown_cancels_registered_sse_request_before_headers() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("delayed SSE listener");
        let addr = listener.local_addr().expect("delayed SSE address");
        let (started_sender, started_receiver) = tokio::sync::oneshot::channel();
        let started_sender = Arc::new(Mutex::new(Some(started_sender)));
        let app = Router::new().fallback(move || {
            let started_sender = Arc::clone(&started_sender);
            async move {
                if let Some(started_sender) = started_sender.lock().expect("start sender").take() {
                    let _ = started_sender.send(());
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(Body::empty())
                    .expect("delayed SSE response")
            }
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("delayed SSE upstream");
        });
        let (proxy, sink, _) = retry_proxy_with_options(
            [addr, addr],
            RetryProxyOptions {
                timeout: Duration::from_secs(10),
                response_idle_timeout: Some(Duration::from_secs(10)),
                sse: Some(config::UpstreamSseConfig {
                    max_duration_ms: 1_000,
                    max_response_bytes: None,
                }),
                ..RetryProxyOptions::default()
            },
        );
        let lifecycle = proxy.lifecycle.clone();
        let request = Request::builder()
            .uri("/")
            .header(REQUEST_ID_HEADER, "sse-preheader-shutdown")
            .body(Body::empty())
            .expect("pre-header SSE request");
        let request_task =
            tokio::spawn(async move { proxy.forward_request(request, "203.0.113.8").await });
        started_receiver
            .await
            .expect("upstream request should start before forced shutdown");

        assert!(lifecycle.begin_draining());
        lifecycle.close_admission();
        tokio::time::timeout(
            Duration::from_millis(250),
            lifecycle.force_shutdown_response_streams(),
        )
        .await
        .expect("forced shutdown must cancel and await a pre-header request");
        let response = request_task.await.expect("pre-header request task");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            lifecycle.try_register_response_stream().is_none(),
            "draining permanently closes late response-stream registration"
        );
        assert!(
            sink.events()
                .iter()
                .all(|event| event.event_type != audit::event::UPSTREAM_STREAM_TERMINATED),
            "a response cancelled before commitment must not create a late terminal stream event"
        );
        server.abort();
    }

    #[tokio::test]
    async fn unpolled_response_deadline_terminates_pump_without_queuing_tail_data() {
        let upstream_body: egress::EgressBodyStream =
            Box::pin(stream::pending::<Result<bytes::Bytes, egress::EgressError>>());
        let admission = super::super::admission::PoolAdmission::new(
            Arc::from("test"),
            1,
            0,
            Duration::from_millis(10),
        );
        let admission_permit = admission.acquire().await.expect("test admission");
        let retry_budget = super::super::retry::RetryBudget::new(1);
        let retry_permit = retry_budget.try_acquire().expect("test retry budget");
        let circuit = super::super::circuit::CircuitBreaker::new(
            Arc::from("test"),
            Arc::from("primary"),
            config::UpstreamCircuitBreakerConfig {
                failure_threshold: 1,
                open_ms: 60_000,
                half_open_max_requests: 1,
                recovery_threshold: 1,
            },
            None,
            None,
        );
        let circuit_permit = circuit.try_acquire().expect("closed circuit permit");
        let (completed_sender, completed_receiver) = tokio::sync::oneshot::channel();
        let body = redacted_response_body_inner(
            Some(bytes::Bytes::from_static(b"first")),
            upstream_body,
            admission_permit,
            Some(retry_permit),
            Some(tokio::time::Instant::now() + Duration::from_millis(50)),
            None,
            ResponseTailOptions {
                circuit_permit: Some(circuit_permit),
                pump_completed: Some(completed_sender),
                telemetry: None,
                timeout_outcome: "request_timeout",
                registration: None,
            },
        );

        tokio::time::timeout(Duration::from_millis(200), completed_receiver)
            .await
            .expect("deadline should terminate the pump while the body remains open")
            .expect("completion observer should remain connected");
        let released_admission = admission
            .acquire()
            .await
            .expect("terminated pump should release admission");
        let released_retry = retry_budget
            .try_acquire()
            .expect("terminated pump should release retry budget");
        let neutral_circuit_permit = circuit
            .try_acquire()
            .expect("downstream no-demand timeout must not open the upstream circuit");
        drop(released_admission);
        drop(released_retry);
        drop(neutral_circuit_permit);
        drop(body);
    }

    #[tokio::test]
    async fn retryable_status_uses_alternate_endpoint_and_replays_buffered_body() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let (proxy, _) = retry_proxy(
            [first_addr, second_addr],
            Some(config::UpstreamRetryConfig {
                max_attempts: 3,
                methods: vec!["GET".to_owned()],
                statuses: vec![503],
            }),
            Duration::from_secs(2),
        );
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "request-stable")
            .body(Body::from("bounded-body"))
            .expect("request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome")
            .clone();
        let status = response.status();
        let response_body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("response body");

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response_body, "upstream");
        assert_eq!(outcome.endpoint_id.as_deref(), Some("b"));
        assert_eq!(outcome.attempts.len(), 2);
        assert_eq!(outcome.attempts[0].endpoint_id, "a");
        assert_eq!(outcome.attempts[0].result, "retryable_status");
        assert_eq!(outcome.attempts[1].endpoint_id, "b");
        assert_eq!(outcome.attempts[1].result, "response");
        assert!(!outcome.retry_exhausted);
        assert_eq!(
            first_requests.lock().expect("first captures").as_slice(),
            &[CapturedRequest {
                request_id: None,
                body: b"bounded-body".to_vec(),
            }]
        );
        assert_eq!(
            second_requests.lock().expect("second captures").as_slice(),
            &[CapturedRequest {
                request_id: None,
                body: b"bounded-body".to_vec(),
            }]
        );

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn all_open_pool_fails_fast_without_an_extra_attempt() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (second_addr, second_server) = spawn_status_upstream(
            StatusCode::SERVICE_UNAVAILABLE,
            Arc::clone(&second_requests),
        )
        .await;
        let (proxy, audit_sink, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 1,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                circuit_config: Some(config::UpstreamCircuitBreakerConfig {
                    failure_threshold: 1,
                    open_ms: 60_000,
                    half_open_max_requests: 1,
                    recovery_threshold: 1,
                }),
                ..RetryProxyOptions::default()
            },
        );

        for request_id in ["open-a", "open-b"] {
            let response = proxy
                .forward_request(
                    Request::builder()
                        .method(http::Method::GET)
                        .uri("/items")
                        .header(REQUEST_ID_HEADER, request_id)
                        .body(Body::empty())
                        .expect("request"),
                    "203.0.113.8",
                )
                .await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("bounded response body");
        }

        let response = proxy
            .forward_request(
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/items")
                    .header(REQUEST_ID_HEADER, "all-open")
                    .body(Body::empty())
                    .expect("request"),
                "203.0.113.8",
            )
            .await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(outcome.attempts.is_empty());
        assert_eq!(first_requests.lock().expect("first captures").len(), 1);
        assert_eq!(second_requests.lock().expect("second captures").len(), 1);
        let transitions = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let transitions = audit_sink
                    .events()
                    .into_iter()
                    .filter(|event| {
                        event.event_type == audit::event::UPSTREAM_CIRCUIT_STATE_CHANGED
                    })
                    .collect::<Vec<_>>();
                if transitions.len() >= 2 {
                    return transitions;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("circuit transition audits should be emitted");
        assert_eq!(transitions.len(), 2);
        assert!(transitions.iter().all(|event| {
            event.payload["state"] == "open"
                && event.payload["from"] == "closed"
                && event.payload["reason"] == "retryable_status"
                && event.payload.get("url").is_none()
        }));

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn retryable_connect_failure_prefers_a_different_endpoint() {
        // Bound and never listening: it refuses connections, and keeps its
        // port from a test that runs beside this one.
        let unavailable = tokio::net::TcpSocket::new_v4().expect("socket");
        unavailable
            .bind(([127, 0, 0, 1], 0).into())
            .expect("socket should bind");
        let unavailable_addr = unavailable.local_addr().expect("socket address");
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let (proxy, _) = retry_proxy(
            [unavailable_addr, second_addr],
            Some(config::UpstreamRetryConfig {
                max_attempts: 2,
                methods: vec!["GET".to_owned()],
                statuses: vec![503],
            }),
            Duration::from_secs(2),
        );
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "connect-failover")
            .body(Body::empty())
            .expect("request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(outcome.attempts.len(), 2);
        assert_eq!(outcome.attempts[0].endpoint_id, "a");
        assert!(matches!(
            outcome.attempts[0].result.as_str(),
            "http_connect" | "request_timeout"
        ));
        assert_eq!(outcome.attempts[1].endpoint_id, "b");
        assert_eq!(second_requests.lock().expect("second captures").len(), 1);

        second_server.abort();
    }

    #[tokio::test]
    async fn tls_certificate_and_hostname_failures_are_never_retried() {
        for case in [
            TlsValidationCase::UntrustedCertificate,
            TlsValidationCase::WrongHostname,
        ] {
            let certificate_name = match case {
                TlsValidationCase::UntrustedCertificate => "127.0.0.1",
                TlsValidationCase::WrongHostname => "wrong-host.test",
            };
            let tls_upstream = spawn_test_tls_upstream(certificate_name).await;
            let alternate_requests = Arc::new(Mutex::new(Vec::new()));
            let (alternate_addr, alternate_server) =
                spawn_status_upstream(StatusCode::OK, Arc::clone(&alternate_requests)).await;
            let mut egress_config = egress::EgressConfig {
                allowed_hosts: HashSet::from(["127.0.0.1".to_owned()]),
                timeout: Duration::from_secs(1),
                connect_timeout: Duration::from_millis(500),
                response_idle_timeout: Duration::from_secs(1),
                deny_private_ips: false,
                ..egress::EgressConfig::default()
            };
            let ca_path = if case == TlsValidationCase::WrongHostname {
                let path = std::env::temp_dir().join(format!(
                    "greengateway-retry-test-ca-{}.pem",
                    uuid::Uuid::new_v4()
                ));
                fs::write(&path, tls_upstream.ca_pem.as_bytes())
                    .expect("test CA bundle should be written");
                egress_config
                    .apply_tls_ca_bundle_path(path.clone())
                    .expect("test CA bundle should load");
                Some(path)
            } else {
                None
            };
            let client = Arc::new(
                egress::EgressClient::new(egress_config)
                    .expect("TLS retry test client should build"),
            );
            let (proxy, _, _) = retry_proxy_with_endpoints(
                [
                    (
                        format!("https://127.0.0.1:{}", tls_upstream.addr.port()),
                        Arc::clone(&client),
                    ),
                    (format!("http://{alternate_addr}"), client),
                ],
                RetryProxyOptions {
                    retry: Some(config::UpstreamRetryConfig {
                        max_attempts: 3,
                        methods: vec!["GET".to_owned()],
                        statuses: vec![502, 503, 504],
                    }),
                    timeout: Duration::from_secs(1),
                    ..RetryProxyOptions::default()
                },
            );
            let request = Request::builder()
                .method(http::Method::GET)
                .uri("/items")
                .header(REQUEST_ID_HEADER, format!("tls-{case:?}"))
                .body(Body::empty())
                .expect("request");

            let response = proxy.forward_request(request, "203.0.113.8").await;
            let outcome = response
                .extensions()
                .get::<middleware::decision::UpstreamOutcome>()
                .expect("TLS outcome");

            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(outcome.attempts.len(), 1);
            assert_eq!(outcome.attempts[0].endpoint_id, "a");
            assert!(
                alternate_requests
                    .lock()
                    .expect("alternate captures")
                    .is_empty(),
                "TLS validation failure must not reach an alternate endpoint"
            );
            assert_eq!(tls_upstream.connections.load(Ordering::SeqCst), 1);

            tls_upstream
                .task
                .await
                .expect("TLS test upstream should terminate");
            alternate_server.abort();
            if let Some(path) = ca_path {
                fs::remove_file(path).expect("test CA bundle should be removed");
            }
        }
    }

    #[tokio::test]
    async fn retry_attempt_revalidates_dns_and_dns_failure_stops_retrying() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let alternate_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (alternate_addr, alternate_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&alternate_requests)).await;
        let resolver = Arc::new(RetryDnsResolver {
            first_addr,
            alternate_calls: AtomicUsize::new(0),
        });
        let egress_config = egress::EgressConfig {
            allowed_hosts: HashSet::from([
                "retry-a.example.test".to_owned(),
                "retry-b.example.test".to_owned(),
            ]),
            timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_millis(250),
            response_idle_timeout: Duration::from_secs(1),
            deny_private_ips: false,
            ..egress::EgressConfig::default()
        };
        let client = Arc::new(
            egress::EgressClient::new_with_resolver(egress_config, resolver.clone())
                .expect("DNS retry test client should build"),
        );
        let (proxy, _, _) = retry_proxy_with_endpoints(
            [
                (
                    format!("http://retry-a.example.test:{}", first_addr.port()),
                    Arc::clone(&client),
                ),
                (
                    format!("http://retry-b.example.test:{}", alternate_addr.port()),
                    client,
                ),
            ],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 3,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                timeout: Duration::from_secs(1),
                ..RetryProxyOptions::default()
            },
        );
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "dns-revalidation")
            .body(Body::empty())
            .expect("request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("DNS outcome");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(outcome.attempts.len(), 2);
        assert_eq!(outcome.attempts[0].result, "retryable_status");
        assert_eq!(outcome.attempts[1].endpoint_id, "b");
        assert_eq!(outcome.attempts[1].result, "dns_resolution_failed");
        assert_eq!(first_requests.lock().expect("first captures").len(), 1);
        assert!(alternate_requests
            .lock()
            .expect("alternate captures")
            .is_empty());
        assert_eq!(resolver.alternate_calls.load(Ordering::SeqCst), 1);

        first_server.abort();
        alternate_server.abort();
    }

    #[tokio::test]
    async fn unconfigured_method_and_default_policy_make_exactly_one_attempt() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let (proxy, _) = retry_proxy(
            [first_addr, second_addr],
            Some(config::UpstreamRetryConfig {
                max_attempts: 3,
                methods: vec!["GET".to_owned()],
                statuses: vec![503],
            }),
            Duration::from_secs(2),
        );
        let post = Request::builder()
            .method(http::Method::POST)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "post-once")
            .body(Body::from("write"))
            .expect("request");

        let response = proxy.forward_request(post, "203.0.113.8").await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(outcome.attempts.len(), 1);
        assert!(!outcome.retry_exhausted);
        assert_eq!(first_requests.lock().expect("first captures").len(), 1);
        assert!(second_requests.lock().expect("second captures").is_empty());

        let (default_proxy, _) =
            retry_proxy([first_addr, second_addr], None, Duration::from_secs(2));
        let get = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "default-once")
            .body(Body::empty())
            .expect("request");
        let default_response = default_proxy.forward_request(get, "203.0.113.8").await;
        let default_outcome = default_response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(default_response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(default_outcome.attempts.len(), 1);
        assert!(!default_outcome.retry_exhausted);
        assert_eq!(first_requests.lock().expect("first captures").len(), 2);
        assert!(second_requests.lock().expect("second captures").is_empty());

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn exhausted_retries_are_exact_and_emit_bounded_audit_summary() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::BAD_GATEWAY, Arc::clone(&first_requests)).await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::BAD_GATEWAY, Arc::clone(&second_requests)).await;
        let (proxy, audit_sink) = retry_proxy(
            [first_addr, second_addr],
            Some(config::UpstreamRetryConfig {
                max_attempts: 3,
                methods: vec!["GET".to_owned()],
                statuses: vec![502],
            }),
            Duration::from_secs(2),
        );
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items?secret=not-audited")
            .header(REQUEST_ID_HEADER, "exhausted-request")
            .body(Body::empty())
            .expect("request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(outcome.attempts.len(), 3);
        assert_eq!(
            outcome
                .attempts
                .iter()
                .map(|attempt| attempt.endpoint_id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "a"]
        );
        assert!(outcome.retry_exhausted);
        assert_eq!(first_requests.lock().expect("first captures").len(), 2);
        assert_eq!(second_requests.lock().expect("second captures").len(), 1);

        let event = wait_for_retry_audit(&audit_sink).await;
        assert_eq!(event.request_id, "exhausted-request");
        assert_eq!(event.payload["pool_id"], "payments");
        assert_eq!(event.payload["reason"], "max_attempts");
        assert_eq!(event.payload["attempt_count"], 3);
        let serialized = serde_json::to_string(&event).expect("audit serialization");
        for secret in ["not-audited", "127.0.0.1", "http://"] {
            assert!(
                !serialized.contains(secret),
                "retry audit leaked {secret}: {serialized}"
            );
        }

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn successful_headers_do_not_reset_consecutive_body_failures() {
        let (address, server) =
            spawn_trickling_upstream(Arc::new(Mutex::new(Vec::new())), Duration::from_secs(2))
                .await;
        let mut health = passive_health_config();
        health.unhealthy_threshold = 2;
        let (proxy, _, states) = retry_proxy_with_options(
            [address, address],
            RetryProxyOptions {
                timeout: Duration::from_millis(200),
                health_config: Some(health),
                ..RetryProxyOptions::default()
            },
        );
        for _ in 0..4 {
            let response = proxy
                .forward_request(
                    Request::builder()
                        .uri("/items")
                        .body(Body::empty())
                        .unwrap(),
                    "203.0.113.8",
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert!(axum::body::to_bytes(response.into_body(), 1024)
                .await
                .is_err());
        }
        assert!(
            states.iter().all(|state| !state.eligible()),
            "each endpoint must be ejected after two failed bodies"
        );
        server.abort();
    }

    #[tokio::test]
    async fn total_deadline_bounds_attempts() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        // The upstream delay is deliberately far beyond the gateway timeout, so
        // the assertion below has room to absorb scheduler latency while still
        // failing loudly if the total deadline stops bounding the attempt.
        let (first_addr, first_server) = spawn_status_upstream_after(
            StatusCode::SERVICE_UNAVAILABLE,
            Arc::clone(&first_requests),
            Duration::from_secs(3),
        )
        .await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let (proxy, audit_sink, health_states) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 3,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                timeout: Duration::from_millis(225),
                health_config: Some(passive_health_config()),
                ..RetryProxyOptions::default()
            },
        );
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "deadline-request")
            .body(Body::empty())
            .expect("request");
        let started = Instant::now();

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let elapsed = started.elapsed();
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(outcome.attempts.len(), 1);
        assert_eq!(outcome.attempts[0].result, "request_timeout");
        assert!(outcome.retry_exhausted);
        // Anchored to the timeout rather than to the upstream delay: three times
        // the 225ms budget absorbs scheduler latency, and is still an order of
        // magnitude below the 3s the upstream would take to answer.
        assert!(elapsed < Duration::from_millis(225 * 3));
        assert!(second_requests.lock().expect("second captures").is_empty());
        assert!(!health_states[0].eligible());
        assert_eq!(
            health_states[0].last_failure_category().await.as_deref(),
            Some("request_timeout")
        );
        assert_eq!(
            wait_for_retry_audit(&audit_sink).await.payload["reason"],
            "request_timeout"
        );

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn logical_deadline_terminates_committed_retry_tail_and_releases_permits() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) = spawn_status_upstream_after(
            StatusCode::SERVICE_UNAVAILABLE,
            Arc::clone(&first_requests),
            Duration::from_millis(250),
        )
        .await;
        let (second_addr, second_server) =
            spawn_trickling_upstream(Arc::clone(&second_requests), Duration::from_secs(2)).await;
        let (proxy, _, health_states) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 2,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                timeout: Duration::from_secs(1),
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 1,
                    queue_depth: 0,
                    queue_timeout_ms: 10,
                },
                health_config: Some(passive_health_config()),
                ..RetryProxyOptions::default()
            },
        );
        let pool = test_pool(&proxy);
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "tail-deadline")
            .body(Body::empty())
            .expect("request");
        let started = Instant::now();

        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body().into_data_stream();
        assert_eq!(
            body.next()
                .await
                .expect("first response chunk")
                .expect("first response chunk should succeed"),
            bytes::Bytes::from_static(b"first")
        );
        assert!(matches!(
            pool.admission.acquire().await,
            Err(super::super::admission::PoolAdmissionError::QueueFull)
        ));
        assert!(
            pool.retry_budget.try_acquire().is_none(),
            "retry budget must remain held while the retry response is active"
        );

        let error = body
            .next()
            .await
            .expect("deadline should terminate the response tail")
            .expect_err("deadline tail should be a redacted error");
        assert!(
            started.elapsed() < Duration::from_millis(1_300),
            "response tail exceeded the original logical deadline"
        );
        assert!(error.to_string().contains("request_timeout"));
        let admission = pool
            .admission
            .acquire()
            .await
            .expect("terminal timeout must release admission immediately");
        let retry_budget = pool
            .retry_budget
            .try_acquire()
            .expect("terminal timeout must release retry budget immediately");
        assert!(!health_states[1].eligible());
        assert_eq!(
            health_states[1].last_failure_category().await.as_deref(),
            Some("request_timeout")
        );
        drop(admission);
        drop(retry_budget);
        drop(body);

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn committed_tail_deadline_releases_capacity_without_downstream_polling() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) = spawn_status_upstream_after(
            StatusCode::SERVICE_UNAVAILABLE,
            Arc::clone(&first_requests),
            Duration::from_millis(250),
        )
        .await;
        let (second_addr, second_server) =
            spawn_trickling_upstream(Arc::clone(&second_requests), Duration::ZERO).await;
        let (proxy, _, health_states) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 2,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                timeout: Duration::from_secs(1),
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 1,
                    queue_depth: 0,
                    queue_timeout_ms: 10,
                },
                health_config: Some(passive_health_config()),
                ..RetryProxyOptions::default()
            },
        );
        let pool = test_pool(&proxy);
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "unpolled-tail-deadline")
            .body(Body::empty())
            .expect("request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(matches!(
            pool.admission.acquire().await,
            Err(super::super::admission::PoolAdmissionError::QueueFull)
        ));
        assert!(
            pool.retry_budget.try_acquire().is_none(),
            "retry budget must be held before the deadline"
        );

        tokio::time::sleep(Duration::from_millis(1_200)).await;

        let admission = pool
            .admission
            .acquire()
            .await
            .expect("deadline must release admission without downstream polling");
        let retry_budget = pool
            .retry_budget
            .try_acquire()
            .expect("deadline must release retry budget without downstream polling");
        assert!(
            health_states[1].eligible(),
            "a downstream that never requests the response tail must not poison endpoint health"
        );
        assert_eq!(health_states[1].last_failure_category().await, None);
        drop(admission);
        drop(retry_budget);
        drop(response);

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn streamed_request_and_egress_denial_never_retry() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let retry = config::UpstreamRetryConfig {
            max_attempts: 3,
            methods: vec!["GET".to_owned()],
            statuses: vec![503],
        };
        let (stream_proxy, _, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(retry.clone()),
                request_body_mode: RequestBodyMode::Stream,
                ..RetryProxyOptions::default()
            },
        );
        let streamed = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "stream-once")
            .body(Body::from_stream(stream::once(async {
                Ok::<_, Infallible>(bytes::Bytes::from_static(b"streamed"))
            })))
            .expect("request");

        let streamed_response = stream_proxy.forward_request(streamed, "203.0.113.8").await;
        let streamed_outcome = streamed_response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("streamed outcome");
        assert_eq!(streamed_response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(streamed_outcome.attempts.len(), 1);
        assert_eq!(first_requests.lock().expect("first captures").len(), 1);
        assert!(second_requests.lock().expect("second captures").is_empty());

        let (denied_proxy, _, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(retry),
                allow_loopback_host: false,
                ..RetryProxyOptions::default()
            },
        );
        let denied = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "egress-denied-once")
            .body(Body::empty())
            .expect("request");
        let denied_response = denied_proxy.forward_request(denied, "203.0.113.8").await;
        let denied_outcome = denied_response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("denied outcome");
        assert_eq!(denied_response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(denied_outcome.attempts.len(), 1);
        assert_eq!(denied_outcome.attempts[0].result, "host_not_allowed");
        assert_eq!(first_requests.lock().expect("first captures").len(), 1);
        assert!(second_requests.lock().expect("second captures").is_empty());

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn stalled_buffered_upload_releases_admission_at_the_route_deadline() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) = spawn_status_upstream(StatusCode::OK, Arc::clone(&requests)).await;
        let (proxy, _, _) = retry_proxy_with_options(
            [addr, addr],
            RetryProxyOptions {
                timeout: Duration::from_millis(200),
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 1,
                    queue_depth: 1,
                    queue_timeout_ms: 1_500,
                },
                ..RetryProxyOptions::default()
            },
        );
        let proxy = Arc::new(proxy);
        let stalled = tokio::spawn({
            let proxy = Arc::clone(&proxy);
            async move {
                proxy
                    .forward_request(
                        Request::builder()
                            .method(http::Method::POST)
                            .uri("/items")
                            .header(REQUEST_ID_HEADER, "stalled-upload")
                            .header(CONTENT_TYPE, "application/json")
                            .body(Body::from_stream(stream::pending::<
                                Result<bytes::Bytes, Infallible>,
                            >()))
                            .expect("request"),
                        "203.0.113.8",
                    )
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let served = tokio::time::timeout(
            Duration::from_secs(5),
            proxy.forward_request(
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/items")
                    .header(REQUEST_ID_HEADER, "behind-stalled-upload")
                    .body(Body::empty())
                    .expect("request"),
                "203.0.113.8",
            ),
        )
        .await
        .expect("the queued request must resolve within the pool queue timeout");
        assert_eq!(
            served.status(),
            StatusCode::OK,
            "a client that stops sending its body must not pin the pool's only in-flight permit"
        );

        let stalled = tokio::time::timeout(Duration::from_secs(5), stalled)
            .await
            .expect("the stalled upload must be bounded by the route request timeout")
            .expect("stalled upload task should not panic");
        assert_eq!(stalled.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(requests.lock().expect("request captures").len(), 1);

        server.abort();
    }

    #[tokio::test]
    async fn buffered_request_body_failures_separate_read_errors_from_the_size_limit() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (addr, server) = spawn_status_upstream(StatusCode::OK, Arc::clone(&requests)).await;
        let (proxy, _, _) = retry_proxy_with_options([addr, addr], RetryProxyOptions::default());

        let truncated = proxy
            .forward_request(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/items")
                    .header(REQUEST_ID_HEADER, "truncated-upload")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from_stream(stream::iter(vec![
                        Ok(bytes::Bytes::from_static(b"{\"a\":1}")),
                        Err(io::Error::other("client reset mid-upload")),
                    ])))
                    .expect("request"),
                "203.0.113.8",
            )
            .await;
        assert_eq!(
            truncated.status(),
            StatusCode::BAD_REQUEST,
            "a body stream failure is not a payload-size violation"
        );
        let truncated_body = axum::body::to_bytes(truncated.into_body(), 1024)
            .await
            .expect("client error body should read");
        assert_eq!(
            truncated_body.as_ref(),
            br#"{"error":"invalid_request_body"}"#
        );

        let oversized = proxy
            .forward_request(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/items")
                    .header(REQUEST_ID_HEADER, "oversized-upload")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; 2048]))
                    .expect("request"),
                "203.0.113.8",
            )
            .await;
        assert_eq!(
            oversized.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "a body over the configured limit must still be rejected as too large"
        );

        assert!(requests.lock().expect("request captures").is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn cancellation_during_retry_releases_admission_and_retry_budget() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (second_addr, second_server) = spawn_status_upstream_after(
            StatusCode::OK,
            Arc::clone(&second_requests),
            Duration::from_millis(500),
        )
        .await;
        let (proxy, _, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 3,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 1,
                    queue_depth: 0,
                    queue_timeout_ms: 10,
                },
                ..RetryProxyOptions::default()
            },
        );
        let proxy = Arc::new(proxy);
        let pool = test_pool(&proxy);
        let task = tokio::spawn({
            let proxy = Arc::clone(&proxy);
            async move {
                let request = Request::builder()
                    .method(http::Method::GET)
                    .uri("/items")
                    .header(REQUEST_ID_HEADER, "cancel-retry")
                    .body(Body::empty())
                    .expect("request");
                proxy.forward_request(request, "203.0.113.8").await
            }
        });
        wait_for_request_count(&second_requests, 1).await;

        task.abort();
        let _ = task.await;
        let admission = pool
            .admission
            .acquire()
            .await
            .expect("cancellation must release admission");
        let retry_budget = pool
            .retry_budget
            .try_acquire()
            .expect("cancellation must release retry budget");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(first_requests.lock().expect("first captures").len(), 1);
        assert_eq!(second_requests.lock().expect("second captures").len(), 1);
        drop(admission);
        drop(retry_budget);

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn draining_lifecycle_prevents_new_admission_and_attempts() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::SERVICE_UNAVAILABLE, Arc::clone(&first_requests))
                .await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let (proxy, _, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 2,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                ..RetryProxyOptions::default()
            },
        );
        proxy.lifecycle.begin_draining();
        proxy.lifecycle.close_admission();
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/items")
            .header(REQUEST_ID_HEADER, "shutdown-no-retry")
            .body(Body::empty())
            .expect("request");

        let response = proxy.forward_request(request, "203.0.113.8").await;
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(outcome.attempts.is_empty());
        assert_eq!(
            first_requests.lock().expect("first captures").len()
                + second_requests.lock().expect("second captures").len(),
            0
        );

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn draining_lifecycle_cancels_queued_admission_before_upstream_work() {
        let first_requests = Arc::new(Mutex::new(Vec::new()));
        let second_requests = Arc::new(Mutex::new(Vec::new()));
        let (first_addr, first_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&first_requests)).await;
        let (second_addr, second_server) =
            spawn_status_upstream(StatusCode::OK, Arc::clone(&second_requests)).await;
        let (proxy, _, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 1,
                    queue_depth: 1,
                    queue_timeout_ms: 1_000,
                },
                ..RetryProxyOptions::default()
            },
        );
        let proxy = Arc::new(proxy);
        let held_admission = test_pool(&proxy)
            .admission
            .acquire()
            .await
            .expect("test should hold the only admission permit");
        let request_task = tokio::spawn({
            let proxy = Arc::clone(&proxy);
            async move {
                proxy
                    .forward_request(
                        Request::builder()
                            .method(http::Method::GET)
                            .uri("/items")
                            .header(REQUEST_ID_HEADER, "shutdown-queued-admission")
                            .body(Body::empty())
                            .expect("request"),
                        "203.0.113.8",
                    )
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        proxy.lifecycle.begin_draining();
        proxy.lifecycle.close_admission();
        drop(held_admission);
        let response = tokio::time::timeout(Duration::from_secs(1), request_task)
            .await
            .expect("queued request should be cancelled promptly")
            .expect("queued request task should not panic");
        let outcome = response
            .extensions()
            .get::<middleware::decision::UpstreamOutcome>()
            .expect("upstream outcome");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(outcome.attempts.is_empty());
        assert_eq!(
            first_requests.lock().expect("first captures").len()
                + second_requests.lock().expect("second captures").len(),
            0
        );

        first_server.abort();
        second_server.abort();
    }

    #[tokio::test]
    async fn concurrent_retries_respect_the_non_waiting_pool_budget() {
        let attempts = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
        let (first_addr, first_server) = spawn_attempt_aware_upstream(Arc::clone(&attempts)).await;
        let (second_addr, second_server) =
            spawn_attempt_aware_upstream(Arc::clone(&attempts)).await;
        let (proxy, _, _) = retry_proxy_with_options(
            [first_addr, second_addr],
            RetryProxyOptions {
                retry: Some(config::UpstreamRetryConfig {
                    max_attempts: 2,
                    methods: vec!["GET".to_owned()],
                    statuses: vec![503],
                }),
                timeout: Duration::from_secs(1),
                limits: config::UpstreamPoolLimitsConfig {
                    max_in_flight: 5,
                    queue_depth: 0,
                    queue_timeout_ms: 10,
                },
                ..RetryProxyOptions::default()
            },
        );
        let proxy = Arc::new(proxy);
        let pool = test_pool(&proxy);
        let mut tasks = Vec::new();
        for index in 0..5 {
            let proxy = Arc::clone(&proxy);
            tasks.push(tokio::spawn(async move {
                let request = Request::builder()
                    .method(http::Method::GET)
                    .uri("/items")
                    .header(REQUEST_ID_HEADER, format!("budget-{index}"))
                    .header(TEST_ATTEMPT_KEY_HEADER, format!("budget-{index}"))
                    .body(Body::empty())
                    .expect("request");
                proxy.forward_request(request, "203.0.113.8").await
            }));
        }
        let mut statuses = Vec::new();
        for task in tasks {
            let response = task.await.expect("request task");
            statuses.push(response.status());
            drop(response);
        }

        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::SERVICE_UNAVAILABLE)
                .count(),
            4
        );
        {
            let attempts = attempts.lock().expect("attempt counts");
            assert_eq!(attempts.len(), 5);
            assert_eq!(attempts.values().filter(|count| **count == 2).count(), 1);
            assert_eq!(attempts.values().filter(|count| **count == 1).count(), 4);
        }
        let admission = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(permit) = pool.admission.acquire().await {
                    return permit;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed requests must release admission");
        let retry_budget = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(permit) = pool.retry_budget.try_acquire() {
                    return permit;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed retry must release retry budget");
        drop(admission);
        drop(retry_budget);

        first_server.abort();
        second_server.abort();
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CapturedRequest {
        request_id: Option<String>,
        body: Vec<u8>,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TlsValidationCase {
        UntrustedCertificate,
        WrongHostname,
    }

    struct TestTlsUpstream {
        addr: SocketAddr,
        ca_pem: String,
        connections: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    async fn spawn_test_tls_upstream(certificate_name: &str) -> TestTlsUpstream {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "GreenGateway Retry Test CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("test CA key should generate");
        let ca = ca_params
            .self_signed(&ca_key)
            .expect("test CA certificate should build");
        let mut server_params = rcgen::CertificateParams::new(vec![certificate_name.to_owned()])
            .expect("test server name should be valid");
        server_params.distinguished_name = rcgen::DistinguishedName::new();
        server_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, certificate_name);
        let server_key = rcgen::KeyPair::generate().expect("test server key should generate");
        let server = server_params
            .signed_by(
                &server_key,
                &rcgen::Issuer::from_params(&ca_params, &ca_key),
            )
            .expect("test server certificate should build");
        let server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![tokio_rustls::rustls::pki_types::CertificateDer::from(
                    server.der().as_ref().to_vec(),
                )],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                    tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
                        server_key.serialize_der(),
                    ),
                ),
            )
            .expect("test TLS server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("test TLS listener");
        let addr = listener.local_addr().expect("test TLS listener address");
        let connections = Arc::new(AtomicUsize::new(0));
        let task_connections = Arc::clone(&connections);
        let task = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("TLS test upstream should receive one connection");
            task_connections.fetch_add(1, Ordering::SeqCst);
            let _ = acceptor.accept(stream).await;
        });
        TestTlsUpstream {
            addr,
            ca_pem: ca.pem(),
            connections,
            task,
        }
    }

    struct RetryDnsResolver {
        first_addr: SocketAddr,
        alternate_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl egress::DnsResolver for RetryDnsResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
            match host {
                "retry-a.example.test" => Ok(vec![self.first_addr]),
                "retry-b.example.test" => {
                    self.alternate_calls.fetch_add(1, Ordering::SeqCst);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "synthetic retry DNS failure",
                    ))
                }
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "unexpected retry test host",
                )),
            }
        }
    }

    async fn spawn_status_upstream(
        status: StatusCode,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_status_upstream_after(status, requests, Duration::ZERO).await
    }

    async fn spawn_status_upstream_after(
        status: StatusCode,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        delay: Duration,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("test listener");
        let addr = listener.local_addr().expect("test listener address");
        let app = Router::new().fallback(move |request: Request<Body>| {
            let requests = Arc::clone(&requests);
            async move {
                let request_id = request
                    .headers()
                    .get(REQUEST_ID_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let body = axum::body::to_bytes(request.into_body(), 1024)
                    .await
                    .expect("bounded test request body");
                requests
                    .lock()
                    .expect("request captures")
                    .push(CapturedRequest {
                        request_id,
                        body: body.to_vec(),
                    });
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                (status, "upstream")
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test upstream should serve");
        });
        (addr, task)
    }

    async fn spawn_trickling_upstream(
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        tail_delay: Duration,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("test listener");
        let addr = listener.local_addr().expect("test listener address");
        let app = Router::new().fallback(move |request: Request<Body>| {
            let requests = Arc::clone(&requests);
            async move {
                let request_id = request
                    .headers()
                    .get(REQUEST_ID_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let body = axum::body::to_bytes(request.into_body(), 1024)
                    .await
                    .expect("bounded test request body");
                requests
                    .lock()
                    .expect("request captures")
                    .push(CapturedRequest {
                        request_id,
                        body: body.to_vec(),
                    });
                let response_body = stream::once(async {
                    Ok::<_, Infallible>(bytes::Bytes::from_static(b"first"))
                })
                .chain(stream::once(async move {
                    tokio::time::sleep(tail_delay).await;
                    Ok::<_, Infallible>(bytes::Bytes::from_static(b"tail"))
                }));
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from_stream(response_body))
                    .expect("streaming response")
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test upstream should serve");
        });
        (addr, task)
    }

    #[derive(Clone)]
    enum SseTestBody {
        Chunks(Vec<(Duration, &'static str)>),
        Pending,
    }

    async fn spawn_sse_upstream(plan: SseTestBody) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("test SSE listener");
        let addr = listener.local_addr().expect("test SSE listener address");
        let app = Router::new().fallback(move || {
            let plan = plan.clone();
            async move {
                let body = match plan {
                    SseTestBody::Chunks(chunks) => {
                        let stream = stream::unfold(chunks.into_iter(), |mut chunks| async move {
                            let (delay, chunk) = chunks.next()?;
                            tokio::time::sleep(delay).await;
                            Some((
                                Ok::<_, Infallible>(bytes::Bytes::from_static(chunk.as_bytes())),
                                chunks,
                            ))
                        });
                        Body::from_stream(stream)
                    }
                    SseTestBody::Pending => {
                        Body::from_stream(stream::pending::<Result<bytes::Bytes, Infallible>>())
                    }
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(body)
                    .expect("SSE response")
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test SSE upstream should serve");
        });
        (addr, task)
    }

    async fn spawn_attempt_aware_upstream(
        attempts: Arc<Mutex<HashMap<String, usize>>>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("test listener");
        let addr = listener.local_addr().expect("test listener address");
        let app = Router::new().fallback(move |request: Request<Body>| {
            let attempts = Arc::clone(&attempts);
            async move {
                let attempt_key = request
                    .headers()
                    .get(TEST_ATTEMPT_KEY_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .expect("test attempt key")
                    .to_owned();
                let attempt = {
                    let mut attempts = attempts.lock().expect("attempt counts");
                    let attempt = attempts.entry(attempt_key).or_default();
                    *attempt += 1;
                    *attempt
                };
                if attempt == 1 {
                    (StatusCode::SERVICE_UNAVAILABLE, "retry")
                } else {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    (StatusCode::OK, "ok")
                }
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test upstream should serve");
        });
        (addr, task)
    }

    async fn wait_for_request_count(requests: &Arc<Mutex<Vec<CapturedRequest>>>, expected: usize) {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if requests.lock().expect("request captures").len() >= expected {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expected upstream request should arrive");
    }

    fn test_pool(proxy: &ProxyState) -> Arc<UpstreamPool> {
        match &proxy.routes {
            ProxyRoutes::Legacy { pool } => Arc::clone(pool),
            ProxyRoutes::RoutingTable { routes } => {
                Arc::clone(&routes.first().expect("test route").pool)
            }
        }
    }

    fn passive_health_config() -> config::UpstreamHealthCheckConfig {
        config::UpstreamHealthCheckConfig {
            method: "GET".to_owned(),
            path: "/".to_owned(),
            interval_ms: 1_000,
            jitter_ms: 0,
            timeout_ms: 100,
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_statuses: vec![200],
            passive_failure_statuses: vec![500, 502, 503, 504],
            required_for_readiness: false,
            minimum_healthy: 1,
        }
    }

    fn retry_proxy(
        addresses: [SocketAddr; 2],
        retry: Option<config::UpstreamRetryConfig>,
        timeout: Duration,
    ) -> (ProxyState, CaptureSink) {
        let (proxy, sink, _) = retry_proxy_with_options(
            addresses,
            RetryProxyOptions {
                retry,
                timeout,
                ..RetryProxyOptions::default()
            },
        );
        (proxy, sink)
    }

    struct RetryProxyOptions {
        retry: Option<config::UpstreamRetryConfig>,
        circuit_config: Option<config::UpstreamCircuitBreakerConfig>,
        circuit_clock: Arc<dyn super::super::circuit::CircuitClock>,
        timeout: Duration,
        response_idle_timeout: Option<Duration>,
        limits: config::UpstreamPoolLimitsConfig,
        request_body_mode: RequestBodyMode,
        sse: Option<config::UpstreamSseConfig>,
        websocket: Option<Arc<super::super::websocket::RouteWebSocketRuntime>>,
        health_config: Option<config::UpstreamHealthCheckConfig>,
        allow_loopback_host: bool,
    }

    impl Default for RetryProxyOptions {
        fn default() -> Self {
            Self {
                retry: None,
                circuit_config: None,
                circuit_clock: Arc::new(super::super::circuit::SystemCircuitClock),
                timeout: Duration::from_secs(2),
                response_idle_timeout: None,
                limits: config::UpstreamPoolLimitsConfig::default(),
                request_body_mode: RequestBodyMode::Buffered,
                sse: None,
                websocket: None,
                health_config: None,
                allow_loopback_host: true,
            }
        }
    }

    fn retry_proxy_with_options(
        addresses: [SocketAddr; 2],
        options: RetryProxyOptions,
    ) -> (ProxyState, CaptureSink, [health::UpstreamHealthState; 2]) {
        let allowed_hosts = if options.allow_loopback_host {
            HashSet::from(["127.0.0.1".to_owned()])
        } else {
            HashSet::new()
        };
        let egress_config = egress::EgressConfig {
            allowed_hosts,
            timeout: options.timeout,
            connect_timeout: options.timeout.min(Duration::from_millis(100)),
            response_idle_timeout: options.response_idle_timeout.unwrap_or(options.timeout),
            deny_private_ips: false,
            ..egress::EgressConfig::default()
        };
        let client = Arc::new(
            egress::EgressClient::new(egress_config).expect("test egress client should build"),
        );
        retry_proxy_with_endpoints(
            [
                (format!("http://{}", addresses[0]), Arc::clone(&client)),
                (format!("http://{}", addresses[1]), client),
            ],
            options,
        )
    }

    fn retry_proxy_with_endpoints(
        endpoints: [(String, Arc<egress::EgressClient>); 2],
        options: RetryProxyOptions,
    ) -> (ProxyState, CaptureSink, [health::UpstreamHealthState; 2]) {
        let sink = CaptureSink::new();
        let audit = audit::AuditLog::new(Arc::new(sink.clone()));
        let health_states = [
            health::UpstreamHealthState::new("payments", "a", None),
            health::UpstreamHealthState::new("payments", "b", None),
        ];
        let health_config = options.health_config.map(Arc::new);
        if health_config.is_some() {
            for state in &health_states {
                state.mark_healthy_for_test();
            }
        }
        let circuit_config = options.circuit_config.clone();
        let sse = options.sse.as_ref().map(Into::into);
        let endpoint =
            |index: usize,
             id: &'static str,
             (upstream_origin, egress_client): (String, Arc<egress::EgressClient>)| {
                ProxyEndpoint {
                    id: Arc::from(id),
                    upstream_origin,
                    weight: 1,
                    egress_client,
                    health: health_states[index].clone(),
                    health_config: health_config.clone(),
                    circuit: circuit_config.as_ref().map(|config| {
                        super::super::circuit::CircuitBreaker::new_with_clock(
                            Arc::from("payments"),
                            Arc::from(id),
                            config.clone(),
                            options.retry.as_ref(),
                            Arc::clone(&options.circuit_clock),
                            Some(audit.clone()),
                        )
                    }),
                }
            };
        let [endpoint_a, endpoint_b] = endpoints;
        let pool = Arc::new(UpstreamPool::new(
            "payments".to_owned(),
            vec![endpoint(0, "a", endpoint_a), endpoint(1, "b", endpoint_b)],
            &options.limits,
            options.retry.as_ref(),
        ));
        (
            ProxyState {
                routes: ProxyRoutes::RoutingTable {
                    routes: vec![ProxyRoute {
                        allow_encoded_path: false,
                        research_transport: None,
                        route_id: "payments".to_owned(),
                        path_prefix: Some("/".to_owned()),
                        host: None,
                        authorization_origin: "pool:payments".to_owned(),
                        connection_id: None,
                        request_header_policy: RouteRequestHeaderPolicy::default(),
                        pool,
                        grpc: None,
                        request_body_mode: options.request_body_mode,
                        sse,
                        websocket: options.websocket.clone(),
                    }],
                },
                connection_http: None,
                upstream_health: Vec::new(),
                max_request_body_bytes: 1024,
                health_runtime: health::UpstreamHealthRuntime::default(),
                lifecycle: crate::lifecycle::GatewayLifecycle::new(),
                audit,
                request_selection_count: None,
                request_body_mode_override: None,
            },
            sink,
            health_states,
        )
    }

    async fn wait_for_retry_audit(sink: &CaptureSink) -> audit::AuditEvent {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(event) = sink
                    .events()
                    .into_iter()
                    .find(|event| event.event_type == audit::event::UPSTREAM_RETRY_EXHAUSTED)
                {
                    return event;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retry audit should be emitted")
    }

    async fn wait_for_stream_audit(sink: &CaptureSink, request_id: &str) -> audit::AuditEvent {
        // Audit dispatch is asynchronous, and loaded CI runners can delay it after
        // the stream finishes. Keep the wait bounded without testing scheduler speed.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(event) = sink.events().into_iter().find(|event| {
                    event.event_type == audit::event::UPSTREAM_STREAM_TERMINATED
                        && event.request_id == request_id
                }) {
                    return event;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("stream terminal audit should be emitted")
    }

    #[derive(Clone, Default)]
    struct CapturedLogs {
        buffer: Arc<Mutex<Vec<u8>>>,
    }

    impl CapturedLogs {
        fn contents(&self) -> String {
            String::from_utf8(
                self.buffer
                    .lock()
                    .expect("captured logs should not be poisoned")
                    .clone(),
            )
            .expect("captured logs should be UTF-8")
        }
    }

    impl<'a> MakeWriter<'a> for CapturedLogs {
        type Writer = CapturedLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedLogWriter {
                buffer: Arc::clone(&self.buffer),
            }
        }
    }

    struct CapturedLogWriter {
        buffer: Arc<Mutex<Vec<u8>>>,
    }

    impl io::Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.buffer
                .lock()
                .map_err(|_| io::Error::other("captured logs lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
