# Upstream routes

An upstream route sends requests for one path, one host name, or both, to one of your services. [`UPSTREAM_ROUTES`](../configuration.md#upstream_routes) holds them as a JSON list. This page describes every field. If you have only one service, `UPSTREAM_URL` is enough and you need none of this.

## At a glance

Two services behind one gateway, the second with two servers, a health check and retries:

```json
[
  {
    "path_prefix": "/orders",
    "upstream_url": "https://orders.internal.example"
  },
  {
    "id": "billing",
    "path_prefix": "/billing",
    "upstreams": [
      { "id": "billing-a", "url": "https://billing-a.internal.example" },
      { "id": "billing-b", "url": "https://billing-b.internal.example" }
    ],
    "health_check": { "path": "/ready" },
    "retry": { "max_attempts": 2 }
  }
]
```

The gateway keeps the whole path, so `/orders/42` reaches `https://orders.internal.example/orders/42`. A route only says where a request goes. The [policy](../policy.md) still decides who may send it.

**Which requests.** Set at least one:

| Field | Matches |
| --- | --- |
| `path_prefix` | The path and everything below it. `/api` matches `/api/users`, not `/apiary`. The longest prefix wins |
| `host` | One host name, without a port. It needs a policy route with the same name in `hosts`. See [how a route is matched](#how-a-route-is-matched) |

**Where to.** Set exactly one:

| Field | Use it for |
| --- | --- |
| `upstream_url` | One server, no options to tune |
| `upstreams` | One or more servers, and everything marked "pool" below |
| `connection_id` | A [Connection](../connections/admin-guide.md), when the gateway must add an API key or token |

**Options.** All are optional:

| Field | What it does | Pool only |
| --- | --- | --- |
| `id` | Names the route in logs and rules. Required with `upstreams` and `connection_id` | |
| `timeout_ms`, `connect_timeout_ms`, `response_idle_timeout_ms` | [Time limits](#other-route-fields) | |
| `add_request_headers`, `strip_request_headers` | [Headers](#headers-and-credentials) to add or remove | |
| `tls_ca_bundle_path` | Trust a [private certificate authority](#tls-to-the-upstream) | |
| `allow_encoded_path` | [Accept paths with spaces, accents and escaped `@`](#paths-with-encoded-characters) | |
| `openapi_spec_path` | [Compare traffic](#openapi-documents) with your API's OpenAPI document | |
| `request_body` | [Stream uploads](#request-bodies) instead of holding them in memory | |
| `sse` | [Long event streams](#server-sent-events) | |
| `load_balancing`, `limits` | [Share of traffic](#load-balancing-and-limits) per server, and how many requests at once | |
| `health_check` | [Stop using a server that is down](#health-checks). Without it, a dead server keeps getting requests | |
| `retry` | [Try again](#retries) on another server. Only for `GET`, `HEAD` and `OPTIONS` | Yes |
| `circuit_breaker` | [Pause a failing server](#circuit-breaker) | Yes |
| `websocket`, `grpc` | [WebSocket](#websocket) and [gRPC](#grpc) | Yes |
| `forward_cookie_session` | [Pass the browser session on](#passing-the-browser-session-on) to one trusted application | |
| `body_limit_profile` | Larger limits built into the gateway for one application. Leave it unset | |

The rest of this page gives the exact rules, limits and defaults.

## Where a route sends traffic

Legacy `upstream_url` uses the same validation as `UPSTREAM_URL` and maps internally to one endpoint named `primary` with weight 1. An existing route without `id` receives a deterministic bounded ID derived from its normalized logical host/path matcher, not its endpoint URL or declaration order. A route using `connection_id` or `upstreams` must set a unique explicit `id`.

A pool may contain at most 32 endpoints, each with a unique `id`, required `url`, optional `weight` from 1 through 1000 (default 1), optional `tls_ca_bundle_path`, and optional `client_identity_pem_path`. Route and endpoint IDs are 1-64 ASCII letters, digits, `.`, `_`, or `-`, must start with a letter or digit, and are the only pool/endpoint values used as audit and metric dimensions.

A pooled endpoint URL must be an `http` or `https` origin without userinfo, a base path, query, or fragment. Configure CA bundles and client identities on the endpoint; route-level TLS fields are rejected for a multi-endpoint pool.

A `connection_id` route reads its destination, base path, timeouts, primary authentication, and additional secret headers from the current immutable managed Connection snapshot. The request host, path, query, headers, and body cannot choose a different Connection or authority. Authentication, rate limiting, classification, and RBAC/direct-policy enforcement happen before Connection lookup. The complete final URL then passes egress allowlist, port, DNS, and non-global-address validation before GreenGateway resolves the complete static credential set or obtains an OAuth access token. The validated upstream address is pinned through the send, so credential resolution does not introduce a second upstream DNS decision.

Connection routes support enabled `http_api` Connections using `none`, `header_api_key`, `static_bearer`, or `oauth2_client_credentials` authentication, up to four additional `header_api_key`-purpose secret headers, and the Connection's stored TLS profile. Before route transforms, the proxy removes any caller values for the primary and additional credential names; after transforms, it injects the entire resolved set last.

A configured CA bundle and client certificate/private-key pair are resolved only after upstream egress validation and select a transport partitioned by the Connection revision, pinned destination, trust roots, and client identity. Connection-owned custom trust and client identity are not inherited by the independently validated OAuth token transport. A connection route cannot also set `upstream_url` or `upstreams`, and it cannot set route `tls_ca_bundle_path`, `timeout_ms`, `response_idle_timeout_ms`, `connect_timeout_ms`, `health_check`, `retry`, or `circuit_breaker` during this phase.

The stored Connection timeouts apply to both upstream and token calls, while the OAuth request and response byte limits remain independently lower. A referenced Connection cannot be deleted until the route is removed; startup atomically reconciles these dependency records.

## Load balancing and limits

`load_balancing.strategy` currently accepts only `weighted_round_robin`. Selection is a deterministic weighted sequence over the endpoints in the already-authorized logical route. Endpoint selection happens after authentication, rate limiting, RBAC/direct-policy evaluation, body preflight, and bounded pool admission. No request header, query value, path capture, or body field can select an endpoint, and selection never falls through to another route.

`limits` has bounded defaults and hard validation:

- `max_in_flight`: concurrent requests admitted to the pool, default `128`, range 1-4096.
- `queue_depth`: requests allowed to wait when all in-flight permits are occupied, default `256`, range 0-16384. Zero disables waiting.
- `queue_timeout_ms`: maximum queue wait, default `100`, range 1-60000.

When both active work and queue capacity are exhausted, or a queued request times out, GreenGateway returns `503 Service Unavailable` with `{"error":"service_unavailable"}`. These paths do not resolve DNS, select an endpoint, or send upstream bytes. Client cancellation releases queue and in-flight permits. Permits for streaming responses remain held until the response body completes or is dropped.

## Health checks

`health_check` enables endpoint-specific active and passive health tracking for a route. Endpoints begin in `unknown` and are used from their first successful active check. An endpoint remains eligible until it reaches `unhealthy_threshold`. If no endpoint is eligible, the route returns the sanitized `503 Service Unavailable` response without attempting a different logical route. The active-check fields and bounds are:

- `method`: `GET` (default) or `HEAD`.
- `path`: safe absolute path without a query or fragment, default `/`, maximum 1024 bytes.
- `interval_ms`: interval between checks, default `10000`, range 100-3600000.
- `jitter_ms`: centered per-check jitter, default `0`, and less than `interval_ms`.
- `timeout_ms`: per-check timeout, default `1000`, range 10-60000 and no greater than `interval_ms`.
- `healthy_threshold`: consecutive successes an excluded endpoint needs before it is used again, default `2`, range 1-1000. Only active-check successes readmit an endpoint, so the in-flight tail of requests that were dispatched before an exclusion cannot undo it.
- `unhealthy_threshold`: consecutive failures required for exclusion, default `3`, range 1-1000. The active check and passive observations keep independent streaks, so a proxied success never cancels an active-probe failure streak and either streak reaching the threshold excludes the endpoint; a state change clears the other source's streak so pre-transition evidence cannot immediately re-trigger.
- `expected_statuses`: unique active-check success statuses, default `[200,204]`, at most 32 values in 100-599.
- `passive_failure_statuses`: unique proxied response statuses counted as failures, default `[500,502,503,504]`, at most 32 values in 500-599. Connection, DNS-resolution, request, and response-idle timeout failures also count; client/configuration and request-body errors do not.
- `required_for_readiness`: whether this pool contributes to cached readiness, default `false`.
- `minimum_healthy`: eligible endpoints required when readiness is evaluated, default `1`, from 1 through the route's endpoint count.

Each logical route and endpoint has independent health state even if multiple entries use the same physical origin. Health workers retain cancellable task handles, and cancellation interrupts both sleeping and in-flight probes. State-change logs, audit events, and metrics are emitted only on threshold transitions and use bounded route and endpoint IDs plus safe error categories.

The compatibility public `/health` response exposes only aggregate `configured` and `reachable` state; it never returns endpoint origins, IPs, paths, or identifiers. Detailed cached pool and endpoint state is part of the authenticated admin status response and requires `admin:status:read`.

## Request bodies

`request_body.mode` accepts `buffered` (default) or `stream`. Buffered mode preserves complete bounded validation before upstream forwarding. The buffered read runs while the request holds an in-flight admission permit, so it is bounded by the route's effective `timeout_ms`: a client that opens a request and stops sending receives `408 Request Timeout` with `{"error":"request_timeout"}` and releases its permit.

A body over `EGRESS_MAX_REQUEST_BODY_BYTES` returns `413` with `{"error":"payload too large"}`, while a body stream that fails mid-upload (client reset, malformed chunked framing) returns `400` with `{"error":"invalid_request_body"}`, matching the streaming mode. Stream mode is non-replayable, enforces the actual byte count with backpressure, and can send a bounded prefix before an unknown-length overflow is discovered.

## Server-Sent Events

`sse` explicitly enables production Server-Sent Events behavior for a route. When omitted, the ordinary compatibility path still waits for the first response body chunk before committing downstream headers, so eligible pre-commit failures can retain their existing retry and sanitized `502`/`504` behavior. When `sse` is present, GreenGateway commits upstream status and headers as soon as they arrive, without waiting for the first event. The route's effective `timeout_ms` remains the bounded deadline for admission, attempts, backoff, connection setup, and response headers; it no longer limits the committed SSE lifetime.

The optional SSE fields are:

- `max_duration_ms`: maximum committed stream lifetime measured from receipt of upstream headers. Default `3600000` (one hour), maximum `604800000` (seven days). Zero explicitly allows unlimited duration.
- `max_response_bytes`: maximum bytes received from the upstream response stream. When omitted, the route inherits `EGRESS_MAX_RESPONSE_BYTES`. Zero explicitly allows unlimited total bytes.

Unlimited duration or bytes does not remove the other resource bounds: the effective `response_idle_timeout_ms` remains finite and is reset by every received chunk, including SSE keepalives, while `limits.max_in_flight` continues to bound concurrent streams. Backpressure is demand-driven with at most one response chunk in hand. Dropping the client response cancels upstream work and releases admission; shutdown drains an existing SSE stream until the process deadline and then records a `shutdown` terminal outcome.

Every non-empty ordinary response stream and every SSE response emits a payload-free `upstream.stream_terminated` audit event after completion. Outcomes are bounded categories: `completed`, `client_cancelled`, `shutdown`, `upstream_error`, `size_limit`, `idle_timeout`, `duration_limit`, or `request_timeout`. The event includes only the request envelope, stable pool/endpoint IDs, response status, bytes received and handed downstream, time to headers/first byte, total duration, and attempt count. SSE contents, paths, URLs, resolved addresses, and raw transport errors are never captured. The initial HTTP observation sets `upstream_stream_terminal_pending:true` until this correlated terminal event provides the final result.

## WebSocket

`websocket` opts a route into WebSocket proxying. When omitted, an `Upgrade` request is forwarded as an ordinary HTTP request with hop-by-hop headers stripped, which is the behavior every existing route keeps. The transport is opt-in per route because it holds a connection open for as long as both peers allow, which is a different resource and exposure profile from a bounded request.

The gateway terminates the client's WebSocket and originates a separate one to the upstream rather than splicing bytes. Nothing the client sends is copied into the upstream handshake: the gateway generates its own `Sec-WebSocket-Key`, strips inbound `sec-websocket-*` and `origin` headers, verifies the upstream's `Sec-WebSocket-Accept`, and refuses an upstream that answers with `Sec-WebSocket-Extensions`. A subprotocol is negotiated only if the client offered it and policy allows it.

`websocket` requires an `upstreams` pool and is rejected on a legacy `upstream_url` route. It cannot be combined with `connection_id`: injecting a managed credential once into a connection that then lives for an hour is a different security question, deferred rather than assumed safe.

The optional WebSocket fields are:

- `max_connections`: concurrent established connections for the route. Default `64`, maximum `100000`.
- `max_connections_per_endpoint`: additional per-endpoint ceiling. Defaults to `max_connections`, i.e. no separate cap. Must be between 1 and `max_connections`, because a per-endpoint cap above the route cap could never bind.
- `queue_depth`: upgrades allowed to wait for capacity. Default `16`, maximum `10000`.
- `queue_timeout_ms`: how long an upgrade waits for capacity before rejection. Default `100`.
- `handshake_timeout_ms`: bound on completing the upstream handshake. Default `10000`, range `100`-`60000`.
- `idle_timeout_ms`: closes a connection with no traffic in either direction. Default `300000`, range `1000`-`3600000`. Zero explicitly disables it.
- `max_duration_ms`: ceiling on total connection lifetime. Default `3600000` (one hour). Zero explicitly disables it.
- `max_frame_bytes`: largest single frame. Default `1048576`, range `1024`-`67108864`.
- `max_message_bytes`: largest reassembled message. Default `4194304`, maximum `268435456`. Must be at least `max_frame_bytes`, since a message cap below the frame cap could not be satisfied by one legal frame.
- `max_write_buffer_bytes`: write headroom beyond one in-flight message. Default `262144`, maximum `16777216`.
- `allowed_origins`: exact origin serializations, at most 32. Scheme and host are compared case-insensitively and a default port is dropped, so `https://app.example:443` and `https://app.example` are the same entry. An entry carrying a path, query, fragment, or credentials is rejected rather than truncated. **An empty list denies every request that carries an `Origin`**: a browser-originated upgrade must be allowed explicitly, never by omission.
- `require_origin`: also reject an upgrade that carries no `Origin` at all. Default `false`.
- `allowed_subprotocols`: subprotocols this route may negotiate, at most 32, each a valid HTTP token. **An empty list denies any client that offers one.** The upstream can never select a subprotocol the client did not offer and policy does not allow.

Setting an unlimited `idle_timeout_ms` or `max_duration_ms` does not remove the other bounds: frame, message, and connection-count ceilings continue to apply, and shutdown drains established connections until the process deadline before closing them.

Control frames are relayed rather than terminated locally, so an application heartbeat reaches the upstream and keeps that connection alive rather than only the client's half. One consequence is visible to clients: a `Ping` is answered locally and also forwarded, so a pinging client can observe two `Pong` frames. RFC 6455 requires an unsolicited `Pong` to be ignored, so this is legal; the alternative, answering heartbeats locally and never forwarding them, would let an upstream idle out while the client believed the path was healthy.

Authentication, RBAC, and egress validation run on the upgrade request exactly as they do for any other request on the route, before any upstream connection is opened. A rejected upgrade contacts no upstream.

## gRPC

`grpc` opts a route into transparent gRPC proxying over the separate `GRPC_LISTEN_ADDR` listener. When omitted, the route carries no gRPC policy and a call matching it on the gRPC listener is refused with `UNIMPLEMENTED`. That is a denial rather than a fallback: a route that has not been given gRPC limits has no limits to enforce, and this transport must not run without them.

gRPC multiplexes many concurrent streams over one HTTP/2 connection, so the unit of admission here is the **call**, not the connection. `max_concurrent_calls` is a separate admission pool from the route's `limits.max_in_flight`, for the same reason the WebSocket transport has its own: a streaming call can hold its slot for an hour, and sharing the pool would let a handful of streams starve the route's HTTP traffic.

`grpc` requires an `upstreams` pool and is rejected on a legacy `upstream_url` route. It cannot be combined with `connection_id`, on the same reasoning as `websocket`.

The optional gRPC fields are:

- `max_concurrent_calls`: concurrent in-flight calls for the route. Default `256`, maximum `100000`.
- `max_concurrent_calls_per_endpoint`: additional per-endpoint ceiling. Defaults to `max_concurrent_calls`. Must be between 1 and `max_concurrent_calls`.
- `queue_depth`: calls allowed to wait for capacity. Default `64`, maximum `10000`.
- `queue_timeout_ms`: how long a call waits for capacity before `RESOURCE_EXHAUSTED`. Default `100`.
- `connect_timeout_ms`: one budget for establishing a *usable* HTTP/2 connection to the upstream — the TCP connect, the TLS handshake, and the peer's own connection preface, which the gateway waits for because a peer that accepts a socket and then sends nothing would otherwise pass every check hyper performs. Default `10000`, range `100`-`60000`. This is not the caller's deadline: exceeding it is `UNAVAILABLE`, not `DEADLINE_EXCEEDED`. It does not bound acquiring stream capacity on an established connection — see `max_duration_ms`.
- `idle_timeout_ms`: terminates a stream with no upstream-to-client traffic, starting when the upstream's response HEADERS arrive. Default `300000`, range `1000`-`3600000`. Zero disables it. It deliberately does not run while the gateway waits for those HEADERS: for a client-streaming call the response direction is legitimately silent for the whole upload.
- `max_duration_ms`: ceiling on one call's total duration measured from admission, and the cap applied to a client's `grpc-timeout`. Default `3600000` (one hour), maximum `604800000` (seven days). The effective deadline is the smaller of the two and is armed before the gateway connects, so one budget covers the admission queue, the wait for the upstream's response HEADERS, and the streaming phase. This is also the only bound on an upstream that has no stream capacity left, because `hyper`'s readiness check reports connection liveness rather than `SETTINGS_MAX_CONCURRENT_STREAMS` credit.

  Zero disables the ceiling, in which case an uncapped client deadline is honoured — and a call with no `grpc-timeout` on such a route has no total-duration bound at all.
- `max_message_bytes`: largest single *encoded* gRPC message, in either direction. Default `4194304`, range `1024`-`268435456`. Enforced on the length declared in the five-byte envelope, so an oversize message is refused on its header rather than after it has been forwarded.
- `max_request_bytes` / `max_response_bytes`: ceiling on total bytes in one direction of one call. Default `268435456` each. Zero disables. A non-zero value below `max_message_bytes` is rejected, because it could never carry a message the route explicitly permits.
- `max_metadata_entries`: ceiling on the *number* of metadata entries, in request headers and in response trailers independently. Default `64`, maximum `1024`. `GRPC_MAX_METADATA_BYTES` bounds their size; a byte budget does not constrain a count.

The canonical authorization identity is the method path `/package.Service/Method`, which is the HTTP path, so existing RBAC path rules apply to it directly. The path is held to the protobuf identifier grammar, so it has exactly one spelling: the string RBAC evaluates, the string audit records, and the string sent upstream as `:path` are the same bytes.

Retries are disabled for gRPC. A route's `retry` block does not apply to its gRPC calls, and a streaming call is never replayable in any case.

Authentication, rate limiting, CSRF, request validation, RBAC, direct policy, canonical method validation, and admission all complete before any DNS resolution, connection acquisition, or upstream byte. A denied call produces a protocol-correct trailers-only gRPC response and contacts no upstream.

`AUTH_EXEMPT_PATHS` and `RBAC_EXEMPT_PATHS` do **not** apply on the gRPC listener. Those lists exist to let gateway-owned surfaces through without a credential, and that listener serves none — so an exemption matching there could only ever grant an unauthenticated, unauthorized upstream call. `CSRF_EXEMPT_PATHS` still applies, because a CSRF exemption grants nothing on its own. Full deployment guidance, including the front-end requirement and where gRPC cannot work at all, is in [docs/deployment/grpc.md](../deployment/grpc.md).

## Retries

`retry` is an optional pool-only object. Omitting it preserves the compatibility default of exactly one total attempt. It is rejected on legacy `upstream_url` routes. Its fields are:

- `max_attempts`: total attempts including the initial request, default `1`, range 1-5.
- `methods`: unique replay-safe methods, default `["GET","HEAD","OPTIONS"]`. Only `GET`, `HEAD`, and `OPTIONS` are accepted.
- `statuses`: unique upstream response statuses that may trigger a retry before downstream response commitment, default `[502,503,504]`, with 1-32 values in 500-599.

Retries are enabled only when `max_attempts` is greater than one, the request method is listed, and the request body is replayable. Routes using `request_body.mode:"stream"` therefore cannot set `max_attempts` above one. Buffered bodies are read and bounded once, then replayed byte-for-byte; every attempt independently reapplies credential, hop-by-hop, forwarding, framing, configured-header, and request-ID controls.

Configured statuses, retryable TCP connection failures, and pre-commit transport timeouts may retry. Policy or egress denial, DNS validation failure, TLS configuration or certificate failure, request-body failure, response-size failure, cancellation, and any error after downstream response commitment never retry. Every attempt resolves and validates its destination again through the egress boundary, stays within the already-authorized logical pool, and prefers an eligible endpoint not yet attempted by the request.

The route's effective `timeout_ms` is one deadline shared by all attempts and backoff. Retry backoff uses deterministic request-scoped jitter over an exponential 25-250 ms ceiling and is skipped when it cannot fit within the remaining deadline. Each pool also has a non-waiting concurrent retry budget equal to 10% of `limits.max_in_flight`, rounded up and clamped to 1-32. Exhausting that budget stops amplification and returns the last sanitized upstream outcome instead of queueing more retry work.

Retry telemetry uses only bounded pool/endpoint IDs and safe result categories. Metrics include `proxy_upstream_attempts_total`, `proxy_upstream_attempt_duration_seconds`, `proxy_upstream_retries_total`, and `proxy_retry_budget_exhausted_total`. A request that exhausts its configured retry opportunity emits `upstream.retry_exhausted` with the logical request ID and a bounded attempt summary; URLs, resolved addresses, queries, credentials, and raw transport errors are excluded.

## Circuit breaker

`circuit_breaker` is an optional pool-only object. Omitting it leaves circuit breaking disabled and preserves legacy behavior. It is rejected on a route using `upstream_url`. Its fields are:

- `failure_threshold`: consecutive qualifying failures within the fixed 60-second monotonic failure window that open a closed endpoint circuit, default `5`, range 1-1000. An incomplete failure sequence expires at the end of the window.
- `open_ms`: monotonic-clock cool-down before an open endpoint may enter half-open, default `30000`, range 10-3600000.
- `half_open_max_requests`: concurrent recovery probes per endpoint, default `1`, from 1 through the route's `limits.max_in_flight`.
- `recovery_threshold`: successful half-open probes required to close the circuit, default `2`, range 1-1000.

Circuit state is isolated per configured pool and endpoint ID. Retryable transport failures, request timeouts, and configured retry statuses count as failures. When `retry` is omitted, the circuit uses `[502,503,504]` as its failure statuses without enabling request retries. Client 4xx responses, authentication or policy denial, egress or TLS validation denial, request-body limits, and cancellation do not count as endpoint failures. A success resets a closed circuit's consecutive-failure count.

Open endpoints receive no ordinary traffic. After the cool-down, endpoint selection atomically reserves one of the bounded half-open probe slots. A half-open failure immediately reopens the endpoint; successful probes close it after `recovery_threshold`. Cancellation releases a probe slot without recording success or failure. Probe permits remain attached through streamed-response completion so late retryable transport failure or timeout cannot be misclassified as recovery. If every healthy endpoint is open or has no available half-open probe slot, the request returns the sanitized `503 Service Unavailable` response without DNS resolution, upstream bytes, a retry loop, or fallback to another logical route.

State changes emit `upstream.circuit_state_changed` audit events and `upstream_circuit_transitions_total`; selection rejected by open or saturated half-open state increments `upstream_circuit_rejections_total`. Telemetry contains only bounded pool/endpoint IDs, state names, and safe reason categories. It does not contain upstream URLs, addresses, queries, credentials, or raw errors.

## Other route fields

Route entries may also set these optional per-upstream fields:

- `timeout_ms`: total timeout for this route's upstream requests, in milliseconds. When unset, the route inherits `UPSTREAM_TIMEOUT_MS` if configured, otherwise `EGRESS_TIMEOUT_MS`.
- `response_idle_timeout_ms`: maximum idle time between streamed response chunks for this route, in milliseconds. When unset, the route inherits `UPSTREAM_RESPONSE_IDLE_TIMEOUT_MS` if configured, otherwise `EGRESS_RESPONSE_IDLE_TIMEOUT_MS`.
- `connect_timeout_ms`: TCP/TLS connection timeout for this route, in milliseconds. When unset, the route inherits `UPSTREAM_CONNECT_TIMEOUT_MS` if configured, otherwise `EGRESS_CONNECT_TIMEOUT_MS`.
- `add_request_headers`: object mapping header names to values added to requests sent to this route's upstream after the gateway strips hop-by-hop headers, removes `x-request-id`, and sets gateway-controlled client-IP forwarding headers.
- `strip_request_headers`: array of request header names removed before sending to this route's upstream after the gateway strips hop-by-hop headers, removes `x-request-id`, and sets gateway-controlled client-IP forwarding headers.
- `forward_cookie_session`: defaults to `false`. An explicit browser-session transition for a trusted, single HTTPS `upstream_url`; see [Passing the browser session on](#passing-the-browser-session-on). Requires an explicit route ID, non-root path prefix, enforced authentication and CSRF. Pools, Connections, streaming, health checks, retries and credential/identity header overrides are rejected. This is not bearer-token or agent delegation.
- `tls_ca_bundle_path`: filesystem path to a PEM CA bundle whose certificates are added to this route's TLS trust store.
- `client_identity_pem_path`: pooled-endpoint-only filesystem path to a mounted PEM file containing the client certificate chain and exactly one matching private key.
- `openapi_spec_path`: filesystem path to a local OpenAPI 3.x JSON or YAML document for this upstream route's schema coverage.

## Passing the browser session on

By default the gateway removes a caller's cookies before it calls your API. `"forward_cookie_session": true` lets one trusted API receive the browser session that the gateway has just checked, so that the API can check it again itself:

```json
{ "id": "projects", "path_prefix": "/api/projects", "upstream_url": "https://projects.example.com", "forward_cookie_session": true }
```

**What the API receives.** The one session cookie that an [authentication provider](auth-providers.md) of type `cookie_session` accepted, and at most one CSRF cookie. Every other cookie is dropped. A request that mixes a session cookie with an `Authorization` header, sends a cookie twice or uses a bearer or service token does not qualify. Neither does a session of the admin UI.

**What the gateway needs, or it does not start:**

- [`AUTH_ENABLED`](../configuration.md#auth_enabled) on, with [`AUTH_MODE`](../configuration.md#auth_mode) set to `required`
- [`CSRF_ENABLED`](../configuration.md#csrf_enabled) on, with a CSRF cookie name that differs from the session cookie's
- a route with an `id`, a `path_prefix` other than `/`, and one `https` `upstream_url`. Connections, pools, streaming, WebSocket, gRPC, retries and health checks can't be combined with it

`POST`, `PUT`, `PATCH` and `DELETE` need a CSRF header that matches the CSRF cookie. The gateway does not follow redirects on such a route and refuses an answer that is one. If your API uses another name for the CSRF cookie, set `upstream_csrf_cookie_name`.

Each decision is recorded as `upstream.cookie_session_delegation`, never with the session or the CSRF token.

**Your API must still check** the session, the CSRF token and what the user may do. The gateway passes the session on; it does not vouch for access to a record.

## Paths with encoded characters

The gateway refuses a path with a `%` in it, because a gateway and an API that decode it differently would disagree about what was asked for. That also refuses `/files/annual%20report.pdf`. `"allow_encoded_path": true` on a route accepts the harmless cases:

```json
{ "id": "files", "path_prefix": "/files", "upstream_url": "https://files.internal.example", "allow_encoded_path": true }
```

| In the path | With `allow_encoded_path` |
| --- | --- |
| A space inside a name, `%20` | Accepted |
| Letters outside ASCII, such as `%C3%A9` for `é` | Accepted, if it is valid UTF-8 |
| `@` `:` `+` `,` `=`, escaped or not | Accepted |
| Any other escape: `%2F`, `%2E`, `%5C`, `%3B`, `%25`, `%26`, `%28`, or a letter or digit | Refused, `403` with `unsafe_path` |
| A name that starts or ends with a space, such as `/private%20/` | Refused, because some servers drop that space |
| `//`, `..`, `;` or a backslash | Refused, as on every route |

Characters such as `'`, `(`, `)` and `&` work when the client sends them as they are.

**Your API gets the path exactly as the client sent it.** Rules and rate limits see one spelling of it, so that a caller can't get around a rule by writing the path another way:

| The client sends | Rules see |
| --- | --- |
| `/files/caf%c3%a9` or `/files/caf%C3%A9` | `/files/caf%C3%A9` |
| `/files/ada%40example.com` or `/files/ada@example.com` | `/files/ada@example.com` |
| `/files/My%20Report` | `/files/My%20Report` |

**Write a rule's `path` in the spelling on the right.** A deny rule for `/files/ada%40example.com`, `/files/caf%c3%a9` or `/files/café` never matches, and so protects nothing. The rule editor warns you and offers the right spelling. Nothing warns you about a rule in a policy file you edit yourself, or about the path of a rate limit, so try those with a request.

Before you turn it on:

- It works only for routes in `UPSTREAM_ROUTES`. With `UPSTREAM_URL`, move your API to a route first.
- It can't be combined with `forward_cookie_session`, `body_limit_profile`, `grpc` or `websocket`.
- If unescaping `@` or another of the five characters makes a longer `path_prefix` match, the request is refused.
- An API that ignores letter case still needs [`case_insensitive`](policy-file.md#direct-rules) on its deny rules.
- **Logs** shows the path as the client sent it, which may not be the spelling a rule needs.
- In a cluster, every gateway must have the same setting.

The reasons are in [ADR-0012](../adr/0012-encoded-request-paths.md).

## Headers and credentials

Per-route header validation rejects invalid header names or values, rejects adding hop-by-hop or gateway-managed headers such as `connection`, `host`, and `content-length`, and rejects adding or stripping `x-request-id`. The gateway owns the request-id header end to end: it removes any caller-supplied `x-request-id` before dispatching upstream and does not substitute one, so a caller cannot use it to poison upstream logs, and a route cannot re-introduce it. The request ID is still returned to the caller on the response and still correlates the gateway's own audit events. A route also cannot add and strip the same header.

A caller's header that differs only in `_` for `-` from one the gateway removes or writes itself is removed too: `X_Forwarded_For`, `X_Request_Id`, or a respelling of a header this route adds or strips or its Connection authenticates with. CGI, WSGI and similar upstreams read both spellings as the same variable. Any other header with an underscore is forwarded.

GreenGateway removes inbound `Authorization` and `Cookie` headers before proxying because those credentials belong to the gateway authentication boundary. An explicitly configured `forward_cookie_session` route can then reconstruct only the exact session validated by the authentication middleware and the configured CSRF cookie, after all normal header stripping. Unrelated cookies, mixed bearer/cookie credentials, ambiguous session cookies and untrusted identity headers are not delegated. The upstream must independently validate the session and enforce its own permissions.

Legacy routes may still configure an upstream credential with `add_request_headers`, but this should be treated as a migration-only compatibility path because the literal value lives in environment configuration. Connection routes instead resolve every stored primary and additional binding only after authorization and egress validation, remove caller-supplied values for all Connection-owned credential headers, apply safe route transforms, and inject the complete operator credential set last.

Adding or stripping any owned credential header in route configuration is rejected at startup and rechecked against live Connection changes at request time. A Connection that attests its caller also owns its `caller_assertion.header_name`: a caller-supplied value is removed, a route transform that names it is rejected the same way, and the signed assertion for the request's principal is written after the credential set; a request without a principal to attest is answered `403`.

See [Signed caller assertions](../connections/caller-assertions.md#proxied-requests).

## TLS to the upstream

`tls_ca_bundle_path` is the supported mechanism for upstreams served by private or internal certificate authorities. A configured bundle is *added* to the platform trust store rather than replacing it, so an upstream served by a public certificate authority stays reachable from the same route configuration that trusts a private one. Certificate verification remains strict by default, and no route inherits a custom CA unless it explicitly configures one. GreenGateway does not expose a per-route skip-verify option; use a local test CA bundle for development instead of disabling verification.

`client_identity_pem_path` enables mutual TLS for one physical `https` endpoint and is rejected with an `http` URL. It accepts only a mounted regular-file reference of at most 1 MiB inside a pooled endpoint object; inline certificate or private-key values are not supported. At startup GreenGateway reads the file through that hard byte limit, requires a PEM certificate chain plus exactly one matching PKCS#1, PKCS#8, or SEC1 private key, and refuses to start if the file is absent, oversized, malformed, incomplete, or mismatched. The parsed identity and custom CA are applied together without changing the configured hostname, so exact-address pinning still preserves TLS SNI and hostname verification.

Client identities and custom root sets are fingerprinted internally and form separate reusable-transport cache partitions. An identity configured for one endpoint is never inherited by another endpoint, even when their origins, timeouts, or CA bundles otherwise match. Debug output, logs, metrics, status, audit records, and errors expose neither certificate/private-key contents nor identity fingerprints. Rotate a mounted identity by replacing the secret and restarting GreenGateway; external secret-provider integration and live credential rotation are outside this configuration contract.

## OpenAPI documents

`openapi_spec_path` uses the same parser and startup validation as `OPENAPI_SPEC_PATH`. For route-table specs, coverage is scoped by `path_prefix` when a route has one. The current discovery aggregate table stores only `(method, endpoint_template)` and not the matched upstream route or request host, so host-only routes cannot yet be separated from the global observed inventory. If a route has a `path_prefix`, schema paths may be written either as gateway paths such as `/api/users/{userId}` or as upstream-local paths such as `/users/{userId}`; the coverage matcher considers both the raw spec path and the path prefixed with the route's `path_prefix`.

## How a route is matched

Matching semantics: a route with both `host` and `path_prefix` requires both to match. Host matching is exact against the request `Host` header after lowercasing and ignoring any port. Path matching uses the gateway's segment-boundary-aware prefix matcher, so `/api` matches `/api` and `/api/users` but not `/apiary`. Among matching routes, the longest `path_prefix` wins. For equal prefix lengths, a host-qualified route wins over a path-only route. Remaining exact ties use declaration order, with the first route winning; exact duplicate `host` plus `path_prefix` matcher keys are rejected at startup.

The proxy and RBAC middleware use the same route-selection implementation. For a selected host-qualified entry, the policy must contain a `routes` rule with the same request host in `hosts`. This prevents a permission granted for a shared path from being reused to reach a different virtual upstream selected by `Host`.

Every legacy or pooled route endpoint is health-checked independently where configured and auto-seeded into the egress allowlist. Managed Connection destinations are deliberately not auto-seeded: explicitly allow each Connection host through `EGRESS_ALLOWED_HOSTS` or policy `egress.hosts`. This keeps destination administration separate from network authorization.

`connection_id` is the ID the gateway gave the Connection, not its name. Copy it from the **Connections** list in the admin UI, or from `id` in `GET /v1/admin/connections`.

Example:

```json
[
  {
    "id": "billing-route",
    "path_prefix": "/billing",
    "connection_id": "7d3f0c52-94b1-4e0a-8f6d-2b1c5a7e9d10",
    "add_request_headers": {
      "x-gateway-route": "billing"
    }
  },
  {
    "path_prefix": "/api",
    "upstream_url": "https://api.internal.example",
    "timeout_ms": 1500,
    "add_request_headers": {
      "x-gateway-upstream": "api"
    },
    "strip_request_headers": [
      "x-client-secret"
    ],
    "tls_ca_bundle_path": "/etc/greengateway/internal-ca.pem",
    "openapi_spec_path": "/etc/greengateway/api.openapi.yaml"
  },
  {
    "path_prefix": "/events",
    "upstream_url": "https://events.internal.example",
    "timeout_ms": 5000,
    "response_idle_timeout_ms": 45000,
    "sse": {
      "max_duration_ms": 3600000,
      "max_response_bytes": 0
    }
  },
  {
    "id": "realtime",
    "path_prefix": "/socket",
    "upstreams": [
      {"id": "realtime-a", "url": "https://realtime-a.internal.example"}
    ],
    "websocket": {
      "max_connections": 256,
      "max_connections_per_endpoint": 128,
      "idle_timeout_ms": 300000,
      "allowed_origins": ["https://app.example.test"],
      "require_origin": true,
      "allowed_subprotocols": ["chat"]
    }
  },
  {
    "id": "greeter",
    "path_prefix": "/helloworld.Greeter",
    "upstreams": [
      {"id": "greeter-a", "url": "https://greeter-a.internal.example"}
    ],
    "grpc": {
      "max_concurrent_calls": 256,
      "max_concurrent_calls_per_endpoint": 128,
      "idle_timeout_ms": 300000,
      "max_duration_ms": 3600000,
      "max_message_bytes": 4194304,
      "max_metadata_entries": 64
    }
  },
  {
    "id": "app",
    "host": "app.example.test",
    "path_prefix": "/",
    "upstreams": [
      {"id": "app-a", "url": "https://app-a.internal.example", "weight": 2},
      {
        "id": "app-b",
        "url": "https://app-b.internal.example",
        "weight": 1,
        "tls_ca_bundle_path": "/run/secrets/app-ca.pem",
        "client_identity_pem_path": "/run/secrets/app-client.pem"
      }
    ],
    "health_check": {
      "method": "GET",
      "path": "/ready",
      "interval_ms": 10000,
      "jitter_ms": 1000,
      "timeout_ms": 1000,
      "healthy_threshold": 2,
      "unhealthy_threshold": 3,
      "expected_statuses": [200, 204],
      "passive_failure_statuses": [500, 502, 503, 504],
      "required_for_readiness": true,
      "minimum_healthy": 1
    },
    "retry": {
      "max_attempts": 3,
      "methods": ["GET", "HEAD", "OPTIONS"],
      "statuses": [502, 503, 504]
    },
    "circuit_breaker": {
      "failure_threshold": 5,
      "open_ms": 30000,
      "half_open_max_requests": 1,
      "recovery_threshold": 2
    }
  }
]
```

The host-qualified `app.example.test` entry above needs a policy route such as:

```json
{
  "schema_version": "0.1.0",
  "default_action": "deny",
  "roles": {
    "app-user": {
      "permissions": ["app:proxy"]
    }
  },
  "routes": [
    {
      "methods": ["*"],
      "hosts": ["app.example.test"],
      "path_prefix": "/",
      "permission": "app:proxy"
    }
  ]
}
```

## Moving existing routes to a pool

Adopt pool behavior one logical route at a time. Existing `UPSTREAM_URL` and
legacy `UPSTREAM_ROUTES[].upstream_url` entries remain one-endpoint,
single-attempt, buffered compatibility routes. A pool migration assigns stable
route/endpoint IDs, moves endpoint-specific CA and client-identity paths into
the selected endpoint object, and opts into health, retry, circuit, streaming,
or SSE behavior explicitly.

For static upstream authentication, migrate a route by creating an enabled
managed `http_api` Connection with an operator secret alias, explicitly
allowlisting its host for egress, assigning the route a stable `id`, and
replacing `upstream_url` plus any literal credential headers with
`connection_id`. Remove the legacy literal only after the Connection-bound
route passes authorization, egress, and upstream smoke tests. Rollback is the
reverse configuration change; Connection dependency protection prevents
deleting the managed record while a route or manual tool still references it.

Before rollout, validate:

- policy dispatch bindings use the stable logical route ID;
- `limits`, health thresholds, retry methods/statuses, circuit bounds, and
  stream limits fit the deployment;
- every endpoint passes complete DNS/egress validation;
- mounted CA/identity files are read-only, regular files and contain no real
  secret values in environment JSON;
- `/startupz`, `/livez`, and `/readyz` are wired to their intended supervisor
  roles; and
- the supervisor grace period exceeds the drain delay, request/background
  timeout, and audit-drain timeout.

Expected pre-commit proxy failures remain sanitized: body limit `413`, no
eligible capacity `503`, upstream transport/protocol failure `502`, and
connect/total/idle timeout `504`. Detailed endpoint state is available only
through the authorized admin status API.

See the
[production data-plane deployment guide](../deployment/production-data-plane.md)
for a migration example, Docker Compose and Kubernetes probes, multi-upstream
smoke scenarios, mTLS rotation, alert guidance, load/soak reproduction, and
rollback steps.
