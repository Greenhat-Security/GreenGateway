// The async tool pipeline needs this solver depth on the pinned coverage compiler.
#![recursion_limit = "256"]
// Dead code is judged in the build that ships, which has PostgreSQL support.
// Without it, everything only cluster mode calls is unused.
#![cfg_attr(not(feature = "postgres"), allow(dead_code))]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    convert::Infallible,
    fs,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{Path, Query, Request as AxumRequest, State},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{any, get, patch, post, put},
    Extension, Json, Router,
};
use bytes::Bytes;
use futures_util::{stream, Stream};
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::net::SocketAddr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    prelude::*,
};
#[cfg(test)]
use url::Url;
use zeroize::{Zeroize, Zeroizing};

/// A request passes through a dozen boxed middleware futures, and the system
/// allocator is slow at making and freeing them. The unit tests bring an
/// allocator of their own that counts.
#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(test)]
#[path = "analysis_differential_tests.rs"]
mod analysis_differential;
#[cfg(test)]
#[path = "analysis_legacy_tests.rs"]
mod analysis_legacy;
mod app_state;
#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
use app_state::*;
mod api_contracts;
use api_contracts::*;
mod bootstrap;
use bootstrap::*;
mod routing;
use routing::*;
mod probes;
use probes::*;
mod admin_identity;
use admin_identity::*;
mod admin_connections;
use admin_connections::*;
mod admin_policy;
use admin_policy::*;
mod admin_policy_risks;
use admin_policy_risks::*;
mod admin_policy_approvals;
use admin_policy_approvals::*;
mod admin_policy_drafts;
use admin_policy_drafts::*;
mod admin_sessions;
use admin_sessions::*;
mod admin_tokens;
use admin_tokens::*;
mod admin_mutation_approvals;
mod admin_tools;
use admin_mutation_approvals::*;
use admin_tools::*;
mod admin_observability;
use admin_observability::*;
mod admin_ui;
use admin_ui::*;
mod admin_authorization;
use admin_authorization::*;
mod admin_diagnostics;
use admin_diagnostics::*;
mod admin_events;
use admin_events::*;
mod admin_config;
use admin_config::*;
mod admin_config_changes;
use admin_config_changes::*;
mod admin_config_activation;
use admin_config_activation::*;
mod admin_config_exports;
use admin_config_exports::*;
mod admin_setup;
use admin_setup::*;
mod admin_mcp_clients;
use admin_mcp_clients::*;
mod admin_openapi_document;
use admin_openapi_document::admin_openapi_endpoint;
mod admin_responses;
use admin_responses::*;
mod admin_policy_test_runs;
use admin_policy_test_runs::*;
mod admin_policy_tests;
use admin_policy_tests::*;
mod admin_policy_test_gate;
use admin_policy_test_gate::*;
mod admin_policy_simulations;
use admin_policy_simulations::*;
mod admin_policy_replays;
use admin_policy_replays::*;
mod admin_policy_evidence;
use admin_policy_evidence::*;
mod admin_policy_evidence_attestation;
use admin_policy_evidence_attestation::*;
mod admin_policy_evidence_runs;
use admin_policy_evidence_runs::*;
mod admin_policy_analyses;
use admin_policy_analyses::*;
mod admin_policy_analysis_suppressions;
use admin_policy_analysis_suppressions::*;

mod audit;
mod auth;
mod authority_events;
mod canonical_json;
mod client_ip;
#[cfg(feature = "postgres")]
mod cluster_maintenance;
#[cfg(feature = "postgres")]
mod cluster_membership;
mod cluster_status;
mod config;
mod connection_secret_maintenance;
mod connections;
mod discovery;
mod egress;
mod ha;
mod ha_status;
/// The one-way standalone-to-cluster import (issue #241, PR 15). Only a
/// `postgres` build has a cluster to import into; a feature-off build
/// refuses the subcommand in `run` with a clear message.
#[cfg(feature = "postgres")]
mod import;
mod inbound_tls;
mod lifecycle;
mod mcp;
mod metrics;
mod middleware;
mod owner_only;
mod path_match;
mod policy_analysis;
#[cfg(test)]
#[path = "../tests/support/policy_benchmark.rs"]
mod policy_benchmark;
mod policy_change_detail;
mod policy_eval;
mod policy_evidence;
mod policy_replay;
mod policy_simulation;
mod policy_testing;
mod proxy;
mod rbac;
mod request_bounds;
#[cfg(feature = "postgres")]
mod security_cluster;
#[cfg(test)]
#[path = "../tests/support/security_corpus.rs"]
mod security_corpus;
mod storage;
mod tools;
mod upstream_route;

#[cfg(test)]
use lifecycle::serve_router;
use lifecycle::{
    serve_gateway, GatewayApp, GatewayApps, GatewayLifecycle, GrpcApp, ListenAddresses,
    ShutdownConfig,
};
use proxy::{ProxyClassifier, ProxyState};
#[cfg(all(test, feature = "postgres"))]
use storage::AuditEventStore as _;
#[cfg(feature = "postgres")]
use storage::PolicyControlPlane as _;
use storage::PrincipalDirectoryStore;
#[cfg(feature = "postgres")]
use storage::ToolControlPlane;

/// `run()`'s state machine, on the heap. `#[tokio::main]` polls the future it
/// is given on the main thread's own stack, which is 1 MiB on Windows, and an
/// unoptimized build of `run()` holds every startup sub-future inline. Built in
/// a frame of its own, so no stack copy of it outlives this call.
#[inline(never)]
fn boxed_run() -> std::pin::Pin<Box<dyn std::future::Future<Output = RunResult>>> {
    Box::pin(run())
}

type RunResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match boxed_run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Rust's Termination impl prints the Debug form, which for a
            // startup failure is a struct dump rather than the sentence the
            // error type carefully builds. Startup errors are frequently an
            // operator's only diagnostic -- the admin API is not up yet -- so
            // print Display, and the source chain behind it.
            eprintln!("Error: {error}");
            let mut source = error.source();
            while let Some(cause) = source {
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            std::process::ExitCode::FAILURE
        }
    }
}
