//! `POST /v1{ADMIN_PREFIX}/config/exports` (issue #242; ADR-0008, "Export,
//! backup, and restore"): this gateway's configuration as a new bundle of
//! references, in every source mode.
//!
//! `gateway_config::bundle::export` decides what an export holds. A ledger
//! exports its desired revision, a mounted bundle itself, and an environment
//! the documents it amounts to, with the policy and tools this process serves.
//! Nothing is released before the audit log has accepted `config.exported`.
use super::*;
use gateway_config::{
    bundle::{export, MANIFEST_FILE_NAME},
    revisions::report::ExportRecord,
};

/// The largest request: one flag.
const MAX_EXPORT_BODY_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportBody {
    /// Leave each environment's own values unresolved.
    #[serde(default)]
    template: bool,
}

/// `admin:config:export`, and the permissions that read the documents an
/// export holds: `admin:policy:read` and `admin:tools:read`.
pub(super) async fn config_exports_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    request: AxumRequest,
) -> Response {
    record_request(CONFIG_EXPORTS_ADMIN_ROUTE);
    let (parts, body) = request.into_parts();
    let released = async {
        let permissions = [
            ADMIN_CONFIG_EXPORT_PERMISSION,
            ADMIN_POLICY_READ_PERMISSION,
            ADMIN_TOOLS_READ_PERMISSION,
        ];
        let (principal, rbac) = authorize(&state, principal, &permissions)?;
        let body: ExportBody = json_body(&parts.headers, body, MAX_EXPORT_BODY_BYTES).await?;
        let config = state.config.clone();
        let record = tokio::task::spawn_blocking(move || exported(&config, &rbac, body.template))
            .await
            .map_err(|_| unfinished())??;
        record_release(&state, &parts, &principal, &record, body.template).await?;
        Ok(no_store(record))
    };
    settle(released.await)
}

fn exported(
    config: &config::Config,
    rbac: &middleware::rbac::RbacState,
    template: bool,
) -> ResponseResult<ExportRecord> {
    let inputs = &config.host_inputs;
    let (export, revision) = match &config.bundle {
        Some(owner) => match owner.configured() {
            Ok(Some((bundle, revision))) => {
                (export::from_bundle(&bundle, inputs, template), revision)
            }
            Ok(None) => (None, None),
            Err(error) => return Err(Box::new(ledger_unavailable(&error))),
        },
        None => {
            let resources = served_resources(config, rbac)?;
            (export::from_environment(inputs, resources, template), None)
        }
    };
    let mode = config
        .bundle
        .as_ref()
        .map_or(SourceMode::Environment, |bundle| bundle.source_mode());
    export
        .and_then(|export| ExportRecord::of(mode.as_str(), revision.as_ref(), export))
        .ok_or_else(|| {
            Box::new(refused(
                StatusCode::CONFLICT,
                "this gateway's configuration has no form this version can export",
                "config_not_exportable",
            ))
        })
}

/// The policy this process enforces and the tools document it reads, in one
/// member order. A cluster's export names the server for both.
fn served_resources(
    config: &config::Config,
    rbac: &middleware::rbac::RbacState,
) -> ResponseResult<export::Resources> {
    if config.state_backend == config::StateBackend::Postgres {
        return Ok(export::Resources::default());
    }
    let policy = serde_json::to_value(rbac.current_policy()).map_err(|_| unfinished())?;
    let tools = match &config.tools_file {
        None => None,
        Some(file) => {
            let (document, _) = read_tools_file_document(FsPath::new(file)).map_err(|error| {
                tracing::error!(error = %error, "failed to read the tools file for an export");
                Box::new(internal_server_error("tools file read failed"))
            })?;
            Some(ordered(document)?)
        }
    };
    Ok(export::Resources {
        policy: Some(ordered(policy)?),
        tools,
    })
}

fn ordered(mut document: Value) -> ResponseResult<Vec<u8>> {
    sort_json_value(&mut document);
    let mut bytes = serde_json::to_vec_pretty(&document).map_err(|_| unfinished())?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// `config.exported`, on the record before anything is released: what was
/// exported by digest, counts and an opaque ID, never a value.
async fn record_release(
    state: &StatusAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    record: &ExportRecord,
    template: bool,
) -> ResponseResult<()> {
    let manifest = record.files.get(MANIFEST_FILE_NAME);
    let client_ip_policy = client_ip::ClientIpPolicy::from_config(&state.config);
    let event = audit::AuditEvent::new(
        audit::event::CONFIG_EXPORTED,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &client_ip_policy),
        Some(auth::actor_from_principal(principal)),
        json!({
            "source_mode": record.source_mode,
            "revision": record.revision,
            "template": template,
            // The manifest pins every other file, so its digest names them all.
            "manifest_sha256": manifest
                .map(|manifest| gateway_config::bundle::sha256_pin(manifest.as_bytes())),
            "files": record.files.len(),
            "unresolved": record.unresolved.len(),
        }),
    );
    let receipt = state.audit.record(event);
    state.audit.confirm(receipt).await.map_err(|error| {
        tracing::error!(error = %error, "a configuration export was not recorded; it is withheld");
        Box::new(refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "the export could not be recorded; nothing was released",
            "config_export_audit_unavailable",
        ))
    })
}
