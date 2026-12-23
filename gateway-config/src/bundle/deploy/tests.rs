//! Fixtures come from the bundle tests: a development deployment without a
//! policy unless a test says otherwise.

use super::super::tests::{
    declaring, deployment_with, production_bundle, StateRoot, ALL_STORES, REFERENCED_LOGIN,
    REFERENCED_MCP, REFERENCED_POOL, REFERENCED_ROUTE, REFERENCED_UPSTREAM,
};
use super::*;

const CLUSTER: &str = "  state:\n    backend: postgres\n  cluster:\n    deployment_id: payments\n";

fn needs(extra: &str) -> HostNeeds {
    production_bundle(&deployment_with(extra))
        .host_needs()
        .expect("a valid bundle has host needs")
}

fn flat(extra: &str) -> Result<FlatEnvironment, Vec<&'static str>> {
    production_bundle(&deployment_with(extra)).flat_environment()
}

#[test]
fn the_defaults_need_nothing_but_a_port() {
    let found = needs("");
    assert_eq!(
        found.public.address.to_string(),
        compiler::listeners::DEVELOPMENT_LISTEN_ADDR
    );
    assert!(!found.public.tls && !found.public.client_ca && !found.public.client_crl);
    assert_eq!((found.admin, found.grpc), (None, None));
    assert!(!found.state_directory && !found.cluster && !found.login_keyring);
    assert!(found.secret_aliases.is_empty());
}

#[test]
fn a_graceful_stop_is_the_sum_of_its_phases() {
    let default = needs("").stop_milliseconds;
    let sum: u64 = STOP_SETTINGS
        .iter()
        .map(|name| {
            default_text(name)
                .expect("a default")
                .parse::<u64>()
                .expect("a number")
        })
        .sum();
    assert_eq!(default, sum);
}

#[test]
fn listener_mounts_follow_the_document() {
    let found = needs(concat!(
        "  listeners:\n",
        "    public:\n      tls: required\n      client_certificates: required\n",
        "    tls:\n      client_certificate_identity: spiffe\n",
        "    admin:\n      address: \"127.0.0.1:9090\"\n",
    ));
    assert!(found.public.tls && found.public.client_ca);
    assert!(found.public.client_certificate_required && !found.public.client_crl);
    let admin = found.admin.expect("an admin listener");
    assert_eq!(admin.address.port(), 9090);
    assert!(!admin.tls && !admin.client_ca && !admin.client_certificate_required);
}

#[test]
fn every_alias_the_deployment_names_is_listed_once() {
    for (extra, expected) in [
        (REFERENCED_UPSTREAM, vec!["zqcanary-upstream"]),
        (REFERENCED_ROUTE, vec!["zqcanary-route"]),
        (REFERENCED_POOL, vec!["zqcanary-pool-a", "zqcanary-pool-b"]),
        (REFERENCED_MCP, vec!["zqcanary-mcp"]),
        (REFERENCED_LOGIN, vec!["zqcanary-login"]),
    ] {
        let found = needs(extra);
        assert_eq!(found.secret_aliases, expected);
        // Declaring exactly those is enough to start.
        production_bundle(&deployment_with(extra))
            .bind_without_secrets(None, declaring(&expected))
            .unwrap_or_else(|_| panic!("{expected:?} should bind"))
            .expect("a plan");
    }
    let shared = REFERENCED_POOL.replace("zqcanary-pool-b", "zqcanary-pool-a");
    assert_eq!(needs(&shared).secret_aliases, ["zqcanary-pool-a"]);
}

#[test]
fn stores_need_a_state_directory_and_a_cluster_needs_its_database() {
    let stores = needs(ALL_STORES);
    assert!(stores.state_directory && !stores.cluster);
    let root = StateRoot::new("deploy");
    production_bundle(&deployment_with(ALL_STORES))
        .bind_without_secrets(Some(&root.acquire()), declaring(&[]))
        .unwrap_or_else(|_| panic!("the stores should bind"))
        .expect("a plan");

    let cluster = needs(CLUSTER);
    assert!(cluster.cluster && !cluster.state_directory && !cluster.login_keyring);
    let login = needs(&format!("{CLUSTER}{REFERENCED_LOGIN}"));
    assert!(login.login_keyring);
}

#[test]
fn the_flat_environment_is_the_settings_the_document_gives() {
    let found = flat(concat!(
        "  listeners:\n    public:\n      address: \"127.0.0.1:8080\"\n",
        "  authentication:\n    providers:\n      - name: corporate\n        type: jwt\n",
        "        issuer: https://idp.example.test\n        audience: greengateway\n",
        "  state:\n    stores: [audit, discovery]\n",
    ))
    .expect("projectable");
    let providers = &found.variables["AUTH_PROVIDERS"];
    assert!(providers.contains("https://idp.example.test"));
    // The Worker sets the container's own listener.
    assert!(!found.variables.contains_key(compiler::LISTEN_ADDR));
    assert_eq!(found.stores.len(), 2);
    assert!(found
        .stores
        .iter()
        .all(|name| catalog::field(name).is_some()));
}

#[test]
fn what_the_flat_environment_cannot_carry_is_refused_by_path() {
    for (extra, expected) in [
        (REFERENCED_UPSTREAM, vec!["/spec/upstream/url"]),
        (REFERENCED_ROUTE, vec!["/spec/upstream/routes"]),
        (REFERENCED_MCP, vec!["/spec/upstream/mcp_servers"]),
        (
            "  listeners:\n    public:\n      tls: required\n",
            vec!["/spec/listeners/public/tls"],
        ),
        (
            "  listeners:\n    admin:\n      address: \"127.0.0.1:9090\"\n",
            vec!["/spec/listeners/admin/address"],
        ),
    ] {
        assert_eq!(flat(extra).expect_err("refused"), expected);
    }
    let refused = flat(REFERENCED_LOGIN).expect_err("refused");
    assert!(LOGIN_PATHS.iter().all(|path| refused.contains(path)));
}
