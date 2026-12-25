# Deploy GreenGateway on Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Greenhat-Security/GreenGateway)

This button deploys GreenGateway as a Cloudflare Workers application backed by a Cloudflare Container. The Worker entrypoint lives in `cloudflare/src/index.ts`; the container image is built from the repository `Dockerfile`.

## Requirements

- A Cloudflare account on a Workers Paid plan with Containers available.
- A public GitHub or GitLab source repository. Cloudflare Deploy buttons do not support private source repositories.
- For manual deploys from your own machine, Docker or another Docker-compatible engine must be running because Wrangler builds and pushes the container image.

## What Cloudflare Creates

Wrangler uses `wrangler.jsonc` as the deployment source of truth. It defines:

- Worker name: `greengateway`.
- Worker entrypoint: `cloudflare/src/index.ts`.
- Container class: `GreenGatewayContainer`.
- Durable Object binding: `GREENGATEWAY_CONTAINER`.
- Container image: `./Dockerfile`.
- Container size: `basic`, with at most three containers. Raise `instance_type` for more throughput; the platform's smallest size, `lite`, has too little processor time for more than a trickle of requests.
- Preview URLs off, because each would be another public address of the same gateway.

The Worker sends every request to a singleton GreenGateway container on port `8080`. GreenGateway's `LISTEN_ADDR` is forced to `0.0.0.0:8080` so the Cloudflare container supervisor can reach it. Container supervision pings `/livez`; application traffic should use `/readyz` when deciding whether required upstream capacity is available.

## Runtime Configuration

The Worker supports environment configuration. Leave `GATEWAY_CONFIG_SOURCE`
unset or set it to `environment`. The Worker refuses `bundle` and `ledger`
with `source.mode_unavailable` and rejects an unrecognized or blank source with
`source.invalid_selector`. Leave `GATEWAY_CONFIG_BUNDLE` and `GATEWAY_STATE_DIR`
unset. Either binding, even when blank, causes `source.selector_without_mode`
in environment mode. The Worker also refuses `AUTHORITY_EVIDENCE_DURABILITY=required`
with `authority_evidence.activation_unevidenced`: the gateway refuses to start in
that mode until configuration activation is evidenced, so the Worker
refuses it before it starts a container that would exit.

The default deploy is intentionally conservative:

- `AUTH_ENABLED=true`
- `AUTH_MODE=required`
- `AUTH_EXEMPT_PATHS` unset, so probe paths and the effective `ADMIN_PREFIX` are exempt
- `RBAC_EXEMPT_PATHS` unset, so probe paths and the effective `ADMIN_PREFIX` are exempt
- `ADMIN_PREFIX=/admin`
- `EGRESS_DENY_PRIVATE_IPS=true`
- `UPSTREAM_URL=` left blank
- `SHUTDOWN_DRAIN_DELAY_MS=5000`
- `AUDIT_SQLITE_PATH=/tmp/greengateway-audit.sqlite`, the audit store of record the default `AUDIT_DURABILITY=required` needs: without one the gateway refuses to start. It is on the container's ephemeral disk, so the audit history it holds is lost when the container is replaced; see [Important Limitations](#important-limitations)

The Worker answers `/metrics` with `404`. The gateway serves its metrics without a sign-in, which suits a private network, and everything the Worker forwards is public. To expose them anyway, set the Worker variable `GATEWAY_EXPOSE_METRICS` to `true`; the Worker reads it itself and does not forward it. `/version` stays public, because the admin UI reads it before sign-in.

Set `UPSTREAM_URL` or `UPSTREAM_ROUTES` during deploy, or later in the Cloudflare dashboard, when you want GreenGateway to proxy to origin APIs. Pool JSON is forwarded unchanged after the normal GreenGateway startup validation. After the first deploy, set `GATEWAY_PUBLIC_URL` to the deployed Worker URL if you use MCP OAuth protected-resource metadata.

The wrapper forwards non-empty string Worker variables and secrets whose names match GreenGateway configuration keys from `.env.example`, except:

- `LISTEN_ADDR`, because Cloudflare must reach the container on port `8080`.
- `ADMIN_LISTEN_ADDR`, because this one-click Worker exposes a single container port. Leave the admin surface on `ADMIN_PREFIX` for Cloudflare deploys.
- the inbound TLS settings (`TLS_CERT_FILE`, `TLS_KEY_FILE`, `ADMIN_TLS_CERT_FILE`, `ADMIN_TLS_KEY_FILE`, `TLS_MIN_VERSION`, `TLS_HANDSHAKE_TIMEOUT_MS`, `TLS_MAX_CONCURRENT_HANDSHAKES`), because Cloudflare terminates TLS at its edge and reaches the container over plain HTTP/1.1. There is also nowhere to mount a certificate and key in this deployment shape.
- the gRPC settings (`GRPC_LISTEN_ADDR`, `GRPC_MAX_CONCURRENT_STREAMS`, `GRPC_MAX_METADATA_BYTES`), because **Cloudflare Containers can never carry gRPC**. See [gRPC cannot work on Cloudflare Containers](#grpc-cannot-work-on-cloudflare-containers) below.
- the client-certificate settings (`CLIENT_CERT_MODE`, `CLIENT_CERT_CA_FILE`, `CLIENT_CERT_CRL_FILE`, `CLIENT_CERT_IDENTITY_SOURCE`, `ADMIN_CLIENT_CERT_MODE`, `ADMIN_CLIENT_CERT_CA_FILE`, `ADMIN_CLIENT_CERT_CRL_FILE`), because the edge terminates the client's TLS connection, so a client certificate never reaches the container. Forwarding `CLIENT_CERT_MODE=required` would refuse every request.

The [configuration field catalog](../configuration-catalog.json) marks every setting forwarded or excluded, with the reason for each exclusion above, and an automated parity test (`gateway/tests/env_example.rs`) holds the forwarding allowlist to the forwarded settings and this list to the excluded ones, so a newly supported key cannot silently be omitted. `SHUTDOWN_DRAIN_DELAY_MS`, `SHUTDOWN_TIMEOUT_MS`, and `AUDIT_DRAIN_TIMEOUT_MS` are forwarded; keep their sum within the Cloudflare container termination budget used by the selected platform plan. `AUDIT_DURABILITY` and `AUDIT_DURABILITY_TIMEOUT_MS` are forwarded too; see [the configuration reference](../configuration.md#audit_durability). So are `AUTHORITY_EVIDENCE_DURABILITY` and the standalone delivery settings `AUTHORITY_EVENT_SINK`, `AUTHORITY_EVENT_FORMAT`, `AUTHORITY_EVENT_FILE`, `AUTHORITY_PSEUDONYM_KEY_ALIAS` and `AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS`; the Worker refuses `AUTHORITY_EVIDENCE_DURABILITY=required` itself (above), and forwards `best_effort`. A `file` sink on this deployment writes to the container's ephemeral disk, like the audit store, so prefer `log` and collect the container's log stream; see [the configuration reference](../configuration.md#authority_event_sink).

Secrets such as OIDC client secrets should be configured as Worker secrets or embedded inside a secret-backed `AUTH_PROVIDERS` value, not committed to the repository.

### Secret files

Some settings take the path of a protected file and never the secret itself, and this deployment has no volume to mount one on. `GATEWAY_SECRET_FILES` and `GATEWAY_SECRET_FILES_DIR` fill that gap: the gateway writes the files each time the container starts, readable only by its own account, and then starts again without the variables. See [the configuration reference](../configuration.md#gateway_secret_files) for the format and limits.

Set the first as a Worker secret, which prompts for the value, and the second as a variable:

```sh
npx --no-install wrangler secret put GATEWAY_SECRET_FILES
```

```json
"GATEWAY_SECRET_FILES_DIR": "/tmp/greengateway-secrets"
```

Keyring settings can then name files in that directory through `CONNECTION_SECRETS_ROOT`. Use `{"base64": "..."}` for a 32-byte key. Cloudflare limits the size of one secret, so keep the set small. This provides the files, not durable storage; for state that outlives the container, use [cluster mode](#cluster-mode-with-postgresql).

### Cluster mode with PostgreSQL

`STATE_BACKEND=postgres` keeps policy, tools, Connections, service tokens, admin sessions and the audit record in PostgreSQL, so they outlive the container. The Worker forwards the setting and every other one cluster mode reads. Cloudflare provides no PostgreSQL itself, so bring your own, with a certificate the gateway can verify, and read [the PostgreSQL deployment guide](postgres.md) first. The container opens ordinary TCP connections to it: connect straight to the writable primary, not through a pooler or Hyperdrive.

1. Create the database, its two roles and its grants as [the guide](postgres.md) describes, and run `gateway migrate up` with the migration role from a machine of your own that has a gateway build of the same version. The container only checks the schema. Do not give it the migration role, and leave `DATABASE_AUTO_MIGRATE` unset. A new deployment also needs its policy imported, as in [the cutover runbook](cutover.md).
2. Put the serving role's connection string and the keyring keys in `GATEWAY_SECRET_FILES`, for example:

   ```json
   {
     "database-url": { "text": "postgresql://<serving role>:<password>@<host>:5432/<database>" },
     "rate-limit.primary": { "base64": "<32 random bytes, base64>" }
   }
   ```

3. Set the variables that name them, and remove `AUDIT_SQLITE_PATH` and any other `*_SQLITE_PATH`, because cluster mode refuses a local store beside PostgreSQL:

   ```json
   "GATEWAY_SECRET_FILES_DIR": "/tmp/greengateway-secrets",
   "STATE_BACKEND": "postgres",
   "DEPLOYMENT_ID": "<a stable name for this deployment>",
   "DATABASE_URL_FILE": "/tmp/greengateway-secrets/database-url",
   "CONNECTION_SECRETS_ROOT": "/tmp/greengateway-secrets",
   "RATE_LIMIT_KEYRING": "[{\"id\":\"rate-v1\",\"file\":\"rate-limit.primary\",\"role\":\"primary\"}]"
   ```

   Admin login needs `ADMIN_LOGIN_KEYRING` in the same form. If the database's certificate comes from a private authority, add its PEM as another file and name it in `DATABASE_TLS_CA_FILE`.

Cluster mode has not been qualified on Cloudflare yet; treat it as evaluation until [a qualification run](qualification.md) says otherwise.

### Several containers

The Worker sends every request to one container, which sleeps after ten idle minutes. In cluster mode you can run more, for capacity and so that one can stop without an outage:

```json
"GATEWAY_CONTAINER_INSTANCES": "2"
```

The value is a whole number from 1 to 20, at or below `max_instances` in `wrangler.jsonc`. The Worker reads it itself and does not forward it. Above 1 it refuses to serve unless `STATE_BACKEND` is `postgres`, because standalone containers would each keep their own policy, sessions, rate limits and audit record.

- Each request goes to a randomly chosen container whose `/readyz` answers `200`. The Worker reuses an answer for two seconds, so a container that has just failed can still be chosen for that long, and it does not send a failed request again. When none is ready, the request goes to the first choice and gets that container's own answer.
- The containers stay up instead of sleeping, so you pay for them continuously. Each starts when the Worker first tries it, and one that stops starts again when the Worker next tries it. After you lower the count, a container that is no longer used goes to sleep once it has been idle for ten minutes.
- Every container opens its own connection pool. Size `DATABASE_POOL_MAX` for the whole set, as [pool sizing](pool-sizing.md) describes.
- Keep `SHUTDOWN_DRAIN_DELAY_MS` at the `5000` that `wrangler.jsonc` sets. A container that is asked to stop goes on serving for that long, and the gateway's own default of `1000` is shorter than the two seconds the Worker reuses a readiness answer.
- There is no automatic scaling, and Cloudflare chooses where each container runs. Changing the count is a deploy.

These values are passed to the container when it starts. If you change a Worker variable after the container is already running, redeploy or restart the container before relying on the new value.

### Blank values

The wrapper forwards a binding only when it is a string that is not empty or whitespace-only, so a blank Worker variable reaches the container as unset. GreenGateway itself distinguishes the two (see the [configuration compiler contract](../architecture/configuration-compiler.md#blank-values)), so a blank value can mean something different here than in a native deployment:

- For most settings, blank already means unset, and nothing changes.
- For the settings whose blank value GreenGateway refuses at startup, such as `AUTH_ENABLED` or `ADMIN_PREFIX`, the documented default applies instead of a startup failure.
- For `AUTH_EXEMPT_PATHS`, `RBAC_EXEMPT_PATHS`, `CSRF_EXEMPT_PATHS`, and `VALIDATION_ALLOWED_CONTENT_TYPES`, natively a blank value is an empty list that replaces the default. Through the wrapper the default applies instead. To clear one of these lists on Cloudflare, set it to `,`: the value is not blank, so the wrapper forwards it, and GreenGateway ignores empty list entries, so it reads an empty list. Clearing an exemption list also removes the probe routes from it, `/livez` included, which the container supervisor pings; to keep a probe exempt, list it explicitly instead of clearing the list.

### Client IP attribution

A caller's connection terminates at Cloudflare's edge, so the connection the container accepts is opened by the Durable Object. Every request therefore reaches the gateway from the same peer address.

The Worker recovers the real caller by translating Cloudflare's `cf-connecting-ip` into `x-forwarded-for` and `x-real-ip` on the container subrequest. It **sets** both rather than appending, and strips them when the edge supplies no address, so a caller-supplied value can never be mistaken for one Cloudflare vouched for.

That is necessary but not sufficient. GreenGateway ignores forwarded headers unless the connection peer is inside a configured trusted CIDR, and `TRUST_PROXY_HEADERS` is `false` by default. **Until you set `TRUST_PROXY_HEADERS=true` and a `TRUSTED_PROXY_CIDRS` value covering the container-runtime peer address, every caller shares one client identity.** The consequences are concrete:

- Pre-auth rate limiting keys on `ip:{client_ip}`, so all callers share a single bucket. One client exceeding `RATE_LIMIT_WRITE_RPS` returns HTTP 429 to everyone else — an unauthenticated, whole-deployment denial of service that the per-IP design exists to prevent.
- The pending-login store's per-IP cap is likewise shared, so one client can exhaust admin SSO logins for all operators.
- Audit and observation records attribute every request to the same address.

Both variables are forwarded by the wrapper. Determine the peer CIDR for your deployment rather than copying one: open an event of a known caller on the admin UI's Logs page, read its `source_ip`, and confirm it changes per caller once the CIDR is set. On one deployment, on 25 December 2026, the peer was `10.1.0.0`, before and after a container restart, so `10.1.0.0/32` was enough there. With a single container, a deploy that changes only variables may leave the running container in place; the new values then apply once it has slept, after ten minutes without requests, and started again. Setting `TRUSTED_PROXY_CIDRS` wider than the actual peer range would let a caller that can reach the container directly spoof its own identity, so keep it as narrow as the observed peer address allows.

### Configuration changes and recovery

The one-click Worker starts the singleton gateway from Worker variables and secrets. Keep the approved configuration and its bindings in your deployment system.

| Operation | One-click deployment |
| --- | --- |
| Apply or roll back a durable gateway configuration revision | Unsupported. The container has no persistent configuration ledger. To roll back, redeploy the previous Worker configuration with the corresponding secrets and restart the container. |
| Mount a bundle as read-only configuration | Unsupported. The Worker rejects the `bundle` selector before starting the container. You can validate a proposed bundle offline and configure the supported Worker bindings for this deployment. |
| Back up or restore gateway state across container replacement | Unsupported. The writable disk is ephemeral. The `ggctl backup` commands operate on a state directory or archive on the machine running the CLI. They cannot target a Worker URL. |

A redeploy restores configuration choices. Any audit history or SQLite records kept on the container's writable disk are lost when it is replaced. The [standalone recovery guide](standalone-disaster-recovery.md) covers deployments with a persistent state directory.

### Connections storage and secret providers

The wrapper recognizes all four Connections storage and secret settings:

- `CONNECTIONS_SQLITE_PATH`
- `CONNECTION_SECRETS_ROOT`
- `CONNECTION_SECRET_ALIASES`
- `CONNECTION_LOCAL_SECRET_KEYRING`

It forwards each setting unchanged only when the corresponding Worker binding is a non-empty string. Unset, empty, whitespace-only, and non-string bindings are omitted, so GreenGateway's fail-closed startup validation and disabled defaults remain authoritative.

Forwarding a path does not create storage or a mount. The one-click deployment provides neither a durable filesystem location for `CONNECTIONS_SQLITE_PATH` nor a secure secret mount for `CONNECTION_SECRETS_ROOT`. Therefore, leave `CONNECTIONS_SQLITE_PATH`, `CONNECTION_SECRETS_ROOT`, and `CONNECTION_LOCAL_SECRET_KEYRING` unset on the standard one-click deployment. In that state, managed Connection mutations and encrypted-local-secret operations remain unavailable, while legacy upstream configuration is exposed only through its read-only Connection projections. Do not enable managed mutations until the deployment supplies a durable SQLite location whose database, WAL, and SHM files survive container replacement. Do not enable encrypted local secrets until it also supplies a private mount for every keyring file and a tested backup/restore procedure.

`CONNECTION_SECRET_ALIASES` contains locators, not secret values. File aliases have the same secure-mount requirement. Environment aliases have an additional wrapper limitation: the forwarding allowlist is exact and does not dynamically forward an arbitrary variable named by an alias, such as `GGW_BILLING_TOKEN`. Setting that Worker secret alongside the alias does not make it available inside the container. Keep environment aliases disabled on this wrapper unless a future deployment integration explicitly and safely maps the referenced secret binding into the container. Never place the resolved secret value inside `CONNECTION_SECRET_ALIASES`, `wrangler.jsonc`, a public Worker variable, an image layer, or source control.

If a custom Cloudflare deployment supplies durable storage or a secure mount outside this repository's one-click wrapper, validate its lifecycle against container replacement and rollback before configuring the corresponding paths. A redeploy, restart, eviction, platform replacement, or the configured automatic sleep after 10 minutes of idleness starts the next container with a fresh writable disk. Losing `connections.sqlite` loses managed configuration; losing a keyring file while encrypted rows remain causes startup or secret resolution to fail closed.

### gRPC cannot work on Cloudflare Containers

This is a structural limitation of the deployment shape, not a configuration gap, and no setting changes it.

gRPC over HTTP/2 requires the client's HTTP/2 connection preface to reach the gateway. On this deployment it never can. Cloudflare terminates the client connection at its edge, and the Durable Object opens its own connection to the container over plain HTTP/1.1 — the same reason the inbound TLS settings are not forwarded. The gRPC listener would sit on a port nothing ever speaks HTTP/2 to.

So `GRPC_LISTEN_ADDR` is deliberately **not** forwarded by the wrapper, alongside `LISTEN_ADDR` and the inbound TLS settings. A forwarding entry that cannot work is worse than an absent one: it invites the configuration it silently breaks. Setting the variable in the Cloudflare dashboard has no effect.

To proxy gRPC through GreenGateway, run it somewhere the container is reached over HTTP/2 directly — behind nginx `grpc_pass`, Envoy, or an equivalent terminator that re-originates h2c. See [docs/deployment/grpc.md](grpc.md).

## Important Limitations

- Cloudflare Containers use an ephemeral container filesystem by default. GreenGateway settings such as `AUDIT_SQLITE_PATH`, `DISCOVERY_SQLITE_PATH`, `PRINCIPAL_SQLITE_PATH`, `SERVICE_TOKEN_SQLITE_PATH`, and `CONNECTIONS_SQLITE_PATH` can work for evaluation, but their contents are lost on container replacement unless the deployment explicitly supplies durable storage. A redeploy must be treated as potential state loss, not as a persistence mechanism. [Cluster mode](#cluster-mode-with-postgresql) keeps that state in PostgreSQL instead.
- The default `AUDIT_SQLITE_PATH` above lets the gateway wait for each authentication and authorization record to commit before acting on it, and refuse the request with `503 audit_unavailable` when it cannot, but the committed records live only as long as the container. Treat a container replacement as the loss of that audit history, collect stdout if you need the events beyond it, and do not read this deployment's audit store as a durable record. Setting `AUDIT_DURABILITY=best_effort` does not make it more durable; it only stops the gateway waiting for the record.
- File-backed settings such as `POLICY_FILE`, `TOOLS_FILE`, `OPENAPI_SPEC_PATH`, `CONNECTION_SECRETS_ROOT`, CA bundles, and mTLS client identities must point at files that exist inside the image or are otherwise created at runtime. The one-click wrapper does not create a secure mount; [Secret files](#secret-files) covers small protected files. A plain or secret Worker variable is not a mounted private-key file; do not put PEM key material, local encryption keys, or resolved Connection secrets in `wrangler.jsonc`, public variables, image layers, or inline route JSON.
- The one-click wrapper does not expose `ADMIN_LISTEN_ADDR`; use the shared `ADMIN_PREFIX` surface with normal authentication/RBAC.
- The one-click wrapper does not expose the inbound TLS settings; TLS is terminated by Cloudflare and the container is reached over HTTP/1.1.
- **gRPC cannot work on this deployment at all.** The container is reached over HTTP/1.1, so no HTTP/2 connection preface ever arrives. `GRPC_LISTEN_ADDR` is not forwarded and setting it has no effect.
- Per-IP limits are inert until proxy-header trust is configured. See [Client IP attribution](#client-ip-attribution); without it a single caller can rate-limit the whole deployment.
- GreenGateway 2.0 is a release candidate. Treat the one-click deploy path as a fast evaluation path, not a production hardening guide.
- The first container deploy may return Worker errors for several minutes while Cloudflare finishes provisioning container capacity.

## Manual Deploy

To take the settings from a [configuration bundle](../configuration-bundles.md), run [`ggctl deploy render --target cloudflare`](../ggctl.md#deploy-render) first and follow the `README.md` it writes.

```sh
node scripts/npm-script-policy.mjs install .
npx --no-install wrangler login
npm run deploy
```

Check the deployed gateway:

```sh
curl https://<worker-name>.<your-workers-subdomain>.workers.dev/startupz
curl https://<worker-name>.<your-workers-subdomain>.workers.dev/readyz
```

Expected response:

```json
{"status":"started"}
{"status":"ready"}
```

The embedded admin UI is available at:

```text
https://<worker-name>.<your-workers-subdomain>.workers.dev/admin
```

## References

- [Cloudflare Deploy buttons](https://developers.cloudflare.com/workers/platform/deploy-buttons/)
- [Cloudflare Containers getting started](https://developers.cloudflare.com/containers/get-started/)
- [Cloudflare Container interface](https://developers.cloudflare.com/containers/container-class/)
- [Cloudflare container environment variables and secrets](https://developers.cloudflare.com/containers/examples/env-vars-and-secrets/)
- [Cloudflare Container lifecycle and ephemeral disk](https://developers.cloudflare.com/containers/platform-details/architecture/)
