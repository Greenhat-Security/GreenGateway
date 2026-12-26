# Configuration

Every setting of the gateway, by environment variable. To set one up from the start, follow [Protect your API](protect-an-api.md).

## Settings most deployments need

This is enough to put one gateway in front of one API. Everything else has a default:

```ini
GATEWAY_PUBLIC_URL=https://gateway.example.com
UPSTREAM_URL=http://orders-api:8080
AUTH_PROVIDERS=[{"name":"company","type":"jwt","issuer":"https://id.example.com","audience":"greengateway"}]
POLICY_FILE=/state/policy.json
AUDIT_SQLITE_PATH=/state/audit.sqlite
DISCOVERY_SQLITE_PATH=/state/discovery.sqlite
PRINCIPAL_SQLITE_PATH=/state/principals.sqlite
SERVICE_TOKEN_SQLITE_PATH=/state/service-tokens.sqlite
POLICY_HISTORY_SQLITE_PATH=/state/policy-history.sqlite
```

| Setting | What it does |
| --- | --- |
| [`GATEWAY_PUBLIC_URL`](#gateway_public_url) | The address callers use |
| [`UPSTREAM_URL`](#upstream_url), or [`UPSTREAM_ROUTES`](#upstream_routes) for several | Where requests go |
| [`AUTH_PROVIDERS`](#auth_providers) | Who may sign in, and how tokens are checked |
| [`ROLES_CLAIM`](#roles_claim) | Which token claim holds a caller's roles |
| [`POLICY_FILE`](#policy_file) | What each role may do |
| [`ADMIN_LOGIN_PROVIDER`](#admin_login_provider) and [`ADMIN_SESSION_MODE`](#admin_session_mode) | Browser sign-in to the admin UI |
| [`AUDIT_SQLITE_PATH`](#audit_sqlite_path) | Where the audit log is kept |
| [`DISCOVERY_SQLITE_PATH`](#discovery_sqlite_path), [`PRINCIPAL_SQLITE_PATH`](#principal_sqlite_path), [`SERVICE_TOKEN_SQLITE_PATH`](#service_token_sqlite_path) and [`POLICY_HISTORY_SQLITE_PATH`](#policy_history_sqlite_path) | Turn on traffic discovery, the identity list, service tokens and policy history |
| [`TRUST_PROXY_HEADERS`](#trust_proxy_headers) and [`TRUSTED_PROXY_CIDRS`](#trusted_proxy_cidrs) | Real client addresses behind a load balancer |
| [`STATE_BACKEND`](#state_backend) and [`DATABASE_URL_FILE`](#database_url_file) | PostgreSQL, for several replicas |

**Sections:** [source](#source-selection) · [listeners and TLS](#listeners-and-tls) · [admin UI](#admin-ui-and-sign-in) · [audit and shutdown](#audit-and-shutdown) · [discovery](#traffic-discovery-and-identities) · [Connections](#connections-and-secrets) · [signals and schemas](#signals-payload-capture-and-schemas) · [policy file](#policy-file) · [tools](#tools-and-mcp-servers) · [policy history and approval](#policy-history-tests-and-approval) · [request limits](#request-limits) · [authentication](#authentication) · [tool runtime](#tool-runtime) · [CSRF](#csrf) · [upstreams](#upstreams) · [outbound requests](#outbound-requests) · [database and cluster](#database-and-cluster) · [authority evidence](#authority-evidence) · [admin API and other reference pages](#admin-api-and-other-reference-pages)

## How settings are read

After reading the three source selectors, the gateway uses the [field catalog](configuration-catalog.json) to identify settings that conflict with bundle or ledger mode. In environment mode it reads the cataloged settings in order. The catalog documents each setting's type, bounds, default, blank-value behavior, sensitivity, applicable state backends, bundle mapping and Cloudflare support, and [configuration-catalog.md](configuration-catalog.md), generated from it, lists each setting's reload class, bundle or ledger source, conflict rule and Cloudflare forwarding. Tests check the catalog against the compiler and the defaults and ranges in this reference.

In environment mode the gateway compiles these settings once, before it opens a file, store, or connection. Every problem is reported in one pass, in the order the settings are read, and a configuration with any problem starts nothing: the gateway prints the problems and exits with status 1.

A path or host name is not checked while compiling, so a missing file or an unreachable issuer fails startup later, when the gateway opens or contacts it. Unset and empty are different inputs: for most settings an empty or whitespace-only value is the same as unset, for some it is refused, and for `AUTH_EXEMPT_PATHS`, `RBAC_EXEMPT_PATHS`, `CSRF_EXEMPT_PATHS`, and `VALIDATION_ALLOWED_CONTENT_TYPES` it is an empty list that replaces the default.

The [configuration compiler contract](architecture/configuration-compiler.md) describes what is read, what is validated, how secret material is carried, and what compiling never does.

## Source selection

### GATEWAY_CONFIG_SOURCE

Selects `environment`, `bundle` or `ledger`. In bundle mode the gateway [starts from the mounted bundle](configuration-bundles.md#starting-from-a-bundle), and refuses every environment setting the bundle replaces. In ledger mode it [starts from the desired revision](configuration-ledger.md#starting-from-the-ledger) of the ledger in `GATEWAY_STATE_DIR`, by the same rules. See [source diagnostics](ggctl.md#source-diagnostics).

Default: `environment` when unset. An empty value is invalid.

### GATEWAY_SECRET_FILES

Secret files for the gateway to write before it reads any configuration. It is for a platform that can give a container secrets only as environment variables, such as [Cloudflare Containers](deployment/cloudflare.md#secret-files). Where a file can be mounted, mount it and leave this unset. The value is itself a secret.

Default: unset.

Format and validation: a JSON object of 1 to 16 files by name. Each file is `{"text": "..."}` for text such as a database URL, or `{"base64": "..."}` (standard, padded) for binary material such as a 32-byte keyring key. A name is 1 to 64 letters, digits, dots, dashes or underscores and starts with a letter or digit. A file holds 1 byte to 64 KiB. A repeated name, an unknown member or any other shape is refused, and no refusal quotes the value.

The gateway writes each file with mode `0400` beneath `GATEWAY_SECRET_FILES_DIR` and then replaces itself with the same command without either variable, so the process that serves does not have them in its environment. This applies to every command except `gateway healthcheck`. Settings then name the files as they would name mounted ones, for example `DATABASE_URL_FILE=/tmp/greengateway-secrets/database-url`, and every check on a mounted file still applies. The variable remains visible to whoever can read the container's own configuration on the platform. It needs a Unix host; on Windows the gateway refuses to start with it. See [ADR-0010](adr/0010-secret-files-from-the-environment.md).

### GATEWAY_SECRET_FILES_DIR

The directory `GATEWAY_SECRET_FILES` are written to. The two are set together: either one alone stops startup.

Default: unset.

Format and validation: an absolute path whose parent exists. The gateway creates the directory with mode `0700`, or uses one that exists if it is the gateway account's own, is not a symbolic link and grants group and other nothing. A file of the same name from an earlier start is replaced, and other files there are left alone.

### GATEWAY_CONFIG_BUNDLE

Bundle directory. Required in bundle mode. Environment and ledger modes refuse any assignment, including an empty value.

Default: unset.

### GATEWAY_STATE_DIR

Standalone state directory. Ledger mode requires it. Native bundle startup requires an existing directory when the deployment enables standalone stores and refuses the locator otherwise. The gateway locks the directory until it exits. Environment mode refuses any assignment. A supplied path must be non-empty.

Default: unset.

## Listeners and TLS

### LISTEN_ADDR

The socket address the gateway binds to when it starts.

Default: `0.0.0.0:8080`

Format and validation: must be an IP address and port, such as `127.0.0.1:8080`, `0.0.0.0:8080`, or `[::1]:8080`. Non-Unicode values and invalid socket addresses are rejected during configuration loading.

This listener and `ADMIN_LISTEN_ADDR` serve HTTP/1.1. A connection has 75 seconds to deliver a complete request head, and one that stays idle between requests is closed after the same 75 seconds. Neither limit is configurable. The clock does not run while a request is handled, while a response streams, or on a WebSocket.

A load balancer that reuses connections must give up on an idle one first, or it can send a request into a connection that is closing: set its backend idle timeout below 75 seconds, which is already the default of many (60 seconds is common). There is no limit on the number of connections, so set one in front of a gateway that is reachable from the internet.

### ADMIN_LISTEN_ADDR

Optional socket address for serving the gateway admin UI and control-plane API on a separate listener.

Default: empty, which serves the admin surface on `LISTEN_ADDR` with the data-path routes, matching the single-listener default.

Format and validation: unset, empty, or whitespace-only values disable split-listener mode. Non-empty values must be an IP address and port, such as `0.0.0.0:8080`, using the same validation as `LISTEN_ADDR`. When set, `ADMIN_LISTEN_ADDR` must differ from `LISTEN_ADDR`.

When set, GreenGateway starts two listeners in the same process. `LISTEN_ADDR` serves `/health`, `/livez`, `/startupz`, `/readyz`, `/version`, `/metrics`, and the reverse proxy fallback when `UPSTREAM_URL` is configured. `ADMIN_LISTEN_ADDR` serves the admin UI at `ADMIN_PREFIX` and admin APIs under `/v1{ADMIN_PREFIX}`. The same security middleware stack applies to both listeners; only the route sets differ.

The deployment probes are exact, gateway-owned `GET`/`HEAD` routes on the data listener. They never fall through to an upstream and their handlers read cached process state only:

- `/livez` returns `200` while the process is running, including while it is draining.
- `/startupz` returns `503` until listener startup completes, then remains `200` for the lifetime of the process.
- `/readyz` returns `200` only while the process accepts work, configured security storage is healthy, and every upstream pool configured with `required_for_readiness:true` has at least `minimum_healthy` eligible endpoints. It returns `503` while starting, while draining, when security storage is unavailable, or when a required pool lacks capacity. Pools not marked as required do not affect readiness.

In standalone SQLite mode, configured service-token, Connection, and policy-history databases receive a background committed write check every 15 seconds. The check updates one reserved `gateway_storage_canary` row, reads it back after commit, and never creates a missing database. Lock contention waits at most 500 ms per store. HTTP probes only read the cached result; a failed check or a result older than 45 seconds returns `503` with `storage_unavailable`. Recovery needs no incoming traffic. This proves a small write can commit now; it cannot reserve disk space for future writes.

Monitor filesystem capacity alongside readiness. Readiness does not check the audit store. Under the default `AUDIT_DURABILITY=required` (below) an audit store that cannot commit refuses authenticated and authorized requests with `503 audit_unavailable` while `/readyz` stays `200`; with `AUDIT_DURABILITY=best_effort`, audit-only failures do not refuse traffic. Either way, alert on audit health, refusal and loss metrics.
- `/health` remains a backward-compatible `200` aggregate response. Detailed per-pool and per-endpoint state remains available only from the protected admin status endpoint.

Probe bodies contain only aggregate state and stable reason categories; they do not expose upstream URLs, endpoint topology, credentials, or internal errors. The default authentication, RBAC, and CSRF exemptions include all four probe routes. Setting an exempt-path variable explicitly replaces that default, so operators using explicit lists should retain the probes needed by their orchestrator.

### GRPC_LISTEN_ADDR

Optional socket address for the transparent gRPC (HTTP/2) listener added by issue #257.

Default: empty, which means **no HTTP/2 server is constructed at all**. gRPC proxying is opt-in twice over: this address must be set, and each route that may carry gRPC must declare an `UPSTREAM_ROUTES[].grpc` policy block. A route without one is refused with `UNIMPLEMENTED` rather than proxied with invented limits.

Format and validation: unset, empty, or whitespace-only values disable the listener. A non-empty value must be an IP address and port, such as `0.0.0.0:8080`, and must differ from both `LISTEN_ADDR` and `ADMIN_LISTEN_ADDR`. A shared address is rejected at startup rather than resolved: this listener speaks HTTP/2 and nothing else, while `LISTEN_ADDR` and `ADMIN_LISTEN_ADDR` refuse an HTTP/2 connection preface, so one of the two would simply never answer.

**Why a third listener.** The data and admin listeners serve HTTP/1.1 only. With `ADMIN_LISTEN_ADDR` unset — the default — the admin API shares the data listener's socket, so an HTTP/2 mode on that listener would put h2c on the admin surface for every default deployment. The gRPC listener is therefore a separate socket with its own HTTP/2 server and its own bounds, and the other two listeners are unchanged: they still answer an HTTP/2 preface by closing the connection.

**Deployment.** The listener speaks h2c prior knowledge over plaintext. Front it with something that terminates client TLS and re-originates h2c — nginx `grpc_pass`, Envoy, or an equivalent. See [docs/deployment/grpc.md](deployment/grpc.md), which also records the deployments where gRPC cannot work at all.

The gRPC listener runs the identical middleware stack as the data listener: authentication, rate limiting, CSRF, request validation, route classification, RBAC, and direct policy, in the same order. Two things differ, and both are narrowings. Request validation is given the gRPC media types (`application/grpc`, `application/grpc+proto`, `application/grpc+json`) as its allow-list instead of `VALIDATION_ALLOWED_CONTENT_TYPES`. And the router carries no admin routes and no probe routes — its only route is the gRPC proxy.

Because CSRF protection applies to the whole router, a gRPC call must carry a bearer credential in `authorization` metadata, be on a `CSRF_EXEMPT_PATHS` entry, or run with `CSRF_ENABLED=false`. This is the same rule non-browser HTTP clients already follow on the data listener.

### GRPC_MAX_CONCURRENT_STREAMS

Maximum concurrent HTTP/2 streams the gRPC listener will carry on one connection.

Default: `100`. Range: 1 to 10000.

This is the single most load-bearing inbound bound the gateway has, because it multiplies: one accepted TCP connection becomes up to this many concurrent in-flight calls, so the real inbound ceiling is this value times the connection cap. It is deliberately half of hyper's own default of 200.

Per-route and per-endpoint call ceilings are configured separately in `UPSTREAM_ROUTES[].grpc`, and admission runs before any DNS resolution or connection acquisition.

### GRPC_MAX_METADATA_BYTES

Maximum decoded size, in bytes, of one gRPC request's metadata (its HTTP/2 header list).

Default: `16384`, which matches hyper's own default. Range: 1024 to 1048576.

Raise it for callers that carry large bearer tokens or tracing metadata. The number of metadata entries is bounded separately by `UPSTREAM_ROUTES[].grpc.max_metadata_entries`, because a byte budget does not constrain a count.

### TLS_CERT_FILE

Optional path to the PEM certificate chain that terminates TLS on `LISTEN_ADDR`, leaf certificate first. More than one path may be given as a comma-separated list, positionally paired with `TLS_KEY_FILE`, which turns on SNI selection on that listener.

Default: empty, which serves the data listener as plaintext HTTP/1.1 exactly as it is served today.

Format and validation: unset, empty, or whitespace-only values leave the listener plaintext. A non-empty value is a comma-separated list of one or more paths with no empty entry -- an empty entry would silently shift every later certificate/key pairing by one, so it fails startup instead of being skipped. The two lists must name exactly one key per certificate chain; a count mismatch fails startup. Each entry must name a readable regular file containing at least one PEM `CERTIFICATE` section, and the pair of settings must be set together; setting one without the other fails startup rather than quietly serving plaintext on a listener an operator believes is protected.

Every entry is read once at startup with a 1 MiB bound. A certificate file that also contains a `PRIVATE KEY` section is rejected, because a key concatenated into the certificate file inherits the certificate's permissions and a certificate is the one half of the pair operators reasonably mount world-readable.

Paths containing commas cannot be expressed; nothing else about a single-path value changes, and a deployment that sets exactly one path gets byte-for-byte the behaviour it had before lists existed.

Each file's directory is opened as a capability root and the leaf is read through the same bounded reader that resolves connection secrets, so symlink resolution is confined beneath that directory and a link pointing outside it fails closed. A Kubernetes Secret volume is supported as published: the kubelet's atomic writer exposes each leaf as a relative symlink into a `..data` directory, and that shape loads.

**Certificate files are watched after startup.** When the files named by `TLS_CERT_FILE`/`TLS_KEY_FILE` change -- rewritten in place, atomically replaced by a rename, or rotated by the kubelet flipping the `..data` symlink they resolve through -- the listener reloads them for new connections without a restart, and established connections are untouched: a reload swaps only what future TLS handshakes are served, so an in-flight request or a long-lived keep-alive connection keeps serving on the connection it already has.

Validation on reload is exactly validation at startup -- parse, size, permissions, the key-matches-leaf pairing, and the SNI name rules over the whole set -- through the same code path, so nothing can be served after a reload that startup would have refused.

When the new material fails any of those checks the listener keeps serving the last good chains, which is the fail-closed direction: a broken rotation degrades to "the certificate is not yet renewed", never to "the listener is down" or "the gateway serves nothing". Every outcome is observable: `inbound_tls.reloaded` and `inbound_tls.reload_failed` audit events and the `inbound_tls_reloads_total{listener,outcome}` counter, where `outcome="rejected"` on a listener whose certificate expires soon is the alert to raise. There is no retry schedule -- one change is one reload attempt -- and `SIGHUP` triggers a reload attempt on Unix.

The file watcher also emits a liveness heartbeat: `inbound_tls_watch_heartbeats_total{listener}` advances every few seconds while the watching task is running, so a watcher that has died -- after which certificate reloads silently stop -- is distinguishable from simply unchanging certificate files; a flat heartbeat alongside an approaching expiry is the second alert to raise (the first being `outcome="rejected"`).

The watcher's name set is fixed when it starts: it watches the paths as they were first seen, plus the first component of a symlinked leaf's relative target so the kubelet's `..data` flip is detected, so a volume that changes its *shape* mid-flight -- plain files becoming projected symlinks, or an absolute symlink target -- needs a restart to be watched.

Reloads never touch anything except the server certificate chains: the client-certificate CA bundle and CRL are read once at startup regardless, session resumption settings are startup decisions, and ALPN stays `http/1.1`.

**SNI selection with more than one chain.** The DNS subject alternative names on each chain's leaf are the server names that chain answers to, read by the same certificate parser that verifies chains, lower-cased for ASCII, and the subject CN is deliberately not consulted: it is deprecated for name matching and can disagree with the SANs.

A caller naming a server an exact name claims gets that chain; otherwise a wildcard claim (`*.example.com`) matches exactly one further label, so it serves `a.example.com` and neither `a.b.example.com` nor `example.com`; an exact claim beats a wildcard that would also cover the name; and everything else -- a client that sends no server name, a name nothing claims -- is served by the *first* chain in the list, which is therefore the listener's default.

A caller whose name selects no chain it trusts simply fails its own certificate verification against the served default; the gateway does not refuse the handshake for an unrecognised name. Two chains claiming the same name, or the same wildcard, is a configuration whose selection could never be honest, so it fails startup naming the duplicated name -- as does a later chain that presents no DNS SANs at all, because no server name could ever select it (only the first chain may be nameless).

IP SANs and URI SANs do not participate, because SNI carries DNS names only; a name that is neither a valid DNS name nor a valid wildcard name -- `a.*.b`, `*foo.b` -- is unclaimable and a chain carrying only such names is nameless in the same way.

The whole set reloads as a unit: a rewrite of the files replaces the entire list, and the SNI rules are re-checked over the new set before it is served.

Certificate or key material that is missing, unreadable, malformed, mismatched, or unsafely permissioned prevents startup. There is no fallback to plaintext.

### TLS_KEY_FILE

Optional path to the PEM private key matching `TLS_CERT_FILE`. PKCS#8 (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`), and SEC1 (`EC PRIVATE KEY`) encodings are all accepted. Like `TLS_CERT_FILE` it accepts a comma-separated list, whose entries pair positionally with the certificate list and must equal it in length.

Default: empty, which serves the data listener as plaintext HTTP/1.1.

Format and validation: as for `TLS_CERT_FILE`, with a 256 KiB read bound per entry, and each key must match the public key of the leaf certificate it is paired with. A mismatch fails startup.

The certificate is held to a looser permission rule than the key, deliberately: it is public material, served to every client that connects, so group and other *read* on it is normal and permitted. Group or other *write* on either file still fails startup, because material an attacker can rewrite is material an attacker chooses.

Permissions: **the key file must grant no group or other permission at all -- not write, and not read.** Its directory must not be group- or world-writable unless it carries the sticky bit, which is the same rule the gateway applies to platform-projected connection secrets: `drwxrwxrwt` is what a container runtime publishes a projected volume as, and the sticky bit is what makes it safe, because a process that does not own an entry cannot swap it.

**Kubernetes deployment requirement.** A Secret volume publishes its files as mode `0644` by default, which is world-readable, so a default TLS Secret mount is refused and the gateway will not start. Set `defaultMode: 0400` on the volume (or `chmod 0400` for a bind mount). This fails closed on purpose. Reading a server private key is the entire compromise -- every session it ever protected, retroactively -- so *read* is as disqualifying as *write* here, and it is the rule every other private key in this gateway is already held to.

The leaf may still be a symlink, which is what makes the requirement satisfiable in the shape Kubernetes actually publishes: the kubelet's atomic writer exposes `tls.key` as a relative link into its `..data` directory, and that shape loads as long as the file it resolves to is `0400`. The two rules are independent -- whether a symlinked leaf is permitted, and who may read the file -- and only the certificate relaxes the second.

Key bytes are read into zeroizing buffers, are never written to logs, audit events, metrics, error responses, or `Debug` output, and no startup error names the path the key was read from -- only the setting to fix.

### ADMIN_TLS_CERT_FILE

Optional path to the PEM certificate chain that terminates TLS on `ADMIN_LISTEN_ADDR`. Like `TLS_CERT_FILE` it accepts a comma-separated list, with the same SNI selection and the first chain as the default, independently of the data listener's chains.

Default: empty, which serves the admin listener as plaintext HTTP/1.1.

Format and validation: validated exactly as `TLS_CERT_FILE`, and must be set together with `ADMIN_TLS_KEY_FILE`. Both require `ADMIN_LISTEN_ADDR`: without a separate admin listener there is nothing for them to terminate, and accepting them anyway would leave the admin surface on the data listener's scheme while its own settings claimed otherwise.

The two listeners are configured independently on purpose. They are frequently reached over different networks, and terminating TLS on one says nothing about the other. They are reloaded independently too, on the same watcher machinery: a change to one listener's material files swaps that listener's chains and leaves the other listener on its current ones, in both directions, with a separate `inbound_tls_reloads_total{listener,...}` series and separate audit events for each.

### ADMIN_TLS_KEY_FILE

Optional path to the PEM private key matching `ADMIN_TLS_CERT_FILE`. Like `TLS_KEY_FILE` it accepts a comma-separated list, positionally paired with `ADMIN_TLS_CERT_FILE`.

Default: empty, which serves the admin listener as plaintext HTTP/1.1.

Format and validation: validated exactly as `TLS_KEY_FILE`, including the permission rules and the read bound.

### TLS_MIN_VERSION

The minimum TLS protocol version any inbound listener will negotiate.

Default: `1.2`

Format and validation: must be exactly `1.2` or `1.3`. Anything else fails startup. The floor is stated explicitly rather than inherited from whatever the TLS library defaults to, so that the version an operator is running on is an auditable configured value that cannot move on a dependency bump.

`1.3` is the stronger choice and is recommended wherever every client can reach it; it refuses TLS 1.2 clients outright. `1.2` is the default because raising a floor has a compatibility cost, and a default that silently refuses a working client on upgrade is a change that should be made deliberately.

This setting applies to both listeners. Inbound listeners advertise only `http/1.1` over ALPN; a client offering only `h2` is refused during the handshake rather than handed a connection nothing will parse.

### TLS_HANDSHAKE_TIMEOUT_MS

Deadline for a single inbound TLS handshake, in milliseconds.

Default: `10000`

Format and validation: must be a whole number greater than `0`. Zero is rejected at startup, because a zero deadline fails every handshake.

A client that connects and never sends a ClientHello is dropped when this expires, and the admission slot it held is released immediately. Handshakes do not run on the listener's accept path, so a slow client cannot stall other connections; this deadline bounds how long one can hold a slot against the `TLS_MAX_CONCURRENT_HANDSHAKES` budget, and therefore how long a saturated listener keeps refusing.

Lowering it makes a flood of silent connections cheaper to shrug off; raising it accommodates clients on slow or lossy links. It does not bound how long a *legitimate* client waits: a connection that cannot be admitted is refused at once rather than held for this long.

### TLS_MAX_CONCURRENT_HANDSHAKES

The maximum number of inbound TLS handshakes running at once, per listener.

Default: `256`

Format and validation: must be a whole number greater than `0`. Zero is rejected at startup, because it would admit no connections at all.

Handshakes are the expensive, attacker-triggerable half of accepting a TLS connection, so this is the bound that stops a flood of half-open connections from becoming unbounded work inside the process.

When the bound is reached the listener keeps accepting and **sheds**: a connection that finds no free slot is closed immediately, so the client learns at once and can retry or fail over, and the kernel's accept queue keeps draining. Saturation therefore degrades to "some connections are refused promptly", never to "the listener stopped accepting". Slots are released on every outcome, including a failed or timed-out handshake, so service resumes about one `TLS_HANDSHAKE_TIMEOUT_MS` after a flood stops.

The budget is per listener, not per process. The data and admin listeners run separate accept loops with separate budgets, so a flood on the data listener cannot spend the budget that reaches the admin surface -- which matters, because the admin listener is how an operator reaches a deployment that is already under load.

The default is set well above any plausible legitimate burst, so reaching it is a signal rather than a routine event. `inbound_tls_handshakes_in_flight` reports the slots in use and `inbound_tls_handshakes_total{listener,outcome}` counts every outcome, including `outcome="shed"`; a non-zero shed rate means real clients are being refused and is worth alerting on.

### CLIENT_CERT_MODE

Whether the data listener asks callers for a client certificate, and what it does with a caller who has none.

Default: `off`

Format and validation: must be exactly `off`, `optional`, or `required`.

- `off` requests nothing. A listener with this setting behaves exactly as one without it.
- `optional` requests a certificate and serves callers who decline. A caller who declines has **no certificate identity at all** and must authenticate by some other method or be refused; there is no partially-trusted state.
- `required` refuses the handshake when no certificate is offered.

A certificate that *is* offered is verified identically under `optional` and `required`. `optional` softens only the anonymous case; it never means a certificate is trusted less. So presenting nothing is never worth more than presenting something invalid: an invalid certificate fails the handshake, and no certificate produces no identity.

`optional` exists for migrations — a listener already serving bearer-token callers can begin accepting certificate identities before every caller has been issued one.

Setting this to anything but `off` requires `TLS_CERT_FILE` (a listener that terminates no TLS never sees a certificate), `CLIENT_CERT_CA_FILE`, and `CLIENT_CERT_IDENTITY_SOURCE`. Any of them missing fails startup rather than leaving a listener that an operator believes requires certificates accepting anonymous connections.

**A listener that asks for client certificates does not resume TLS sessions.** Every connection to it completes a full handshake. This is a deliberate cost, and it is charged only where certificates are requested: with `CLIENT_CERT_MODE=off` resumption behaves exactly as it always has.

The reason is that a resumed handshake — TLS 1.2's abbreviated form or TLS 1.3's PSK — carries no `Certificate` and no `CertificateVerify` message. rustls restores the *previous* connection's certificate chain and re-checks nothing about it: not the validity window, not the CRL, not the trust path.

With resumption enabled, an expired or revoked client certificate would go on authenticating for up to 24 hours after it stopped being valid, and everything `CLIENT_CERT_CRL_FILE` says below would stop applying to the callers it exists to stop. The deeper problem is that a resumed connection proves the caller holds the *resumption secret*, not the certificate's private key, which is the proposition mutual TLS is bought for.

Re-validating the restored chain would not recover it, because there is nothing on a resumed connection for the caller to have signed. 0-RTT early data is likewise never enabled on any inbound listener.

**A credential the caller sends outranks the certificate their connection was established with.** On an `optional` or `required` listener, a request carrying an `Authorization: Bearer` header or a session cookie is judged on that credential; the connection's certificate is what authenticates a caller who sends nothing else. So a caller presenting a valid certificate *and* an expired, revoked, or unknown token is answered `401` — the token is not silently ignored in favour of the certificate.

A caller presenting a valid certificate and a valid token authenticates as the token's subject, not the certificate's. The order is deliberate: a caller who sends a token is asking to be judged as that token's subject, and preferring the certificate would mean a bad token quietly succeeded as somebody else.

### CLIENT_CERT_CA_FILE

PEM bundle of the certificate authorities permitted to issue client certificates for the data listener.

Default: empty. Required when `CLIENT_CERT_MODE` is not `off`, and rejected when it is.

Format and validation: read through the same bounded, capability-confined reader as `TLS_CERT_FILE`, with the same 1 MiB bound and the same directory rules. Every certificate in the file must be usable as a trust anchor; one that is not fails startup rather than being skipped, because silently trusting the remainder would mean the set of callers who can authenticate is not the set the operator wrote down. A file that also contains a `PRIVATE KEY` section is refused.

Permissions: the bundle is public material, so group and other *read* is permitted. Group or other *write* fails startup — a trust bundle an attacker can rewrite is a trust bundle an attacker chooses.

**The platform trust store is never consulted for client authentication, and there is no setting that opts into it.** Trusting the operating system's roots here would mean every certificate every public CA has ever issued authenticates to this gateway, which is essentially never what configuring mutual TLS means. This is the one place where the gateway's outbound behaviour and its inbound behaviour deliberately differ: an outbound connection is verifying a *server* that a public CA plausibly vouches for, and an inbound client certificate is a credential the operator issues.

### CLIENT_CERT_CRL_FILE

Optional PEM certificate revocation list, or concatenation of lists, for data-listener client certificates.

Default: empty.

**Revocation is not checked unless this is set.** rustls consults neither CRLs nor OCSP by default, and this gateway adds no other revocation source: with this setting empty, a revoked certificate authenticates until it expires. That is stated here rather than left implied, because an operator who believes revocation works when it does not is in a worse position than one who knows it does not.

When it is set, revocation is enforced strictly:

- **The whole verified chain** is checked, not just the end-entity certificate. A deployment with intermediate CAs needs CRLs covering them too. The trust anchor itself is excluded.
- **An undeterminable status is a failure.** A certificate whose revocation status no configured CRL covers is refused.
- **An expired CRL is treated as no CRL, not as a still-valid one.** A CRL whose `nextUpdate` has passed refuses every certificate in its scope.

The last point is the sharp one and it is deliberate. The alternative — honouring a stale CRL — means a deployment whose CRL publishing quietly broke keeps accepting certificates revoked since the last list it managed to fetch, with nothing to show for it. Refresh the CRL on a schedule shorter than its validity window. `inbound_client_certificates_total{outcome="rejected_expired_revocation_list"}` is the counter to alert on; `outcome="rejected_revoked"` is the evidence that revocation is being consulted at all.

Server certificate chains reload when their files change (see `TLS_CERT_FILE`), but this file and the CA bundle do not: both are read once at startup, so refreshing a CRL or rotating a client-certificate CA means restarting the process. That remains deliberately deferred under issue #324, and it is the sharp edge of a stale-CRL deployment -- the CRL refuses every caller when it expires, and only a restart can install a fresh one.

### CLIENT_CERT_IDENTITY_SOURCE

Which field of a verified client certificate carries the caller's identity. Applies to both listeners.

Default: empty. Required when either listener requests client certificates, and rejected when neither does.

Format and validation: must be exactly `spiffe`, `uri`, or `dns`.

| value | reads | notes |
| --- | --- | --- |
| `spiffe` | the URI SAN whose scheme is `spiffe` | Recommended. Exactly one per SVID by specification, canonical by specification, and stable across the certificate rotation SPIFFE expects. |
| `uri` | the URI SAN, verbatim | For a private PKI that names workloads with URIs that are not SPIFFE IDs. |
| `dns` | the DNS SAN, lower-cased | Weakest. DNS SANs were designed to name the server being connected *to*, so certificates commonly carry several — and a certificate with several different ones has no identity. Wildcards are never an identity. |

**The rule is exactly one.** A certificate carrying no value of the configured kind has no identity. A certificate carrying two *different* values has no identity either. The gateway never takes the first of several: whoever assembles a certificate chooses the order of its SANs, so if order decided the principal, a caller who can persuade a CA to add one more SAN would choose which principal they authenticate as. Two SANs spelling the same canonical value are one identity, not two.

A certificate that verifies but yields no identity does not authenticate. The connection is established — the certificate was valid — and the request is answered `401` with no principal, which is the same position a caller with no certificate is in.

The identity must already be in canonical form; the gateway rejects rather than repairs. A SPIFFE ID must have a lower-case `spiffe` scheme and trust domain, no userinfo, port, query, or fragment, and no empty or dot path segments. Normalising any of these would be deciding that two different strings are the same principal. It must also be non-empty printable ASCII with no spaces and at most 255 bytes, because it becomes a `principal_id` in policy, a `user_id` in audit, and text in a log line.

**Why the subject DN is not an option.** A DN is not a string but a sequence of relative distinguished names, each holding possibly several attributes in possibly several string encodings. Rendering one as text means choosing an escaping and an ordering that libraries disagree about, and the escaping is where the bugs are: a CA that lets a requester choose their own `CN` lets them choose one containing `,OU=`, and produce a rendered DN that collides with somebody else's identity. There is no canonical DN renderer in this dependency graph, and writing one to decide who an authenticated caller is would be the wrong place to hand-roll ASN.1.

Email SANs are excluded for a duller reason: `rfc822Name` identifies a mailbox rather than a workload, and mailboxes get reassigned.

### ADMIN_CLIENT_CERT_MODE

Whether the admin listener asks callers for a client certificate.

Default: `off`

Format and validation: as `CLIENT_CERT_MODE`, and requires `ADMIN_TLS_CERT_FILE` rather than `TLS_CERT_FILE`. Configured independently of the data listener: the two are frequently reached over different networks, and requiring certificates on one says nothing about the other. `CLIENT_CERT_IDENTITY_SOURCE` is shared, because it describes how an organisation issues certificates rather than which listener receives them.

### ADMIN_CLIENT_CERT_CA_FILE

PEM bundle of the certificate authorities permitted to issue client certificates for the admin listener.

Default: empty. Required when `ADMIN_CLIENT_CERT_MODE` is not `off`, and rejected when it is.

Format and validation: as `CLIENT_CERT_CA_FILE`, including the permission rules and the refusal to fall back to the platform trust store.

### ADMIN_CLIENT_CERT_CRL_FILE

Optional PEM certificate revocation list for admin-listener client certificates.

Default: empty, which means **no revocation checking on that listener**.

Format and validation: as `CLIENT_CERT_CRL_FILE`, including the strict enforcement and the expired-CRL behaviour.

## Admin UI and sign-in

### ADMIN_PREFIX

Path prefix for the gateway's admin UI and control-plane API surface.

Default: `/admin`

Format and validation: must be a non-root URI path prefix that starts with `/`, has no trailing slash, and contains only non-empty path segments made of ASCII letters, digits, `.`, `-`, `_`, or `~`. Invalid prefixes are rejected during configuration loading.

With the default, the admin UI remains at `/admin` and the existing admin APIs remain under `/v1/admin`, including `/v1/admin/audit`, `/v1/admin/events/stream`, `/v1/admin/status`, `/v1/admin/policy`, `/v1/admin/policy/history`, `/v1/admin/policy/rollback/{version}`, `/v1/admin/policy/validate`, `/v1/admin/policy/convert`, the policy rule-management routes under `/v1/admin/policy/rules`, the token-management routes under `/v1/admin/tokens`, the schema routes `/v1/admin/schema/coverage` and `/v1/admin/schema/inferred`, `/v1/admin/signals`, the signal transition routes under `/v1/admin/signals/{id}`, the traffic inventory routes `/v1/admin/traffic/endpoints`, `/v1/admin/traffic/endpoint`, and `/v1/admin/traffic/endpoints/review`, and the principal directory routes `/v1/admin/principals` and `/v1/admin/principal`.

When `ADMIN_PREFIX` is changed, the admin UI moves to the new prefix and the admin APIs move to the corresponding `/v1{ADMIN_PREFIX}` prefix: for example, `ADMIN_PREFIX=/ops` serves the UI at `/ops` and admin APIs at `/v1/ops/audit`, `/v1/ops/events/stream`, `/v1/ops/status`, `/v1/ops/policy`, `/v1/ops/policy/history`, `/v1/ops/policy/rollback/{version}`, `/v1/ops/policy/validate`, `/v1/ops/policy/convert`, `/v1/ops/policy/rules`, `/v1/ops/tokens`, `/v1/ops/schema/coverage`, `/v1/ops/schema/inferred`, `/v1/ops/signals`, `/v1/ops/signals/{id}/acknowledge`, `/v1/ops/signals/{id}/dismiss`, `/v1/ops/traffic/endpoints`, `/v1/ops/traffic/endpoint`, `/v1/ops/traffic/endpoints/review`, `/v1/ops/principals`, and `/v1/ops/principal`.

The default `/admin` path and default `/v1/admin/*` API paths are no longer intercepted in that mode, so they can fall through to the reverse proxy when `UPSTREAM_URL` is configured.

The Connection and capability surfaces follow the same dynamic prefix: the Connection collection/detail routes, `/{id}/test`, `/{id}/refresh`, `/{id}/openapi/preview`, and `/{id}/openapi/register`; the `/v1{ADMIN_PREFIX}/connection-secrets` collection and item routes; and the capability inventory, detail, and constrained playground routes at `/v1{ADMIN_PREFIX}/tools`, `/tools/{id}`, and `/tools/{id}/execute`.

When `ADMIN_LOGIN_PROVIDER` is set, the admin OIDC login routes are also registered under the effective API prefix: `/v1{ADMIN_PREFIX}/auth/login` starts the browser redirect to the identity provider, and `/v1{ADMIN_PREFIX}/auth/callback` receives the authorization-code callback.

The default `AUTH_EXEMPT_PATHS` and `RBAC_EXEMPT_PATHS` include the effective `ADMIN_PREFIX` so the static admin UI shell can load before an operator pastes a token. When `ADMIN_LOGIN_PROVIDER` is set, they also include `/v1{ADMIN_PREFIX}/auth/login` and `/v1{ADMIN_PREFIX}/auth/callback` so an unauthenticated browser can complete the login flow. Either session mode (`ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`) also adds `/v1{ADMIN_PREFIX}/auth/config`, `/v1{ADMIN_PREFIX}/auth/logout` and `/v1{ADMIN_PREFIX}/auth/session` for pre-login discovery, logout after session expiry and the exchange of a pasted token, which that route verifies itself. Other admin APIs remain protected by authentication and endpoint-specific authorization checks.

Leave `AUTH_EXEMPT_PATHS` and `RBAC_EXEMPT_PATHS` unset to keep these defaults synchronized with `ADMIN_PREFIX`. Setting either variable replaces its entire dynamic default with these exceptions: while `ADMIN_LOGIN_PROVIDER` is set, `/v1{ADMIN_PREFIX}/auth/login` and `/v1{ADMIN_PREFIX}/auth/callback` remain exempt even when either variable is set explicitly, because an unauthenticated browser has to reach both routes for the OIDC authorization-code flow to complete. There is no configuration that removes them while admin SSO login is enabled; unset `ADMIN_LOGIN_PROVIDER` to drop them. While a session mode is enabled (`ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`), `/v1{ADMIN_PREFIX}/auth/config`, `/v1{ADMIN_PREFIX}/auth/logout` and `/v1{ADMIN_PREFIX}/auth/session` also remain exempt even when either variable is set explicitly; these three session routes are added only while sessions are enabled. Logout and the session exchange still require the exact management origin and configured CSRF pair.

When changing `ADMIN_PREFIX`, update every explicit exempt list at the same time so a stale former admin prefix is not forwarded upstream without the corresponding security check. Neither list applies on the gRPC listener (`GRPC_LISTEN_ADDR`); see [docs/deployment/grpc.md](deployment/grpc.md#3-authentication) for why.

### ADMIN_LOGIN_PROVIDER

Optional name of the `AUTH_PROVIDERS` entry used for admin UI OIDC login.

Default: empty, which disables the SSO login button and leaves the existing manual bearer-token paste flow unchanged.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must exactly match an `AUTH_PROVIDERS[].name` entry whose `type` is `jwt`. The selected provider must set `issuer`, `client_id`, `client_secret`, and `redirect_uri`; startup fails closed with the normal aggregated configuration error if any of those are missing or if the named provider does not exist. `ADMIN_LOGIN_PROVIDER` does not use `cookie_session` providers.

At startup, GreenGateway fetches the selected provider's OIDC discovery document from `{issuer}/.well-known/openid-configuration`. In addition to the `jwks_uri` used by bearer-token validation, the discovery document must include `authorization_endpoint` and `token_endpoint`. Missing discovery fields or discovery failures prevent startup rather than silently disabling SSO.

The admin UI login flow uses OAuth2 authorization-code with PKCE. `GET /v1{ADMIN_PREFIX}/auth/login` creates a short-lived pending login, generates a PKCE S256 challenge and an independent 256-bit browser secret, and sets the secret in a host-only `HttpOnly; SameSite=Lax` cookie. The OAuth `state` is a purpose-separated SHA-256 digest of that secret; the secret itself never travels to the provider. The cookie name is derived from `ADMIN_PREFIX`, its path is `/`, and its maximum age is `ADMIN_LOGIN_PENDING_TTL_SECS`.

With an HTTPS `redirect_uri`, the cookie is `Secure` and uses the `__Host-` prefix to prevent sibling-subdomain cookie injection. Use HTTPS for production; HTTP redirect URIs are supported for local development. Starting another login in the same browser for the same admin prefix replaces the cookie, so complete the most recently started login.

`GET /v1{ADMIN_PREFIX}/auth/callback` checks the returned state against that browser cookie and redirects to `{ADMIN_PREFIX}/#/auth/complete?code=...&state=...`. This fragment contains the PKCE-protected authorization code, never an access token. The UI immediately clears the fragment and makes a same-origin JSON `POST /v1{ADMIN_PREFIX}/auth/callback` with the browser cookie and the configured CSRF header. Its body, and what the response carries, follow the gateway's advertised completion mode (see [`ADMIN_SESSION_MODE`](#admin_session_mode) for how the UI decides): when a gateway-issued session is advertised the UI posts `{"code":"...","state":"...","mode":"cookie"}` and the response sets an HttpOnly session cookie and returns no token; when the gateway states that no session is offered the UI posts `{ "code": "...", "state": "..." }` and receives the bearer token described below; when neither is confirmed the UI posts nothing.

The POST requires an `Origin` matching the configured redirect URI's origin and rejects missing, mismatched, or duplicate binding cookies before consuming any state. Only this POST atomically consumes the pending login, exchanges the code through the shared egress client, and validates the ID token's signature, issuer, audience and nonce.

A bearer completion (no `mode`) returns `{ "access_token": "..." }` once, clears the binding cookie, and the UI holds the token only in memory, using the same helper as the manual paste flow. A cookie completion returns only `{"authenticated":true,"expires_in":N}`, so no token reaches the page. Start, callback, and completion outcomes emit `admin_login.transaction` audit events with only the phase, outcome, reason, and standard request context; tokens, codes, state and binding cookies are excluded.

Login route responses use `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Authentication and RBAC exemptions for the callback remain necessary; the completion POST retains CSRF protection.

Browser credential migration: old `greengateway_admin_token` sessionStorage entries are deleted without being read or reused. Both pasted and OIDC-exchanged bearer tokens last only in the current page. SPA navigation keeps them; reload, closing the tab, leaving the page (including back/forward cache), Clear, or an authentication `401` removes them. Save clears the input, and Show/Hide applies only to a new unsaved draft.

Bearer requests omit ambient cookies; an expired bearer cannot silently switch to a different cookie identity. When no gateway-issued session is advertised (see `ADMIN_SESSION_MODE` below), Clear explicitly removes the bearer selection and returns requests to the existing same-origin cookie behavior. This clears local state, not the issuer's session or the validity of the token for other clients. API automation still uses the existing Authorization header contract.

The OIDC binding cookie is a **login transaction cookie**, not an authenticated admin session. Externally issued cookies continue to use the configured `cookie_session` introspection provider and its logout/revocation mechanism. In-memory tokens reduce persistence but cannot protect against code executing in the current browser origin.

In standalone mode the pending-login state is process-local and bounded in memory; multiple standalone instances need sticky routing for login start and the completion POST. In cluster mode (`STATE_BACKEND=postgres`) it lives in the database, sealed under `ADMIN_LOGIN_KEYRING`, and completion can run on any replica. Exactly one concurrent POST can consume a transaction. Missing or expired state fails closed, and unavailable storage returns `503` without exchanging a code. Both modes reject new logins at the global or per-client capacity limit without evicting valid entries and remove expired entries before evaluating capacity.

In cluster mode the three limits govern one shared store and are part of the static-configuration fingerprint.

Upgrade all replicas and reload open admin pages before starting a new login. In-flight logins from the previous protocol must be restarted; the updated UI rejects legacy `token` completion fragments. No database migration or new environment setting is required.

### ADMIN_SESSION_MODE

Gateway-issued admin sessions are an opt-in server contract. A session begins with an SSO login, or with a bearer token the operator pastes.

Default: `disabled`

Format and validation: `disabled`, `standalone_memory` or `cluster_postgres`. Each store is valid in exactly one state backend, and startup refuses every other combination; neither falls back to the other. Configure the lifetime, idle limit and capacity with `ADMIN_SESSION_TTL_SECS`, `ADMIN_SESSION_IDLE_TIMEOUT_SECS` and `ADMIN_SESSION_MAX_ENTRIES` only while a session mode is enabled. See [ADR-0009](adr/0009-shared-admin-sessions.md) for the design.

- **`standalone_memory`** (only with `STATE_BACKEND=sqlite`) is a bounded, single-process store. Restart invalidates every issued session. It does not persist sessions to SQLite, support multiple replicas, or use sticky routing as an HA substitute. Nothing durable records its grants or withdrawals, so `AUTHORITY_EVIDENCE_DURABILITY=required` refuses to start with it.
- **`cluster_postgres`** (only with `STATE_BACKEND=postgres`) keeps sessions on the PostgreSQL primary, shared by every replica: a sign-in begun on one replica completes on another, and a logout, a replacing sign-in, a rejected access token or an identity change ends the session on every replica at its next request. Every authenticated request reads its session on the primary; nothing is cached.

  The cookie value, the login's browser binding and the CSRF token are stored only as digests under the deployment ID. The access token is sealed with XChaCha20-Poly1305 under `ADMIN_LOGIN_KEYRING`, which is therefore required, with the deployment ID, the session digest and the session ID bound as associated data. Both deadlines are judged on the database clock, sessions survive a replica restart, and the session limits are part of the static-configuration fingerprint replicas must agree on.

  A session row this replica cannot open (a key it does not hold, a tag that does not verify) answers `503`, never `401`. Each grant and withdrawal writes one `greengateway.admin_session_evidence` row in the same transaction, journaled for delivery since migration 26; a grant holds a unit of `AUTHORITY_EVENT_JOURNAL_CAPACITY` for its withdrawal, so a full journal refuses sign-ins with `503` but never a logout. See [the deployment guide](deployment/postgres.md#admin-sessions-in-cluster-mode).

The mode requires `AUTH_ENABLED=true`, `AUTH_MODE=required`, `CSRF_ENABLED=true`, no CSRF exemptions for admin API routes, and `ADMIN_LOGIN_PROVIDER` with an HTTPS login `redirect_uri`. `standalone_memory` can do without a login provider: sessions then begin with pasted tokens only, and need a JWT provider and `GATEWAY_PUBLIC_URL` instead.

The browser authority, the one origin sessions are issued to, is the origin of the `redirect_uri` even when the management listener and public data-plane origin differ, or without a login provider the origin of `GATEWAY_PUBLIC_URL`. The distinct session cookie name derives from `ADMIN_PREFIX`; cookies are host-only with `__Host-`, `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, and the configured fixed maximum age. The cookie is always `Secure`.

The one HTTP exception is a loopback `GATEWAY_PUBLIC_URL` such as `http://localhost:8080` without a login provider, for local use: Chromium and Firefox keep a `Secure` cookie from a loopback host, and a browser that does not has no session. All completion, logout, and login responses are `no-store`.

[Admin sessions](reference/admin-sessions.md) covers the routes, pasted tokens, sign-out and what the admin UI does in each case.

### ADMIN_SESSION_TTL_SECS

Fixed maximum lifetime, in seconds, of a gateway-issued admin session. Requests do not extend this deadline, and an earlier idle timeout or access-token rejection ends the session. In `cluster_postgres` mode the deadline is the database clock's.

Default: `3600`

Format and validation: an integer in `1..86400`. Unset, empty, or whitespace-only values use the default. A non-empty value requires `ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`.

### ADMIN_SESSION_IDLE_TIMEOUT_SECS

Inactivity limit, in seconds, of a gateway-issued admin session. Each authenticated request moves the idle deadline to this far ahead, but never past the absolute deadline set by `ADMIN_SESSION_TTL_SECS`; a session without an authenticated request for this long ends, even before its absolute deadline. An open audit event stream re-checks its session without moving the idle deadline, so watching a stream does not keep an idle session alive. In `cluster_postgres` mode both deadlines are the database clock's, so replica clock skew cannot keep a session alive.

Default: the value of `ADMIN_SESSION_TTL_SECS`, which disables the idle limit (the absolute deadline always comes first), as before this setting existed.

Format and validation: an integer from `1` to the effective `ADMIN_SESSION_TTL_SECS`. Unset, empty, or whitespace-only values use the default. A non-empty value requires `ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`. While a tab is visible, the shipped admin UI refreshes its permissions every 60 seconds and on window focus, and each refresh is an authenticated request; a hidden or closed tab sends none. So an idle limit ends a session left in a background tab or a closed browser, not one on screen, and the next admin request after it asks the operator to sign in again.

### ADMIN_SESSION_MAX_ENTRIES

Maximum number of gateway-issued admin sessions and maximum number of outstanding cookie-login attempts retained by the session store. Each collection is bounded separately. With `standalone_memory` the bound is this process's; with `cluster_postgres` it is the whole deployment's, admitted under one PostgreSQL transaction lock so two replicas cannot both take the last slot.

Default: `1024`

Format and validation: an integer in `1..100000`. Unset, empty, or whitespace-only values use the default. A non-empty value requires `ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`. Capacity rejects new work with `503` without evicting an active session. In cluster mode each admission first prunes a bounded batch of expired rows, and the maintenance singleton's `admin_session_prune` job removes the rest.

### ADMIN_LOGIN_KEYRING

Cluster mode's keyring for sealing pending admin logins, and with `ADMIN_SESSION_MODE=cluster_postgres` the access tokens of admin sessions, in the database.

Default: empty

Format and validation: the same JSON array of `{ "id", "file", "role" }` objects as `CONNECTION_LOCAL_SECRET_KEYRING`, with key files beneath `CONNECTION_SECRETS_ROOT` and exactly one `primary`. Required when `STATE_BACKEND=postgres` and `ADMIN_LOGIN_PROVIDER` is set; rejected when `STATE_BACKEND=sqlite`, where nothing reads it.

The PKCE verifier and nonce of every pending login are AEAD-encrypted under the primary key with the deployment ID, the row, and the field bound as associated data; the login `state` is stored only as a digest.

To rotate, add the new key as `primary`, demote the old one to `decrypt_only`, and keep it in the ring for at least one `ADMIN_LOGIN_PENDING_TTL_SECS` so logins sealed before the rotation can still complete, or for one `ADMIN_SESSION_TTL_SECS` when `cluster_postgres` sessions are enabled: a session sealed under a key no replica holds any more answers `503` until it expires or its holder logs out.

Key IDs and roles are part of the static-configuration fingerprint replicas must agree on.

### ADMIN_LOGIN_PENDING_TTL_SECS

Maximum lifetime, in seconds, of an unconsumed admin OIDC login state.

Default: `300`

Format and validation: must be an integer greater than `0`. The value is parsed and validated even when `ADMIN_LOGIN_PROVIDER` is unset. Expired entries cannot complete a login and are removed when the pending-state store is accessed.

### ADMIN_LOGIN_PENDING_MAX_ENTRIES

Maximum number of pending admin OIDC login states retained by one GreenGateway process (standalone mode) or by the deployment as a whole (cluster mode, where the limit is enforced in the database).

Default: `1024`

Format and validation: must be an integer greater than `0`. The value is parsed and validated even when `ADMIN_LOGIN_PROVIDER` is unset. Once the store reaches this limit, new login attempts fail closed until an existing state is consumed or expires; existing valid states are never evicted to admit a newer request.

### ADMIN_LOGIN_PENDING_MAX_PER_IP

Maximum number of pending admin OIDC login states retained for one canonical client IP.

Default: `16`

Format and validation: must be an integer greater than `0`. The value is parsed and validated even when `ADMIN_LOGIN_PROVIDER` is unset. An IPv6 client is counted by its `/64` network. The client key uses the same trusted-proxy-aware canonical IP policy as the rest of GreenGateway: forwarding headers are honored only when `TRUST_PROXY_HEADERS=true` and the connection peer is within `TRUSTED_PROXY_CIDRS`; otherwise the connection peer address is used. This bound limits abuse from one source, while the process-wide limit remains the backstop for distributed traffic.

### GATEWAY_PUBLIC_URL

Optional public base URL clients use to reach this gateway.

Default: empty, which disables the OAuth protected-resource metadata document. In this mode `GET /.well-known/oauth-protected-resource` and RFC 9728 path-derived children under it return a clear not-configured error, MCP 401 responses keep the same plain bearer challenge as other endpoints, and JWT validation behavior is unchanged.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be a valid `https` URL with a host and no fragment. Plain `http` is accepted only for loopback local-development hosts such as `localhost`, `127.0.0.1`, and `::1`. The configured URL may include a path prefix; GreenGateway appends `/mcp` to compute the MCP protected resource identifier. The metadata document URL advertised to MCP clients follows RFC 9728 by inserting `/.well-known/oauth-protected-resource` between the MCP resource identifier's origin and its path and/or query components. For example, `https://gateway.example.test/base` advertises `https://gateway.example.test/.well-known/oauth-protected-resource/base/mcp`; `https://gateway.example.test` advertises `https://gateway.example.test/.well-known/oauth-protected-resource/mcp`.

When the configured URL includes a path prefix, GreenGateway mounts the derived MCP resource path alongside bare `/mcp`. With `GATEWAY_PUBLIC_URL=https://gateway.example.test/base`, clients may reach the native endpoint at `/base/mcp`; a front reverse proxy that strips `/base` may instead forward it to bare `/mcp`. Both paths use `/mcp` as their canonical RBAC policy identity.

Exact configured MCP routes always remain subject to authentication, RBAC, and CSRF checks, even when an enclosing prefix appears in `AUTH_EXEMPT_PATHS`, `RBAC_EXEMPT_PATHS`, or the exact route appears in `CSRF_EXEMPT_PATHS`. Startup logs a warning when an MCP route falls under an authentication or RBAC exempt prefix because that overlap is usually accidental.

HTTP direct firewall rules evaluate the canonical `/mcp` path and the raw alias path together for prefixed MCP requests, preferring restrictive matches (`deny`, then `shadow`, then `allow`) so neither a broad raw allow on `/base/**` nor a canonical `/mcp` allow can suppress a deny or shadow on the other identity.

The front proxy should forward OAuth metadata URLs under `/.well-known/oauth-protected-resource` while preserving the RFC 9728 suffix, so public `GET /.well-known/oauth-protected-resource/base/mcp` reaches GreenGateway at the same path.

When set, `GET` at the derived metadata document URL is public and unauthenticated. The response advertises `resource` as `{GATEWAY_PUBLIC_URL}/mcp`, `authorization_servers` from configured JWT/OIDC provider issuers when present, `scopes_supported` as `["mcp:tools"]`, and `bearer_methods_supported` as `["header"]`. MCP authentication failures include a `WWW-Authenticate` challenge with `realm="mcp"` and `resource_metadata` pointing at the derived metadata document URL.

The protected-resource requirement applies to every credential type that can otherwise authenticate to `/mcp`. JWT bearer tokens must include the MCP resource identifier in the `aud` claim, in addition to any existing provider-level static `audience` requirement. GreenGateway `ggw_` service tokens must include the exact `mcp:tools` scope. Cookie-session credentials are not accepted for `/mcp` when protected-resource binding is active; browser admin sessions remain valid for non-MCP routes. Non-MCP endpoints are unchanged by this setting.

The [MCP client configuration templates](reference/configuration-api.md#mcp-client-templates) name this same resource identifier, `{GATEWAY_PUBLIC_URL}/mcp` in canonical form, and are refused with `409 Conflict` while this setting is unset; see the [MCP client guide](mcp-clients.md).

An `https` value also says that clients reach the gateway over HTTPS, so every response then carries `Strict-Transport-Security: max-age=31536000; includeSubDomains`, unless the upstream already sends a well-formed policy of at least a year that covers subdomains too. A listener that terminates TLS itself (`TLS_CERT_FILE`, `ADMIN_TLS_CERT_FILE`) sends the header without this setting, and a request for `localhost` or a name under it never gets one.

The policy covers every name under the gateway's host: a browser that has seen it opens those names over HTTPS only, for a year. A gateway on `example.com` therefore needs every `*.example.com` site its users open to serve HTTPS; a gateway on `gateway.example.com` affects only names under that. If one cannot, have the front proxy replace the header.

## Audit and shutdown

### AUDIT_CHAIN_KEY_FILE

Optional key file that makes the SQLite audit store tamper-evident. With it, the gateway chains every event it stores to the one before it with HMAC-SHA256 under this key. An event that is edited, removed or reordered afterwards breaks the chain, and `GET /v1{ADMIN_PREFIX}/audit/integrity` and the Logs page say where. See [Audit and SIEM](audit-and-siem.md#tamper-evident-audit-log).

Default: empty, which keeps no chain.

Format and validation: unset, empty, or whitespace-only values become `None`. Otherwise a path to a file of at least 32 and at most 4096 bytes, used as the key as it is. On Unix the file must be a regular file that its group and others cannot read. Startup refuses the setting without [`AUDIT_SQLITE_PATH`](#audit_sqlite_path), and cluster mode refuses it: a cluster's audit store is PostgreSQL, which this release does not chain.

Keep the key away from whoever can write the audit database: the chain proves nothing against someone who holds both. Don't change the key on an existing store, because every earlier entry then fails the check: move the database file aside first.

### AUDIT_DURABILITY

Whether a request's security decision must be durably recorded before the gateway acts on it.

Default: `required`.

Format and validation: must be exactly `required` or `best_effort`. Anything else fails startup.

With `required`, the authentication and authorization stages act on a decision only once its audit record has committed to the audit store of record: the SQLite database named by `AUDIT_SQLITE_PATH` in standalone mode, or the shared PostgreSQL audit store (`greengateway.audit_events`) in cluster mode.

- An authenticated request continues only once its `auth.success` record has committed. A credential that is not accepted is answered (`401`; `403` for an admin session cookie whose origin or CSRF binding does not match; or `503` for an identity dependency that failed) or, in `AUTH_MODE=observe`, forwarded only once its `auth.failure` record has committed.
- The RBAC stage forwards an allowed or shadow-observed request only once its `authz.allowed` or `authz.would_deny` records have committed, and answers a denial with `403` only once its `authz.denied` record has committed. Its early refusals wait the same way: unsafe paths, incomplete or failed policy evaluation, the policy rate stage's unevaluated refusals and, in cluster mode, the security-revision gate's `503`.
- When a record cannot be committed, the request is answered `503 {"error":"audit unavailable","reason":"audit_unavailable"}` instead, before any upstream, tool or handler work. That happens when the store refuses or fails the write, when the audit writer's queue is full or closed for shutdown, or when the commit does not finish within `AUDIT_DURABILITY_TIMEOUT_MS`. The response carries no store detail. Each such refusal increments `greengateway_audit_durability_refusals_total{reason}`, where `reason` is `admission`, `store` or `timeout`; every reason is exported at `0` from startup, and the operational rule pack's `GreenGatewayAuditDurabilityRefusals` pages on any increase ([operational alerts](deployment/operational-alerts.md#audit-durability-refusals)).

  The first refusal of an episode, and the first success after it, are logged once each.
- Recovery needs no restart: the next record the store commits serves its request again.
- A refusal does not withdraw the record. A record that commits after its request was already refused -- the bound passed first, or the store was blocked rather than failing -- stays in the store, and the request's own observation, when it lands, records the `503` with `audit_unavailable`.
- In cluster mode, a member frozen or partitioned while its audit append holds the audit stream lock delays audited requests on every replica for up to about a second (plus any statement in progress; not bounded for a partition that cuts a statement's messages before its Sync, or for a replica of an older build without the bound; see [What the gate does not prove](deployment/postgres.md#what-the-gate-does-not-prove)), until PostgreSQL ends its session (see [`DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS`](#database_idle_in_transaction_timeout_ms)); those requests are refused only if that wait exceeds `AUDIT_DURABILITY_TIMEOUT_MS`.

A required record does not wait for the sink's batch timer. The SQLite sink commits it on the audit writer thread, together with everything queued ahead of it and the records already queued behind it, which it gathers for at most about 2 ms; a lone record commits at once; the PostgreSQL sink wakes its flusher and group-commits.

Records that arrive while a commit is in flight, or while the flusher waits for a pooled connection, share the next store call, and during a burst a record that wakes an idle flusher first waits up to the last store call's duration, at most 25 ms, for the records arriving behind it; a lone record commits at once.

The events written after a decision is acted on are not urgent: they ride the next required commit or the 250 ms batch interval, as under `best_effort`. Every such commit ends in a WAL flush that the database's other writers queue behind, which is why records share commits instead of taking one each. Each stage therefore adds about one commit to a request's latency, two for an authenticated request the RBAC stage authorizes, plus at most that window during a burst.

What `required` does not cover:

- Records written after a decision has been acted on keep the bounded asynchronous delivery described under `AUDIT_SQLITE_PATH` and are counted on `audit_events_dropped_total` when lost: the terminal `http.request_observed` observation, upstream attempt and egress events, tool invocation start and outcome events, and lifecycle, admin-plane and discovery events.
- Decisions made after a request has passed both stages are not waited on yet. The MCP tool runtime's own decisions -- its tool-name rules, its rendered-HTTP rules and its admission refusals (`authz.*` and `tool.invoke_rejected` events carrying an `invocation_source`) -- and the admin API handlers' permission checks are recorded with the same bounded asynchronous delivery. A request only reaches them once its own authentication and authorization records have committed, so an audit store that is already failing refuses it before it gets there; a store that fails between those commits and the later decision does not.
- Requests on paths exempt from authentication and RBAC (the probes, `/metrics`, `/health`, `/version`, the admin UI shell) make no decision and wait for nothing, and so does every request when `AUTH_ENABLED=false` and no policy is loaded. Admin API handlers check their permissions inside the handler: an admin request's authentication record is required, the handler's own events are not.
- It does not qualify authority-change evidence (policy, tools, Connection or token changes) for issue #425's required-durability contract; see [the authority-evidence inventory](authority-evidence.md). [`AUTHORITY_EVIDENCE_DURABILITY`](#authority_evidence_durability) is the separate setting that refuses the changes a deployment mode cannot evidence.
- SQLite commits run in WAL mode with `synchronous=NORMAL`: a committed record survives a gateway crash, and the newest commits can be lost if the host itself loses power.

Startup refuses `required` when the configuration has no audit store of record. In standalone mode that means `AUDIT_SQLITE_PATH` is unset; stdout and `AUDIT_LOG_FILE` are not stores of record. The error names both remedies.

`best_effort` is the explicit opt-out and keeps the behaviour of earlier releases: decisions are queued and acted on at once, and a record the store later loses is only counted on `audit_events_dropped_total`. Startup logs a warning when it is set. In cluster mode, run every replica with the same value: the static configuration fingerprint does not compare it.

### AUDIT_DURABILITY_TIMEOUT_MS

How long, in milliseconds, a request may wait for one stage's decision record to commit under `AUDIT_DURABILITY=required` before it is refused with `503 audit_unavailable`.

Default: `5000`

Format and validation: must be a whole number between `1` and `60000`. The bound starts when the record is queued. It has no effect with `AUDIT_DURABILITY=best_effort`.

### AUDIT_LOG_FILE

Optional JSON Lines audit log file path.

Default: empty, which disables the file sink. Audit events are always written to stdout. A failed stdout write is audit loss, so it increments `audit_events_dropped_total{reason="sink_error"}` and is reported by the shutdown audit drain; the accompanying log line is best effort only, because the default log writer is the same stdout descriptor that failed.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. The file sink opens lazily on first write, appends one JSON event per line, and logs write/open failures without stopping request handling.

On Unix the gateway creates a missing file with mode `0600`. An existing file keeps its mode. A log collector that runs as another account needs a file created for it beforehand, or an ACL.

### AUDIT_SQLITE_PATH

Optional SQLite audit event store path for queryable local audit history.

Default: empty, which disables the SQLite sink. In standalone mode this database is also the audit store of record the default `AUDIT_DURABILITY=required` needs, so leaving it empty requires `AUDIT_DURABILITY=best_effort`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. When set, the gateway opens or creates the database at startup, creates the audit event schema and indexes if needed, and fans audit events out to SQLite in addition to stdout and any JSONL file sink.

Startup also migrates older audit databases in place by adding any missing promoted payload columns used for indexed queries, including `payload_matched_rule_id` for rule hit counts. It also adds and backfills an indexed `timestamp_epoch_us` column used by retention pruning; the original timestamp column and index remain available for audit queries and compatibility.

On Unix a standalone gateway creates each missing SQLite store it is configured with (`AUDIT_SQLITE_PATH`, `CONNECTIONS_SQLITE_PATH`, `DISCOVERY_SQLITE_PATH`, `POLICY_HISTORY_SQLITE_PATH`, `PRINCIPAL_SQLITE_PATH` and `SERVICE_TOKEN_SQLITE_PATH`) with mode `0600`, and SQLite gives the store's journal files the same mode. An existing store keeps its mode, so restrict one that an earlier release created: `chmod 600` on the database and on its `-wal` and `-shm` files.

### AUDIT_SQLITE_RETENTION_DAYS

Optional SQLite audit event retention window, in days.

Default: empty, which disables SQLite pruning.

Format and validation: must be a whole number of days when set. `0` is accepted and means the same as leaving the variable empty: pruning disabled. A literal zero-day window would place the prune cutoff at the current instant and delete the entire audit history on every prune tick, so GreenGateway reads `0` as the "no retention limit" the value is normally written to mean and logs a warning at startup.

Set a positive day count to prune. This value is only applied when `AUDIT_SQLITE_PATH` is also set; if the path is unset, the parsed retention value is accepted but has no effect. Retention pruning uses the indexed epoch column and runs at most once per minute, independently of the more frequent audit flush cadence. Rows with malformed external timestamps retain a `NULL` epoch and are not deleted automatically.

Deleting retained rows makes SQLite pages reusable; it does not shrink the file or impose a byte limit. Compact only with a verified backup and enough free space, and never replace a database while its writer is running.

### AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY

Default: `false`.

When `true`, successful GET/HEAD responses from the built-in `/livez`, `/startupz`, `/readyz`, and `/metrics` handlers skip `http.request_observed`. Their request metrics remain and `greengateway_successful_operational_observations_suppressed_total` counts suppressed observations. The handler marks its own response, so a business route with a similar name is never excluded. Failed probes, rejected authentication, policy denials and shadow denials, schema mismatches, and upstream traffic remain audited. Authentication and authorization decision events remain unchanged. `/health` and `/version` remain audited. The setting applies to all observation sinks, including stdout and discovery, rather than merely hiding query results.

SQLite audit batches that fail to commit count their events under `audit_events_dropped_total{reason="sqlite"}` and in the admin audit loss total. `greengateway_audit_sqlite_healthy` is `0` after a failed flush and returns to `1` after a later successful flush. Recovery never clears the cumulative loss count, and shutdown still reports historical flush errors. Under `AUDIT_DURABILITY=required`, every request waiting on a record in a failed batch is refused with `503 audit_unavailable`.

### SHUTDOWN_DRAIN_DELAY_MS

Delay between entering the draining phase and stopping the listeners, in milliseconds.

Default: `1000`

Format and validation: must be a whole number no greater than `30000`; `0` is allowed. On the first shutdown signal (`SIGINT` or `SIGTERM` on Unix; Ctrl-C or Ctrl-Break on Windows), GreenGateway immediately marks readiness false and emits `gateway.shutdown_started`. For the length of this delay it still accepts connections and serves new requests, so a load balancer has time to observe `/readyz` and nothing it sends in the meantime is refused.

When the delay ends, the listeners stop accepting, new proxied work and retries are refused, and health checks and the other background tasks stop. Set it longer than your load balancer takes to act on a failed readiness check; with `0`, requests that arrive before it does are refused.

### SHUTDOWN_TIMEOUT_MS

Maximum time allowed for listeners and registered background tasks to finish after the drain delay.

Default: `30000`

Format and validation: must be a whole number between `1` and `300000`. When the deadline expires, GreenGateway cancels the remaining server futures, emits `gateway.shutdown_forced` with the safe reason `deadline`, and continues to the bounded audit drain. A second termination signal forces the same path immediately with reason `second_signal`.

The same budget bounds a startup that fails before any listener serves. When building the gateway fails, authority-event delivery cannot start, or a listener cannot be bound, the background tasks startup had already started are stopped before the error is reported; if they have not stopped within `SHUTDOWN_TIMEOUT_MS`, the gateway logs a warning and reports the error anyway. There is no drain delay on this path, because nothing was served.

### AUDIT_DRAIN_TIMEOUT_MS

Maximum time allowed for the asynchronous audit writer to close admission and deliver queued events during shutdown, in milliseconds.

Default: `5000`

Format and validation: must be a whole number between `1` and `60000`. GreenGateway admits lifecycle events through capacity reserved from ordinary request audit traffic, emits one terminal `gateway.shutdown_completed` or `gateway.shutdown_forced` event before closing the audit queue, then waits for the writer and sink-flush acknowledgement. A control-event admission failure, writer panic, drain timeout, or sink flush failure makes shutdown return an error. The always-present stdout sink participates: a failed stdout audit write is counted on `audit_events_dropped_total{reason="sink_error"}` and recorded, so the drain reports it and the process exits unsuccessfully instead of reporting a clean stop without its terminal audit record.

## Traffic discovery and identities

### DISCOVERY_SQLITE_PATH

Optional SQLite endpoint discovery inventory store path.

Default: empty, which disables endpoint aggregation.

Standalone mode only. In cluster mode (`STATE_BACKEND=postgres`) this setting is rejected like every other `*_SQLITE_PATH`: discovery is always on there, served from the shared PostgreSQL tables one fenced projector fills from the durable audit stream (see [the PostgreSQL deployment guide](deployment/postgres.md), "Global discovery"), and the admin discovery surfaces described below answer identically on every replica.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. When set, the gateway opens or creates the database at startup, creates discovery aggregate tables and indexes if needed, creates the persisted endpoint-review, signal, and rule-suggestion tables if needed, and consumes `http.request_observed` audit events into per-method, per-endpoint-template aggregates on the audit writer thread.

Proxy dispatch classification runs immediately inside observation, before validation, rate limiting, authentication, or RBAC can reject a request. Every new observation is stamped with `routing_context_known`, and each classified observation records a routing context in `discovery_endpoint_routing_contexts`; contextless traffic uses an empty internal origin sentinel, while selected proxy routes additionally record the configured route host/path prefix and upstream origin. This preserves contextless and routed variants when both are observed for the same endpoint.

Raw caller-supplied Host values are retained in the audit event but are not used as aggregate keys; only the bounded configured route host is keyed. `discovery_endpoint_routing_classifications` stores the earliest trusted classification timestamp for each endpoint. `discovery_endpoint_classified_signal_stats` and `discovery_endpoint_classified_signal_principals` separately persist only classified observations used by suggestion-eligible signal detectors. This keeps aggregation and signal persistence out of the request hot path without creating an attacker-controlled Host-cardinality surface.

Upgrade behavior is fail closed. Aggregate and audit rows created before routing classification was available have no trusted classification timestamp and are reported as unknown rather than contextless. They cannot produce direct-rule suggestions. If classification begins after an endpoint aggregate's `first_seen`, that endpoint remains `routing_context_known:false` while the aggregate retains the older observations, even though `routing_context_known_since` and newer classified routing contexts are returned for diagnosis.

Coverage therefore remains `unknown` instead of treating a context-bound rule as covering mixed historical evidence. Legacy aggregate counts, error baselines, and principal history are excluded from classified signal-detector state, so the first classified observation cannot combine with old evidence to open a suggestion-eligible signal. Classified detector counters and principal history survive restarts; transient error and volume windows are rebuilt only from classified observations.

Existing open suggestions are revalidated against current discovery state before acceptance; host-routed targets and suggestions that predate trusted classification return `409 Conflict` without changing policy or suggestion state. A newly classified observation establishes context for future generation, but does not retroactively make older evidence trusted. Operators must dismiss a rejected pre-classification suggestion and review newly classified traffic instead of accepting the stale suggestion.

This uses a separate config surface from `AUDIT_SQLITE_PATH` because audit history and derived endpoint inventory often have different retention and lifecycle requirements. Operators that prefer a single SQLite file may explicitly set `DISCOVERY_SQLITE_PATH` to the same path as `AUDIT_SQLITE_PATH`; the discovery tables use their own `discovery_` prefixes.

Capacity: endpoint-template cardinality is bounded by `DISCOVERY_ENDPOINT_LIMIT`. When the cap is reached, the aggregator evicts a batch of the least-recently-observed `(method, endpoint_template)` entries and deletes their aggregate, satellite, and derived `discovery_signals` rows on the next flush. Signals are derived state, so an evicted endpoint's signals are removed with it and its in-memory signal dedupe entries are released; a signal queued for a key evicted in the same flush window is never written.

The path-template learner uses the same limit for its in-memory shape groups. Distinct principal tracking within each retained endpoint remains exact and has no separate per-endpoint cap, eviction, or retention setting. The `discovery_endpoint_principals` table stores one row per distinct authenticated `actor.user_id` per retained `(method, endpoint_template)`, and `discovery_endpoint_routing_principals` stores the corresponding per-routing-context set. In deployments with many authenticated identities, plan database and memory capacity for those per-endpoint sets before enabling discovery.

Unauthenticated calls contribute to aggregate call counts but not to distinct principal rows.

Signals and rule suggestions are stored in the same file. [Traffic, signals and suggestions](reference/traffic-api.md) describes them and the admin routes that read them.

### DISCOVERY_ENDPOINT_LIMIT

Maximum number of distinct `(method, endpoint_template)` discovery aggregates retained in memory and in `DISCOVERY_SQLITE_PATH`.

Default: `10000`.

Format and validation: must be a positive integer greater than zero. The limit applies whenever discovery aggregation is enabled. On admission of a new endpoint at capacity, GreenGateway uses approximate-LRU batch eviction so recently observed endpoints remain discoverable without scanning the full map for every request. Evicted aggregate, status, principal, routing-context, classified-signal, payload-shape, and derived signal rows are removed transactionally on the next discovery flush. The path-template learner's in-memory shape-group count is bounded by the same value and falls back to stateless templating for novel shapes after reaching the cap.

On restart, access order is approximated from each persisted aggregate's `last_seen` timestamp. If an existing database exceeds a newly configured lower limit, startup retains the most recently seen entries in memory and queues the complete excess for deletion on the first flush. No schema or manual data migration is required.

In cluster mode (`STATE_BACKEND=postgres`) the same limit bounds the projector's working set and the shared `greengateway.discovery_endpoint_aggregates` table: eviction is performed only by the replica holding the projector lease, under its fence, on the global last-seen order, so no replica can evict an endpoint another replica's traffic still evidences.

### DISCOVERY_PROJECTOR_LEASE_TTL_MS

How long the cluster-mode discovery projector's leadership lease lives on the database clock before another replica may take the slot, in milliseconds.

Default: `15000`

Format and validation: must be a whole number of milliseconds of at least `1000`. In cluster mode (`STATE_BACKEND=postgres`) discovery is not a per-process SQLite aggregator but one replica projecting the durable audit stream into the shared discovery tables (see [the PostgreSQL deployment guide](deployment/postgres.md), "Global discovery").

Leadership is the single slot of the `discovery-projector` scope in `greengateway.execution_leases`, held under this TTL — its own setting, separate from `TOOL_LEASE_TTL_MS`, because failover of a long-running job and admission of one tool invocation have different needs.

The leader renews at a third of the TTL and stops projecting on the first renewal that finds the lease gone, or once half the TTL has passed without an answer, always before the slot can be reclaimed; a crashed leader's slot returns after the TTL elapses on the database clock, which is therefore the longest discovery views can go without a projector after a crash. Rejected when `STATE_BACKEND=sqlite`: standalone mode never starts a projector.

### DISCOVERY_PROJECTOR_POLL_MS

How long the cluster-mode discovery projector waits when the durable audit stream has nothing new before reading again, in milliseconds; also its retry wait after a flush the authority could not commit for a transient reason.

Default: `250`

Format and validation: must be a whole number of milliseconds of at least `50`. The default matches the standalone aggregator's flush cadence, so discovery views lag live traffic by about the same amount in either mode; a replica that does not hold the lease waits four times this, with jitter, between attempts to take it. Rejected when `STATE_BACKEND=sqlite`.

### DISCOVERY_PROJECTOR_BATCH

How many durable audit stream rows the cluster-mode discovery projector reads per batch.

Default: `500`

Format and validation: must be a whole number between `1` and `5000`. Each batch is one bounded stream read followed by bounded flush transactions (one per 200 applied observations and one at the batch's end), and the projector's checkpoint advances to the last position read even when nothing in the batch was an observation, so the bound is on the size of one transaction, not on how far behind the projector may fall. Rejected when `STATE_BACKEND=sqlite`.

### PRINCIPAL_SQLITE_PATH

Optional SQLite principal directory store path for a local authenticated-identity ledger.

Default: empty, which disables principal directory persistence.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. When set, the gateway opens or creates the database at startup, creates the `principal_directory` table if needed, and records every successfully authenticated request through a bounded asynchronous flusher rather than writing SQLite rows inline on the request path.

The channel feeding that flusher is bounded (not unbounded like the audit sink's buffer): under a traffic burst large enough to fill it, or if a flush attempt itself fails, the affected observations are dropped rather than queued indefinitely, so `request_count`/`last_seen` can undercount during sustained overload. This is a deliberate trade-off — a bounded, occasionally-lossy queue is preferable to unbounded memory growth on a sink that runs on every authenticated request — and is metered (dropped-observation and flush-failure counters) rather than silent in the metrics sense, even though no individual request sees an error.

Rows are keyed by `(subject, issuer, auth_method)`, where `subject` is `Principal.user_id`, `auth_method` is `bearer`, `service_token`, `cookie`, or `client_certificate`, and `issuer` uses the empty string as the documented sentinel for principals with no issuer. SQLite composite primary keys handle `NULL` surprisingly, so GreenGateway stores this sentinel instead of `NULL` for the identity key.

Each upsert preserves the earliest `first_seen`, refreshes `last_seen`, increments `request_count`, and overwrites `email` and `org_id` with the latest observed values. Roles are intentionally not persisted here; RBAC evaluates fresh roles on every request.

Issuer note: configure `issuer` for JWT providers when tokens carry a stable issuer claim that GreenGateway should validate. A deployment with more than one JWT provider must configure an explicit issuer on every JWT provider so provider order cannot relabel a token that validates against shared keys. A single JWT provider configured only with `jwks_url` receives a stable `provider:<percent-encoded-name>` identity-boundary label; use that same provider label in policy issuer constraints when no token issuer is configured.

## Connections and secrets

### CONNECTIONS_SQLITE_PATH

Optional SQLite control-plane store path for managed Connections.

Default: empty. When unset, GreenGateway creates no implicit database, keeps the existing `UPSTREAM_URL`, `UPSTREAM_ROUTES`, and `MCP_UPSTREAM_SERVERS` runtime unchanged, and exposes up to `256` of those settings internally as immutable legacy projections. If a larger legacy-only runtime is configured, startup remains compatible and a warning reports how many read-only projections were omitted. Managed connection mutations remain unavailable until an explicit path is configured.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. GreenGateway opens the configured database, applies ordered connection-schema migrations in one immediate transaction, validates the resulting schema and foreign keys, and fails startup before either listener is built if opening, migration, or validation fails. Reopening an already migrated store is idempotent.

The store contains connection metadata, opaque credential-binding IDs, dependency records, monotonic revisions, bounded safe status history, and—only when the encrypted local provider is enabled—authenticated ciphertext envelopes. It does not store resolved plaintext, master keys, OAuth access tokens, or unencrypted private-key material. Connection changes use transactions and canonical ETags; dependent records prevent deletion rather than being silently cascaded.

A status observation is accepted only for the exact connection ETag it tested, and reconfiguration invalidates the prior current observation. With managed storage configured, the combined managed and projected connection count is capped at `256`; credential-binding and encrypted-local-secret rows are each capped at `512`; dependency rows are capped at `4096`; and current plus historical safe-status rows are capped at `4096`. Every persisted bound is revalidated before startup.

Every change is recorded with its audit event. [Managed Connections](reference/connections-api.md) describes the admin routes.

Use a durable filesystem location and include the SQLite database, WAL, and SHM files in the same operational backup boundary. An ephemeral container path does not make managed configuration durable.

### CONNECTION_LOCAL_SECRET_KEYRING

Optional startup keyring for the encrypted local secret provider.

Default: `[]`, which disables local-secret creation and rotation. If the configured Connections database already contains encrypted local-secret rows, an empty keyring fails startup closed rather than making those bindings appear absent.

Format: a JSON array of at most `16 KiB` with at most `8` entries. Each entry contains a safe opaque `id`, a one-segment `file` below `CONNECTION_SECRETS_ROOT`, and `role` equal to `primary` or `decrypt_only`. Exactly one key must be primary. The setting requires both `CONNECTIONS_SQLITE_PATH` and `CONNECTION_SECRETS_ROOT`. File keys use the same traversal, device-name, symlink, reparse-point, regular-file, nonblocking-open, and platform permission protections as operator file aliases. Each file must contain exactly 32 raw random bytes with no newline or encoding. Configuration `Debug`, startup errors, metadata, and provider errors never expose key IDs, filenames, root paths, or key material.

[Encrypted local secrets](reference/secret-providers.md#encrypted-local-secrets) says how to generate, rotate and back up a key.

### CONNECTION_SECRET_ALIASES

Trusted startup configuration for opaque operator-provisioned secret aliases.

Default: `[]`.

Format: a JSON array of at most `256 KiB` with at most `512` entries. Every entry has a safe opaque `id`, a non-control-character `label` of at most `128` characters, and a typed `source`. Environment sources use `{"type":"environment","key":"GGW_BILLING_TOKEN"}`. File sources use `{"type":"file","key":"billing-token"}` and require `CONNECTION_SECRETS_ROOT`. IDs are unique, contain 1–128 URL-safe ASCII characters, and start with an ASCII letter or digit.

Environment keys contain at most 128 ASCII letters, digits, or underscores and start with a letter or underscore. File keys are one safe filename segment of at most 255 bytes: absolute paths, `.`/`..`, separators, drive/alternate-stream syntax, control bytes, trailing dot/space, and Windows device names are rejected.

The JSON is an operator trust boundary, not an admin payload. Ordinary connection APIs accept and expose only alias IDs and safe labels; they never accept or return environment keys, file keys, host paths, or values. Configuration `Debug` and errors redact both environment and filesystem locators. Alias metadata reports the operator provider kind and configured alias record but has no secret reveal operation.

[Connection secrets](reference/connections-api.md#connection-secrets) describes the admin routes.

For rollout and rollback, use the [Connection migration guide](connections/migration.md). Day-two key, backup, alert, and recovery procedures are in the [operator guide](connections/operator-guide.md), and the permission-separated control-plane workflow is in the [admin guide](connections/admin-guide.md).

Values are resolved afresh for each authorized use and are never cached by this provider. An atomic mounted-file replacement is therefore visible to the next resolution while already resolved in-flight values remain isolated until their redacted, zeroizing wrapper is dropped. Environment values are also re-read, although most deployment environments require a process restart to change them.

Reads are capped at 16 concurrent resolutions and at the credential-purpose byte limit; admission reserves that permit before any blocking filesystem, environment, or encrypted-store job is submitted, so excess work fails closed instead of accumulating in the blocking queue. Missing, empty, oversized, NUL-bearing, inaccessible, or invalid-Unicode environment values fail closed without an anonymous fallback.

### CONNECTION_SECRETS_ROOT

Canonical root directory for `file` entries in `CONNECTION_SECRET_ALIASES`.

Default: empty. It is required when any file alias or encrypted-local-secret keyring entry is configured.

Format and validation: a valid Unicode filesystem path that exists and canonicalizes to a directory at startup. GreenGateway retains a capability-backed handle to that validated directory, so renaming or replacing the configured path or an ancestor after startup cannot redirect later reads. File aliases are restricted to one validated filename segment relative to the retained handle.

Every resolution rejects symbolic links and Windows reparse points, opens the leaf without following links and in nonblocking mode, validates the opened handle as a regular file, and caps the read before material is parsed. On Unix, the root must not be group/other writable and secret files must grant no group/other permissions. Windows enforces the regular-file and reparse-point boundary, but ACL ownership/readability policy remains an operator and deployment-platform responsibility.

Use atomic replacement within the same protected root for file rotation. Do not point this setting at a general configuration, home, host-root, or service-account directory. Cloudflare container deployments must provide an explicit durable secret mount; forwarding the path alone does not create or persist that mount.

### CONNECTION_VAULT_PROVIDER

Optional Vault KV v2 secret provider. Profiles define how to authenticate to one or more HashiCorp Vault clusters; aliases map opaque IDs to individual KV v2 data keys.

Default: `{}` (Vault secret provider disabled).

Format: a JSON object with `profiles` and `aliases`. [HashiCorp Vault KV v2](reference/secret-providers.md#hashicorp-vault-kv-v2) describes both, and what the provider may reach.

### CONNECTION_GCP_PROVIDER

Optional read-only Google Cloud Secret Manager provider. Profiles fix one Workload Identity Federation identity; aliases map opaque IDs to exactly one secret version resource.

Default: `{}` (Google Cloud Secret Manager provider disabled).

Format: a JSON object with `profiles` and `aliases`. [Google Cloud Secret Manager](reference/secret-providers.md#google-cloud-secret-manager) describes both, with the least privilege it needs.

### CONNECTION_KUBERNETES_PROVIDER

Optional read-only Kubernetes Secrets API provider. Profiles define how to authenticate to one or more API servers; aliases map opaque IDs to exactly one namespace, Secret name, and `data` key.

Default: `{}` (Kubernetes secret provider disabled).

Format: a JSON object with `profiles` and `aliases`. [Kubernetes Secrets](reference/secret-providers.md#kubernetes-secrets) describes both, with an example Role.

### CONNECTION_AZURE_PROVIDER

Optional read-only Azure Key Vault Secrets provider. Profiles fix a Microsoft Entra authority and workload identity; aliases map opaque IDs to individual Key Vault secrets. Only the Get Secret operation is implemented, against the pinned stable `api-version=7.5`; there is no list, write, rotate, delete, recover, purge, backup, restore, or administration path, and no request URL ever contains a caller-supplied byte.

Default: `{}` (Azure Key Vault secret provider disabled).

Format: a JSON object with `profiles` and `aliases`. [Azure Key Vault](reference/secret-providers.md#azure-key-vault) describes both, with the least privilege it needs.

### CONNECTION_AWS_PROVIDER

Optional read-only AWS Secrets Manager secret provider. Profiles fix one region-independent AWS identity each; aliases map opaque IDs to complete Secrets Manager secret ARNs. Only the `GetSecretValue` operation is implemented: there is no list, discovery, write, rotate, delete, or administration operation, and callers, tool arguments, and ordinary Connection mutations can never select ARNs, regions, versions, stages, JSON members, or endpoints.

Default: `{}` (AWS Secrets Manager secret provider disabled).

Format: a JSON object with `profiles` and `aliases`. [AWS Secrets Manager](reference/secret-providers.md#aws-secrets-manager) describes both, with example IAM policies.

## Signals, payload capture and schemas

### SCHEMA_MISMATCH_SIGNAL_THRESHOLD

Cumulative schema mismatch count that opens a `schema_mismatch` discovery signal for an endpoint.

Default: `5`.

Format and validation: must be a whole number greater than `0`.

Trigger condition: when an endpoint's persisted rolling/cumulative `schema_mismatch_count` crosses this threshold from below. The signal target is the endpoint `(method, endpoint_template)`. Clean schema checks with `schema_mismatch:false` and requests where no conformance check was possible do not increment the counter and therefore cannot trigger the signal. Existing endpoints loaded from `DISCOVERY_SQLITE_PATH` with counts already at or above the threshold are treated as already past the crossing point, so startup does not backfill signals for old mismatches.

Minimum sample behavior: none beyond the threshold itself; this detector is count-based. Duplicate prevention is endpoint-scoped through `UNIQUE(signal_type, target_kind, target_key)`.

### ERROR_RATE_SPIKE_SIGNAL_THRESHOLD

Recent error-rate increase, as a ratio delta, that opens an `error_rate_spike` discovery signal for an endpoint.

Default: `0.40`, meaning a 40 percentage-point increase over baseline.

Format and validation: must be a number greater than `0.0` and less than or equal to `1.0`.

Trigger condition: status codes `400` through `599` count as errors. The aggregator keeps a fixed recent window of the last 20 observations for each endpoint and compares that recent error rate to the endpoint's cumulative baseline excluding that recent window. A signal opens when `recent_error_rate - baseline_error_rate >= ERROR_RATE_SPIKE_SIGNAL_THRESHOLD`. This is deterministic and O(1) per observation: the endpoint aggregate tracks cumulative error count plus a fixed in-memory recent error window.

Minimum sample behavior: evaluation waits until both the recent window and the baseline have at least 20 calls. An endpoint with one failed request, or with only a recent window and no baseline, cannot trigger this detector.

### PRINCIPAL_NEW_TO_ENDPOINT_SIGNAL_THRESHOLD

Prior distinct principal count required before a new authenticated principal/endpoint pair opens a `principal_new_to_endpoint` discovery signal.

Default: `1`.

Format and validation: must be a whole number greater than `0`.

Trigger condition: an authenticated `actor.user_id` makes its first observed call to an endpoint that is not brand new and already had at least this many other distinct authenticated principals in `discovery_endpoint_principals`. The signal target kind is `principal_endpoint`, with identity including the method, endpoint template, and principal. Unauthenticated requests do not participate in this detector. A brand-new endpoint's first principal does not trigger this detector; that event is covered by `new_endpoint_seen` instead.

Minimum sample behavior: the configured prior-principal threshold is the floor. With the default of `1`, the second distinct authenticated principal on an existing endpoint triggers; with `2`, the third distinct principal triggers.

### VOLUME_OUTLIER_SIGNAL_THRESHOLD

Per-endpoint call-volume multiple that opens a `volume_outlier` discovery signal.

Default: `3.0`.

Format and validation: must be a number greater than `1.0`.

Trigger condition: the aggregator groups each endpoint's traffic into non-overlapping 20-call windows using the audit event timestamps. After a baseline of three completed windows is established, each completed 20-call window is compared to the endpoint's average baseline calls-per-second rate. A signal opens when the new window is at least `VOLUME_OUTLIER_SIGNAL_THRESHOLD` times faster than baseline (`direction:"increase"`) or at most `1 / VOLUME_OUTLIER_SIGNAL_THRESHOLD` of baseline (`direction:"decrease"`). Window duration is clamped to at least one second so same-second bursts are deterministic and finite.

Minimum sample behavior: evaluation starts only after three completed baseline windows, so a brand-new endpoint needs at least 80 calls in the current process before this detector can fire. The volume baseline is in-memory and re-establishes after restart; persisted aggregate counts are not scanned to recreate historical timing windows.

### RULE_SUGGESTION_BASELINE_WINDOW_HOURS

Lookback window, in hours, used by explicit rule suggestion generation for baseline allow candidates.

Default: `24`

Format and validation: must be a whole number between `1` and `876000`.

It applies to baseline suggestions only. [How baseline suggestions are chosen](reference/traffic-api.md#how-baseline-suggestions-are-chosen) says what they are built from.

### PAYLOAD_CAPTURE_ENABLED

Explicit opt-in for sampled request-shape capture into the discovery SQLite database.

Default: `false`, which disables payload-shape capture. With the default, the request path does not create payload capture handles, observation events do not include `payload_shape`, and fresh discovery databases do not create the payload capture tables.

Format and validation: must be `true` or `false`. When set to `true` in standalone mode, `DISCOVERY_SQLITE_PATH` must also be set; otherwise startup fails closed with a clear configuration error because this feature has no output destination without the discovery database. In cluster mode (`STATE_BACKEND=postgres`) the destination is the shared discovery tables the projector writes, so no local path is needed (or accepted): captured shapes travel inside the `http.request_observed` event on the durable audit stream and are persisted by the projector.

When enabled and sampled, GreenGateway captures request shape only:

- Query string parameters: parameter names and a coarse `value_type` of `number` or `string`. Query parameter values are read only for this in-memory type guess and are never stored.
- JSON request bodies for proxied requests: top-level object keys only. The default buffered proxy mode captures after the complete bounded body has been read. The internal streaming mode uses a separate 64 KiB capture tee; if that sample is truncated, cancelled, or fails, the observation records `request_body_capture_status:"incomplete"` and omits `payload_shape` rather than inferring that omitted bytes or keys were absent. Nested object keys, array contents, and scalar values are not captured.

The capture output is attached to the existing `http.request_observed` audit event as `payload_shape` and is consumed by the existing SQLite discovery aggregator on the audit writer thread. SQLite writes and reservoir maintenance are not performed in the request handler.

[What payload capture stores](reference/schema-checks.md#what-payload-capture-stores) lists the tables, the size limits and which names are hidden.

Under every configuration, payload capture never stores query parameter values, JSON values, full request bodies, response bodies, non-JSON body bytes, nested JSON structure, array contents, headers, cookies, credentials, or authorization decisions beyond the existing observation event fields.

### PAYLOAD_CAPTURE_SAMPLE_RATE

Deterministic per-request sample rate for payload-shape capture.

Default: `0.10`.

Format and validation: must be a number greater than or equal to `0.0` and less than `1.0`. Values of `1.0`, negative numbers, `NaN`, and infinity are rejected. The upper bound is intentionally exclusive so enabling payload capture cannot become exhaustive.

Sampling uses a canonical JSON SHA-256 hash of the request id, method, and path, then compares that hash to the configured rate. Query parameter values and body bytes are not part of the sampling seed. A rate of `0.0` creates no payload shape samples even when `PAYLOAD_CAPTURE_ENABLED=true`.

### OPENAPI_SPEC_PATH

Optional local OpenAPI 3.x JSON or YAML document path for schema coverage in the legacy single `UPSTREAM_URL` mode.

Default: empty, which disables schema coverage unless one or more `UPSTREAM_ROUTES` entries set `openapi_spec_path`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. When set, the gateway verifies that the file exists and parses as an OpenAPI 3.x document during startup. Invalid paths, unsupported OpenAPI versions, malformed JSON, or malformed YAML fail startup with an aggregated `OpenAPI schema configuration is invalid` error.

[Schema coverage and conformance](reference/schema-checks.md) describes the coverage report, inferred request schemas and the checks made on each request.

Remote OpenAPI URLs are intentionally not supported by this setting. Runtime URL fetching must go through the SSRF-hardened egress client and is future work.

## Policy file

### POLICY_FILE

Optional RBAC policy JSON file path.

Default: empty, which means no policy file is loaded.

A copyable starter policy for real deployments is available at `docs/examples/policy.starter.json` — read [docs/examples/policy.starter.README.md](examples/policy.starter.README.md) first, since `default_action: "allow"` means unmatched routes pass through unauthenticated/unauthorized until you add `routes` rules.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. The policy loader reads the file as JSON, dispatches on `schema_version` (exactly `1.0.0` is policy v1, any other version starting with `0.` is the original 0.x format, and anything else is rejected), warns on unknown top-level keys in a 0.x document, and rejects invalid policy documents.

Every `routes[].path_prefix` must be an absolute path prefix beginning with `/`; empty or relative prefixes are rejected before startup, validation, replacement, or persistence. A `tools` key or a rule `tool_name` longer than 4096 bytes is rejected the same way, without echoing the name; a stored or published policy carrying one stops loading after an upgrade, so shorten such a name first.

The rest is on its own pages:

- [Writing a policy](policy.md): start here
- [Policy file](reference/policy-file.md): every member of the document
- [Policy admin API](reference/policy-api.md): reading, changing, checking and rolling back
- [Policy drafts](reference/policy-drafts-api.md) and the [Policy Studio](reference/policy-studio.md)

## Tools and MCP servers

### TOOLS_FILE

Optional tool definition registry JSON file path.

Default: empty, which disables only the local manual tools file. The unified runtime registry can still contain managed OpenAPI/MCP catalogs and projected legacy MCP tools.

A copyable starter registry is available at `docs/examples/tools.starter.json`. The development fixture is `dev/tools.json`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. The registry loader reads the file as JSON, validates it against `docs/schemas/tools.v0.schema.json`, rejects duplicate tool names, rejects unknown HTTP methods, and compiles each tool's `input_json_schema` as a JSON Schema document at load time.

[Tools file](reference/tools-file.md) describes each entry, how a call reaches its upstream, and the tool inventory.

### MCP_UPSTREAM_SERVERS

Optional JSON array of upstream MCP streamable-HTTP servers whose tools should be discovered and proxied through GreenGateway's MCP endpoint.

Default: empty, which disables upstream MCP discovery.

Each entry requires:

- `name`: stable non-empty server name. Names must be unique. Discovered tool names are namespaced as `{name}:{remote_tool_name}`.
- `url`: the upstream MCP server's streamable-HTTP endpoint URL. It must be a valid `http` or `https` URL with a host.

Each entry may also set `timeout_ms`, `response_idle_timeout_ms`, and `connect_timeout_ms`; when unset, these inherit `EGRESS_TIMEOUT_MS`, `EGRESS_RESPONSE_IDLE_TIMEOUT_MS`, and `EGRESS_CONNECT_TIMEOUT_MS`.

Example:

```json
[
  {
    "name": "prod",
    "url": "https://mcp.example.test/mcp",
    "timeout_ms": 5000
  }
]
```

Security note: MCP upstream hosts are not auto-seeded into the egress allowlist. Their URLs are checked at startup and again before each call through the same egress URL, host, port, DNS, and non-global-IP validation used by normal gateway-originated HTTP requests. Configure `EGRESS_ALLOWED_HOSTS` or policy `egress.hosts` for every allowed MCP upstream host.

MCP upstream auth challenges, error bodies, content types, session identifiers, peer metadata, and raw egress/transport details are not emitted to process logs. Dependency-internal `rmcp` tracing is disabled because it does not provide that redaction boundary; GreenGateway continues to emit bounded MCP outcome categories and structured tool audit events.

Startup discovery imports each upstream tool into the same tool registry as `TOOLS_FILE` tools. Namespaced collisions with local tools or other MCP upstream tools fail startup rather than overwriting.

## Policy history, tests and approval

### POLICY_HISTORY_SQLITE_PATH

Optional SQLite policy version history store path.

Default: empty. When `POLICY_FILE` is configured and `POLICY_HISTORY_SQLITE_PATH` is unset, GreenGateway opens a sibling SQLite database at `<POLICY_FILE>.history.sqlite`. When `POLICY_FILE` is unset, no policy history store is opened.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. When the effective history path is available, the gateway opens or creates the database at startup and creates the `policy_versions` table and indexes if needed, the `policy_drafts` table that holds [server-side policy drafts](#policy_file), the `policy_test_suite_versions` table that holds the [stored policy test suite](policy-tests.md#storing-a-suite-beside-the-policy), the `policy_analysis_suppressions` table that holds [analyzer finding suppressions](policy-analysis.md#suppressions), and the `policy_approvals` table that holds [approval requests](#policy_approval_required). Startup fails if the database cannot be opened or initialized.

This is deliberately separate from `DISCOVERY_SQLITE_PATH` and `AUDIT_SQLITE_PATH`. Policy version history is a core policy administration safety feature and is not gated by traffic discovery or audit-query storage. Operators that prefer a single SQLite file may explicitly set `POLICY_HISTORY_SQLITE_PATH` to the same path as either of those settings; policy history uses its own `policy_versions` table and remains append-only. Drafts are not history: their rows are rewritten on every edit and removed once expired.

### POLICY_TESTS_REQUIRED

Whether every policy change must pass the [stored policy test suite](policy-tests.md#requiring-the-stored-suite-before-activation) before it is activated. Read in both modes.

Default: `false`.

Format and validation: must be exactly `true` or `false`. A blank value, or anything else, fails startup rather than falling back to the default.

When `true`, every publication through the policy admin API -- `PUT /v1{ADMIN_PREFIX}/policy`, rollback, rule create, update (a promotion or disable bound to a shadow review included), delete and reorder, a draft publication and a discovery suggestion's acceptance -- runs the stored suite against the candidate inside its commit precondition, after the cross-resource checks and under the policy write lock, within the five-second budget of a test run.

The change is committed only when every case passed. No stored suite, a stored suite that no longer verifies, a failed, refused, undecided or incomplete case, and a run that misses its deadline all refuse it with `422 policy_tests_required_failed` (`503 policy_tests_unavailable` when the suite store cannot be read), nothing is written, and the refusal is audited as `policy.publication_refused` with its counts.

Storing a suite is never refused for what it says about the active policy: `PUT /v1{ADMIN_PREFIX}/policy/tests` reports it in `X-GreenGateway-Policy-Tests-Active-Status`. With `false` nothing is gated on the suite. A watched or `SIGHUP` reload of `POLICY_FILE`, a restart and `gateway import-standalone` are not publications through the API and are not gated.

In cluster mode, run every replica with the same value: turning it on changes the HA static-config fingerprint, so a replica that gates publication never agrees with one that does not, and enabling it on a running fleet needs the coordinated cutover any fingerprinted setting needs. Turning it off is the `risk.policy_tests_not_required` [configuration change](semantic-diff.md#risk-codes).

### POLICY_APPROVAL_REQUIRED

Whether every policy change needs a second person's approval before it is committed. Read in both modes.

Default: `false`, so one person can change the policy alone.

Format and validation: must be exactly `true` or `false`. A blank value, or anything else, fails startup rather than falling back to the default.

**Before turning it on**, grant `admin:policy:approve` to at least two people who sign in as themselves. Nobody can approve their own change, so with one approver that person can no longer change the policy. The way out is on the host, not in the admin API: set the variable to `false` and restart.

When `true`, every publication through the admin API is held: `PUT /v1{ADMIN_PREFIX}/policy`, rollback, rule create, update, delete and reorder, a draft publication, a discovery suggestion's acceptance, and a configuration change that takes effect at once. The first try is refused with `409 policy_approval_required`, writes nothing, and files an approval request that holds the candidate; the body's `approval` names it. Once another person approves, send the same change again, or publish the stored candidate:

| Request | Permission | What it does |
| --- | --- | --- |
| `GET /v1{ADMIN_PREFIX}/policy/approvals` | `admin:policy:read` | lists the requests that have not lapsed, without their candidates, and says whether approval is `required` |
| `GET /v1{ADMIN_PREFIX}/policy/approvals/{id}` | `admin:policy:read` | one request with its candidate in `policy` |
| `POST /v1{ADMIN_PREFIX}/policy/approvals/{id}/decision` | `admin:policy:approve` for `{"decision":"approve"}` and `{"decision":"reject"}`; `admin:policy:write` for `{"decision":"withdraw"}` | records the decision. The person who asked can only withdraw; anyone else can only approve or reject. An approved request can still be rejected until it is published |
| `POST /v1{ADMIN_PREFIX}/policy/approvals/{id}/publish` | `admin:policy:write` | commits the approved candidate, with every check a `PUT` makes |

A policy with `default_action` `deny` also needs route rules that reach these paths, as for any admin route: for `POST` under `/v1{ADMIN_PREFIX}/policy/approvals`, a rule asking for `admin:policy:read`, or an approver who may not write policy is refused before the gateway looks at the request.

What an approval covers:

- **One exact change.** It names the live policy's ETag and the candidate's. After any other policy change the request is `stale`: it can no longer be approved or published (`409 policy_approval_stale`), and the change has to be made again on the current policy.
- **One commit.** It is used up when the change commits. If the commit is refused and writes nothing it stays approved. If the gateway stops between the two it may be used up without a commit; ask again.
- **72 hours** from when it was asked for, whatever its state. One person may have 16 open requests and a deployment 128 (`409 policy_approval_quota_exceeded`), and a candidate may be 1 MiB (`409 policy_approval_too_large`).
- **Two signed-in people.** They are compared by issuer and subject. A service token or a client certificate can neither ask nor approve (`403 policy_approval_person_required`), because whoever can issue one could then be both people; it may publish a change that is already approved. Someone with accounts at two configured identity providers counts as two people, and so does a bearer token an identity provider issues to a program, so grant `admin:policy:approve` with that in mind.

Approvals are read from the policy history database in standalone mode, and from PostgreSQL in cluster mode. When they cannot be read the change is refused with `503 policy_approvals_unavailable`.

Each step is audited: `policy.approval_requested`, `policy.approval_approved`, `policy.approval_rejected` and `policy.approval_withdrawn` name the request, the person who asked and the two ETags. A held change is also a `policy.publication_refused`, and the `policy.changed` of a committed one names the request and both people under `approval`.

What it does not cover: whoever controls the host, its environment or the identity provider. An edit of `POLICY_FILE`, a restart, `gateway import-standalone` and offline `ggctl` changes are not held. In ledger mode, a configuration change that touches the policy or a policy setting and is only staged for the next start is refused with `409 policy_approval_stage_refused`, and no online request can turn this setting off.

In cluster mode, run every replica with the same value: turning it on changes the HA static-config fingerprint, so enabling it on a running fleet needs the coordinated cutover any fingerprinted setting needs. Turning it off is the `risk.policy_approval_not_required` [configuration change](semantic-diff.md#risk-codes).

### POLICY_EVIDENCE_SIGNING_KEY_ALIAS

The secret alias of the Ed25519 private key the gateway signs [policy evidence packages](policy-evidence.md#signed-attestations) with. It names the key; the material stays in the secret provider. Read in both modes.

Default: empty (unset), which signs nothing: `POST /v1{ADMIN_PREFIX}/policy/evidence/{id}/attestation` answers `409 policy_evidence_signing_not_configured`, and packages stay unsigned.

Format and validation: a secret alias ID of 1 to 128 letters, digits, `.`, `_` or `-`, starting with a letter or digit; anything else fails startup, and blank is unset. The alias is one of [CONNECTION_SECRET_ALIASES](#connection_secret_aliases) or an external provider's, resolved under the `policy_evidence_signing_key` purpose, which the encrypted local store neither holds nor resolves. Its material must be exactly one unencrypted PKCS#8 PEM `PRIVATE KEY` block holding an Ed25519 key, at most 1 KiB, as `openssl genpkey -algorithm ed25519` writes. No Connection may bind the alias: startup fails if one already does, and a later write that would is refused.

The key is resolved for each signature and wiped afterwards, so replacing the material behind the alias rotates it without a restart; update every verifier's [trust bundle](policy-evidence.md#the-trust-bundle) first. An alias that does not resolve, or resolves to anything else, does not stop the gateway: each request to sign answers `503 policy_evidence_signer_unavailable`, nothing is signed, and the log names the kind of failure but never the alias or the material.

In cluster mode give every replica the same alias. It is not part of the HA static-config fingerprint, so changing it can roll through the fleet; until it has, replicas may sign with either key, and verifiers need both.

### RBAC_EXEMPT_PATHS

Comma-separated paths that bypass RBAC authorization.

Default: `/health,/livez,/startupz,/readyz,/version,/metrics` plus the effective `ADMIN_PREFIX` (for example, `/admin` with the default prefix).

Format and validation: split on commas, trim whitespace, ignore empty entries, and require each entry to be a URI path starting with `/`. When unset, the default is `/health,/livez,/startupz,/readyz,/version,/metrics` plus the effective `ADMIN_PREFIX`; when `ADMIN_LOGIN_PROVIDER` is set, `/v1{ADMIN_PREFIX}/auth/login` and `/v1{ADMIN_PREFIX}/auth/callback` are also added. An empty or whitespace-only value counts as set: it is an empty list.

Setting this variable replaces the entire default rather than augmenting it, except that the admin OIDC login pair `/v1{ADMIN_PREFIX}/auth/login` and `/v1{ADMIN_PREFIX}/auth/callback` remain exempt even when this variable is set explicitly, for as long as `ADMIN_LOGIN_PROVIDER` is set; an unauthenticated browser has to reach both routes for the authorization-code flow to complete, so no explicit list can remove them while admin SSO login is enabled. While a session mode is enabled (`ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`), `/v1{ADMIN_PREFIX}/auth/config`, `/v1{ADMIN_PREFIX}/auth/logout` and `/v1{ADMIN_PREFIX}/auth/session` also remain exempt even when this variable is set explicitly; these three session routes are added only while sessions are enabled. Logout and the session exchange still require the exact management origin and configured CSRF pair. Exempt paths are matched as segment-boundary-aware prefixes, so `/admin` covers `/admin/assets/app.js` but not `/administrator` or `/admin-panel`.

The six fixed probe routes are the exception: an entry naming `/health`, `/livez`, `/startupz`, `/readyz`, `/version`, or `/metrics` exempts only that exact path. The gateway serves those paths exactly and reserves them from proxy fallback exactly, so a prefix exemption there would hand `/health/v1/orders` and every other path below them to the upstream with the check skipped.

Exempt paths are allowed through without RBAC permission checks and do not emit authz audit events, except that an exact configured MCP route is never RBAC-exempt. This list does not apply on the gRPC listener at all: that listener serves no gateway-owned surface, so an exemption matching there could only grant an unauthorized upstream call. Non-MCP subpaths beneath an MCP alias keep the normal prefix behavior.

At startup, GreenGateway warns when an explicit exempt path is not gateway-owned because such a path can reach proxy fallback without RBAC; this warning is non-fatal because exempting an upstream path may be intentional.

As with `AUTH_EXEMPT_PATHS`, the OAuth protected-resource metadata paths and the caller-assertion JWKS at `/.well-known/caller-assertion-jwks.json` are exempt from RBAC independently of this list whenever the gateway itself serves them.

## Request limits

### CORS_ALLOW_ORIGINS

Comma-separated list of exact origins allowed by CORS.

Default: empty list. With the default, cross-origin browser requests receive no CORS allow-origin response header.

Format and validation: split on commas, trim whitespace, ignore empty entries, and require each entry to be a valid HTTP header value. Configure full origins such as `http://localhost:3000` or `https://app.example.test`. A wildcard entry (`*`) is rejected at startup: the gateway answers with `Access-Control-Allow-Credentials: true`, and browsers refuse a credentialed response whose allowed origin is `*`.

### MAX_BODY_SIZE

Maximum native MCP and control-plane request body size, and the early rejection threshold for declared request sizes, in bytes.

Default: `1048576` (1 MiB)

Format and validation: must be a whole number of bytes, `0` or more. Requests with a `Content-Length` larger than this value are rejected early with `413 Payload Too Large`. Native MCP and control-plane handlers also count actual streamed bytes before parsing, so chunked, no-Length, and under-declared bodies cannot bypass the cap. Reverse-proxy and outbound tool payload limits use the separate egress body-size settings documented below.

The static cluster fingerprint includes `RATE_LIMIT_READ_RPS`, `RATE_LIMIT_READ_BURST`, `RATE_LIMIT_WRITE_RPS`, `RATE_LIMIT_WRITE_BURST`, `RATE_LIMIT_MAX_BUCKETS`, `RATE_LIMIT_BUCKET_TTL_MS`, and the `RATE_LIMIT_KEYRING` generation IDs and roles. A joining replica with different values remains unready with `config_fingerprint_mismatch`. Equivalent numeric values (including signed zero), reordered key entries, and different local key-file paths do not cause disagreement. Policy-defined rate overrides continue to use the shared policy revision.

### MAX_REQUEST_PATH_BYTES

Maximum request path length admitted, in bytes.

Default: `8192` (8 KiB)

Format and validation: must be a whole number between `1` and `8192`. A request whose path is longer is rejected before authentication with `414 URI Too Long` and `{"error":"request path too long","max_request_path_bytes":N}`. Only the path is measured; the query string is not evaluated by policy and is bounded by the request head limit like every other header.

The ceiling is the policy kernel's own path bound: evaluation refuses a longer path as an internal error, so an operator may admit shorter paths than the kernel evaluates but never longer ones. Lowering it below the length of the gateway's own routes (the admin API under `/v1{ADMIN_PREFIX}`, for instance) makes those routes unreachable.

Two further request-shape limits are fixed rather than configurable, for the same reason. An HTTP method longer than 64 bytes is answered `501 Not Implemented` with `{"error":"method too long","max_request_method_bytes":64}`. The request's host is read from the `Host` field or, where the request target carries an authority (`:authority` on HTTP/2, which is how the gRPC listener's requests arrive, or an absolute-form HTTP/1.1 target), from that authority, and validated as `uri-host [":" port]` (RFC 9110 section 7.2): a repeated `Host`, a value that is not visible ASCII, a bracketed value that is not an IPv6 literal, a port that is not a port, a character RFC 3986 does not allow in a host, or a `Host` that disagrees with the target's authority (RFC 9113 section 8.3.1, port included) is answered `400 Bad Request` with `{"error":"invalid host"}`, and a host longer than 4096 bytes (port and brackets excluded) is answered `431 Request Header Fields Too Large` with `{"error":"host too long","max_request_host_bytes":4096}`.

A request with no host, or an empty one, is admitted and simply matches no host-qualified route. The value of a rejected host is never echoed. These checks run on every listener, before rate limiting by identity, authentication, and authorization.

Configuration that becomes a policy-evaluation input is held to the same bounds at startup rather than at request time: an `UPSTREAM_ROUTES[].path_prefix`, an upstream URL, or `GATEWAY_PUBLIC_URL` longer than 4096 bytes, and an `AUTH_PROVIDERS[].issuer` or `JWT_ISSUER` (or the `provider:<name>` label derived from a provider without one) longer than 4096 bytes, are refused as configuration errors.

### RATE_LIMIT_READ_RPS

Global pre-authentication read-lane token refill rate for `GET` and `HEAD` requests, in requests per second. Always enforced, regardless of any policy `rate_limits` override (see above).

Default: `50.0`

Format and validation: must be a number, `0` or more. The read lane uses a separate token bucket from mutating methods.

An IPv6 client is counted by its `/64` network, in this lane and in the write lane, because one subscriber holds at least that many addresses. Audit events keep the exact address.

### RATE_LIMIT_READ_BURST

Global pre-authentication read-lane token bucket burst size for `GET` and `HEAD` requests. Always enforced, regardless of any policy `rate_limits` override (see above).

Default: `100`

Format and validation: must be a whole number, at most `4294967295`. A fresh read-lane bucket starts full.

### RATE_LIMIT_WRITE_RPS

Global pre-authentication write-lane token refill rate for every method other than `GET` and `HEAD`, in requests per second. Always enforced, regardless of any policy `rate_limits` override (see above).

Default: `10.0`

Format and validation: must be a number, `0` or more. The write lane uses a separate token bucket from `GET` and `HEAD`.

### RATE_LIMIT_WRITE_BURST

Global pre-authentication write-lane token bucket burst size for every method other than `GET` and `HEAD`. Always enforced, regardless of any policy `rate_limits` override (see above).

Default: `20`

Format and validation: must be a whole number, at most `4294967295`. A fresh write-lane bucket starts full.

### RATE_LIMIT_KEYRING

Cluster mode's keyring for the shared rate limiter's bucket keys.

Default: empty

Format and validation: the same JSON array of `{ "id", "file", "role" }` objects as `CONNECTION_LOCAL_SECRET_KEYRING`, with key files beneath `CONNECTION_SECRETS_ROOT` and exactly one `primary`. Required when `STATE_BACKEND=postgres`; rejected when `STATE_BACKEND=sqlite`, where nothing reads it.

In cluster mode every request the local buckets allow is also decided at `greengateway.rate_limit_buckets`, so one configured burst permits that many requests across the whole cluster rather than per replica -- except `/health`, `/livez`, `/readyz`, `/startupz`, and `/metrics`, which are decided by the local bucket alone so that a limiter which cannot reach the authority cannot silence the endpoints that report why; the row for a caller is keyed by an HMAC-SHA-256 under the primary key over the deployment ID, the lane, and the caller key (a client IP for the global lanes; the issuer- and method-qualified principal, prefixed by the matched rule's fingerprint, for the policy lane), so neither the address nor the principal reaches the database and a reader of the table or of a backup cannot enumerate the IPv4 space against it.

Rotating the primary key retires every bucket at once (their digests change), which grants each caller one fresh burst; the bound on live buckets and the idle sweep reclaim the old rows. See [PostgreSQL deployment](deployment/postgres.md).

Generation IDs must identify immutable key material: assign a new ID whenever the key changes, and use the same ID-to-key mapping on every replica. The fingerprint deliberately includes only generation IDs and roles, never key bytes, secret-derived hashes, or file paths; it cannot detect different material hidden behind a reused ID. Adding/removing a generation or changing which generation is primary changes agreement, even if the other entries are retained as `decrypt_only`. Coordinate the generation set and role changes across the fleet; a partial rotation leaves new replicas unready. The primary-key rotation still grants each caller a fresh burst as described above.

### RATE_LIMIT_MAX_BUCKETS

Hard ceiling on the number of distinct rate-limit keys each limiter tracks -- the read lane, the write lane, and each policy `rate_limits` rule each have their own store with this ceiling.

Default: `65536`

Format and validation: must be a whole number greater than `0`.

The ceiling is what bounds the limiter's memory against cardinality attack: without it, every unique source IP (a single IPv6 /64 offers more than any ceiling) or every unique principal identity adds a bucket for the lifetime of the process, and a principal's `user_id` arrives from a token claim with no length bound of its own, so the memory per entry is attacker-influenced too.

Buckets are keyed by a 64-bit hash of the rate-limit key rather than by the key text, so each entry is a fixed handful of bytes no matter how long an identity is. At the ceiling, one bucket is recycled to admit each new key, second-chance: a bucket idle beyond `RATE_LIMIT_BUCKET_TTL_MS` is evicted first, then buckets in scan order, with buckets that have been used since the last scan earning one reprieve -- so a spray of throwaway identities recycles itself rather than displacing active callers.

Eviction resets the evicted key's allowance: its next request starts a fresh burst. A working set larger than the ceiling therefore recycles callers continuously; that is the signal to raise this setting, and it is observable as `rate_limit_buckets` pinned at the ceiling with `rate_limit_bucket_evictions_total{reason="capacity"}` climbing (sustained `ttl` evictions on a full store are the healthy steady state).

The one honest limit of the approximation: a spray of more distinct keys than the whole ceiling between two requests from one caller displaces even that active caller, as it must in any bounded store.

The ceiling applies to each store separately -- the read lane, the write lane, and every policy `rate_limits` rule -- so worst-case bucket memory is `(2 + number of policy rate-limit rules)` times the ceiling. The rule count is operator-controlled through `POLICY_FILE` and is not itself bounded.

Note that the ceiling and eviction are per limiter *and per process*: each replica of a multi-replica deployment tracks independently.

### RATE_LIMIT_BUCKET_TTL_MS

How long a rate-limit bucket may sit idle before it is preferred for eviction when the store needs capacity, in milliseconds.

Default: `600000` (10 minutes)

Format and validation: must be a whole number greater than `0`.

This does not bound memory -- `RATE_LIMIT_MAX_BUCKETS` does that on its own, and there is no background sweep -- it only chooses *which* bucket is recycled under capacity pressure, biasing eviction towards buckets a caller has stopped using. There is no retry or periodic expiry: an idle bucket is examined exactly when a new key needs its slot.

One corner to know when pairing this with `RATE_LIMIT_READ_RPS`/`RATE_LIMIT_WRITE_RPS` of `0`: a zero refill rate means a key's burst is spent once and never again for as long as its bucket lives, so an idle key whose bucket is recycled can burst again after at least this TTL of inactivity. With any non-zero refill rate an idle-beyond-TTL key has refilled to full anyway, so eviction grants nothing the refill would not.

### TRUST_PROXY_HEADERS

Whether direct proxy peers listed in `TRUSTED_PROXY_CIDRS` may supply `X-Forwarded-For` and `X-Real-IP` as canonical client IP inputs.

Default: `false`

Format and validation: must be `true` or `false`. Setting this to `true` requires at least one valid `TRUSTED_PROXY_CIDRS` entry. With the default, forwarded proxy headers are ignored and the connection peer IP is used.

Only the direct connection peer is checked against the trusted CIDRs. For a valid `X-Forwarded-For` chain, GreenGateway walks from the nearest hop to the farthest, skips trusted proxy addresses, and selects the first untrusted address. This supports trusted proxies that append to an existing chain without allowing an attacker-prepended address to replace the actual client. A malformed forwarding chain fails closed to the connection peer and does not fall through to `X-Real-IP`.

`X-Real-IP` is accepted only when `X-Forwarded-For` is absent and exactly one valid IP value is present. Multiple `X-Real-IP` header lines fail closed to the connection peer. Configure the trusted proxy to remove or overwrite any inbound `X-Real-IP`; append-only proxy chains should use `X-Forwarded-For`.

### TRUSTED_PROXY_CIDRS

Comma-separated IPv4 or IPv6 CIDRs containing the reverse proxies that connect directly to GreenGateway. These are proxy peer ranges, not ranges for end-user clients.

Default: empty list

Format and validation: every non-empty entry must parse as a CIDR, for example `10.20.0.0/16,2001:db8:1234::/48`. Entries are always parsed and validated, but the resulting list is inactive while `TRUST_PROXY_HEADERS=false`. Startup fails when `TRUST_PROXY_HEADERS=true` and the list is empty or contains no valid entries. Requests from peers outside these ranges always use the socket peer IP, regardless of any forwarding headers.

Security note: keep GreenGateway reachable only through the configured proxies whenever possible. Use the narrowest stable proxy egress ranges available and update this list when proxy infrastructure changes. Catch-all networks `0.0.0.0/0` and `::/0` are rejected because they would restore unconditional trust in caller-supplied headers.

For reverse-proxy fallback requests, GreenGateway removes inbound proxy metadata before upstream egress, including `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, and other common client-IP forwarding headers. When the canonical client IP is a valid IPv4 or IPv6 address, it then sets `X-Forwarded-For` and `X-Real-IP` to that single normalized gateway-controlled value. If no valid canonical IP is available, both headers are omitted. A matching `UPSTREAM_ROUTES` entry applies `strip_request_headers` and `add_request_headers` afterward, so an operator can explicitly remove or replace these values for a particular upstream.

### VALIDATION_ALLOWED_CONTENT_TYPES

Comma-separated list of media types accepted for mutating requests.

Default: `application/json`

Format and validation: split on commas, trim whitespace, ignore empty entries, and require each entry to be a valid HTTP header value. `POST`, `PUT`, and `PATCH` requests are accepted when the media type of their `Content-Type` matches a configured entry. Matching follows RFC 9110 section 8.3.1: `;`-delimited parameters are not part of the media type, and type and subtype are compared case-insensitively, so `application/json; charset=utf-8`, `application/json;charset=utf-8`, and `Application/JSON` all match a configured `application/json`.

The comparison is on the whole media type rather than a prefix of it, so `application/json-patch+json` does not match `application/json` and must be listed explicitly. An empty or whitespace-only value counts as set: it is an empty list, which replaces the default and which no `Content-Type` matches.

## Authentication

### AUTH_ENABLED

Enables global authentication middleware.

Default: `true`

Format and validation: must be `true` or `false`. With the default, non-exempt requests run through authentication. When disabled, authentication is a no-op passthrough and no `Principal` is injected for downstream handlers.

### AUTH_MODE

Authentication enforcement mode.

Default: `required`

Format and validation: must be `required` or `observe`. In `required` mode, non-exempt requests must present a supported, valid credential or they are rejected with `401 Unauthorized`. A credential the gateway could not judge at all is answered differently: when a validator reports an identity-provider failure rather than an invalid credential -- an unreachable or unparseable JWKS endpoint, a cookie-session introspection timeout or `5xx`, or a service-token store error -- the response is `503 Service Unavailable` with `{"error":"service unavailable"}` and a `Retry-After` header, and no `WWW-Authenticate` challenge is sent, because telling a caller to re-authenticate would make it discard a credential that may well be valid.

The `auth.failure` audit event is still emitted, with its reason prefixed `upstream_error: `. This status depends only on the class of the validator's failure, never on whether a particular credential exists or is well formed. The `401` is the same for every refused credential, so it does not tell a caller how close a guess came.

The `reason` of the `auth.failure` audit event does say which check failed, for example `token expired`, `invalid token signature`, `unknown kid`, `token issuer does not match`, `token audience does not match`, `token audience does not name this MCP endpoint` or `service token is revoked`. With several providers it is the reason of the one that got furthest with the credential. It never holds a value read from the credential.

In `observe` mode, authentication still attempts to validate credentials and still emits `auth.failure` audit events, but authentication failures are forwarded without a `Principal` and tagged on observation events as unauthenticated. `AUTH_ENABLED=false` skips authentication entirely; `AUTH_MODE=observe` keeps authentication running without letting the auth layer itself block.

### AUTH_COOKIE_NAME

Cookie name read as a session credential by authentication middleware.

Default: `session`

Format and validation: must be a non-empty RFC 6265 cookie name. The cookie value is treated as credential material and is never echoed in logs, audit payloads, or client responses.

### AUTH_EXEMPT_PATHS

Comma-separated paths that bypass authentication.

Default: `/health,/livez,/startupz,/readyz,/version,/metrics` plus the effective `ADMIN_PREFIX` (for example, `/admin` with the default prefix).

Format and validation: split on commas, trim whitespace, ignore empty entries, and require each entry to be a URI path starting with `/`. When unset, the default is `/health,/livez,/startupz,/readyz,/version,/metrics` plus the effective `ADMIN_PREFIX`; when `ADMIN_LOGIN_PROVIDER` is set, `/v1{ADMIN_PREFIX}/auth/login` and `/v1{ADMIN_PREFIX}/auth/callback` are also added. An empty or whitespace-only value counts as set: it is an empty list.

Setting this variable replaces the entire default rather than augmenting it, except that the admin OIDC login pair `/v1{ADMIN_PREFIX}/auth/login` and `/v1{ADMIN_PREFIX}/auth/callback` remain exempt even when this variable is set explicitly, for as long as `ADMIN_LOGIN_PROVIDER` is set; an unauthenticated browser has to reach both routes for the authorization-code flow to complete, so no explicit list can remove them while admin SSO login is enabled. While a session mode is enabled (`ADMIN_SESSION_MODE=standalone_memory` or `cluster_postgres`), `/v1{ADMIN_PREFIX}/auth/config`, `/v1{ADMIN_PREFIX}/auth/logout` and `/v1{ADMIN_PREFIX}/auth/session` also remain exempt even when this variable is set explicitly; these three session routes are added only while sessions are enabled. Logout and the session exchange still require the exact management origin and configured CSRF pair. Exempt paths are matched as segment-boundary-aware prefixes, so `/admin` covers `/admin/assets/app.js` but not `/administrator` or `/admin-panel`.

The six fixed probe routes are the exception: an entry naming `/health`, `/livez`, `/startupz`, `/readyz`, `/version`, or `/metrics` exempts only that exact path. The gateway serves those paths exactly and reserves them from proxy fallback exactly, so a prefix exemption there would hand `/health/v1/orders` and every other path below them to the upstream with the check skipped.

Exempt paths are allowed through without credential extraction and do not emit auth audit events, except that an exact configured MCP route is never authentication-exempt. This list does not apply on the gRPC listener at all: that listener serves no gateway-owned surface, so an exemption matching there could only grant an unauthenticated upstream call. Non-MCP subpaths beneath an MCP alias keep the normal prefix behavior.

At startup, GreenGateway warns when an explicit exempt path is not gateway-owned because such a path can reach proxy fallback without authentication; this warning is non-fatal because exempting an upstream path may be intentional.

Two gateway-owned public documents are exempt from authentication independently of this list, so no value of it can remove them, and neither ever reaches proxy fallback: the OAuth protected-resource metadata at `/.well-known/oauth-protected-resource` and its RFC 9728 children (see `GATEWAY_PUBLIC_URL`), and the caller-assertion JWKS at exactly `/.well-known/caller-assertion-jwks.json`. A verifier fetching either holds no gateway credential. The JWKS carries only the public half of each key an enabled Connection's `caller_assertion` signs with or publishes, and it is served, as `{"keys":[]}` when no Connection attests its caller, whether or not the feature is in use; see [Signed caller assertions](connections/per-caller-credentials.md#signed-caller-assertions) for its contents, caching and rotation.

### AUTH_PROVIDERS

Ordered JSON array of authentication provider objects. [Authentication providers](reference/auth-providers.md) describes every option, with examples.

Default: empty, which means the legacy single-provider `JWT_*` settings below are used as an implicit one-entry provider named `legacy` when `JWT_JWKS_URL` is set.

Format and validation: unset, empty, or whitespace-only values use the legacy fallback. Non-empty values must be a JSON array. Each entry must include a non-empty unique `name` and `type` set to `jwt` or `cookie_session`.

Provider-specific setup recipes for Keycloak, Auth0, Microsoft Entra ID, and Okta are in [docs/auth/README.md](auth/README.md).

When `AUTH_PROVIDERS` is set, it defines the ordered auth provider chain and takes precedence over the legacy single-provider JWT settings for validator assembly. The legacy settings remain supported for backward compatibility.

### JWT_JWKS_URL

Optional JWKS endpoint used to validate bearer JWTs.

Default: empty, which means no JWT validator is built.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode. The validator fetches public keys from this endpoint and caches them by `kid`. Supported JWKS signing keys are RSA for RS256, EC P-256 for ES256, and OKP Ed25519 for EdDSA.

Egress trust: when this value is a URL with a host, that host is automatically trusted for gateway-originated egress. Operators do not need to duplicate the JWKS host in `EGRESS_ALLOWED_HOSTS`.

### JWT_ISSUER

Optional expected JWT issuer.

Default: empty, which disables issuer checking.

Format and validation: unset, empty, or whitespace-only values become `None`. When set, bearer JWTs must include a matching `iss` claim.

Egress trust: if this value is a URL with a host, that host is automatically trusted for gateway-originated egress because some deployments use the issuer URL as an identity-provider discovery base. Non-URL issuer identifiers are ignored for egress trust.

### JWT_AUDIENCE

Expected JWT audience for the legacy single-provider JWT settings.

Default: empty.

Format and validation: must be set when `JWT_JWKS_URL` is set and `AUTH_PROVIDERS` is not; the gateway refuses to start otherwise. Unset, empty, or whitespace-only values count as not set. Bearer JWTs must include a matching `aud` claim.

### JWT_JWKS_TIMEOUT_MS

Timeout for JWKS HTTP fetches, in milliseconds.

Default: `2000`

Format and validation: must be a whole number of milliseconds.

### JWT_JWKS_MAX_KEY_AGE_SECS

How long a fetched JWKS key set stays trusted, in seconds.

Default: `300`

Format and validation: must be a whole number between `10` and `86400`; the floor is the validator's demand-refresh throttle (one fetch per 10 seconds per validator), below which a stale key set could not refresh on demand and every request would fail closed against a reachable issuer.

The validator refreshes its key set in the background at half this age (never faster than every 10 seconds, with jitter so replicas do not fetch in lockstep), and past this age trusts nothing: a request refreshes first or fails closed with `503`. Every successful fetch replaces the whole set, so a signing key the issuer withdrew disappears at the next scheduled refresh rather than surviving until some request happens to age the set out.

Unknown `kid` values never trigger more than one fetch per 10 seconds per validator, so an attacker cannot use them to multiply calls to the identity provider. This setting is part of the static-configuration fingerprint replicas must agree on in cluster mode.

### JWT_REQUIRE_JTI

Whether bearer JWTs must include a non-empty `jti` claim.

Default: `false`

Format and validation: must be `true` or `false`. When enabled, tokens without a non-empty `jti` are rejected. A `jti` identifies a JWT; it is not consumed once. In cluster mode (`STATE_BACKEND=postgres`) every JWT that carries a `jti` is also checked against the shared revocation denylist on every request (`docs/deployment/postgres.md`, "JWT revocations"); a denylist that cannot be consulted answers `503`.

### ROLES_CLAIM

JWT claim key or dotted claim path used to read roles for the legacy single-provider JWT settings.

Default: `roles`

Format and validation: must be a non-empty Unicode string. Resolution first tries the value as an exact top-level claim key, then falls back to dotted nested-object path walking only when no exact key exists and the value contains `.`. This means namespaced URL claim keys with dots remain literal keys, while paths such as `realm_access.roles` can read nested arrays. The legacy `ROLES_CLAIM` setting reads arrays of strings only; string-valued role claims require `AUTH_PROVIDERS[].roles_claim_delimiter`. Missing claims, malformed paths, non-array values, and arrays containing non-strings produce an empty role list.

Principal claim bounds: whichever provider produced them, the claims that become a principal are held to fixed bounds at authentication -- at most 256 roles, each at most 256 bytes and none empty, and a subject (`sub`, or the configured `user_id_claim` for a cookie-session provider) of at most 4096 bytes.

A credential outside them is a malformed credential: it is rejected with `401 Unauthorized` (for a JWT, before the revocation store is consulted), and the validator's rejection names the bound without the value (`principal claims out of bounds: more than 256 roles` for a JWT; `cookie-session claims out of bounds: ...` for an introspected session, where the verdict is cached like any other rejection).

The `auth.failure` audit event carries that reason; the caller's `401` does not. An empty role name can never match a policy role, so it is refused alongside the existing empty-subject check rather than carried as noise. These are the bounds the policy kernel evaluates under, so a principal that authenticates is never refused at authorization for its shape.

Service-token scopes become roles and are held to the same bounds when a token is created (`400`) and again when it authenticates (`401`); a stored token whose scopes are outside them cannot be rotated (`409`) and should be revoked and recreated. A provider's effective issuer is bounded at startup (see `MAX_REQUEST_PATH_BYTES`).

### SERVICE_TOKEN_SQLITE_PATH

Optional SQLite store path for service tokens managed by `POST /v1{ADMIN_PREFIX}/tokens` and accepted as `ggw_` bearer credentials.

Default: empty, which disables the service-token admin API storage backend and does not add the service-token validator to the auth chain.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be valid Unicode and are used as a filesystem path. When set, GreenGateway creates or opens the SQLite database at startup and initializes the `service_tokens` and `service_token_change_evidence` tables if needed, so a database an older release wrote gains the evidence table on its first open.

The store runs the database in write-ahead-log mode with `synchronous = FULL` (an older release's rollback-journal database is switched on its first open, and an older release opens it unchanged), so readers never hold up a rotate or revoke and two concurrent changes queue for the write lock; a change that cannot take it within 5 seconds is refused with `503 service-token store is unavailable` and changes nothing.

Keep the database and its `-wal` and `-shm` files in the same backup boundary.

Every committed issue, rotate and revoke also writes one `service_token_change_evidence` row in the same SQLite transaction: the acting principal (its subject, its kind, which is `principal` or, for a service token, `service_token`, its auth mode and, for a principal that has one, its canonical issuer; the store adds the last three columns to a database an older release wrote and leaves that database's existing rows without them), the action (`service_token.issue`, `service_token.rotate` or `service_token.revoke`), generated event and operation IDs, the token ID and the commit time (for an issue, the token's own `created_at`).

A change whose evidence cannot be written fails and changes nothing, so a failed issue mints no token; a repeat revoke, a rotate of a revoked token and an unknown token write no row. A database whose evidence table an older release created, before the issue action existed, has that table rebuilt once when this release opens it, in one transaction that keeps every row, its sequence and the table's sequence counter; tokens issued before then have no issue row and keep `created_by` as their only record.

The rows hold no plaintext, hash, display prefix or scopes, have no foreign key to the token row, and are never deleted by the gateway. `import-standalone` does not carry them into cluster mode.

When `GATEWAY_PUBLIC_URL` is configured, a service token used against `/mcp` must carry the exact `mcp:tools` scope advertised by the OAuth protected-resource metadata document. This scope is a credential-binding requirement for MCP access; route and tool authorization still uses the normal RBAC policy and tool `allowed_roles` checks after authentication.

### SERVICE_TOKEN_CACHE_TTL_MS

Service-token verification cache TTL, in milliseconds.

Default: `5000`

Format and validation: must be a whole number of milliseconds greater than `0`. The validator caches successful and failed `ggw_` bearer-token verification results in-process so normal requests do not require a fresh SQLite lookup every time. Revocations or rotations performed by this process's admin API invalidate that process's cached entry immediately, and a verification that was under way at that moment is not cached; in standalone mode, revocations made outside this process or in another process take effect no later than this TTL.

In cluster mode (`STATE_BACKEND=postgres`) a cached entry is additionally served only while the shared security revision still reads what it read when the entry was made — and every token create, revoke, or rotation advances that revision inside its own transaction — so a revoke committed on any replica is refused by the very next request on every replica; the TTL then bounds only repeated lookups of an unchanged token.

Keep the value short for security-sensitive deployments.

[Service tokens](reference/service-tokens-api.md) describes the routes that issue, rotate and revoke them.

## Tool runtime

### TOOL_RUNTIME_QUEUE_DEPTH

Maximum queued plus running tool invocations admitted by the generic tool runtime.

Default: `1024`

Format and validation: must be a whole number greater than `0`. This is an admission backpressure cap: once all queue slots are held by queued or running invocations, new invocations are rejected immediately instead of waiting. This controls the runtime used by the native `/mcp` endpoint for configured tools; when no tools are configured, there are no local HTTP tool invocations to admit.

### TOOL_RUNTIME_GLOBAL_CONCURRENCY

Maximum concurrently executing tool invocations across all tools.

Default: `64`

Format and validation: must be a whole number greater than `0`. This is separate from `TOOL_RUNTIME_QUEUE_DEPTH`: queue depth bounds admitted work, while global concurrency bounds work actively executing after runtime admission.

### TOOL_RUNTIME_QUEUE_TIMEOUT_MS

Maximum time an admitted tool invocation waits for global and per-tool execution permits, in milliseconds.

Default: `1000`

Format and validation: must be a whole number of milliseconds greater than `0`. A queue timeout is reported distinctly from a tool execution timeout so operators can tell runtime congestion apart from slow tool work.

### TOOL_LEASE_TTL_MS

How long a cluster-mode execution lease lives on the database clock before an unrenewed slot can be reclaimed, in milliseconds.

Default: `15000`

Format and validation: must be a whole number of milliseconds of at least `1000`. In cluster mode (`STATE_BACKEND=postgres`) the global and per-tool concurrency limits are slots leased from `greengateway.execution_leases`, so `TOOL_RUNTIME_GLOBAL_CONCURRENCY` and each tool's `max_concurrent` bound the whole cluster rather than each replica; the local semaphores remain a per-replica bound underneath.

A running invocation renews its lease at a third of this TTL and is cancelled locally (reported as `lease_lost`) on the first renewal that finds the lease gone, or once half the TTL has passed without a renewal the authority could answer -- always before the slot can be reclaimed at the TTL.

A crashed replica's slots return only after this TTL elapses on the database clock, so a longer value tolerates slower authorities at the cost of slower recovery of a crashed holder's slots. Standalone mode never reads it.

### TOOL_RUNTIME_DEFAULT_TIMEOUT_MS

Default execution timeout for generic tool runtime invocations, in milliseconds.

Default: `30000`

Format and validation: must be a whole number of milliseconds greater than `0`. Per-tool policy entries can override this by setting `tools.<tool_name>.timeout_ms` in the RBAC policy document once a tool registry is configured.

## CSRF

### CSRF_ENABLED

Enables double-submit-cookie CSRF checks on every state-changing request the gateway serves, proxied traffic included.

MCP OAuth bootstrap is an exception: a request to `/mcp` or the configured public MCP route with no `Cookie` header and no verified client certificate proceeds to authentication. An unauthenticated initialize receives `401` with a bearer challenge, including `resource_metadata` when `GATEWAY_PUBLIC_URL` is configured. Any cookie header (including an empty or malformed one) or a verified client certificate keeps the CSRF check active unless a bearer credential is present. Cookie-authenticated admin mutations remain protected. OAuth clients do not need to disable `CSRF_ENABLED` to discover the authorization server.

Default: `true`

Format and validation: must be `true` or `false`. The check is layered over the whole router, not just the control plane, so with the default a `POST`, `PUT`, `PATCH`, or `DELETE` on any non-exempt path -- an admin API route, an MCP route, or a path handled by the reverse-proxy fallback -- must either carry an `Authorization: Bearer` credential or present a matching CSRF cookie/header token pair.

A request that presents neither is answered `403 Forbidden` with `{"error":"csrf token missing or invalid"}` and never reaches the upstream. Bearer-authenticated requests bypass the check because CSRF is a browser cookie-auth concern. Safe-method responses on non-exempt paths also acquire a `Set-Cookie` for the CSRF token when the request did not already send one, so proxied `GET` responses carry that cookie too.

Deployments whose proxied clients authenticate with something other than a bearer token -- a session cookie, an API key in a custom header, mutual TLS -- and deployments running with `AUTH_ENABLED=false` are therefore blocked on writes until those clients echo the token or the paths are exempted. `CSRF_EXEMPT_PATHS` compares whole paths for equality and has no prefix or wildcard form, so exempting a proxied API with many write paths means setting `CSRF_ENABLED=false` rather than enumerating them.

### CSRF_COOKIE_NAME

Cookie name used to store the CSRF token.

Default: `csrf_token`

Format and validation: must be a non-empty RFC 6265 cookie name. The CSRF cookie is intentionally not `HttpOnly`, because browser JavaScript must read it and echo the token into the configured CSRF request header.

The CSRF cookie is issued with the `Secure` attribute, so browsers will not store it over plain `http://` except on `localhost`; deployments terminating TLS upstream are fine, but testing over non-localhost plain HTTP will not receive the cookie.

### CSRF_HEADER_NAME

Request header that must echo the CSRF cookie token on protected state-changing requests.

Default: `x-csrf-token`

Format and validation: must be a valid HTTP header name. This header is also included in the gateway CORS allow-header list.

### CSRF_COOKIE_DOMAIN

Optional `Domain` attribute for the CSRF cookie.

Default: empty, which omits the `Domain` attribute and leaves the cookie host-scoped.

Format and validation: unset or empty values become `None`. Non-empty values must be valid cookie domain attribute text, such as `.example.test` or `admin.example.test`.

### CSRF_EXEMPT_PATHS

Comma-separated paths that bypass CSRF checks.

Default: `/health,/livez,/startupz,/readyz,/version,/metrics`

Format and validation: split on commas, trim whitespace, ignore empty entries, and require each entry to be a URI path starting with `/`. Entries are compared to the request path for equality, so there is no prefix or wildcard form and a proxied path tree cannot be exempted as a whole. Exempt paths return before CSRF cookie issuance, so the default probe routes do not receive a CSRF cookie today.

Exact configured MCP routes ignore matching CSRF exempt entries and remain protected; non-MCP paths are unchanged. An empty or whitespace-only value counts as set: it is an empty list, which replaces the default, probe routes included.

## Upstreams

### UPSTREAM_URL

Optional `http` or `https` upstream origin for the catch-all reverse proxy fallback.

Default: empty, which disables proxying and leaves unmatched paths on axum's default `404`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be a valid `http` or `https` URL with a host. The proxy uses only the configured scheme, host, and port; each incoming request's path and query are forwarded unchanged. The upstream host is automatically trusted for gateway-originated egress, so operators do not need to duplicate it in `EGRESS_ALLOWED_HOSTS`. Non-global resolved IP ranges are still blocked by default unless `EGRESS_DENY_PRIVATE_IPS=false` is explicitly configured.

The proxy fallback rejects raw request paths containing percent encoding, a backslash, an empty segment (`//`), a path parameter (`;`, as in `/public/..;/admin` or `/orders;jsessionid=1`) or literal `.` or `..` path segments with `404 Not Found` before upstream route selection. With a policy loaded, the authorization stage refuses them first, with `403` and the reason `unsafe_path`. This fail-closed boundary is always active, including when RBAC is not configured, so encoded or traversal-shaped variants cannot bypass gateway-owned admin, API, MCP, or probe namespaces. GreenGateway does not normalize and forward these ambiguous paths. After 2.0.0-rc.3, an `UPSTREAM_ROUTES` entry can accept [some encoded characters](reference/upstream-routes.md#paths-with-encoded-characters).

`UPSTREAM_URL` and `UPSTREAM_ROUTES` are mutually exclusive when `UPSTREAM_ROUTES` contains at least one entry. This keeps proxy startup deterministic and avoids an implicit precedence rule between the legacy catch-all upstream and the routing table.

### UPSTREAM_ROUTES

Optional ordered routing table for the reverse proxy fallback, encoded as a JSON array.

Default: empty, which disables route-table proxying. `UPSTREAM_URL` continues to provide the legacy catch-all proxy when this value is unset or an empty array.

Format and validation: unset, empty, or whitespace-only values become an empty route table. Non-empty values must be a JSON array of at most 128 objects. Unknown fields are rejected. Each object has optional `path_prefix` and optional `host`, and must set exactly one destination form: managed `connection_id`, legacy `upstream_url`, or a non-empty `upstreams` pool. `path_prefix`, when present, must be a URI path starting with `/`.

`host`, when present, must be a hostname without a port and is normalized to lowercase. Each entry must set at least one of `path_prefix` or `host`; an entry with only `path_prefix: "/"` is rejected because it would be an unconditional catch-all. Use `UPSTREAM_URL` for the legacy catch-all behavior or add a host to make the root prefix host-specific. Duplicate host/path matchers are rejected.

Any entry with `host` also requires `POLICY_FILE`; startup fails without a policy because host-qualified upstream authorization must be bound explicitly.

[Upstream routes](reference/upstream-routes.md) describes every option: load balancing, health checks, retries, streaming, WebSocket, gRPC, headers and TLS, with examples.

### UPSTREAM_TIMEOUT_MS

Optional total timeout override for configured upstream proxy requests, in milliseconds.

Default: empty, which inherits `EGRESS_TIMEOUT_MS`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be a whole number of milliseconds. Values must be greater than `0`: startup rejects `0` because a zero millisecond timeout elapses before the first poll, so every request that uses it fails as a timeout. This matches the existing rejection of `0` for the per-route `UPSTREAM_ROUTES[].timeout_ms`, `.response_idle_timeout_ms`, and `.connect_timeout_ms` fields. This applies only to requests sent to configured upstream proxy targets, including `UPSTREAM_URL`, `UPSTREAM_ROUTES`, and the background upstream reachability checks; other gateway-originated egress, such as JWKS fetches, continues to use `EGRESS_TIMEOUT_MS`.

### UPSTREAM_RESPONSE_IDLE_TIMEOUT_MS

Optional idle timeout override between streamed upstream response body chunks, in milliseconds.

Default: empty, which inherits `EGRESS_RESPONSE_IDLE_TIMEOUT_MS`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be a whole number of milliseconds. Values must be greater than `0`: startup rejects `0` because a zero millisecond timeout elapses before the first poll, so every request that uses it fails as a timeout. This matches the existing rejection of `0` for the per-route `UPSTREAM_ROUTES[].timeout_ms`, `.response_idle_timeout_ms`, and `.connect_timeout_ms` fields. This applies only to streaming proxy responses from configured upstream proxy targets.

### UPSTREAM_CONNECT_TIMEOUT_MS

Optional TCP/TLS connection timeout override for configured upstream proxy requests, in milliseconds.

Default: empty, which inherits `EGRESS_CONNECT_TIMEOUT_MS`.

Format and validation: unset, empty, or whitespace-only values become `None`. Non-empty values must be a whole number of milliseconds. Values must be greater than `0`: startup rejects `0` because a zero millisecond timeout elapses before the first poll, so every request that uses it fails as a timeout. This matches the existing rejection of `0` for the per-route `UPSTREAM_ROUTES[].timeout_ms`, `.response_idle_timeout_ms`, and `.connect_timeout_ms` fields. This applies only to requests sent to configured upstream proxy targets, including the background upstream reachability checks.

## Outbound requests

### EGRESS_ALLOWED_HOSTS

Comma-separated hostnames the egress HTTP client may call for gateway-originated outbound requests.

Default: empty list, which denies all egress requests.

Format and validation: split on commas, trim whitespace, ignore empty entries, lowercase entries, and require each entry to be an ASCII hostname without a port. Configure only hostnames, not URLs. The egress client still blocks non-global resolved IP ranges by default even when a hostname is allowlisted.

Infrastructure endpoint hosts configured elsewhere, including `UPSTREAM_URL`, every legacy `UPSTREAM_ROUTES[].upstream_url`, configured `AUTH_PROVIDERS[].jwks_url` values, URL-shaped `AUTH_PROVIDERS[].issuer` values, OIDC-discovered `jwks_uri` hosts, the discovered admin-login `token_endpoint` host, `JWT_JWKS_URL`, and URL-shaped `JWT_ISSUER` values, are auto-seeded into the effective egress allowlist. This allows deployments to proxy to legacy configured upstreams, fetch OIDC discovery documents, validate tokens, or exchange admin-login authorization codes without duplicating those hosts here. Managed Connection endpoints are intentionally excluded: add their hosts explicitly here or to policy `egress.hosts` so editing a Connection cannot grant itself network reachability.

The effective egress allowlist is constructed at startup. Hot reload and the policy administration API reject changes to the policy `egress` section rather than leaving long-lived egress clients stale. To change policy hosts, CIDRs, or ports, edit `POLICY_FILE` and restart the gateway. Changes to egress environment variables likewise require a restart.

Outbound requests deliberately ignore ambient `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and lowercase equivalents. GreenGateway must have direct network connectivity to configured upstreams and identity endpoints. There is currently no supported outbound-proxy setting; proxy support requires an explicit future design that preserves DNS validation and exact address pinning.

GreenGateway resolves and validates the complete DNS answer set before every outbound cache acquisition. A reusable HTTP client is selected only when the current exact pinned socket address, scheme/host/port, effective egress generation, timeout profile, TLS-root fingerprint, protocol profile, and disabled-proxy policy all match. A DNS error, empty answer, mixed prohibited answer, or safe-to-private change fails closed and never falls back to an older cached destination.

The first bounded cache retains at most 128 exact-pinned clients process-wide. An entry becomes ineligible after five minutes without a cache hit and is removed lazily on the next access to its shard; idle HTTP pool connections expire after 90 seconds, so lazy removal cannot retain a live idle socket past that separate limit. Each client retains at most 64 idle connections per host and uses a 30-second TCP keepalive interval.

Eviction is safe for in-flight requests because each request owns a client reference.

The metrics endpoint exposes `egress_client_cache_requests_total{result="hit|miss|build_error"}`, `egress_client_cache_evictions_total{reason="capacity|idle"}`, and `egress_client_cache_entries`. These labels are bounded and contain no host, origin, route, address, certificate, identity, or request data.

### EGRESS_TIMEOUT_MS

Total timeout for each egress HTTP request, in milliseconds.

Default: `30000`

Format and validation: must be a whole number of milliseconds. Values must be greater than `0`: startup rejects `0` because a zero millisecond timeout elapses before the first poll, so every request that uses it fails as a timeout. This matches the existing rejection of `0` for the per-route `UPSTREAM_ROUTES[].timeout_ms`, `.response_idle_timeout_ms`, and `.connect_timeout_ms` fields. The timeout applies to the whole request, including connection, sending, and response body streaming.

### EGRESS_RESPONSE_IDLE_TIMEOUT_MS

Idle timeout between streamed egress response body chunks, in milliseconds.

Default: `30000`

Format and validation: must be a whole number of milliseconds. Values must be greater than `0`: startup rejects `0` because a zero millisecond timeout elapses before the first poll, so every request that uses it fails as a timeout. This matches the existing rejection of `0` for the per-route `UPSTREAM_ROUTES[].timeout_ms`, `.response_idle_timeout_ms`, and `.connect_timeout_ms` fields. For streaming proxy responses, this timeout starts before the first body chunk and resets after every successfully received chunk. If the upstream response body is idle for longer than this window, the stream is aborted and treated as a gateway timeout.

### EGRESS_CONNECT_TIMEOUT_MS

TCP/TLS connection timeout for each egress HTTP request, in milliseconds.

Default: `10000`

Format and validation: must be a whole number of milliseconds. Values must be greater than `0`: startup rejects `0` because a zero millisecond timeout elapses before the first poll, so every request that uses it fails as a timeout. This matches the existing rejection of `0` for the per-route `UPSTREAM_ROUTES[].timeout_ms`, `.response_idle_timeout_ms`, and `.connect_timeout_ms` fields.

### EGRESS_MAX_RESPONSE_BYTES

Maximum egress response body size, in bytes.

Default: `5242880` (5 MiB)

Format and validation: must be a whole number of bytes, `0` or more. The egress client streams response bodies and aborts once this cap is exceeded rather than buffering unbounded data.

### EGRESS_MAX_REQUEST_BODY_BYTES

Maximum egress request body size, in bytes.

Default: `1048576` (1 MiB)

Format and validation: must be a whole number of bytes, `0` or more. Caller-provided body vectors on the direct `EgressClient` request paths are checked before DNS resolution. The proxy's default buffered mode reads no more than this limit before egress.

A pooled route may opt into `request_body.mode: "stream"`; that mode rejects a valid known length above the limit before DNS, independently counts all actual bytes for missing, chunked, or underdeclared lengths, forwards no more than the configured maximum, and aborts on the first overflow indication. Gateway MCP `call_tool` payloads are conservatively sized before destination resolution or session initialization and are checked again at transport serialization.

MCP initialization and discovery messages retain the transport serialization check after destination validation.

### EGRESS_NAT64_PREFIXES

Optional comma-separated RFC 6052 network-specific IPv6 translation prefixes used by the deployment's NAT64 infrastructure.

Default: empty. GreenGateway always recognizes the globally reachable well-known prefix `64:ff9b::/96` without configuration. The local-use prefix `64:ff9b:1::/48` remains blocked unless it is explicitly configured here.

Format and validation: entries must be IPv6 CIDR prefixes with an RFC 6052 prefix length of `/32`, `/40`, `/48`, `/56`, `/64`, or `/96`, and the RFC 6052 `u` octet must be zero. Prefixes must not overlap each other or the built-in `64:ff9b::/96` prefix. GreenGateway extracts the embedded IPv4 address and applies the same non-global-address policy to it, so an alternate IPv6 representation cannot hide a private, loopback, link-local, or other blocked IPv4 destination. Configure only prefixes routed to a trusted NAT64 translator in this deployment.

### EGRESS_DENY_PRIVATE_IPS

Whether the egress client blocks non-global and special-use resolved IP ranges. The legacy setting name is retained for compatibility.

Default: `true`

Format and validation: must be `true` or `false`. With the default, the egress client blocks the non-global entries in the IANA IPv4 and IPv6 special-purpose registries, including private, shared, loopback, link-local, documentation, benchmarking, deprecated transition, discard, multicast, and reserved ranges. Registry-defined global exceptions remain allowed. IPv4-mapped IPv6 and recognized NAT64 addresses are classified by their embedded IPv4 destination. If any resolved address for a hostname is non-global, the complete request is denied before the selected address is pinned.

## Database and cluster

### STATE_BACKEND

Which store owns shared mutable state: `sqlite` or `postgres`. `sqlite` is standalone mode — one gateway process with local files, local SQLite stores, and process-local enforcement — and is the default, fully supported behavior. `postgres` selects cluster mode, where one PostgreSQL primary is the single authority for shared state; see [the PostgreSQL deployment guide](deployment/postgres.md) and [the HA state model](architecture/ha-state-model.md).

Default: `sqlite`

Format and validation: exactly `sqlite` or `postgres`; anything else fails startup. Selecting `postgres` requires `DEPLOYMENT_ID` and `DATABASE_URL_FILE`, and rejects every writable local authority (`POLICY_FILE`, `TOOLS_FILE`, `CONNECTION_LOCAL_SECRET_KEYRING`, and every `*_SQLITE_PATH`) by naming the setting. Selecting `sqlite` rejects `DEPLOYMENT_ID`, `DATABASE_URL_FILE`, `DATABASE_TLS_CA_FILE`, the cluster-only keyrings (`ADMIN_LOGIN_KEYRING`, `RATE_LIMIT_KEYRING`), and the discovery projector's settings (`DISCOVERY_PROJECTOR_LEASE_TTL_MS`, `DISCOVERY_PROJECTOR_POLL_MS`, `DISCOVERY_PROJECTOR_BATCH`) for the inverse reason: material a mode will never read invites an operator to believe something is configured that nothing consults.

Mode is a startup-time setting, deliberately not hot-swappable: it participates in the security-configuration fingerprint two replicas must agree on, and moving from sqlite to postgres is a one-way verified import, not a live switch.

Cluster mode is a supported multi-replica configuration within the boundary [Supported cluster operation](deployment/postgres.md#supported-cluster-operation) draws, which names the release-gate suite behind each guarantee and states the non-goals just as explicitly.

### DEPLOYMENT_ID

Stable, non-secret identifier of one logical PostgreSQL-mode deployment: the domain separator for every digest, sealed envelope, lock, and lease the deployment writes. A database is bound to the first deployment ID that boots against it and refuses any other, so two logical deployments never share a database; two replicas of one deployment must carry the same ID.

Default: empty (unused, and rejected, in standalone mode)

Format and validation: 1 to 64 bytes of ASCII letters, digits, `.`, `_`, or `-`, starting and ending with a letter or digit. The ID appears in logs and cluster status by design, which is exactly why its shape is pinned rather than allowing arbitrary bytes. Required when `STATE_BACKEND=postgres`; rejected when `sqlite`.

### DATABASE_URL_FILE

Path to the file containing the PostgreSQL connection string. The connection string itself is credential material and is only ever read from this file, never from a plain environment variable, and never enters configuration, `Debug` output, logs, metrics, status, or errors.

Default: empty (unused, and rejected, in standalone mode)

Format and validation: the file must be a regular file reachable beneath its parent directory (the reader accepts the relative symlinks a Kubernetes Secret volume publishes and confines resolution to that directory), must be at most 8 KiB, and must grant no group or other permission at all — a Kubernetes Secret volume needs `defaultMode: 0400`. Its contents must be a `postgresql://` URL whose query parameters are limited to `user`, `password`, `host`, `port`, `dbname`, and `application_name`: `sslmode`, `options`, and unrecognized parameters are rejected, because TLS policy comes from `DATABASE_TLS_MODE` and session timeouts from this gateway's settings, never from the DSN.

The URL must name its host, user, and database explicitly — ambient defaults (the OS account, a localhost socket) are not trusted. Required when `STATE_BACKEND=postgres`.

### DATABASE_TLS_MODE

TLS policy for PostgreSQL connections: `verify` or `loopback-dev`.

Default: `verify`

Format and validation: exactly `verify` or `loopback-dev`. `verify` requires TLS with certificate and hostname verification against the platform trust store plus the optional `DATABASE_TLS_CA_FILE` bundle; a server that will not speak TLS fails the connection rather than falling back. `loopback-dev` skips TLS entirely and is the one documented exception, named for what it is: it is refused at startup for any target that is not a loopback address, the name `localhost`, or a Unix socket, so the exception cannot quietly become a production plaintext connection.

### DATABASE_TLS_CA_FILE

Optional path to a PEM bundle of extra trust anchors for PostgreSQL server-certificate verification, layered on top of the platform trust store exactly as egress TLS layers a configured CA — never a replacement for it.

Default: empty (platform trust store only)

Format and validation: a regular file of at most 1 MiB whose group and other permissions exclude write; public material may stay world-readable but must not be replaceable by another account. Only read when `STATE_BACKEND=postgres` and `DATABASE_TLS_MODE=verify`; rejected in standalone mode.

### DATABASE_POOL_MAX

Per-replica ceiling on concurrently open PostgreSQL connections. The documented sizing math is `replicas x DATABASE_POOL_MAX + migrator/leader headroom` against the server's `max_connections` — see [the PostgreSQL deployment guide](deployment/postgres.md).

Default: `10`

Format and validation: an integer between 1 and 256. The pool establishes connections lazily, so this is a ceiling, not a startup cost.

### DATABASE_CONNECT_TIMEOUT_MS

Bound, in milliseconds, on establishing one new PostgreSQL connection, applied both by the pool's create timeout and as the client-side connect timeout.

Default: `5000`

Format and validation: an integer greater than 0; a zero millisecond timeout elapses before the first poll, so every connection would fail as a timeout and the value is rejected at startup.

### DATABASE_ACQUIRE_TIMEOUT_MS

Bound, in milliseconds, on checking a connection out of the pool, including the wait for a free slot when the ceiling is reached.

Default: `5000`

Format and validation: an integer greater than 0.

### DATABASE_STATEMENT_TIMEOUT_MS

Server-side `statement_timeout` applied to every pooled PostgreSQL session, in milliseconds. It is sent as a startup parameter, so it applies to every statement on every connection the pool ever hands out — including recycled ones — and no code path in this gateway can `SET` it back.

Default: `15000`

Format and validation: an integer greater than 0.

### DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS

Server-side `idle_in_transaction_session_timeout` applied to every pooled PostgreSQL session, in milliseconds. A session sitting in an open transaction without running a statement is exactly the lock-holding shape the bounded-operation rule exists to prevent. The audit append's own transaction uses the lower of this value and 1000, so a replica that stops sending while it holds the audit stream lock loses its session, and the lock, about a second after its last statement finished (plus any statement in progress; not bounded for a partition that cuts a statement's messages before its Sync, or for a replica of an older build without the bound; see [What the gate does not prove](deployment/postgres.md#what-the-gate-does-not-prove)); the setting itself is unchanged for every other transaction.

Default: `30000`

Format and validation: an integer greater than 0.

### DATABASE_LOCK_TIMEOUT_MS

Server-side `lock_timeout` applied to every pooled PostgreSQL session, in milliseconds: how long a statement waits on a lock before failing.

Default: `5000`

Format and validation: an integer greater than 0.

### DATABASE_OUTAGE_WAIT_MS

How long after the database stops answering a request may wait for it to come back, in milliseconds. A restart of the database takes a few seconds; without a wait, every request in those seconds is refused with `503`. With it, requests are held and decided once the database answers, so a short restart costs callers latency instead of errors.

The time counts from the start of the outage, not from each request. An outage that outlasts it is refused at once, with `503`, until the database is back. Nothing is decided without the database: a request that waited is then rate limited, authenticated and authorized against it as usual, and no request reaches an upstream before that. At most 2,048 requests wait on one replica; any more are refused at once. Audit records waiting to be stored are kept for the same time. A request already waiting for its own decision record is still bounded by `AUDIT_DURABILITY_TIMEOUT_MS`.

Only a database that refuses or drops connections counts as an outage. A full pool, a slow statement and a network that swallows packets keep their own timeouts. `/readyz` answers `storage_unavailable` during an outage whatever this is set to. Keep the value below the timeout of the load balancer and the clients in front of the gateway.

Default: `10000`

Format and validation: an integer between 0 and 60000; `0` refuses requests as soon as the database stops answering.

### DATABASE_STARTUP_RETRY_LIMIT

Bounded startup policy for a selected PostgreSQL backend: how many times to retry the connectivity check after the first failed attempt before startup fails. The wait between attempts starts at 250 ms and doubles up to an 8-second ceiling. A database that stays unreachable is a startup failure, never a silent fallback to local state.

Default: `5`

Format and validation: an integer between 0 and 300; `0` fails startup on the first failed attempt.

### DATABASE_AUTO_MIGRATE

Development-only auto-migration: when `true`, a serving process in postgres mode applies pending schema migrations at startup, exactly as `gateway migrate up` would, before the schema validation runs. Production pods validate only — the default and the required posture — with migrations owned by a separate job running under the DDL-capable migration role; see [the PostgreSQL deployment guide](deployment/postgres.md).

Default: `false`

Format and validation: a Rust boolean. Rejected when `STATE_BACKEND=sqlite`. Auto-migration does not weaken any ledger rule: a tampered or newer-than-supported schema still fails startup.

### DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS

Bound, in milliseconds, on each statement and each lock wait inside a migration transaction (`gateway migrate up`, and auto-migration when enabled). Applied with `SET LOCAL` inside the transaction, so it cannot leak into pooled sessions. Deliberately wider than the request-path `DATABASE_STATEMENT_TIMEOUT_MS` — real DDL takes longer than a lookup — and still finite.

Default: `60000`

Format and validation: an integer greater than 0 and at most 600000.

### CLUSTER_HEARTBEAT_MS

How often, in milliseconds, a cluster-mode replica refreshes its row in the deployment's membership roster, `greengateway.cluster_members`. Every heartbeat carries the replica's instance and boot identity, binary version, migration-manifest and document-schema ranges, static-configuration fingerprint, the security revisions it has compiled and last observed, so the roster shows each replica's reconciliation lag, and the capabilities this binary implements (migration 17, issue #426), which gated operations require of every live member. The row is also written at boot, stamped `ready_at` once the replica is serving and agrees with the roster, and stamped `draining_at` when it begins draining.

Default: `5000`

Format and validation: must be a whole number of milliseconds of at least `1000`. Cluster mode only: rejected when `STATE_BACKEND=sqlite`, which has no membership.

### CLUSTER_MEMBER_STALE_MS

How old a member's heartbeat may be, in milliseconds, before its roster row is stale. Liveness is judged on the database clock. A stale row is ignored by the fingerprint-agreement check a booting replica runs -- a replica refuses readiness (`/readyz` answers `503` with reason `config_fingerprint_mismatch`) while any live, non-draining member carries a different static-configuration fingerprint, and is admitted on the first heartbeat after the last such member drains or goes stale -- and is swept by the maintenance singleton, never by request handling.

Because agreement is one-way, a fingerprint change completes on its own only where the old replicas leave without waiting for the newcomer's readiness (a `Recreate` rollout, or a rolling update whose `maxUnavailable` covers every old replica); under a readiness-gated rolling update it stalls at the door until the operator forces the old replicas out -- see [the PostgreSQL deployment guide](deployment/postgres.md).

Default: `30000`

Format and validation: must be a whole number of milliseconds of at least `3 x CLUSTER_HEARTBEAT_MS`, so one slow authority round trip never makes a live replica look gone. Cluster mode only: rejected when `STATE_BACKEND=sqlite`.

### CLUSTER_MAINTENANCE_INTERVAL_MS

How often, in milliseconds, the replica holding the maintenance lease runs one bounded pass of the singleton housekeeping jobs: JWT revocation cleanup, rate-limit idle sweep, pending-login prune, admin session prune, stale member sweep, PostgreSQL audit retention (when `AUDIT_POSTGRES_RETENTION_DAYS` is set), authority-event retention, and execution-lease reaping, in that fixed order, each bounded to 1000 rows per step.

A replica that does not hold the lease retries it with a jittered backoff of a quarter of this interval plus or minus up to an eighth, the offset fixed by its instance ID, so a leader's crash is followed by one staggered takeover rather than a stampede.

Default: `60000`

Format and validation: must be a whole number of milliseconds of at least `1000`. Cluster mode only: rejected when `STATE_BACKEND=sqlite`, which has no maintenance singleton.

### CLUSTER_MAINTENANCE_LEASE_TTL_MS

How long the maintenance lease (`greengateway.execution_leases`, scope `maintenance`, one slot) lives on the database clock before an unrenewed slot can be taken over, in milliseconds. The leader renews at a third of this and stops its jobs -- cancelling the pass in flight -- on the first renewal that finds the lease gone, or once half the TTL has passed without a renewal the authority could answer, always before the slot can be reclaimed.

A crashed leader's slot returns after this TTL elapses on the database clock, and a successor takes it within its acquisition backoff after that; every write to `greengateway.maintenance_jobs` carries the writer's fence and requires the lease at that fence to be live, so a paused leader finds its late writes refused from the instant its lease lapses.

Default: `15000`

Format and validation: must be a whole number of milliseconds of at least `1000`. Cluster mode only: rejected when `STATE_BACKEND=sqlite`.

### AUDIT_POSTGRES_RETENTION_DAYS

Retention window, in days, for the PostgreSQL audit store (`greengateway.audit_events`). On each pass the maintenance leader deletes a bounded batch (1000 rows) of the oldest events whose `occurred_at` is past the window, oldest stream position first, drawn from an index-ordered window of ten times the batch so the step's work is bounded by the step rather than by the backlog, and never at or past the position a durable stream consumer has yet to apply (the retention floor: the discovery projector's committed checkpoint, PR 11). The stream's position counter is never deleted, so cursors keep their meaning across retention. Empty or `0` keeps everything.

Default: (empty)

Format and validation: an integer day count of at most `36500`; `0` is treated as disabled with a warning rather than as "retain nothing". Cluster mode only: rejected when `STATE_BACKEND=sqlite`, where `AUDIT_SQLITE_RETENTION_DAYS` is the equivalent.

### READINESS_PROBE_CACHE_MS

How long, in milliseconds, `/readyz` reuses one authority observation. In cluster mode the readiness chain consults the deployment's database with a single bounded read -- is this session writable, and how many migrations does the ledger carry -- which answers the `storage_unavailable` and `schema_incompatible` reasons. That one read is cached for this window and shared by every concurrent probe, so however often an orchestrator probes and however many replicas it probes, each replica costs the database at most one check per window.

The other reasons (`starting`, `draining`, `contract_fenced`, `config_fingerprint_mismatch`, `instance_lease_invalid`, `security_revision_not_compiled`, `required_upstream_unavailable`) read process-local state and are re-evaluated on every probe regardless of this setting. `0` consults the authority on every probe.

Default: `1000`

Format and validation: must be a whole number of milliseconds of at most `60000`, so a readiness answer is never older than the probe interval that asked for it. Cluster mode only: rejected when `STATE_BACKEND=sqlite`, whose readiness consults no shared authority.

### CLUSTER_STATUS_EXPOSE_HOSTNAMES

Whether the cluster status API may report this replica's own hostname. When `true`, `local.hostname` on `GET /v1{ADMIN_PREFIX}/cluster` carries the value of `HOSTNAME` (or `COMPUTERNAME` on Windows), read once at startup; when `false`, the field is `null`. It is only ever *this* process's hostname -- no membership column holds another replica's, so `GET /v1{ADMIN_PREFIX}/cluster/replicas` has none to report at any setting.

Turn it on when operators need to map a roster UUID onto a pod or a host; leave it off and nothing else on that surface changes. Everything else in these responses is a number, a UUID, or a string recognized against a fixed shape, so a hostname is the one piece of deployment topology an operator has to ask for rather than receive by default.

Default: `false`

Format and validation: must be `true` or `false`. Honoured in both modes -- unlike the other cluster settings it is not rejected under `STATE_BACKEND=sqlite`, because standalone mode serves the same endpoint and has the same hostname to report. The value is still bounded on the way out: a hostname longer than 253 characters, or carrying anything but ASCII letters, digits, `-`, `.`, or `_`, is dropped whole and the field reports `null`, so an opted-in deployment cannot turn the field into a channel for arbitrary text.

## Authority evidence

### AUTHORITY_EVIDENCE_DURABILITY

Whether the gateway refuses an authority change it cannot evidence instead of performing it (see [Required-durability mode](authority-evidence.md#required-durability-mode)). It is read in both modes, like the sink and key settings below; only the journal's capacity and retention are cluster-only.

Default: `best_effort`

Format and validation: must be exactly `required` or `best_effort`. A blank value, or anything else, fails startup rather than falling back to the default.

- `best_effort` performs every change the configuration enables and keeps whatever evidence its store records. For several standalone changes that is nothing durable: the [inventory](authority-evidence-inventory.json) lists each one.
- `required` refuses every change the inventory's `required_mode` marks `refused` or `refused_at_startup` in this deployment mode, and every change the mode cannot perform at all. **Until #1007 provides evidence of configuration activation, this means the gateway refuses to start in either mode** (below); the rest of this list describes what the mode does once a gateway can start in it:
  - Startup fails when `AUTHORITY_EVENT_SINK` is `none`, in either mode (cluster evidence would be journaled and retained but never delivered; standalone evidence would stay in its SQLite stores, never delivered), and when `ADMIN_SESSION_MODE=standalone_memory` (process-local sessions leave no record of who was granted or withdrawn one). Both are reported as configuration problems with their own rule (`AuthorityEvidenceDeliveryRequired`, `AuthorityEvidenceUnsupportedConfiguration`) and name this setting. A standalone gateway that ran `required` without a sink before this release must set `AUTHORITY_EVENT_SINK` and `AUTHORITY_PSEUDONYM_KEY_ALIAS` to keep starting.
  - A configuration that passes those rules is then refused by serving startup, before any database connection, migration, membership row or listener: nothing records the activation of the configuration the gateway would serve (the inventory's `configuration_activation` row). The gateway prints `authority_evidence_activation_unevidenced: AUTHORITY_EVIDENCE_DURABILITY=required refuses configuration.activate: ...`, which names the deployment mode and no configured value, and exits non-zero. The refusal lasts until #1007 provides per-activation evidence. Offline commands are not refused by it (`revoke-jwt` records its own evidence; the import asks its own question, below), `ggctl` does not report it, and the Cloudflare Worker refuses the setting before it starts a container.
  - In standalone mode the admin API answers `409 {"error":"...","reason":"authority_evidence_unsupported","operation":"<code>"}` to every policy mutation (`PUT` and rollback, rule create, update, delete and reorder, draft publication and suggestion acceptance), OpenAPI tools registration and the stored policy test suite write (`PUT .../policy/tests`). The caller is authorized first; nothing is written. These rows stay refused until #1007 ([Next reviewable slices](authority-evidence.md#next-reviewable-slices-and-validation-gates), item 5); their `Idempotency-Key` is honoured in cluster mode only, and a standalone gateway answers a keyed request `400 standalone_caller_key_unsupported`.

    Connection deletion, local-secret delete, `connection-secrets reencrypt`, and service-token revocation are admitted: the Connections and token databases record each of them in the change's own transaction. Connection create and replace, managed catalog refresh, OpenAPI catalog registration and overlay writes and removals, local-secret create and rotate, and service-token issue and rotation are recorded the same way and admitted only in their keyed form (below).
  - In standalone mode a watched or `SIGHUP` reload of `POLICY_FILE` or `TOOLS_FILE` is refused and the active policy or registry stays as it is; a restart activates the file.
  - `gateway import-standalone --apply` (with or without `--resume`) is refused before it reads the `--from` file or opens the target, printing `authority_evidence_unsupported: AUTHORITY_EVIDENCE_DURABILITY=required refuses configuration.import: cluster mode records evidence for only part of it; nothing was changed` and exiting non-zero: the import records evidence for its policy and tools activations only. The default `--dry-run` writes nothing and still runs, and a target that is not cluster mode still gets `target_not_postgres`. Like every offline command, the import follows its own environment: it is refused when the environment it runs with sets `required`, and not because the replicas do.
  - Some admitted changes stay unqualified on purpose ([Rows admitted without qualification](authority-evidence.md#rows-admitted-without-qualification)): JWT revocation, admin session grant and withdrawal, and `connection-secrets reencrypt` have no caller key and are reconciled by their natural key, and service-token revocation, Connection deletion and local-secret deletion are admitted in every form, keyed or not, because refusing a withdrawal would leave authority live.
  - A change the inventory marks `caller_key_required` (today PostgreSQL keyed approval preparation, and in both modes Connection create and replace and managed catalog refresh, OpenAPI catalog registration and overlay writes and removals, and service-token issue and rotation, and in standalone mode local-secret create and rotate, and in cluster mode every policy mutation, OpenAPI tools registration and the stored policy test suite write) is admitted only when it is keyed, by a provider-authenticated principal with a canonical issuer, with `AUTHORITY_EVENT_FORMAT=qualified_v1`, `AUTHORITY_EVENT_SINK=file` and on a Unix build; the `409` names the first of these that fails.

    The compiler accepts `required` with the `log` sink, but every such change is then refused, because the log sink is not a durable store ([Keyed authority changes](authority-evidence.md#keyed-authority-changes)).
  - In cluster mode the first-boot tools seed is an unkeyed `tools.publish` by the gateway itself, which `required` refuses: when the tools document does not exist yet, preflight fails and names `tools.publish` and how to provision the document (start once, or run the import, with `best_effort`). Once the document exists the seed does nothing and is not asked about.
  - Each refusal of an admin request or a reload is logged and audited as `authority_evidence.operation_refused` with `operation`, `deployment_mode`, `trigger` (`admin_api`, `file_watch` or `signal`) and `reason`; an admin API refusal also names its request and caller.

The setting reads configuration only and waits on nothing: no admin change and no proxied request waits for a sink or a downstream acknowledgement because of it, and it does not change `AUDIT_DURABILITY`. Thirteen inventory rows are qualified for the full required-durability contract in their keyed form, proven by tests that build the application directly; no deployment has run them in required mode, because the setting refuses the configuration activation that starts the gateway, so a gateway with `required` does not start until #1007.

The limits that remain are listed under [Remaining limits](authority-evidence.md#remaining-limits). In cluster mode every replica must agree on it: `required` is part of the static-configuration fingerprint, and `best_effort` adds nothing to it.

### AUTHORITY_EVENT_SINK

Where the authority-event dispatcher delivers committed authority evidence (see [Durable delivery](authority-evidence.md#durable-delivery)). In cluster mode every committed Connection create, replace (with its credential binding change, when it has one) and delete, service-token issue, rotate or revoke, effective JWT revoke, admin session grant and withdrawal, and (since migration 32) policy, tools and stored policy test suite commit and managed catalog publication is journaled in `greengateway.authority_event_journal` in its own transaction, whatever this setting says.

With a sink configured, one replica at a time -- whichever holds the `authority-event-dispatcher` execution lease -- reads the journal after its durable cursor in batches of at most 100, by default projects each row into an `authority_event_delivery.v1` record ([schema](schemas/authority_event_delivery.v1.schema.json)) whose actor and resource are keyed safe references, hands the batch to the sink, and advances the cursor only after the sink accepted it.

Only a replica the cluster membership has admitted contends for that lease: a replica held at the fingerprint door (`config_fingerprint_mismatch`) or excluded by the durable contract fence (`contract_fenced`) proves its sink and key at startup like any other, then logs that delivery is held and leaves the lease and the cursor alone until it is admitted.

Delivery is at least once: a crash between acceptance and the cursor advance delivers the batch again with the same `event_id`s, so a consumer deduplicates on `(authority_id, event_id)`. A failing sink is retried with exponential backoff from 0.5 s to 60 s; nothing is skipped.

Standalone mode has no journal. With a sink configured, one task delivers the evidence tables of every SQLite store that owns an authority -- the token database (`SERVICE_TOKEN_SQLITE_PATH`: service-token issue, rotate and revoke) and the Connections database (`CONNECTIONS_SQLITE_PATH`: Connection create, replace, credential binding change and delete, local-secret changes and re-encryption batches, managed catalog and overlay publication). Each store is its own evidence authority, with its own persisted `authority_id`, and each of its evidence tables is delivered after its own cursor kept in the same file: at most 100 rows after the cursor, projected into records in the sink's format (see [`AUTHORITY_EVENT_FORMAT`](#authority_event_format)), handed to the sink, and only then the cursor advanced in an IMMEDIATE transaction.

The guarantees are the cluster's: at least once, the same backoff, nothing skipped, and a row that cannot be projected stalls its table there ([Standalone delivery](authority-evidence.md#standalone-delivery)).

- `none`: no dispatcher runs. In cluster mode events are still journaled and still count against `AUTHORITY_EVENT_JOURNAL_CAPACITY`; in standalone mode the evidence stays in its stores. `AUTHORITY_EVIDENCE_DURABILITY=required` refuses to start with it in either mode.
- `log`: one structured `INFO` line per event under the tracing target `greengateway::authority_event`, the record's JSON in the `authority_event` field. Accepted means handed to the process's log writer; it is a reference sink for wiring a log pipeline, not a durable store.
- `file`: JSON lines appended to `AUTHORITY_EVENT_FILE`, with `fsync` before a batch counts as delivered.

Default: `none`

Format and validation: exactly `none`, `log` or `file`. A sink other than `none` requires `AUTHORITY_PSEUDONYM_KEY_ALIAS`. Read in both modes. In cluster mode every replica of a deployment must agree on it: the sink kind is part of the static-configuration fingerprint.

### AUTHORITY_EVENT_FORMAT

Default: `delivery_v1`

`delivery_v1` writes each accepted event in the existing `authority_event_delivery.v1` format. Choose `qualified_v1` only after the consumer supports both record types. Each JSON line declares its representation in `schema_version`. This applies to file and log sinks.

With `qualified_v1`, any evidence row whose operation ID is a caller UUIDv7 and whose actor is a provider-authenticated principal with a canonical issuer produces `authority_event.v1`, in cluster mode and for standalone Connection, local-secret and catalog rows ([Authority event v1](authority-evidence.md#authority-event-v1)). Today the keyed service-token revoke POST route and the keyed mutation-approval preparation are the only requests that bind such an ID. The event's `actor.subject_ref` binds the subject to that issuer, and it carries the committed revisions.

A credential binding change names a `credential_binding` resource and shares its Connection change's operation ID. On a Unix filesystem that honors file and directory sync, the file sink syncs both the file and its parent directory before the dispatcher advances its cursor, including after first creation or file rotation. For a final symlink it also syncs the directory containing the configured name.

If a sync fails or rotation changes the open file’s identity before the check, delivery retries the batch. Provision the log directories durably and keep rotated data until the consumer has accepted it. Other platforms can emit the same format and sync file contents, with no qualified directory-entry durability claim. A log sink accepts the batch when it hands it to the log writer.

PostgreSQL also emits `authority_event.v1` for a keyed mutation-approval preparation. Before selecting `delivery_v1`, drain these events through a `qualified_v1` consumer. A legacy dispatcher reports `qualified_format_required` and holds the cursor at a queued preparation. Restore `qualified_v1` to resume delivery. After the first keyed prepare, the journal retains the unclaimed backlog until the dispatcher establishes a cursor. The PostgreSQL receipt and operation-ID reservation survive journal retention and approval cleanup.

Rows with a store-minted UUIDv4 (every unkeyed change), gateway service-token callers, standalone token rows (including keyed revocations, which record no revision) and standalone re-encryption batches continue to produce `authority_event_delivery.v1`. A caller UUIDv7 on a row whose actor is neither an issuer-bound principal nor a service token, or whose revisions do not fit its operation, stops the opted-in batch. With `delivery_v1` a caller key never stops a batch; only a queued preparation does. Both representations use the same event and authority IDs for deduplication.

A qualified record omits the delivery sequence. A format change applies to subsequent deliveries and can change the representation of a redelivered event after a restart. A cluster must agree on the selected format before the dispatcher changes it.

### AUTHORITY_EVENT_FILE

The file the `file` sink appends to. Startup opens it once, creating it owner-only (`0600` on Unix) if missing, and refuses to start if it cannot be opened for appending; after that it is reopened for every batch, so an operator can rotate it by renaming it and letting the gateway create the next one. A crash in the middle of a write can leave one partial final line; the next batch starts on a fresh line, so a reader skips at most that line, whose events are delivered again in full. The gateway never truncates or deletes the file.

The path is deliberately not part of the static-configuration fingerprint, because a mount point is a per-replica deployment detail, so nothing checks what it names. Whichever replica holds the dispatcher lease appends there, and leadership can move to another replica on any restart, drain or missed renewal, while the cursor moves past every batch any of them accepted. Every replica's `AUTHORITY_EVENT_FILE` must therefore name shared storage, or storage a collector ships to the same downstream consumer: a pod-local file nothing collects keeps the events delivered while that replica led, which the consumer never sees and retention later prunes from the journal as delivered.

Default: (empty)

Format and validation: a non-empty path. Required when `AUTHORITY_EVENT_SINK=file` and rejected otherwise. Read in both modes; a standalone gateway is the only writer, so its file needs no shared storage.

### AUTHORITY_PSEUDONYM_KEY_ALIAS

The secret alias of the current authority pseudonym key, the key every delivered event's safe references are derived under (see [Keyed safe references](authority-evidence.md#keyed-safe-references)). It names the key; the material stays in the secret provider. The alias is resolved at startup through the configured operator aliases and external secret providers under the `authority_pseudonym_key` purpose, which the encrypted local store neither holds nor resolves, and the material must be exactly 64 hexadecimal characters.

A missing alias, a provider failure, or material of any other shape fails startup: there is no unkeyed mode and no fallback key. On load the gateway logs and audits the key IDs (`authority_event.keyring_loaded`), never the key. No Connection may bind this alias, so the key can never be sent upstream: a create or replace that binds it is refused with `422 secret_purpose_conflict`, and startup fails while a stored Connection binds it.

Default: (empty)

Format and validation: a secret alias ID of 1 to 128 ASCII letters, digits, `.`, `_` or `-`, starting with a letter or digit. Required when `AUTHORITY_EVENT_SINK` is `log` or `file`, rejected when it is `none`. Read in both modes: a standalone gateway resolves it once per store that owns evidence, under that store's own authority ID, and audits each load with the store's name.

In cluster mode the alias is part of the static-configuration fingerprint, so replicas naming different aliases are held at the fingerprint door. The gateway does not compare the key material behind one alias across replicas: every replica must resolve it to the same key, since two keys would give one identity two unrelated references. Each replica logs and audits the key ID it loaded, so a mismatch is visible as two key IDs for one authority ID.

### AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS

The secret alias of the previous pseudonym key while a rotation's dual-key window is open. It is resolved and validated like the current key but only verifies; every new reference uses the current key. Close the window by unsetting it.

Default: (empty)

Format and validation: as `AUTHORITY_PSEUDONYM_KEY_ALIAS`; must name a different alias, and the two must resolve to different keys. Rejected when `AUTHORITY_EVENT_SINK` is `none`. Read in both modes.

### AUTHORITY_EVENT_JOURNAL_CAPACITY

The most units of capacity the journal may have in use: one for every event it retains, delivered or not, plus one held for the withdrawal of every cluster admin session granted and not yet withdrawn. Each journaled event reserves one unit inside the mutation's own transaction; when the journal is full, the reservation fails and the whole mutation rolls back and is answered `503`, with `greengateway_authority_event_capacity_refusals_total` counting it.

An admin session grant reserves two units, its own and the one held for its withdrawal, so it is refused one unit earlier; a logout, a replacing sign-in, a provider rejection or an expiry spends the held unit and is never refused for capacity ([admin session withdrawals](authority-evidence.md#admin-session-withdrawals-and-journal-capacity)). An accepted event is never evicted to admit a new one.

Room comes back only when retention prunes delivered events, so the operator actions at capacity are: restore delivery (fix the sink so the cursor advances), wait for or shorten `AUTHORITY_EVENT_RETENTION_HOURS`, or raise this value. Note that a refused service-token revoke or JWT revoke leaves the credential live until it can commit; watch `greengateway_authority_event_journal_retained` against `greengateway_authority_event_journal_capacity` well before they meet.

The journal's state row holds one capacity for the whole deployment, and a replica writes its value there only when the cluster membership admits it: at boot when every live member already agrees with its fingerprint, otherwise on the heartbeat that grants agreement, and always before it reports ready.

A replica held at the fingerprint door never writes it, so an old replica restarting mid-rollout, or one misconfigured with a lower value, cannot change the capacity the serving replicas enforce. A write that fails refuses startup at boot, and on a heartbeat keeps readiness withheld until a later heartbeat applies it.

Raising the value is therefore a fingerprint change: it takes effect when the first replica naming it is admitted, that is once the replicas on the old value have drained or gone stale.

Default: `1000000`

Format and validation: an integer between `1` and `1000000000`. A value below the number already retained admits nothing until retention frees room. Cluster mode only (rejected when `STATE_BACKEND=sqlite`, which has no journal: standalone evidence has no capacity bound); part of the static-configuration fingerprint.

The journal capacity counts delivery units. The separate caller-operation and approval-receipt tables grow with distinct committed operations throughout the life of the authority. Monitor their PostgreSQL relation sizes and available disk space. [Receipt retention and capacity](authority-evidence.md#postgresql-approval-preparation).

### AUTHORITY_EVENT_RETENTION_HOURS

How long, in hours, a delivered authority event stays in the journal. The maintenance leader's `authority_event_retention` job deletes a bounded batch (1000 rows) per pass of journal rows that are at or below the dispatcher's cursor and journaled at least this long ago, and gives their capacity back. An undelivered event is never pruned once a dispatcher has claimed the cursor, whatever its age.

With no cursor, retention preserves the entire backlog under `AUTHORITY_EVIDENCE_DURABILITY=required`, whose sink has not yet established delivery. Under `best_effort`, age alone allows pruning with no cursor only while the authority has never committed a caller-keyed approval preparation. Once one has committed, retention preserves the entire backlog whenever the cursor is absent, including after a cursor reset. Restore the qualified consumer and let it advance to reclaim capacity.

The evidence tables the journal indexes and caller operation reservations are retained. `0` prunes delivered events on the next pass.

Default: `168`

Format and validation: an integer hour count of at most `87600`. Cluster mode only (rejected when `STATE_BACKEND=sqlite`: standalone evidence is never pruned); part of the static-configuration fingerprint.

## Admin API and other reference pages

These used to be part of this page.

- [Policy file](reference/policy-file.md), [policy admin API](reference/policy-api.md), [policy drafts](reference/policy-drafts-api.md) and [Policy Studio](reference/policy-studio.md)
- [Upstream routes](reference/upstream-routes.md), <a id="production-deployment-and-migration"></a>[moving routes to a pool](reference/upstream-routes.md#moving-existing-routes-to-a-pool) and <a id="gateway-owned-paths-and-proxy-collisions"></a>[paths the gateway keeps](reference/gateway-paths.md)
- [Authentication providers](reference/auth-providers.md) and [admin sessions](reference/admin-sessions.md)
- [Managed Connections](reference/connections-api.md), [how they authenticate](reference/connection-authentication.md) and [secret providers](reference/secret-providers.md)
- [Tools file](reference/tools-file.md)
- [Traffic, signals and suggestions](reference/traffic-api.md) and [schema checks](reference/schema-checks.md)
- [Audit log, live events and status](reference/audit-api.md) and [cluster status](reference/cluster-status-api.md)
- [Identities](reference/identities-api.md), [service tokens](reference/service-tokens-api.md) and [idempotency keys](reference/idempotency-keys.md)
- [Configuration and setup](reference/configuration-api.md):
  - <a id="configuration-capabilities"></a>[Capabilities](reference/configuration-api.md#configuration-capabilities)
  - <a id="configuration-state"></a>[Reading the configuration](reference/configuration-api.md#configuration-state)
  - <a id="configuration-drift"></a>[Drift](reference/configuration-api.md#configuration-drift)
  - <a id="configuration-changes"></a>[Changing the configuration](reference/configuration-api.md#configuration-changes)
  - <a id="configuration-activation"></a>[Taking effect at once](reference/configuration-api.md#configuration-activation)
  - <a id="configuration-comparisons"></a>[Comparing a bundle](reference/configuration-api.md#configuration-comparisons)
  - <a id="configuration-exports"></a>[Exporting the configuration](reference/configuration-api.md#configuration-exports)
  - <a id="diagnostics"></a>[Connection checks](reference/configuration-api.md#diagnostics)
  - <a id="setup-status"></a>[Setup status](reference/configuration-api.md#setup-status)
  - <a id="mcp-client-templates"></a>[MCP client templates](reference/configuration-api.md#mcp-client-templates)
