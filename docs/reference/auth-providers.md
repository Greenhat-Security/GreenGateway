# Authentication providers

Every option of an [`AUTH_PROVIDERS`](../configuration.md#auth_providers) entry, and what the gateway checks in a token. For a specific provider, start with its [setup recipe](../auth/README.md).

## JWT providers

For `type:"jwt"`, each entry must set `audience` and at least one of `jwks_url` or `issuer`. When the array contains more than one JWT provider, every JWT provider must set `issuer`; startup rejects an issuerless JWT chain because validators that share keys could otherwise assign identity according to provider order. Optional fields are `resource`, `jwks_timeout_ms`, `jwks_max_key_age_secs`, `require_jti`, `roles_claim`, `roles_claim_delimiter`, `org_claim`, `verified_claims`, `client_id`, `client_secret`, and `redirect_uri`.

The OAuth client fields are ignored unless `ADMIN_LOGIN_PROVIDER` names that provider; when selected for admin login, `client_id`, `client_secret`, and `redirect_uri` are required and the provider must use OIDC discovery through `issuer`. `jwks_url`, `audience`, `org_claim`, `client_id`, `client_secret`, and `redirect_uri` are trimmed, and blank values are treated as unset. `issuer` is trimmed and trailing slashes are removed; an explicitly configured value that becomes empty after canonicalization is rejected at startup.

`roles_claim_delimiter` preserves its exact configured value so a single space can split OAuth2-style scope strings; an empty delimiter is treated as unset. `jwks_timeout_ms` defaults to `2000`, `jwks_max_key_age_secs` defaults to `300` (see `JWT_JWKS_MAX_KEY_AGE_SECS`), `require_jti` defaults to `false`, and `roles_claim` defaults to `roles`.

Example with OIDC discovery: `[{"name":"primary","type":"jwt","issuer":"https://idp.example.com","audience":"greengateway","roles_claim":"roles","require_jti":false}]`

Example with an explicit JWKS endpoint: `[{"name":"primary","type":"jwt","jwks_url":"https://idp.example.com/.well-known/jwks.json","issuer":"https://idp.example.com","audience":"greengateway","roles_claim":"roles","require_jti":false}]`

OIDC discovery: when a provider has `issuer` but no `jwks_url`, startup fetches `{issuer}/.well-known/openid-configuration` through the egress client, adds the returned `jwks_uri` host to the effective egress allowlist, and uses that `jwks_uri` for later JWKS refreshes. Discovery failure or a discovery document without `jwks_uri` prevents the provider from being constructed. When the provider is selected by `ADMIN_LOGIN_PROVIDER`, the same discovery response must also contain `authorization_endpoint` and `token_endpoint`; the token endpoint host is added to the effective egress allowlist for the authorization-code exchange.

JWT types: a token whose JOSE header has a `typ` is accepted only when that is `JWT` or `at+jwt`, with or without `application/` and in any letter case; a token without one is accepted. An issuer signs its logout tokens, security events, DPoP proofs and request objects with the same keys, and none of them is a credential.

Audience: every JWT provider must set `audience`, the value a token's `aud` claim must hold for this gateway. An issuer signs tokens for every application it serves, so without it a token made for another application would be accepted. The gateway refuses to start, and `ggctl validate` refuses a bundle, when a JWT provider has none.

JWT algorithms: JWKS keys with `kty` `RSA` validate RS256 tokens, `kty` `EC` with `crv` `P-256` validates ES256 tokens, and `kty` `OKP` with `crv` `Ed25519` validates EdDSA tokens. Unsupported or incomplete keys are skipped during JWKS refresh.

## Admin sign-in with OIDC

Admin UI OIDC login uses the same provider object. Add standard OAuth client settings to the jwt provider and set `ADMIN_LOGIN_PROVIDER` to its `name`: `[{"name":"primary","type":"jwt","issuer":"https://idp.example.com","audience":"greengateway","roles_claim":"roles","client_id":"greengateway-admin","client_secret":"placeholder-secret","redirect_uri":"https://gateway.example.com/v1/admin/auth/callback"}]`

Resource indicator: some providers issue a JWT access token only when the client names the API it is for ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), and an opaque one otherwise, which the gateway cannot validate. Set `resource` to that API's identifier, and the admin login sends it as the `resource` parameter of the authorization and token requests. It must be an absolute URI without a fragment; startup refuses any other value. Unset, no `resource` is sent. Only the provider `ADMIN_LOGIN_PROVIDER` names uses it. It does not change which tokens are accepted: set `audience` as well, usually to the same value.

Token endpoint authentication: the admin login sends `client_id` and `client_secret` in the form body, unless the discovery document's `token_endpoint_auth_methods_supported` lists `client_secret_basic` and not `client_secret_post`. Then it sends them in an HTTP Basic `Authorization` header instead, and not in the body.

For interactive login, an HTTPS issuer requires HTTPS for the effective key,
authorization and token endpoints. A loopback HTTP issuer may also use
loopback HTTP endpoints. Startup refuses an insecure endpoint before it
installs the login provider or sends a client secret. Production and migration
bundles also require an HTTPS cookie-session introspection endpoint.

## Claims and roles

Claim mapping: `roles_claim`, `org_claim`, and cookie-session-only `user_id_claim`/`email_claim` first resolve the configured value as an exact top-level JSON key. Only when no exact key exists and the configured value contains `.` does GreenGateway walk it as a dotted path through nested JSON objects. This preserves Auth0-style namespaced URL claims such as `https://myapp.example.com/roles`, where dots are part of the literal claim key, while still supporting nested IdP shapes such as Keycloak `realm_access.roles`.

Role arrays must contain only strings. String-valued role claims are split only when `roles_claim_delimiter` is set; each split piece is trimmed and empty pieces are dropped. `org_claim` is used only when it resolves to a string.

Verified scopes and claims (issue #243): JWT validation also records, as policy facts and never as roles, the OAuth scopes the token's top-level `scope` and `scp` claims grant (their union, each a space-delimited string or an array of RFC 6749 scope tokens, sorted and de-duplicated; a token without either granted none), and the claims its provider's `verified_claims` allowlist names.

`verified_claims` is an array of at most 16 claim names or dotted paths, resolved exactly as `org_claim` is; each is trimmed, must be 1 to 256 bytes without control characters, may appear once, and may not be an identity, scope, email or credential claim (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `sid`, `nonce`, `at_hash`, `c_hash`, `s_hash`, `cnf`, `scope`, `scp`, `email`, or a name containing `token`, `secret`, `passw` or `credential`); startup refuses any other entry, and refuses the member on a `cookie_session` provider, which verifies no token.

A claim off the allowlist is never captured, whatever the token carries. An allowlisted claim the token does not carry is recorded as absent; one whose value is a string of at most 256 bytes without control characters, a boolean, a number, or a list of at most 32 such strings is recorded as its values; any other value is not recorded, so a condition that reads it is undetermined rather than misread.

A scope claim of another shape, or past 256 scopes or 256 bytes per scope, records no scope fact; in every case the token still authenticates. Policy `scope` and `claim` conditions and identity-mapping `scopes` read these facts, bound to the provider's issuer (the configured `issuer`, or the provider's `provider:<name>` label); scopes and claims are never audited, logged, signed into a caller assertion, or forwarded upstream.

The allowlist is part of the static configuration fingerprint (only when it is set, so a deployment without one keeps its fingerprint). Example: `[{"name":"corp","type":"jwt","issuer":"https://idp.example.com","audience":"greengateway","verified_claims":["amr","department"]}]`.

Keycloak-style nested roles: `[{"name":"keycloak","type":"jwt","issuer":"https://keycloak.example.com/realms/acme","audience":"greengateway","roles_claim":"realm_access.roles","org_claim":"tenant.id"}]`

OAuth2 scope string as roles: `[{"name":"oauth","type":"jwt","issuer":"https://idp.example.com","audience":"greengateway","roles_claim":"scope","roles_claim_delimiter":" "}]`

Auth0-style namespaced claims: `[{"name":"auth0","type":"jwt","issuer":"https://tenant.auth0.com/","audience":"https://api.example.com","roles_claim":"https://myapp.example.com/roles","org_claim":"https://myapp.example.com/org_id"}]`

## Cookie-session providers

For `type:"cookie_session"`, each entry must set `introspection_url` and `user_id_claim`. Optional fields are `introspection_timeout_ms`, `cache_ttl_ms`, `email_claim`, `org_claim`, `roles_claim`, and `roles_claim_delimiter`. `introspection_timeout_ms` defaults to `2000`; `cache_ttl_ms` defaults to `5000` and must be greater than `0`; `roles_claim` defaults to `roles`. Cookie-session-irrelevant JWT fields and JWT-irrelevant cookie-session fields are accepted by the flat JSON schema but ignored for the wrong provider type, so they do not affect validator construction or egress allowlisting.

Cookie-session introspection: a cookie-session provider validates the value from `AUTH_COOKIE_NAME` by sending a `POST` request to `introspection_url` through the egress client with `Content-Type: application/json`, `Accept: application/json`, and body `{"session":"<cookie value>"}`. A `2xx` response must be a JSON object. `user_id_claim`, `email_claim`, `org_claim`, and `roles_claim` resolve against that response with the same exact-key-first and dotted-path fallback semantics described under [Claims and roles](#claims-and-roles). `401 Unauthorized`, `403 Forbidden`, and `404 Not Found` mean the session is invalid. Timeouts, egress denials, `5xx`, other unexpected non-2xx responses, malformed JSON success bodies, and success bodies missing `user_id_claim` are treated as upstream identity-service failures rather than invalid sessions.

Cookie-session example: `[{"name":"app","type":"cookie_session","introspection_url":"https://app.example.com/session/introspect","user_id_claim":"account.id","email_claim":"account.email","roles_claim":"account.scope","roles_claim_delimiter":" ","org_claim":"account.tenant_id","cache_ttl_ms":5000}]`

## Identity and network rules

Every authenticated principal receives a stable issuer boundary. JWT providers use their normalized configured `issuer` when present; the sole JWT provider in a chain may use only `jwks_url` and receives `provider:<name>`. Cookie-session providers use `provider:<name>`. The legacy single-provider JWT fallback is named `legacy`, so a deployment without `JWT_ISSUER` uses `provider:legacy`. Policy `issuers` values must match these effective values exactly. Provider names are therefore security-sensitive identifiers and should remain stable across configuration changes.

Egress trust: each JWT provider `jwks_url`, each JWT provider `issuer` when it is a URL with a host, each discovered OIDC `jwks_uri` host, the discovered admin-login `token_endpoint` host, and each cookie-session provider `introspection_url` host are automatically trusted for gateway-originated egress. Non-global-IP, scheme, port, and DNS-pinning checks still apply to every discovery, JWKS, token-exchange, and introspection request.
