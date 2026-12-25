# Secret providers

Where a managed Connection's credentials can come from, and how each provider is configured. Set only the ones you use.

## Encrypted local secrets

Generate a new key directly into the protected mount rather than printing it or placing it in shell history. On Unix, for example, set a restrictive umask and run `openssl rand -out /protected/greengateway-secrets/local-secret-primary.key 32`, then verify the file is owned by the gateway account and has mode `0600`. On Windows, apply an ACL that grants read access only to the gateway service identity and administrators. Never commit, base64-wrap, newline-terminate, or place the key beside the database, an image, or a source checkout.

The primary key encrypts all newly created or rotated values with XChaCha20-Poly1305 and a fresh cryptographically random 24-byte nonce. Previous keys are decrypt-only. Canonical authenticated additional data binds schema version, secret UUID, secret version, credential purpose, and the encrypted field purpose, so moving ciphertext, nonces, tags, or metadata between rows fails authentication. Unknown algorithms, missing/wrong keys, changed AAD, modified ciphertext, and invalid decrypted material fail startup or resolution closed.

Before an in-use value rotates, every enabled Connection that references it is preflighted with the proposed material, including every CA bundle entry's X.509 DER and certificate/private-key pairing; a failed preflight leaves the previous encrypted value and active runtime unchanged.

To rotate a master key, mount the new 32-byte key, change the former primary to `decrypt_only`, add the new entry as `primary`, and restart. Run `gateway connection-secrets reencrypt --batch-size N` repeatedly, with `N` from `1` through `64`, until it reports `remaining=0`. Then run `gateway connection-secrets ensure-key-unused --key-id ID` for the former key before removing that entry and file.

Source builds may use `cargo run -p gateway -- connection-secrets reencrypt --batch-size N` and `cargo run -p gateway -- connection-secrets ensure-key-unused --key-id ID`. These are the only shipped maintenance operations; neither command reveals a value, locator, ciphertext, nonce, or key. A failed re-encryption batch rolls back the entire batch, and the unused-key check fails while any row still depends on that key. Each batch that rewrites at least one envelope records one `secret.reencrypt` change-evidence row, with its count and the `system` actor `operator:connection-secrets-reencrypt`, in the same transaction (see [`CONNECTIONS_SQLITE_PATH`](../configuration.md#connections_sqlite_path)).

Rotating a stored credential value is independent: it increments that secret's version and uses the current primary immediately.

Back up the SQLite database (including its WAL boundary) and the mounted key files separately. A database backup without every key still referenced by its rows is intentionally unrecoverable; a key backup without the database contains no secret records. Test restore by opening a copy with the copied keyring. There is no reveal/export-value operation: create and rotate consume a value once and return only stable safe metadata, while delete refuses referenced secrets with bounded connection dependency IDs.

## HashiCorp Vault KV v2

Format: a JSON object of at most `256 KiB` with a `profiles` array (at most `8` entries) and an `aliases` array (at most `512` entries). Each profile has a safe opaque `id`, an `address` (scheme + authority), an optional `namespace`, and an `auth` object. Auth types are `workload_jwt` (mount, role, token_root, token_file), `token` (secret_alias referencing another provider), and `app_role` (mount, role_id, secret_id_alias referencing another provider). Each alias has a safe opaque `id`, a non-control-character `label` of at most `128` characters, a `profile` referencing a configured profile ID, a KV v2 `mount`, `path`, `key`, and an optional pinned `version`.

The `auth` mount is the mount name alone, without the `auth/` prefix that Vault's own CLI paths carry: the login request is built as `{address}/v1/auth/{mount}/login`, so a Kubernetes auth backend mounted at `auth/kubernetes` is configured as `"mount": "kubernetes"`.

Alias IDs share the same namespace as operator aliases (`CONNECTION_SECRET_ALIASES`), encrypted-local secrets (`CONNECTION_LOCAL_SECRET_KEYRING`), and other network secret providers, and duplicate alias IDs are rejected at startup; profile IDs must be unique within this provider. Vault aliases are resolved asynchronously at request time and are validated on first use, not at startup. The synchronous `resolve_blocking` path returns `SourceUnavailable` for Vault aliases, so connections that reference Vault secrets skip material validation during startup binding checks.

Every identity and data-plane request travels through the gateway egress client, so HTTPS, strict CA/hostname/SNI validation, all-answer DNS validation with exact pinning, and the disabled redirect policy apply unchanged. Operators must add each configured Vault `address` host to `EGRESS_ALLOWED_HOSTS`; the allowlist is never expanded automatically.

A resolved value is cached for at most 60 seconds, so a revocation or deletion at the Vault side becomes visible on the next resolution after that window rather than immediately; pinned aliases stay pinned, and unpinned aliases observe the next valid version after the same bounded expiry.

The [Vault KV v2 operator guide](../secrets/vault-kv-v2.md) carries the full worked example, the least-privilege policy granting only `read` on each `.../data/...` path, and the short-TTL auth-role binding.

Configuration `Debug`, startup errors, metadata, and provider errors redact addresses, namespaces, mounts, paths, keys, token roots, token files, and all auth locators. The JSON is an operator trust boundary: ordinary connection APIs accept and expose only alias IDs and safe labels. Alias metadata reports the Vault provider kind and configured alias record but has no secret reveal operation.

## Google Cloud Secret Manager

Format: a JSON object of at most `256 KiB` with a `profiles` array (at most `8` entries) and an `aliases` array (at most `512` entries). Each profile has a safe opaque `id`, an `audience` that must be the complete workload identity pool provider resource (`//iam.googleapis.com/projects/{number}/locations/{location}/workloadIdentityPools/{pool}/providers/{provider}`), a `token_root` directory and `token_file` naming the projected subject-token file, and an optional `service_account` impersonation target that must be a dedicated service account of the form `{name}@{project}.iam.gserviceaccount.com`. Each alias has a safe opaque `id`, a non-control-character `label` of at most `128` characters, a `profile` referencing a configured profile ID, a `project` (ID or number), an optional `location` for regional secrets, a `secret` ID, and an optional pinned numeric `version`; when `version` is omitted the alias tracks the fixed `latest` version alias and observes rotation after a bounded cache expiry, while a pinned version never follows rotation.

Identity is Workload Identity Federation only: the projected subject token is exchanged at the fixed Google STS endpoint (`https://sts.googleapis.com/v1/token`) for a `https://www.googleapis.com/auth/cloud-platform` access token, and, only when `service_account` is configured, that federated token is exchanged once more through the fixed iamcredentials `generateAccessToken` endpoint for a service-account token with a bounded `600s` lifetime. There is no Application Default Credentials chain, no gcloud or CLI invocation, no user credential, no metadata-server fallback, and no support for service-account keys; a `401` from the data plane purges the cached token and re-exchanges through the same fixed identity source exactly once, never falling back to weaker credentials, while a `403`, IAM refusing the identity, fails closed at once because a new token would not change the answer. Such a re-exchange starts a new identity generation, which retires every value the profile has cached, so a profile performs one at most every 30 seconds; within that interval a `401` fails closed without one.

Tokens are cached per profile with a bounded lifetime and an expiry safety margin, and are zeroized on rotation and drop.

The data plane implements exactly one operation, `AccessSecretVersion`, against `https://secretmanager.googleapis.com` for global secrets or `https://secretmanager.{location}.rep.googleapis.com` when `location` is set; there is no list, discovery, write, rotate, disable, destroy, or administration path. The returned resource `name` is validated against the alias binding: the secret ID, location, and version components must match exactly, and the project component must match the configured project — except that when the alias is configured with a project ID, any well-formed numeric project component is tolerated, because Google canonicalizes resource names to the project number and the gateway cannot derive that number from configuration.

Configure the numeric project number instead of the project ID for byte-exact response binding. The payload is strictly base64-decoded, the returned `dataCrc32c` checksum is verified against a locally computed CRC32C, and purpose byte bounds are enforced. Disabled or destroyed versions, checksum mismatches, malformed or oversized responses, provider outage, and newly denied access all fail closed with no stale value and no fallback.

Every identity and data-plane request travels through the gateway egress client, so HTTPS, strict CA/hostname/SNI validation, all-answer DNS validation with exact pinning, and the disabled redirect policy apply unchanged. Operators must add `sts.googleapis.com`, `iamcredentials.googleapis.com` (only when impersonation is configured), and `secretmanager.googleapis.com` or the regional `secretmanager.{location}.rep.googleapis.com` hosts to `EGRESS_ALLOWED_HOSTS`; the allowlist is never expanded automatically. A profile is also the federated identity a `google_domain_wide_delegation` Connection signs through, named by its `workload_identity_profile`; a profile used only for that may have no aliases, and the delegation additionally needs `iamcredentials.googleapis.com` and `oauth2.googleapis.com`.

Least privilege: grant the federated identity (or the impersonated service account) `roles/secretmanager.secretAccessor` on each exact secret — or a narrower custom role containing only `secretmanager.versions.access` — never at project or folder scope. When impersonation is used, grant the workload identity principal `roles/iam.workloadIdentityUser` (and `roles/iam.serviceAccountTokenCreator` where required) only on that dedicated service account, and grant that service account nothing beyond the exact-secret accessor role. Do not create or distribute service-account keys for this integration; the provider cannot consume them by design. All values in this documentation are placeholders.

Alias IDs share the same namespace as operator aliases (`CONNECTION_SECRET_ALIASES`), encrypted-local secrets (`CONNECTION_LOCAL_SECRET_KEYRING`), and other network secret providers, and duplicate alias IDs are rejected at startup; profile IDs must be unique within this provider. Aliases are resolved asynchronously at request time and are validated on first use, not at startup. The synchronous `resolve_blocking` path returns `SourceUnavailable` for these aliases, so connections that reference them skip material validation during startup binding checks.

Configuration `Debug`, startup errors, metadata, and provider errors redact audiences, token roots, token files, service accounts, projects, locations, secret IDs, tokens, and payloads. The JSON is an operator trust boundary: ordinary connection APIs accept and expose only alias IDs and safe labels. Alias metadata reports the provider kind and configured alias record but has no secret reveal operation.

## Kubernetes Secrets

Format: a JSON object of at most `256 KiB` with a `profiles` array (at most `8` entries) and an `aliases` array (at most `512` entries). Each profile has a safe opaque `id`, a `server`, an optional CA trust source (`ca_bundle_root` plus `ca_bundle_file`, or `ca_bundle_alias`), and an `auth` object.

`server` is an explicit absolute `https` URL of scheme and authority only (no credentials, path, query, or fragment); the provider never derives an endpoint from `KUBERNETES_SERVICE_HOST`, a kubeconfig, or any other ambient in-cluster environment. Auth types are `projected_token` (`token_root`, `token_file`: an audience-bound short-lived ServiceAccount token projected by the kubelet into a pinned directory, re-read on a bounded interval so rotation is observed within about a minute and immediately after a `401`), `bearer_alias` (`secret_alias`: a static bearer token taken from an already configured alias of another provider, never from an inline value), and `client_certificate` (`certificate_alias`, `private_key_alias`: mutual TLS, with the certificate chain and private key taken from already configured non-reveal aliases of another provider, combined into the client identity of the profile's derived egress transport; requests carry no `Authorization` header, the material is re-resolved per resolution so rotation is observed and invalidates cached values, and a `401` fails closed without retry). There is no anonymous mode, no kubeconfig discovery or parsing, no exec/credential plugin, no external command, and no proxy support. Each alias has a safe opaque `id`, a non-control-character `label` of at most `128` characters, a `profile` referencing a configured profile ID, a `namespace` (RFC 1123 DNS label), a Secret `name` (RFC 1123 DNS subdomain), and a `key` restricted to ASCII alphanumerics, `-`, `_`, and `.`.

Every path segment is validated against these rules at startup and defensively percent-encoded when the fixed request URL is assembled, so no request URL ever contains a caller-supplied byte.

The provider implements exactly one operation, `GET /api/v1/namespaces/{namespace}/secrets/{name}` with `Accept: application/json`; there is no discovery, list, watch, write, rotate, delete, or administration path. The returned object must be `kind: Secret` at `apiVersion: v1` with `metadata.namespace` and `metadata.name` exactly matching the alias binding, the configured `data` key is selected exactly, and its value must be canonical Base64 (whitespace-laced, unpadded, over-padded, or trailing-bit-bearing encodings are rejected).

A missing Secret, missing key, object identity mismatch, malformed document, oversized response, or decoded value outside the purpose byte bounds fails closed; a failed resolution purges any cached value for that alias and never returns a previous value, retries anonymously, or switches credential sources. A `401` earns exactly one re-read of the fixed identity source; an RBAC `403` never retries.

Resolutions are bounded by an `8`-way concurrency cap, a total deadline, one transient retry with backoff, a `2 MiB` response cap that the provider clamps into its derived egress client so it is enforced while the response is being received (never widening a tighter deployment `EGRESS_MAX_RESPONSE_BYTES`), and a bounded short-TTL value cache keyed by provider configuration, egress generation, identity generation, alias, and purpose.

Egress admission is explicit. Every request travels through the standard egress client (HTTPS only, strict certificate and hostname verification, all-answer DNS validation with exact address pinning, no redirects), and the API-server host must be present in `EGRESS_ALLOWED_HOSTS`; nothing is ever allowed implicitly, including `.svc` names, cluster-local suffixes, and private ranges.

When the API server resolves to a private or otherwise non-global address (the usual case for in-cluster endpoints such as `kubernetes.default.svc` or a ClusterIP), the default `EGRESS_DENY_PRIVATE_IPS=true` still blocks the connection unless the deployment's egress policy allowlists that address range through an explicit policy CIDR; prefer that scoped CIDR over disabling `EGRESS_DENY_PRIVATE_IPS` globally, and remember that a non-`443` API-server port (commonly `6443`) must also be admitted wherever the egress policy restricts ports.

TLS trust for API servers issued by a private cluster CA comes from at most one of two per-profile sources whose PEM bundle is added to the verification trust set of a derived egress client for that profile only.

On a live cluster, configure `ca_bundle_root` and `ca_bundle_file` to read the platform-projected bundle — typically `{"ca_bundle_root":"/var/run/secrets/kubernetes.io/serviceaccount","ca_bundle_file":"ca.crt"}` — through the same platform-projected file rules as the token path, which accept the world-readable layout the kubelet publishes; the bundle is re-read on every resolution, so certificate-authority rotation is observed without a restart, and a rotated bundle invalidates values cached under the previous trust generation.

Alternatively `ca_bundle_alias` names an already configured non-reveal alias of another provider for operators who provision the bundle themselves; note that an operator *file* alias enforces exclusive permissions (no group/other bits, symlinks rejected) on a regular file under `CONNECTION_SECRETS_ROOT`, so it cannot point directly at the projected `ca.crt` — use the projected source for that.

Trust is only ever added through the explicit validated bundle, hostname verification still applies, and there is no insecure-skip-verify option; a missing or unusable bundle fails the resolution closed (purging any cached value for the alias) rather than connecting with reduced verification, and without either source the API-server certificate must chain to the platform trust store.

Alias IDs share the same namespace as operator aliases (`CONNECTION_SECRET_ALIASES`), encrypted-local secrets (`CONNECTION_LOCAL_SECRET_KEYRING`), and other network secret providers, and duplicate alias IDs are rejected at startup; profile IDs must be unique within this provider. Kubernetes aliases are resolved asynchronously at request time and are validated on first use, not at startup. The synchronous `resolve_blocking` path returns `SourceUnavailable` for Kubernetes aliases, so connections that reference them skip material validation during startup binding checks.

Configuration `Debug`, startup errors, metadata, and provider errors redact servers, namespaces, Secret names, data keys, token roots, token files, and all auth locators; tokens, request headers, and response bodies are never logged, and secret material is zeroized on drop. The JSON is an operator trust boundary: ordinary connection APIs accept and expose only alias IDs and safe labels. Alias metadata reports the Kubernetes provider kind and configured alias record but has no secret reveal operation.

Grant the gateway's ServiceAccount the least privilege the provider needs: a namespaced Role with only the `get` verb on `secrets`, restricted with `resourceNames` to exactly the Secrets that aliases bind, and a RoleBinding in that namespace. Do not grant `list` or `watch`; the provider never issues them, and their absence keeps the identity unable to enumerate. Placeholder values only:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: greengateway-secret-reader
  namespace: your-namespace
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["your-secret-name"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: greengateway-secret-reader
  namespace: your-namespace
subjects:
  - kind: ServiceAccount
    name: your-gateway-serviceaccount
    namespace: your-gateway-namespace
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: greengateway-secret-reader
```

For `client_certificate`, bind the Role to the `User` (certificate Common Name) or `Group` (Organization) the API server derives from the client certificate instead of a ServiceAccount subject, keep the certificate lifetime short, and remember that Kubernetes client certificates cannot be revoked before expiry — prefer `projected_token` wherever a ServiceAccount identity is available.

For `projected_token`, project a dedicated audience-bound token rather than mounting the ServiceAccount's default credential: a `projected` volume with a `serviceAccountToken` source, an explicit `audience` the API server accepts (for self-hosted authentication this is typically `https://kubernetes.default.svc`; keep it distinct from tokens minted for other services), and a short `expirationSeconds` (the Kubernetes minimum is `600`; keep it at or near that minimum so a leaked token ages out quickly).

The kubelet rotates the projected file automatically and the provider re-reads it on a bounded interval, so no restart is needed on rotation. Encryption of Secret data at rest (for example KMS-backed `EncryptionConfiguration` for the `secrets` resource in etcd) is the cluster operator's responsibility and is not something this provider can observe or enforce.

## Azure Key Vault

Format: a JSON object of at most `256 KiB` with a `profiles` array (at most `8` entries) and an `aliases` array (at most `512` entries). Each profile has a safe opaque `id`, a GUID `tenant_id`, a GUID `client_id`, an optional `authority_host` (a bare lowercase DNS host, default `login.microsoftonline.com`), an optional `scope` (an absolute https URL ending in `/.default`, default `https://vault.azure.net/.default`), and an `auth` object.

Auth types are `workload_jwt` (`token_root`, `token_file`: a fixed projected OIDC token exchanged as a federated client assertion), `client_secret` (`secret_alias` referencing an alias of another provider), and `client_certificate` (`key_alias` referencing an RSA private key PEM alias of another provider plus a 40-character hex SHA-1 `certificate_thumbprint`; the provider signs an RS256 client assertion with the matching `x5t` header). Interactive, device-code, CLI, managed-identity probing, and `DefaultAzureCredential`-style ambient chains are not representable. Each alias has a safe opaque `id`, a non-control-character `label` of at most `128` characters, a `profile` referencing a configured profile ID, a `vault` authority (`https://` plus host only, for example `https://example-vault.vault.azure.net`), a secret `name` of at most 127 alphanumeric-or-dash characters, and an optional pinned 32-hex-character `version`.

Sovereign clouds are supported only by explicit configuration: set `authority_host` (for example `login.microsoftonline.us` or `login.partner.microsoftonline.cn`) and the matching `scope` (for example `https://vault.usgovcloudapi.net/.default` or `https://vault.azure.cn/.default`) on the profile. The provider never discovers the authority, tenant, scope, or vault from an unauthenticated challenge: an Entra token for the fixed scope is acquired before any vault access, and a `WWW-Authenticate` challenge on a denial is treated purely as a denial.

Least privilege: grant the profile's service principal (or federated workload identity) only the `Key Vault Secrets User` built-in role, or a narrower custom role containing just the `Microsoft.KeyVault/vaults/secrets/getSecret/action` data action (`secrets/get` under access policies), scoped to the individual vault or, tighter still, the individual secret. No control-plane (management-plane) role assignment is needed: the provider only performs data-plane reads. For workload identity federation, create a federated identity credential on the app registration that trusts your cluster's OIDC issuer and the service account subject, mount the projected token at a fixed path, and reference that path as `token_root`/`token_file`; no bootstrap secret is required.

Every identity and data-plane request travels through the gateway egress client, so the Entra authority host and every configured vault authority host must be present in `EGRESS_ALLOWED_HOSTS`; HTTPS, strict CA/hostname/SNI validation, all-answer DNS validation with exact pinning, and the disabled redirect policy apply unchanged.

Alias IDs share the same namespace as operator aliases (`CONNECTION_SECRET_ALIASES`), encrypted-local secrets, and every other network secret provider, and duplicate alias IDs are rejected at startup; profile IDs must be unique within this provider. Azure aliases are resolved asynchronously at request time and are validated on first use, not at startup; the synchronous `resolve_blocking` path returns `SourceUnavailable` for Azure aliases, so connections that reference Azure secrets skip material validation during startup binding checks.

Rotation, revocation, disablement, deletion, temporal (`nbf`/`exp`) violations, malformed data, provider outage, and newly denied access fail closed and purge any cached value; the provider never returns a stale value, retries anonymously, or falls back to a weaker credential.

Resolutions are bounded by a per-read deadline, a single transient retry with backoff, a fixed concurrency cap, bounded response sizes, and bounded token/value caches keyed by provider configuration, egress generation, identity generation, alias, purpose, and pinned version; token and value material is zeroized on eviction and drop.

Configuration `Debug`, startup errors, metadata, and provider errors redact authority hosts, tenant and client IDs, scopes, vault authorities, secret names, versions, token roots, token files, and all auth locators; observability carries only the bounded provider kind, outcome, safe reason, and latency. The JSON is an operator trust boundary: ordinary connection APIs accept and expose only alias IDs and safe labels, and alias metadata has no secret reveal operation.

## AWS Secrets Manager

Format: a JSON object of at most `256 KiB` with a `profiles` array (at most `8` entries) and an `aliases` array (at most `512` entries). Each profile has a safe opaque `id`, an `auth` object, and an `sts_endpoint` (absolute `https` URL with no credentials, path, query, or fragment).

Auth types are `web_identity` (a fixed `role_arn`, plus `token_root` and `token_file` naming a platform-projected workload identity token, exchanged through unsigned `AssumeRoleWithWebIdentity` at the configured STS endpoint for bounded session credentials) and `static_keys` (`access_key_id_alias` and `secret_access_key_alias` referencing aliases of another provider, used directly as SigV4 signing credentials).

`sts_endpoint` is required by `web_identity`, which is the only mode that contacts STS; `static_keys` signs directly with its bootstrap key pair and issues no STS request, so it may omit the field entirely. A `static_keys` profile that supplies one anyway — including one written before the field became optional — still starts, and the value is still shape-validated, but it is never contacted.

A `web_identity` endpoint whose host states a partition must agree with the partition of every alias bound to that profile: a host under `amazonaws.com` naming a `us-gov-` region is GovCloud and one naming none is commercial, so pairing either with an alias in the other partition is refused at startup, naming the alias index, the profile index, and both partitions.

The endpoint is where the session credentials are minted and the alias host is where they are then signed, so a mismatched pair would send one partition's access key and `x-amz-security-token` bearer to the other partition's host — a separate trust domain in which that principal does not exist, which rejects it on every request for the life of the process.

A host outside `amazonaws.com` (a private endpoint, an interface VPC CNAME) states no partition and constrains nothing, and a `static_keys` endpoint binds nothing because it is never dialled. The role ARN is not constrained either: IAM is global, so a role ARN carries no region and derives no host. There is no SDK default credential chain, no instance metadata service, no shared configuration or credentials file, and no process or CLI credential source; a denied or unavailable identity fails closed without any fallback.

Each alias has a safe opaque `id`, a non-control-character `label` of at most `128` characters, a `profile` referencing a configured profile ID, the complete secret `arn`, at most one of `version_id` or `version_stage`, and an optional `json_key` naming one fixed top-level JSON member to extract from `SecretString`. The ARN must be the full `arn:aws:secretsmanager:<region>:<account-id>:secret:<name>-<6-character-suffix>` form; partial ARNs without the random creation suffix are rejected because Secrets Manager treats them as ambiguous name lookups.

Accepted partitions are `aws` and `aws-us-gov`, the two whose regional endpoint is deterministically `secretsmanager.<region>.amazonaws.com`; `aws-cn` is rejected because its endpoints live under `amazonaws.com.cn`. The partition must agree with the region — `aws-us-gov` with a `us-gov-` region, `aws` with any other — because the endpoint is derived from the region alone, so a mismatched pair (an ARN AWS never issues) would otherwise send one partition's locator to the other partition's host.

When neither selector is pinned the provider explicitly requests `VersionStage=AWSCURRENT`; pinning `AWSPREVIOUS` is rejected outright, and the provider never falls back to `AWSPREVIOUS`, another stage, or a stale cached value. `AWSPREVIOUS` is a label AWS moves at every rotation, so pinning it would not name a version at all: it would make the alias a standing read of whatever the secret was last superseded by.

To roll back a bad rotation, pin that version's `version_id` instead. Responses are accepted only when they are bounded JSON whose `ARN` matches the alias binding, whose version or stage matches the pinned selector, and which carry exactly one of `SecretString` or `SecretBinary` (base64) within the purpose byte bounds.

The data-plane endpoint is derived deterministically from each alias ARN as `secretsmanager.<region>.amazonaws.com`; nothing about the endpoint is request-derived or caller-selectable. Every identity and data-plane request is SigV4 signed (the unsigned `AssumeRoleWithWebIdentity` exchange excepted, which is unsigned by protocol) and travels through the standard egress controls, so operators must add the configured STS host and every derived `secretsmanager.<region>.amazonaws.com` host to `EGRESS_ALLOWED_HOSTS` or policy `egress.hosts`; nothing is auto-seeded into the allowlist.

Session credentials are cached per profile with a safety margin before the STS expiration, resolved values are cached for at most `60` seconds keyed by provider, egress, and identity generation plus alias, purpose, and pinned selector, and rotation of `AWSCURRENT` therefore becomes visible after bounded cache expiry.

A denied read purges the cache and re-authenticates through the same fixed identity source exactly once; resolutions are bounded by an admission semaphore and a total deadline and fail fast when saturated.

Alias IDs share one namespace with operator aliases (`CONNECTION_SECRET_ALIASES`), encrypted-local secrets (`CONNECTION_LOCAL_SECRET_KEYRING`), and other network providers such as `CONNECTION_VAULT_PROVIDER`; duplicate alias IDs across any provider are rejected at startup. Profile IDs must be unique within this provider. AWS aliases are resolved asynchronously at request time and are validated on first use, not at startup; the synchronous `resolve_blocking` path returns `SourceUnavailable` for AWS aliases, so connections that reference AWS secrets skip material validation during startup binding checks.

Configuration `Debug`, startup errors, metadata, and provider errors redact ARNs, endpoints, role ARNs, token roots, token files, JSON member names, and all credential material; observability carries only the bounded provider kind, outcome, safe reason, and latency. The JSON is an operator trust boundary: ordinary connection APIs accept and expose only alias IDs and safe labels. Alias metadata reports the AWS provider kind and configured alias record but has no secret reveal operation.

Grant the identity exactly one permission per secret, naming the full ARN. Add `kms:Decrypt` only when the secret is encrypted with a customer managed key, and only for that exact key. Placeholder values only:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GreenGatewayReadOneSecret",
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/billing-AbCdEf"
    },
    {
      "Sid": "GreenGatewayDecryptExactCustomerKey",
      "Effect": "Allow",
      "Action": "kms:Decrypt",
      "Resource": "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555",
      "Condition": {
        "StringEquals": {
          "kms:ViaService": "secretsmanager.us-east-1.amazonaws.com"
        }
      }
    }
  ]
}
```

Scope the web-identity trust policy to the exact OIDC provider, audience, and subject so no other workload can assume the role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GreenGatewayWorkloadIdentityOnly",
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0123456789"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0123456789:aud": "sts.amazonaws.com",
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE0123456789:sub": "system:serviceaccount:greengateway:greengateway"
        }
      }
    }
  ]
}
```
