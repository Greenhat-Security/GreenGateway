# Protect your API

Put GreenGateway in front of one HTTP API, with sign-in through your identity provider. Nothing is blocked until you say so. Plan an afternoon.

You need Docker on a Linux host, a host name with a TLS certificate, and an identity provider that speaks OpenID Connect.

The examples use an orders API at `https://orders.internal.example.com` and a gateway at `https://gateway.example.com`.

## 1. Register the gateway with your identity provider

Create a confidential web client:

| Setting | Value |
| --- | --- |
| Redirect URI | `https://gateway.example.com/v1/admin/auth/callback` |
| Audience of its access tokens | `greengateway` |
| Roles | A claim that lists the person's roles |

Give yourself the role `admin`. There are recipes for [Keycloak](auth/keycloak.md), [Auth0](auth/auth0.md), [Entra ID](auth/entra-id.md) and [Okta](auth/okta.md).

## 2. Write the settings

`gateway.env`:

```sh
# Where callers find the gateway, and the API behind it.
GATEWAY_PUBLIC_URL=https://gateway.example.com
UPSTREAM_URL=https://orders.internal.example.com

# Whose tokens to accept, and who may sign in to the admin UI.
AUTH_PROVIDERS=[{"name":"company","type":"jwt","issuer":"https://idp.example.com","audience":"greengateway","roles_claim":"roles","client_id":"greengateway-admin","client_secret":"REPLACE_ME","redirect_uri":"https://gateway.example.com/v1/admin/auth/callback"}]
ADMIN_LOGIN_PROVIDER=company
ADMIN_SESSION_MODE=standalone_memory

# Inbound TLS. Leave these out if a load balancer terminates TLS.
TLS_CERT_FILE=/tls/tls.crt
TLS_KEY_FILE=/tls/tls.key

# Policy and records. All of them live on one volume.
POLICY_FILE=/state/policy.json
AUDIT_SQLITE_PATH=/state/audit.sqlite
DISCOVERY_SQLITE_PATH=/state/discovery.sqlite
PRINCIPAL_SQLITE_PATH=/state/principals.sqlite
SERVICE_TOKEN_SQLITE_PATH=/state/service-tokens.sqlite
# Policy history needs no setting: it is kept beside the policy, in /state/policy.json.history.sqlite
```

The file holds a client secret, so run `chmod 600 gateway.env` and keep it out of Git.

Add one more line in these cases:

| If | Set |
| --- | --- |
| The API or the identity provider has a private address, such as `10.x` | `EGRESS_DENY_PRIVATE_IPS=false` |
| A load balancer or proxy sits in front | `TRUST_PROXY_HEADERS=true` and `TRUSTED_PROXY_CIDRS` with its addresses |
| You have several APIs | `UPSTREAM_ROUTES` [in place of `UPSTREAM_URL`](reference/upstream-routes.md) |

## 3. Write a first policy

`state/policy.json`. Replace `/orders` and the role names with your own:

```json
{
  "schema_version": "1.0.0",
  "id": "orders",
  "default_action": "deny",
  "enforcement_mode": "shadow",
  "roles": {
    "admin": { "permissions": ["*"] },
    "auditor": {
      "permissions": [
        "admin:console", "admin:audit:read", "admin:audit:stream", "admin:cluster:read",
        "admin:config:read", "admin:connections:read", "admin:mcp:clients:read",
        "admin:policy:analyze", "admin:policy:evidence:read", "admin:policy:read",
        "admin:policy:simulate", "admin:principals:read", "admin:schema:read",
        "admin:signals:read", "admin:status:read", "admin:suggestions:read",
        "admin:tokens:read", "admin:tools:read", "admin:traffic:read"
      ]
    },
    "reporting": { "permissions": ["orders:read"] }
  },
  "routes": [
    { "id": "admin-console", "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"], "path_prefix": "/v1/admin", "permission": "admin:console" },
    { "id": "read-orders", "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" },
    { "id": "change-orders", "methods": ["POST", "PUT", "PATCH", "DELETE"], "path_prefix": "/orders", "permission": "orders:write" }
  ]
}
```

- **`"enforcement_mode": "shadow"`** forwards a request the policy would deny, and records it. This is why nothing breaks yet.
- **The three roles** are an administrator, a person who may look but not change, and a service that reads orders.
- **Each route has an `id`** of your choice, which must be unique. `"schema_version": "1.0.0"` requires it.
- **`admin:console`** is a permission name chosen here to let people reach the admin API. Each admin page still checks its own permission, in shadow mode too.

[Writing a policy](policy.md) explains the rest.

## 4. Start it

`compose.yaml`. Use the image digest from the [release page](https://github.com/Greenhat-Security/GreenGateway/releases):

```yaml
services:
  gateway:
    image: ghcr.io/greenhat-security/greengateway@sha256:DIGEST
    env_file: gateway.env
    ports: ["443:8080"]
    volumes:
      - ./state:/state
      - ./tls:/tls:ro
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    stop_grace_period: 45s
    restart: unless-stopped
```

The gateway runs as user 10001, which must own its files:

```sh
sudo chown -R 10001:10001 state tls
docker compose up -d
curl https://gateway.example.com/readyz    # {"status":"ready"}
```

If it does not start, `docker compose logs gateway` lists every setting it refused. [`ggctl validate --env gateway.env`](ggctl.md#validate) finds the same problems before you start.

## 5. Sign in and send traffic

Open `https://gateway.example.com/admin` and choose **Log in with SSO**. The **Setup Center** lists what is left before production.

Then send one client through the gateway, with a token from your identity provider:

```sh
curl -H "Authorization: Bearer $TOKEN" https://gateway.example.com/orders
```

| Answer | Meaning |
| --- | --- |
| `401` | The token was refused. The newest `auth.failure` event under **Logs** says why |
| `403` with `forbidden` | The policy refused it. In shadow mode this happens only for admin routes and for unsafe paths (below) |
| `503` with `audit unavailable` | The gateway could not store its audit record. Check the disk and the owner of `state` |

> **Check your paths first.** Even in shadow mode, the gateway refuses a path that two servers could read differently: one with a percent-encoded character such as `%20`, a `;`, a backslash, or an empty or `..` segment. Encoded characters in the query string are fine. A route can [accept spaces, accents and escaped `@`](reference/upstream-routes.md#paths-with-encoded-characters).

### Defaults that surprise people

These apply from the first request, in shadow mode too. Change what does not fit your API.

| What you see | Why | Change it with |
| --- | --- | --- |
| `415` on a form, file upload or XML | `POST`, `PUT` and `PATCH` may only send `application/json` | [`VALIDATION_ALLOWED_CONTENT_TYPES`](configuration.md#validation_allowed_content_types) |
| `429` on a burst of writes | Each client address gets 10 writes a second, with bursts of 20. Reads get 50, with bursts of 100. Clients behind one shared address share it | [`RATE_LIMIT_WRITE_RPS`](configuration.md#rate_limit_write_rps) and the settings after it |
| `413` on a large body | Bodies stop at 1 MiB | [`MAX_BODY_SIZE`](configuration.md#max_body_size) |
| `403` with `unsafe_path` | The path has an encoded character, such as `%20`, or a double slash. If the answer says only `forbidden`, the reason is under **Logs** | [`allow_encoded_path`](reference/upstream-routes.md#paths-with-encoded-characters) on a route, for spaces, accents and `@ : + , =`. For anything else, put the value in the query string or the body |
| `503` with `audit unavailable` | A decision could not be recorded within 5 seconds, so the request was refused | Fix the storage first. [`AUDIT_DURABILITY`](configuration.md#audit_durability) can trade records for availability |
| **Status** says an API is "Not checked" | Without a health check, the gateway can't tell that an API is down | [`health_check`](reference/upstream-routes.md) on the route's pool |
| The API can't be reached at a `10.x` address | Private addresses are refused | [`EGRESS_DENY_PRIVATE_IPS`](configuration.md#egress_deny_private_ips) |

## 6. Turn on enforcement

1. Let real traffic run for as long as your slowest job takes, such as a week.
2. Open **Logs** and filter by event type `authz.would_deny`. Each entry is a request that enforcement would block.
3. For each one, give the caller's role the permission, or leave it to be blocked.
4. In **Policy Studio**, change the enforcement mode to `enforce` and publish.

If something breaks, open **History** and roll back. It takes effect at once.

## Back it up

Everything the gateway keeps is in `state`, and the settings are in `gateway.env`. Stop the gateway, copy both to a safe place, and start it again. A copy taken while it runs can be damaged.

## Before you rely on it

First [run it in staging](staging.md) for a while: it names the alerts to set and what to try. Then work through the [security guide's checklist](security-guide.md#before-you-rely-on-it), set up [log shipping](audit-and-siem.md), and read [what to do when locked out](deployment/recovery-and-lockout.md).
