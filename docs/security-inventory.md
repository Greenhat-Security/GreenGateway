# Security inventory

What the gateway protects, with which keys, and what it records. It answers the
inventory requirements of [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS)
(7.1, 11.1, 13.1, 14.1 and 16.1). Update it in the pull request that changes any
of these. Settings are described in [configuration.md](configuration.md).

## Keys and algorithms

| Key | Used for | Algorithm | Kept in | Rotation |
| --- | --- | --- | --- | --- |
| `TLS_KEY_FILE`, `ADMIN_TLS_KEY_FILE` | Inbound TLS | TLS 1.2 or 1.3, as rustls negotiates; `TLS_MIN_VERSION` sets the floor | Files the operator mounts | Replace the files; they are reloaded without a restart |
| `CONNECTION_LOCAL_SECRET_KEYRING` | Encrypts stored upstream credentials | XChaCha20-Poly1305, 256-bit key, random 24-byte nonce, bound to the row | Files beneath `CONNECTION_SECRETS_ROOT` | Add a `primary`, keep the old key `decrypt_only`, run `gateway connection-secrets reencrypt` |
| `ADMIN_LOGIN_KEYRING` | Encrypts pending logins and, for cluster sessions, access tokens (cluster mode) | XChaCha20-Poly1305 | As above | Add a `primary`, keep the old key until its logins and sessions have ended |
| `RATE_LIMIT_KEYRING` | Hides caller identities in shared rate-limit keys (cluster mode) | HMAC-SHA-256 | As above | Change it on every replica together |
| `POLICY_EVIDENCE_SIGNING_KEY_ALIAS` | Signs policy evidence packages | Ed25519 | A secret alias | Update the verifiers' trust bundle, then the material behind the alias |
| Caller-assertion signing keys | Tell an upstream who the caller is | ES256, or RS256 with at least 2048 bits | A secret alias | Publish the new key for at least five minutes before it signs |
| Sign-in providers' keys | Verify JWTs | RS256, ES256, EdDSA; public keys only | Fetched from the configured JWKS URL | Refreshed at `JWT_JWKS_MAX_KEY_AGE_SECS` |

Service tokens, session IDs, login states and nonces, PKCE verifiers and CSRF
tokens are 256 random bits from the operating system. Service tokens are stored
as SHA-256 digests only. SHA-256 is the only general-purpose hash. No key is
generated, stored or logged by the gateway in plain text, and no key may be used
for a second purpose in this table.

## Data and how it is protected

| Data | Level | Where it is | Protection |
| --- | --- | --- | --- |
| Upstream credentials, client secrets, private keys | Secret | Mounted files, an external secret provider, or the encrypted local store | Never returned by an API, logged or put in an audit event |
| Bearer tokens, session cookies, CSRF tokens | Secret | Memory; sealed or hashed where a store needs them | Removed before a request is forwarded; never logged |
| Principals: subject, issuer, email, organization, roles | Personal | Audit log, principal directory, discovery store | Read permissions of their own; files created `0600`; the audit retention setting |
| Audit events, client IP addresses | Personal | Audit log and store | As above |
| Tool arguments | Unknown, treated as sensitive | Not stored; the audit event holds a SHA-256 digest | The digest is not salted, so a short, guessable argument can be confirmed by someone who may read the audit log |
| Request bodies and query values | Unknown, treated as sensitive | Not stored; `PAYLOAD_CAPTURE_ENABLED` records names and types only | Off by default |
| Policy, tools, Connection settings | Internal | Their files or stores | Admin permissions; every answer is `no-store` |

Retention is the operator's choice: `AUDIT_SQLITE_RETENTION_DAYS` is unset, so
nothing is deleted, until it is configured.

## Sessions

The admin console has no session of its own by default: it holds the access token
in memory and the token's lifetime applies. With `ADMIN_SESSION_MODE` set, a
session lasts `ADMIN_SESSION_TTL_SECS` (one hour) at most and ends earlier after
`ADMIN_SESSION_IDLE_TIMEOUT_SECS`, at logout, or when its access token stops
being valid. One person may hold several sessions; only the total is limited
(`ADMIN_SESSION_MAX_ENTRIES`), and a full store refuses new sign-ins rather than
ending old sessions. The identity provider stays the authority: end a person's
access there. **Identities** lists who is signed in and ends one person's
sessions, which does not stop them signing in again.

## What is logged

| Log | Content | Format | Destination | Who can read it |
| --- | --- | --- | --- | --- |
| Audit events | Every request with its decision, sign-in outcomes, admin changes, tool calls, credential use, upstream state | One JSON object per line, UTC, with the request ID, actor and client address | Standard output always; `AUDIT_LOG_FILE`, `AUDIT_SQLITE_PATH` or the cluster database when set | The host's or cluster's log readers; over the API, `admin:audit:read` and `admin:audit:stream` |
| Authority events | Admin changes, for an external evidence system | See [authority-evidence.md](authority-evidence.md) | `AUTHORITY_EVENT_FILE` | The file's owner (`0600`) |
| Operational log | Startup, warnings and errors, by category | Text | Standard output | The host's or cluster's log readers |
| Metrics | Counters and timings with bounded labels, no identities | Prometheus | `/metrics`, unauthenticated by default | Anyone who can reach the listener: restrict it at the network or proxy |

Send standard output or the audit file to a separate system. By default the
gateway does not make its own log tamper-evident. A single gateway can, with
[`AUDIT_CHAIN_KEY_FILE`](audit-and-siem.md#tamper-evident-audit-log).

## What the gateway connects to

Only hosts that its configuration names: upstreams, sign-in providers, MCP
servers, tool and Connection targets, and external secret providers, each through
one egress client that checks the host, the port and every resolved address and
follows no redirect. The cluster database is the one connection outside it. A
caller cannot supply an address. `EGRESS_DENY_PRIVATE_IPS` and
`EGRESS_ALLOWED_HOSTS` set the limits.
