# Your first sign-in token

The admin UI and the admin API accept a bearer token: a JWT that a provider you configured has signed. GreenGateway does not create user accounts or issue these tokens itself. This page says how to get the first one, and how to stay signed in with it.

## In the quick start

The [quick start](../README.md#quick-start) prints a token for you. Run its command again for a new one. For another role, `auditor`, `approver` or `agent`, name it. `--user` names a second person. Run this in a copy of the repository, also if you started the quick start with `npx ai-gg`:

```sh
docker compose -f docker-compose.quickstart.yml run --rm demo node scripts/dev-token.mjs --role auditor --user dana
```

Its stack uses the same port as the development stack below, so run one at a time.

## On the local development stack

This stack builds the gateway from source.

The stack trusts a signing key that `scripts/init-dev-jwks.mjs` generates on your machine.

```sh
node scripts/init-dev-jwks.mjs
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

In another terminal, print a token:

```sh
node scripts/dev-token.mjs
```

Open `http://localhost:8080/admin`, paste the token and choose **Save**. The token has the `admin` role of `dev/policy.json` and lasts eight hours. `--role reader` prints one that can sign in but has no admin permission, and `--hours` changes how long it lasts.

The same token works for the API:

```sh
curl -H "Authorization: Bearer $(node scripts/dev-token.mjs)" http://localhost:8080/v1/admin/status
```

It also works for the MCP endpoint, `http://localhost:8080/mcp`.

**Is your gateway at another address or port?** Pass that address, whatever you use the token for. The token then names it. A gateway with `GATEWAY_PUBLIC_URL` set refuses a token on `/mcp` that names another address:

```sh
node scripts/dev-token.mjs --url http://localhost:8081
```

## With your identity provider

A token signs you in when all of these hold:

| The token | must match |
| --- | --- |
| `iss` | `issuer` of a `jwt` entry in [`AUTH_PROVIDERS`](configuration.md#auth_providers), or `JWT_ISSUER` |
| `aud` | the `audience` of that entry, or `JWT_AUDIENCE` |
| its signature | a key the provider's JWKS serves |
| `exp` | a time still ahead |
| the roles claim (`roles` unless configured) | a role in the policy that holds `admin:` permissions |

It must be an **access token** for this gateway's audience. An ID token is made for another audience and is refused.

There are two ways to get one:

1. **Let the gateway fetch it.** Set [`ADMIN_LOGIN_PROVIDER`](configuration.md#admin_login_provider) and the UI shows **Log in with SSO**. This is the way to run a shared or production gateway.
2. **Ask the provider for one** with its command line or console, and paste it. Your identity team knows the exact command; ask for an access token for the audience above.

If the UI answers **Token not accepted**, look at the newest `auth.failure` event in the audit log. Its `reason` names the check that failed, such as `token expired` or `token audience does not match`; the answer to the caller never does. If you are signed in but pages say you lack permission, the token is fine and its roles are not: compare the roles claim with the policy's `roles`.

[Service tokens](service-credentials.md) (the **Tokens** page) are for software. You need to be signed in to create one, so they are not the way to a first sign-in, and the gateway keeps no session for them.

## Staying signed in after a reload

By default a pasted token lives only in the memory of the page. A reload forgets it, so that no script and no browser storage can hold on to it.

With [`ADMIN_SESSION_MODE=standalone_memory`](configuration.md#admin_session_mode) the gateway can keep you signed in without weakening that. The sign-in panel then offers **Keep me signed in after a reload**. The browser sends the token once, the gateway keeps it on the server, and the browser gets a cookie that page scripts cannot read. The gateway checks the token again on every request, so the session never outlasts it; it also ends after [`ADMIN_SESSION_TTL_SECS`](configuration.md#admin_session_ttl_secs), one hour by default. Without a login provider, set:

```sh
ADMIN_SESSION_MODE=standalone_memory
GATEWAY_PUBLIC_URL=https://gateway.example.com
```

Setting `GATEWAY_PUBLIC_URL` has one more effect: the MCP endpoint then accepts only tokens whose `aud` also names it, here `https://gateway.example.com/mcp`. If software already calls `/mcp`, have your identity provider add that audience first. See [`GATEWAY_PUBLIC_URL`](configuration.md#gateway_public_url).

Open the admin UI at exactly that address: the gateway starts sessions for no other origin. The address must use HTTPS, except on `localhost`. The local development stack has both settings.
