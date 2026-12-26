# Give a service or CI job a credential

A nightly job, a script or an agent can't sign in through a browser. Give it a **service token**: a secret that starts with `ggw_`, holds only the roles you choose and ends on a date you choose.

You need an admin sign-in, and a place for the gateway to keep tokens:

- **One gateway:** set [`SERVICE_TOKEN_SQLITE_PATH`](configuration.md#service_token_sqlite_path). The [quick start](../README.md#quick-start) has it.
- **A cluster:** nothing to set. Tokens are kept in PostgreSQL, and the gateway refuses to start with that setting.

If your identity provider can already issue tokens to machines (client credentials, or your CI system's own OIDC tokens), you can use those instead. They need no stored secret. Add the provider to [`AUTH_PROVIDERS`](configuration.md#auth_providers).

## 1. Make a role with only what it needs

Add it to the [policy](policy.md). This one can read orders:

```json
"roles": { "nightly-report": { "permissions": ["orders:read"] } }
```

Don't reuse `admin`. A leaked token can do whatever its roles can.

## 2. Create the token

In the admin UI, open **Tokens**. Give the token a name that says who uses it, choose the role as its scope and set an expiry. The form starts at 90 days from today. Or use the API:

```sh
curl https://gateway.example.com/v1/admin/tokens \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"nightly-report","scopes":["nightly-report"],"expires_at":"2027-03-31T00:00:00Z"}'
```

**The token is shown once.** Put `plaintext_token` straight into your secret store. The gateway keeps only a hash and can't show it again.

- **Check the spelling of the scope.** Each scope is the name of a role. The API also accepts a name that is no role. Such a token has no permissions, but it still gets in wherever a rule or a tool names it, so a misspelled scope can open more, or less, than you meant.
- **For `/mcp`**, add the scope `mcp:tools` beside the role when `GATEWAY_PUBLIC_URL` is set. See [MCP for agent developers](mcp-for-agents.md#connect).
- **Without `expires_at`** the token works until you revoke it. The API has no default.

## 3. Use it

```sh
curl https://gateway.example.com/orders/1042 -H "Authorization: Bearer $GATEWAY_TOKEN"
```

In GitHub Actions, save it as a repository or environment secret:

```yaml
- run: curl --fail https://gateway.example.com/orders/1042 -H "Authorization: Bearer $GATEWAY_TOKEN"
  env:
    GATEWAY_TOKEN: ${{ secrets.GATEWAY_TOKEN }}
```

| Answer | It means |
| --- | --- |
| `401` | The token is mistyped, expired, revoked or rotated |
| `403` | The token is fine. Its role may not do this |

**Logs** shows every request the job made, under the token's name.

## 4. Rotate it before it expires

**Rotate** gives a new secret and stops the old one at once. The name, scopes and expiry date stay the same. So a rotation replaces a secret that may have leaked, but does not extend the date.

To move without a gap, or to get a later date:

1. Create a second token with the same scopes.
2. Put it in the secret store, and run the job once.
3. Check that its **last used** time moves, then revoke the first.

## If it leaks

Open **Tokens** and choose **Revoke**. Then filter **Logs** by the token to see what was done with it.

The API behind this page, with safe retries and who may create which token, is in the [service tokens reference](reference/service-tokens-api.md).
