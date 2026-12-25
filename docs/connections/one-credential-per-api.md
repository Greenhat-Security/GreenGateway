# One credential per API

Your agents and clients hold one token, for the gateway. The gateway holds a separate credential for each API behind it, and sends each API only its own. This page sets that up for two APIs.

You need a gateway you can restart, such as the one from [Protect your API](../protect-an-api.md), and two APIs that answer over HTTPS.

> **HTTPS is required.** The gateway refuses to send a credential over `http://` and answers `422` with `https_required`. For an API on your own machine, either set its authentication to **none**, or put TLS in front of it and [add its private CA](operator-guide.md#tls-custom-cas-and-mutual-tls).

## 1. Give the gateway the secrets

Add these to `gateway.env`. The first two lines are your APIs' real credentials:

```sh
ORDERS_TOKEN=REPLACE_ME
BILLING_KEY=REPLACE_ME

# Where Connections are stored, and which APIs may be reached.
CONNECTIONS_SQLITE_PATH=/state/connections.sqlite
EGRESS_ALLOWED_HOSTS=orders.example.com,billing.example.com

# A name for each secret. Connections use the name and never see the value.
CONNECTION_SECRET_ALIASES=[{"id":"orders-token","label":"Orders API token","source":{"type":"environment","key":"ORDERS_TOKEN"}},{"id":"billing-key","label":"Billing API key","source":{"type":"environment","key":"BILLING_KEY"}}]
```

If an API has a private address, such as `10.x`, also set `EGRESS_DENY_PRIVATE_IPS=false`, or [allow just that address](operator-guide.md#admitting-a-private-api-server). Then recreate the gateway with `docker compose up -d`.

Prefer files or a vault to environment variables? See [where secrets can live](operator-guide.md#secret-authority).

## 2. Create a Connection for each API

In the admin UI, open **Connections** and create two:

| | Orders API | Billing API |
| --- | --- | --- |
| **Kind** | HTTP API | HTTP API |
| **Address** | `https://orders.example.com` | `https://billing.example.com` |
| **Authentication** | Static bearer token, secret `orders-token` | API key in the header `X-Api-Key`, secret `billing-key` |

<details>
<summary>The same with the admin API</summary>

Creating one needs the current version of the list in `If-Match`:

```sh
ADMIN=https://gateway.example.com/v1/admin
VERSION=$(curl -sD - -o /dev/null -H "Authorization: Bearer $TOKEN" $ADMIN/connections |
  tr -d '\r' | awk 'tolower($1) == "x-greengateway-connections-etag:" {print $2}')

curl -X POST $ADMIN/connections \
  -H "Authorization: Bearer $TOKEN" \
  -H "If-Match: $VERSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "display_name": "Orders API",
    "enabled": true,
    "kind": "http_api",
    "endpoint": {"base_url": "https://orders.example.com", "base_path": "/"},
    "authentication": {"type": "static_bearer", "secret_id": "orders-token"}
  }'
```

For the billing API, read the version again and use `"authentication": {"type": "header_api_key", "header_name": "X-Api-Key", "secret_id": "billing-key"}`.

</details>

Each Connection gets an ID, such as `7d3f0c52-94b1-4e0a-8f6d-2b1c5a7e9d10`. The **Connections** list shows it, and so does the answer to the request above. You need both IDs next.

## 3. Point a tool at each Connection

In your [tools file](../reference/tools-file.md), `target` names the Connection. This is the orders tool. Write the billing one the same way, with the other ID:

```json
{
  "schema_version": "0.1.0",
  "tools": [
    {
      "name": "lookup_order",
      "description": "Look up one order by its number.",
      "input_json_schema": {
        "type": "object",
        "required": ["order_id"],
        "properties": {"order_id": {"type": "string"}},
        "additionalProperties": false
      },
      "source": {"type": "manual"},
      "target": {
        "type": "http",
        "connection_id": "7d3f0c52-94b1-4e0a-8f6d-2b1c5a7e9d10",
        "mapping": {"method": "GET", "path_template": "/orders/{order_id}"}
      },
      "upstream": {"method": "GET", "path_template": "/orders/{order_id}"}
    }
  ]
}
```

`upstream` repeats the mapping and is required. Set `TOOLS_FILE` to this file, name both tools in the [policy](../policy.md), and restart the gateway.

If the API has an OpenAPI document, skip the file: [import the document](admin-guide.md#import-a-catalog) into the Connection instead.

For ordinary HTTP traffic, put the same `connection_id` on an [upstream route](../reference/upstream-routes.md).

## 4. Check it

Call both tools with one gateway token. Each API should receive:

| | Orders API | Billing API |
| --- | --- | --- |
| **Its own credential** | `Authorization: Bearer` and your orders token | `X-Api-Key` and your billing key |
| **The other API's credential** | Never | Never |
| **The caller's gateway token** | Never | Never |

Under **Logs**, each call has a `tool.upstream_request` event with the `connection_id` it used.

## Next

- **Change a credential:** see [rotation for each kind of secret](operator-guide.md#secret-authority).
- **Let the API see which person is calling:** see [calling an API as each user](per-caller-credentials.md).
- **Other ways to authenticate**, such as OAuth client credentials: see [how Connections authenticate](../reference/connection-authentication.md).
