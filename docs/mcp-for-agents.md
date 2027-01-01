# MCP for agent developers

GreenGateway is an MCP server at `/mcp`. Your agent connects to it once and sees only the tools its role may use. This page shows the messages on the wire and every way a call can be refused.

Everything here runs against the [quick start](../README.md#quick-start). If you configure an existing client such as Claude Desktop, Cursor or VS Code, use the [client templates](mcp-clients.md) instead.

## Connect

| | |
| --- | --- |
| **Address** | `https://YOUR-GATEWAY/mcp`, or `http://localhost:8080/mcp` in the quick start |
| **Transport** | Streamable HTTP. Protocol versions 2024-11-05 to 2025-11-25 |
| **Authentication** | `Authorization: Bearer TOKEN` on every request |
| **Accept header** | Must list both `application/json` and `text/event-stream`, or the answer is `406` |

**Which token?** When the gateway has `GATEWAY_PUBLIC_URL` set, a token for the rest of the API is not enough:

- **A JWT** must name the MCP address, such as `https://gateway.example.com/mcp`, in its `aud` claim, as well as the audience the gateway asks for. Your identity provider adds it.
- **A service token** from the gateway's **Tokens** page must have the scope `mcp:tools`, and the role your policy gives the agent. [How to make one](service-credentials.md).

For the quick start, print a token for the `agent` role. Run this in [a copy of the repository](../README.md#quick-start), also if you started it with `npx ai-gg`:

```sh
TOKEN=$(docker compose -f docker-compose.quickstart.yml run --rm demo node scripts/dev-token.mjs --role agent)
```

## With the TypeScript SDK

```sh
npm install @modelcontextprotocol/sdk
```

```js
// agent.mjs
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const client = new Client({ name: 'orders-agent', version: '1.0.0' });
await client.connect(
  new StreamableHTTPClientTransport(new URL('http://localhost:8080/mcp'), {
    requestInit: { headers: { authorization: `Bearer ${process.env.TOKEN}` } },
  }),
);

const { tools } = await client.listTools();
console.log(tools.map((tool) => tool.name)); // [ 'lookup_order' ]

const order = await client.callTool({ name: 'lookup_order', arguments: { order_id: '1042' } });
console.log(order.structuredContent.status); // 200

try {
  await client.callTool({ name: 'refund_order', arguments: { order_id: '1042', amount_cents: 4200 } });
} catch (error) {
  console.log(error.code, error.data.reason); // -32001 role_denied
}
await client.close();
```

Run it with `TOKEN=$TOKEN node agent.mjs`.

> **Watch out for `-32001`.** The TypeScript SDK uses this same number for its own request timeout. If `error.data.reason` is set, the gateway refused the call. Don't retry it.

## With the Python SDK

```sh
pip install "mcp<2"
```

```python
# agent.py
import asyncio, os

import httpx
from mcp import ClientSession, McpError
from mcp.client.streamable_http import streamable_http_client


async def main():
    headers = {"Authorization": f"Bearer {os.environ['TOKEN']}"}
    async with (
        httpx.AsyncClient(headers=headers) as http,
        streamable_http_client("http://localhost:8080/mcp", http_client=http) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()

        tools = await session.list_tools()
        print([tool.name for tool in tools.tools])  # ['lookup_order']

        order = await session.call_tool("lookup_order", {"order_id": "1042"})
        print(order.structuredContent["status"])  # 200

        try:
            await session.call_tool("refund_order", {"order_id": "1042", "amount_cents": 4200})
        except McpError as refusal:
            print(refusal.error.code, refusal.error.data["reason"])  # -32001 role_denied


asyncio.run(main())
```

Run it with `TOKEN=$TOKEN python agent.py`. It uses version 1 of the SDK.

## With an agent framework

Two different things can go wrong with a call, and frameworks treat them differently:

- **The API answered with an error.** The result has `isError` set, and the agent sees it as the tool's answer.
- **The gateway refused the call.** This is a JSON-RPC error, so the SDK raises an exception and there is no tool result.

Turn a refusal into words the model can act on. Otherwise it may stop, or try the same call again:

```python
from mcp import McpError

def explain(error: McpError) -> str:
    reason = (error.error.data or {}).get("reason", error.error.code)
    return f"The gateway refused this call ({reason})."
```

| Framework | What a refusal does by default | What to add |
| --- | --- | --- |
| LangChain (`langchain-mcp-adapters` 0.3) | Raises `McpError` out of the tool, which can end the run | A [tool interceptor](https://github.com/langchain-ai/langchain-mcp-adapters) that catches `McpError` and returns `CallToolResult(content=[TextContent(type="text", text=explain(error))], isError=True)` |
| OpenAI Agents SDK (`openai-agents` 0.30) | Tells the model only "An error occurred while running the tool." | `failure_error_function=lambda context, error: explain(error) if isinstance(error, McpError) else str(error)` on `MCPServerStreamableHttp` |

The [table below](#when-a-call-is-refused) says which refusals are worth a retry.

## On the wire

List the tools:

```sh
curl http://localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

```json
{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup_order","description":"Look up one order by its number.","inputSchema":{"type":"object","required":["order_id"],"properties":{"order_id":{"type":"string"}},"additionalProperties":false}}]}}
```

Call one, with the same headers:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup_order","arguments":{"order_id":"1042"}}}
```

A tool made from an HTTP API answers with the API's status and body, in `structuredContent` and again as text in `content`:

```json
{"jsonrpc":"2.0","id":2,"result":{"isError":false,"structuredContent":{"status":200,"body":{"path":"/orders/1042"}},"content":[{"type":"text","text":"..."}]}}
```

The body is shortened here. If the API answers with an error status, `isError` is `true` and `structuredContent.status` holds that status.

## When a call is refused

A refused **connection** is a plain HTTP error. A refused **tool call** is HTTP `200` with a JSON-RPC `error`, so check for both.

| You get | It means | What to do |
| --- | --- | --- |
| HTTP `401` | The token is missing, expired, or not made out to `/mcp` | Get a new token. The `WWW-Authenticate` header says where the gateway's OAuth metadata is and which scope to ask for |
| HTTP `403` | The role may not use `/mcp` at all. If only `GET` is refused, see [below](#what-works-and-what-does-not) | Ask the gateway's administrator |
| HTTP `405` to a `GET` | Expected. The gateway doesn't stream, so there is nothing to listen to | Nothing. Clients carry on with `POST` |
| HTTP `406` | The `Accept` header lacks one of the two types | Send both |
| HTTP `429` | Too many requests | Wait, then retry |
| HTTP `503` | The gateway cannot check or record the request just now | Retry with a delay |
| `-32001`, reason `role_denied` | The role may not call this tool | Do not retry |
| `-32001`, reason `matched_rule` | A policy rule blocks this call | Do not retry |
| `-32001`, reason `disabled` | The tool is switched off | Do not retry |
| `-32601` | No such tool or method, or the policy does not name the tool | List the tools again |
| `-32602` | The arguments do not fit the tool's schema. `data.problems` lists each one | Fix the arguments |
| `-32000`, reason `queue_timeout` | The gateway was busy, and the call never started | Retry with a delay |
| `-32000`, any other reason | The call was cut short, and may have taken effect | Check before you retry a call that changes something |
| `-32603` | The call failed on its way to the API. `data.reason` names the step, such as `dns_resolution_failed` | Tell the administrator |

`-32001` can carry other reasons. Treat all of them as a refusal.

Every response has an `X-Request-Id` header. Give it to the administrator, who can find the whole request under **Logs**.

## What works and what does not

The gateway serves tools, and only tools.

| MCP feature | Status |
| --- | --- |
| `initialize`, `ping`, `tools/list`, `tools/call` | Work |
| Resources, prompts, completion, log levels, tasks | Not served. Their methods answer `-32601` |
| Streamed answers and progress | Not sent. Each call gets one JSON answer when it is done |
| `GET /mcp`, which asks for a stream | Not served |
| Protocol versions after 2025-11-25 | Not served |

**A client logs `Failed to open SSE stream`?** After it connects, the TypeScript SDK also sends `GET /mcp`. If the policy allows only `POST` there, the answer is `403`, and the SDK reports an error although the calls work. Allow both methods on the route. The answer is then `405`, which clients take as "no stream here":

```json
{ "methods": ["GET", "POST"], "path_prefix": "/mcp", "permission": "mcp:use" }
```

Resources that a connected MCP server offers are listed for administrators in the admin UI, but not for agents.

## What agents can and cannot see

- `tools/list` leaves out tools the role may not call. It never says why.
- The gateway removes the agent's own token before it calls the API, and adds the API's credential if one is configured.
- The audit log records the tool, the caller and the outcome, not the arguments. One exception: when an HTTP rule denies or shadows the request a tool makes, the event holds that request's path, and an argument may be part of it.

## Publish tools

| You have | Use |
| --- | --- |
| An HTTP API with an OpenAPI document | **OpenAPI tools** in the admin UI, or a [Connection](connections/openapi-catalogs.md) |
| An HTTP API without one | A [tools file](reference/tools-file.md), like [the quick start's](../dev/quickstart/tools.json) |
| Several APIs, each with its own credential | [One credential per API](connections/one-credential-per-api.md) |
| Another MCP server | An MCP [Connection](connections/admin-guide.md) |

Then name each tool in the [policy](policy.md). A tool the policy does not name is not offered to anyone.
