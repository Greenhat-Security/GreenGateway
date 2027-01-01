# GreenGateway

[GreenGateway](https://github.com/Greenhat-Security/GreenGateway) is an open-source security gateway for APIs, MCP servers and AI agents. See who calls what, decide who may, and test every rule on real traffic before it blocks anyone.

This package runs its quick start with one command. You need [Docker](https://docs.docker.com/get-started/get-docker/) and Node.js 20 or newer.

```sh
npx ai-gg
```

On Windows, use Command Prompt. If PowerShell says that running scripts is disabled, run `npx.cmd ai-gg` there.

This starts the gateway in front of a sample orders API and calls it the way an AI agent would. The agent may read orders. It may not delete or refund them:

```text
Calls made with the "agent" role:

  allowed  GET /orders/1042         HTTP 200
  blocked  DELETE /orders/1042      HTTP 403
  allowed  MCP tool lookup_order    HTTP 200
  blocked  MCP tool refund_order    MCP error -32001
```

The last lines are a sign-in token. Open **http://localhost:8080/admin** and paste it.

| Command | What it does |
| --- | --- |
| `npx ai-gg` | Starts it and prints a token. Run it again for a new token |
| `npx ai-gg --port 8090` | Starts it on another port, when 8080 is taken |
| `npx ai-gg token --role agent` | Prints a token for another role: `agent`, `auditor` or `approver` |
| `npx ai-gg stop` | Stops it and keeps its data |
| `npx ai-gg remove` | Stops it and deletes its data. The downloaded Docker images stay |

To keep the command on your machine, run `npm install -g ai-gg` and leave out `npx`. `npx greengateway` does the same as `npx ai-gg`.

## Good to know

- It is for trying GreenGateway on your own machine: traffic is plain HTTP and the sign-in key is made locally. To run it for real, [put it in front of your own API](https://github.com/Greenhat-Security/GreenGateway/blob/main/docs/protect-an-api.md).
- It listens only on this machine, on port 8080 unless you choose another.
- Installing the package runs no scripts and brings no other packages. The first start downloads the gateway and two small helper images. The gateway image is `linux/amd64`; Docker emulates it on Arm.
- `npx ai-gg --version` shows the package's version and the GreenGateway version it runs.

[Documentation](https://github.com/Greenhat-Security/GreenGateway/blob/main/docs/README.md) · [Report a vulnerability](https://github.com/Greenhat-Security/GreenGateway/security/advisories/new) · Apache 2.0
