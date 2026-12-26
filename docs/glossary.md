# Glossary

The words this project uses in a special way, in one sentence each.

| Term | Meaning |
| --- | --- |
| **Actor** | Who an audit event is about: the signed-in person or service. It is empty when nobody was identified |
| **Approval** | A second person's yes to a policy change, when [`POLICY_APPROVAL_REQUIRED`](configuration.md#policy_approval_required) is on |
| **Audience** | The application a token was made for. The gateway refuses a token made for another one |
| **Bundle** | A folder of files that holds a gateway's whole [configuration](configuration-bundles.md), for keeping it in Git |
| **Cluster mode** | Several gateways that share one PostgreSQL database. The opposite is **standalone** |
| **Connection** | A stored [way to reach an API or MCP server](connections/admin-guide.md): its address, credentials and certificates |
| **Coordinated upgrade** | An upgrade for which every replica is stopped. [How to do one](deployment/upgrade-cluster.md) |
| **Default action** | What happens to a request that no rule and no route matches |
| **Discovery** | Learning from traffic which endpoints exist and who uses them |
| **Draft** | A policy change you are still working on. It has no effect until published |
| **Egress** | Requests the gateway sends out. It connects only to destinations you allowed |
| **ETag** | A fingerprint of a version. You send it back with a change, so that you can't overwrite someone else's |
| **Evidence package** | A [report about one policy](policy-evidence.md) for an auditor, which can be signed |
| **Ledger mode** | A way to run one gateway from a bundle with a [history of revisions](configuration-ledger.md) |
| **MCP** | Model Context Protocol, the way AI agents find and call tools |
| **Permission** | A name such as `orders:read`. Roles have permissions, and routes ask for them. [The admin ones](reference/permissions.md) |
| **Policy** | The [file](policy.md) that says who may do what |
| **Policy v1** | The newer format of that file, with `"schema_version": "1.0.0"`. The older one is **0.x** |
| **Pool** | The servers behind one route, with health checks and retries |
| **Principal**, **identity** | A person or service the gateway has identified |
| **Replay** | Deciding past requests again with a changed policy, to see what would differ |
| **Role** | A named group of permissions. Your identity provider says who has it |
| **Route** | In a policy, the permission a path needs. In `UPSTREAM_ROUTES`, the API a path goes to |
| **Rule** | An exception in the policy, checked before the routes |
| **Schema (database)** | The version of a cluster's tables, as a number. It decides how you can upgrade |
| **Scope** | On a service token, the name of a role it has |
| **Shadow** | Recording what would be refused without refusing it. A single rule or the whole policy can be in shadow |
| **Signal** | A note that something in the traffic changed, such as a new endpoint |
| **Suggestion** | A rule the gateway proposes from the traffic it has seen |
| **Tool** | Something an agent can call through `/mcp`. The policy says which roles may |
| **Upstream** | The API or MCP server behind the gateway |

Codes are listed elsewhere: [audit events](reference/audit-events.md#every-event), [admin permissions](reference/permissions.md), [why an MCP call is refused](mcp-for-agents.md), [readiness reasons](deployment/operational-alerts.md#readiness-diagnosis).
