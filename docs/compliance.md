# Compliance guide

How GreenGateway can support an audit, which evidence to collect, and what it does not cover.

GreenGateway holds no certification. Running it does not make you compliant. It gives you controls, and records you can show to an auditor.

## Which control helps where

The mapping is a starting point to agree with your auditor.

| What the auditor asks | What the gateway does | SOC 2 | ISO 27001:2022, Annex A |
| --- | --- | --- | --- |
| Who can reach this system? | Roles, routes and tool permissions in one policy | CC6.1, CC6.3 | 5.15, 8.3 |
| How do people prove who they are? | Sign-in through your identity provider | CC6.1 | 5.16, 8.5 |
| How is access removed? | Revoked tokens, ended sessions, roles from your identity provider | CC6.2 | 5.18 |
| Who approved this change? | A second approver, with every version kept | CC8.1 | 8.32 |
| Can you show what happened? | The audit log | CC7.2, CC7.3 | 8.15, 8.16 |
| How is data protected on the way? | TLS in, TLS to upstreams, an allowlist of destinations | CC6.6, CC6.7 | 8.20, 8.24 |

## Set it up for an audit

1. **Give the auditor a read-only role.** The `auditor` role in the [quick start policy](../dev/quickstart/policy.json) can read the admin pages and change nothing.
2. **Require a second approver** with [`POLICY_APPROVAL_REQUIRED=true`](configuration.md#policy_approval_required). First give `admin:policy:approve` to at least two people. You can [try it](#try-a-second-approver) in the quick start.
3. **Set a retention period** that matches your policy. By default nothing is deleted. See [retention](audit-and-siem.md#how-complete-is-it).
4. **Ship the audit log** to a system the gateway's administrators cannot change.

## Try a second approver

Start the [quick start](../README.md#quick-start) with approval turned on. In PowerShell, set the variable with `$env:POLICY_APPROVAL_REQUIRED = "true"` first.

```sh
POLICY_APPROVAL_REQUIRED=true docker compose -f docker-compose.quickstart.yml run --rm demo
```

1. Sign in at http://localhost:8080/admin with the token it prints, and save a new rule. After 2.0.0-rc.3 the editor asks you to confirm it first. The gateway holds it and files a request.
2. Print a token for a second person:

   ```sh
   docker compose -f docker-compose.quickstart.yml run --rm --no-deps demo node scripts/dev-token.mjs --role approver --user dana
   ```

3. Sign in with it in a private window, open **Approvals**, review the change and approve it. This role can't change the policy itself.
4. Back in the first window, publish the approved change from **Approvals**. **Logs** shows who asked and who approved.

## Collect evidence

| Evidence | Where |
| --- | --- |
| The policy in force, and every earlier version | **History** |
| Who changed it and when | **Logs**, event type `policy.changed` |
| Who asked for a change and who approved it | The `approval` part of the same event |
| Refused requests in a period | **Logs**, event type `authz.denied`, then **Export** |
| What each version changed, and who approved it | **History**, after 2.0.0-rc.3. It downloads as CSV |
| Whether a second approver is required, how long events are kept and whether the log is tamper-evident | **Status**, under **Change control and audit**, after 2.0.0-rc.3 |
| What each role may do, for an access review | **Roles**, then **Download as CSV**, after 2.0.0-rc.3. It includes MCP tools, and roles that only a rule or a tool names |
| Who has used the gateway, and with which roles | **Identities**. After 2.0.0-rc.3, it shows the roles each one had on its latest logged request, and downloads as CSV |
| Service tokens and their scopes | **Tokens**. After 2.0.0-rc.3, it downloads as CSV |
| Changes made directly to the policy file | **History**, after 2.0.0-rc.3 |
| What a policy version decides for a set of test cases | A [policy evidence package](policy-evidence.md), which can be signed |

An export stops at 20,000 events and says so when there are more. For more, narrow the dates or use the [API](audit-and-siem.md#with-the-api).

## What it does not cover

- **Changes made on the host.** Someone who can edit the policy file or the settings needs no approval. The file change is recorded as `policy.file_reloaded`, without a name.
- **Proof that the log is untouched, by default.** Ship the log elsewhere. After 2.0.0-rc.3, a single gateway can also [show that its log was changed](audit-and-siem.md#tamper-evident-audit-log), if you turn that on. A cluster can't.
- **Who holds which role.** The gateway knows what a role may do, and your identity provider knows who has it. An access review needs both. **Identities** shows only the roles of people who have used the gateway.
- **People with two accounts.** Someone with accounts at two of your identity providers counts as two people for approval.
- **A service level or support contract.** Version 2.0 is a [release candidate](../README.md#project-status).
