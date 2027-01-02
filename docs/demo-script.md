# Show GreenGateway in ten minutes

A script for showing the gateway to people who decide, such as a security lead or a manager. It runs on your laptop with sample data. It shows four things: an agent being stopped, a rule tested before it blocks anyone, a change that needs two people, and the record of it all.

## Before the meeting

Start the [quick start](../README.md#quick-start) once, so that the images are downloaded. This script uses the command for a copy of the repository:

```sh
docker compose -f docker-compose.quickstart.yml run --rm demo
```

Open http://localhost:8080/admin, paste the token it printed, and leave the page open. Below, "run the demo" means the command above.

## 1. An agent is stopped (2 minutes)

Run the demo and show the four lines:

```text
  allowed  GET /orders/1042         HTTP 200
  blocked  DELETE /orders/1042      HTTP 403
  allowed  MCP tool lookup_order    HTTP 200
  blocked  MCP tool refund_order    MCP error -32001
```

> "This agent may read orders. It tried to delete one and to refund one. The API never saw either request."

Open **Logs** and click a refused call. It names the caller, what they tried and why it was refused.

## 2. A rule is tested before it blocks anyone (3 minutes)

> "Now I want to stop agents from reading single orders. Will that break something?"

1. Open **Rule editor**. Choose `GET`, enter the path `/orders/{id}`, and add the role `agent`.
2. Point at **Past matches**. It shows the past requests this rule would have matched.
3. Choose **Shadow**, then **Save rule** and **Confirm and publish**.
4. Run the demo again. Nothing changed for the agent.
5. Open **Shadow review**. It lists who would have been blocked, with sample requests.

> "We know who is affected before anyone is."

6. Choose **Promote**, then **Confirm promote**. Run the demo again. Reading an order is now blocked, and so is the tool that reads one.

## 3. A change needs two people (3 minutes)

Restart with approval on. In PowerShell, set the variable with `$env:POLICY_APPROVAL_REQUIRED = "true"` first.

```sh
POLICY_APPROVAL_REQUIRED=true docker compose -f docker-compose.quickstart.yml run --rm demo
```

1. In **Rules**, delete the rule you made and confirm. The page says it is not live yet.
2. Print a token for a second person, Dana, who may approve but not change the policy:

   ```sh
   docker compose -f docker-compose.quickstart.yml run --rm --no-deps demo node scripts/dev-token.mjs --role approver --user dana
   ```

3. Sign in as Dana in a private window. Open **Approvals**, choose **Review**, read the change in plain words and choose **Approve**.
4. Back in your own window, open **Approvals**, choose **Review** and then **Publish**.

> "One person can't change what agents may do."

## 4. It is all on record (2 minutes)

1. Open **History**. Each version says what changed, who changed it, and that Dana approved the last one. **Rollback** restores an earlier one.
2. Open **Roles** and choose **Download as CSV**. It lists what each role may do, for an access review.
3. Open **Logs**, filter by event type `policy.changed`, and choose **Export**. This is the file an auditor gets.

## Questions you may get

| Question | Answer |
| --- | --- |
| Is it ready for production? | 2.0.0 is the first supported release of this version, with [targets for security fixes](../SECURITY.md#how-fast-we-fix) and no paid support. It has had no independent security review. Start in shadow mode, and keep your existing controls until your own tests pass |
| Is it a web application firewall? | No. It decides who may call what. It does not look for attacks inside requests |
| Can someone change the log? | Whoever controls the host can. [Send it to a system they don't control](audit-and-siem.md#how-complete-is-it) |
| Does it work with our sign-in? | With an identity provider that issues JWTs, such as [Okta, Entra ID, Auth0 or Keycloak](auth/README.md) |
| Does our data leave our network? | You host it. It calls only the destinations you configure |
| What does it cost? | It is Apache-2.0 software, with no paid tier and [no paid support](../SUPPORT.md) |

## Clean up

```sh
docker compose -f docker-compose.quickstart.yml down --volumes
```

To go from here to a pilot, see [Protect your API](protect-an-api.md).
