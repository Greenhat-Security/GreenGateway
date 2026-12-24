# Dev RBAC Policy

`policy.json` is the seeded local-development policy used by `docker-compose.dev.yml`.

It is intentionally small. Most routes cover GreenGateway's own control-plane surface so local traffic can exercise auth, RBAC, and audit:

- `/v1/admin/audit`
- `/v1/admin/events/stream`
- `/v1/admin/status`
- `/v1/admin/policy`
- `/v1/admin/policy/validate`
- `/v1/admin/policy/convert`
- `/v1/admin/policy/tests/runs`
- `/v1/admin/policy/simulations`
- `/v1/admin/policy/replays`
- `/v1/admin/policy/evidence`
- `/v1/admin/policy/analyses`
- `/v1/admin/policy/rules`
- `/v1/admin/policy/drafts`
- `/v1/admin/policy/approvals`
- `/v1/admin/traffic`

The dev compose stack also starts an internal-only echo upstream and points `UPSTREAM_URL` at it. The `/__dev-echo` route is a narrow allowance for authenticated proxy smoke-test traffic to reach that upstream while the policy remains `default_action: "deny"`.

The `admin` role grants `"*"` for local demos. The `reader` role intentionally has no seeded permissions so follow-up traffic tests can demonstrate denied requests without implying working control-plane access.

The RBAC policy rules for these routes are still evaluated before the handlers and can emit `authz.allowed` or `authz.denied` audit events. Admin handlers also enforce dedicated live-policy permissions such as `admin:audit:read` for audit queries, `admin:audit:stream` for the audit event stream, `admin:status:read` for status, `admin:config:read` for `GET /v1/admin/config/capabilities` (the `ggctl version --server` handshake), `admin:mcp:clients:read` for `GET /v1/admin/mcp/client-configs` (the credential-free MCP client templates `ggctl mcp-config` and the admin UI's MCP clients page read), `admin:policy:read` for `GET /v1/admin/policy`, `POST /v1/admin/policy/validate`, and `POST /v1/admin/policy/convert`, and `admin:policy:write` for `PUT /v1/admin/policy`, `POST /v1/admin/policy/rules`, `PATCH /v1/admin/policy/rules/{id}`, `DELETE /v1/admin/policy/rules/{id}`, and `PUT /v1/admin/policy/rules/order`; the policy draft routes under `/v1/admin/policy/drafts` take `admin:policy:read` for reads and `admin:policy:write` for every write, publication included, and serve each draft only to the principal that created it. Traffic inventory uses `admin:traffic:read` for list/detail reads and `admin:traffic:write` for marking or clearing endpoint review state. The seeded `admin` role grants `"*"` so it can exercise all of them locally. A `reader`-role token receives `403 Forbidden` for the admin routes.

Health, version, metrics, and `/admin` remain exempt through the compose environment, matching the gateway defaults.

`POST /v1/admin/policy/tests/runs` runs a policy test suite (see `docs/policy-tests.md`). Its route grants `admin:policy:simulate`, listed before the catch-all `admin:policy:write` route for unsafe policy methods because a run writes nothing, and the handler additionally requires `admin:policy:read`.

`GET /v1/admin/policy/tests` reads the suite stored beside the policy and falls under the `admin:policy:read` route; the handler additionally requires `admin:policy:simulate`. `PUT /v1/admin/policy/tests` stores or replaces it, falls under the catch-all `admin:policy:write` route, and requires `If-Match` or `If-None-Match: *` (see `docs/policy-tests.md`).

`POST /v1/admin/policy/simulations` simulates synthetic cases against the active policy and a candidate (see `docs/policy-simulation.md`). Its route grants `admin:policy:simulate` ahead of the same catch-all, for the same reason, and the handler additionally requires `admin:policy:read`.

`POST /v1/admin/policy/replays` starts a historical replay job, and `DELETE /v1/admin/policy/replays/{id}` cancels or discards one (see `docs/policy-replay.md`). Their route grants `admin:policy:simulate` ahead of the same catch-all, because a replay writes nothing either; `GET /v1/admin/policy/replays/{id}` falls under the `admin:policy:read` route. Every replay handler additionally requires `admin:policy:read`, `admin:policy:simulate` and `admin:audit:read`.

`POST /v1/admin/policy/evidence` assembles an evidence package for one policy history version (see `docs/policy-evidence.md`). Its route grants `admin:policy:evidence:read` ahead of the same catch-all, because the request that stores a run stays under `admin:policy:evidence:read` (the owner's ruling for #243 item 20), and the handler additionally requires `admin:policy:read`, plus `admin:policy:simulate` for a package that runs a suite or cases and `admin:audit:read` for one that binds a replay job. The package is stored as a run its owner fetches again with `GET /v1/admin/policy/evidence/{id}`, which falls under the `admin:policy:read` route; that handler requires the same permissions plus those of each section the stored package holds. `GET /v1/admin/policy/evidence` lists the caller's own stored runs; it also falls under the `admin:policy:read` route, and its handler also requires `admin:policy:evidence:read`. The evidence entry in `policy.json` is POST only, so it is unchanged. The same prefix covers `POST /v1/admin/policy/evidence/{id}/attestation`, whose handler also requires `admin:policy:evidence:export`.

`POST /v1/admin/policy/analyses` runs the structural policy analyzer over the active policy or a candidate (see `docs/policy-analysis.md`). Its route grants `admin:policy:analyze` ahead of the same catch-all, because an analysis writes nothing and applies none of the patches it suggests, and the handler additionally requires `admin:policy:read`.

`POST /v1/admin/policy/approvals/{id}/decision` approves, rejects or withdraws a request for a second person's approval, and `POST /v1/admin/policy/approvals/{id}/publish` publishes an approved one (see `POLICY_APPROVAL_REQUIRED` in `docs/configuration.md`). Their route grants `admin:policy:read` ahead of the same catch-all, so that a person who may approve but not write a policy can reach the decision; the handlers additionally require `admin:policy:approve` to approve or reject and `admin:policy:write` to publish. The list and one request fall under the `admin:policy:read` route.
