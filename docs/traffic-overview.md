# Traffic overview

The admin dashboard lists the observed upstream destinations in one table. Each
row gives the request methods, the number of requests, and how many of them a
current rule covers. Filter by method, destination or endpoint, and expand a
destination to open its endpoints in the traffic detail view.

An endpoint-wide rule counts under **With a rule**. A request that no rule names
counts under **Routes decide**: the policy's routes or its default action still
decide it. Partial, mixed and unknown scopes stay under **Unknown**. These are
current rule matches applied to observed traffic, not past authorization
decisions.

The overview requires `admin:traffic:read` and discovery storage. It starts
with the 50 busiest endpoints; Load more adds pages up to 500. Counts cover
lifetime observations for the loaded endpoints and active filters, not the
whole installation or a selected time window. Refresh fetches a new first
page. Missing routing context stays visible as Destination not recorded.
Explicit context records with a null origin appear as No proxy dispatch.
Incomplete routing history retains unknown coverage because the API has not
evaluated its rule matches. Background permission checks conceal the overview
and preserve filters and loaded pages when the same identity's grant returns;
denials and identity changes discard the observations.
Origins omit credentials, paths and
query strings. Requests are not unique users, byte volumes or data categories.

Development uses synthetic fixtures at
`admin-ui/tests/fixtures/traffic-overview.ts`. No production telemetry or
credentials are needed. With the versions in `build-tools.json`, run:

```sh
node scripts/npm-script-policy.mjs install admin-ui
cd admin-ui
npm test -- src/lib/trafficFlow.test.ts src/views/TrafficOverview.test.tsx
npx --no-install playwright install chromium
npx --no-install playwright test tests/traffic-overview.screenshot.spec.ts
```

The browser fixture covers light/dark themes, desktop/mobile layouts,
filtering and endpoint links. Unit tests cover request accounting, missing
context, partial coverage, pagination, error recovery and permission loss.
