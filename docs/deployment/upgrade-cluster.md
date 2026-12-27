# Upgrade a cluster (planned full stop)

Use this page when the [changelog](../../CHANGELOG.md) says **Coordinated upgrade required**, or when you change a setting that every replica must share. Every gateway stops, so callers get no service for a short time. Upgrades that change the database without a stop are planned for 2.1.

## Do you need a full stop?

Run `gateway cluster-members` on a running replica. Its `schema=` value is the database version that replica needs.

| From | To | Full stop? |
| --- | --- | --- |
| 2.0.0-rc.1 or rc.2 (schema 38) | 2.0.0-rc.3 or later (schema 39) | **Yes** |
| 2.0.0-rc.3, rc.4 or rc.5 (schema 39) | 2.0.0, or a build of `main` that is also at schema 39 | Not for the schema. Replace one replica at a time only if the [detailed matrix](postgres.md#the-supported-matrix) lists the pair |
| Any version | The same version, with a shared setting changed | **Yes**, without step 4 |
| Any other pair with different schema numbers | | **Yes** |

Shared settings are those for sign-in, routing, outgoing connections, rate limits, cookies and proxies. A replica whose values differ waits at `config_fingerprint_mismatch` and never becomes ready.

## How long it takes

We measured these times on one machine with two replicas, going from schema 38 to 39. Yours will differ, so [rehearse on a copy](#rehearse-it-first).

| Step | 1 million audit events (0.5 GB) | 3 million (1.4 GB) | Service |
| --- | --- | --- | --- |
| Back up | 4 s | 12 s | Up |
| Stop every replica | 5 s | 6 s | **Down** |
| Migrate | 2 s | 6 s | **Down** |
| Check, and renew grants | 1 s | 1 s | **Down** |
| Start the first replica | 6 s | 6 s | **Down** until it is ready |
| Start each further replica | 6 s | 6 s | Up |

The stop was about 15 to 20 seconds. The migration grows with the audit log. On a real cluster, starting new pods and pulling the image usually take longer than the migration, so pull the image beforehand. Plan a window of 15 minutes.

**What callers see.** The load balancer has no gateway to send to, so it answers with its own error, usually `502` or `503`, or the connection is refused. Nothing reaches your APIs, because nothing bypasses the gateway.

## The steps

The commands are for Kubernetes, with a Deployment called `greengateway` whose pods have the label `app=greengateway`. If [`ggctl deploy render`](../ggctl.md#deploy-render) made your files, its `README.md` has the names.

### 1. Announce it

Tell callers when the stop starts and that they should retry afterwards. Silence the alerts on readiness for the window. Write down the image you run now, with its digest.

### 2. Back up the database

```sh
pg_dump --format=custom --no-owner --file=before-upgrade.dump "$MIGRATION_DSN"
pg_restore --list before-upgrade.dump | head
```

The second command must list `greengateway` objects. The backup is for disasters. It isn't a way back to the old version.

### 3. Stop every gateway

```sh
kubectl scale deployment/greengateway --replicas=0
kubectl wait --for=delete pod -l app=greengateway --timeout=120s
```

**Service stops here.** Do this before you migrate. An old replica that still runs keeps answering requests against a database it no longer understands. If a tool such as Argo CD keeps the replica count for you, pause it first, or it starts them again.

### 4. Migrate the database

Run the new image once, with the connection string of the role that owns the schema. The [Kubernetes example](postgres.md#coordinated-upgrade-on-kubernetes) has the Job to copy.

```sh
gateway migrate up       # schema: applied 1 migration(s)
gateway migrate check    # schema: current
```

**Large audit log?** Each statement may take 60 seconds. Raise [`DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS`](../configuration.md#database_migration_statement_timeout_ms) for this Job, up to `600000`, if your rehearsal came close.

If you didn't set [default privileges](roles-and-grants.md#build-the-schema-then-grant) when you created the roles, run the grant again now. New tables need it.

### 5. Start the new version

Start one replica, and wait for it:

```sh
kubectl set image deployment/greengateway gateway=ghcr.io/greenhat-security/greengateway@sha256:NEW_DIGEST
kubectl scale deployment/greengateway --replicas=1
kubectl rollout status deployment/greengateway
```

**Service is back when it is ready.** Then scale to your usual number.

### 6. Check it

- [ ] `/readyz` answers `200`.
- [ ] `gateway cluster-members` lists every replica as `ready`, with the new version, the same `schema` and the same `fingerprint`.
- [ ] One request that must be allowed works, and one that must be denied is refused.
- [ ] You can sign in to the admin UI, and **Logs** shows those two requests.

Then end the announcement and turn the alerts and any tool you paused back on.

## If something fails

**The point of no return is the moment `migrate up` applies a migration.** Before that you can go back. After it you can only go forward.

| What you see | Do this |
| --- | --- |
| `migrate up` fails, and `migrate check` still says every migration of this upgrade is unapplied | Nothing changed. Fix the cause and run it again, or start the old version again |
| `applying a migration failed`, after some seconds | Often the time limit. Raise `DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS` and run it again |
| `migrate check` says some migrations are applied and others not | Go forward. Each one that finished stays. Fix the cause and run `migrate up` again |
| The new version says `the PostgreSQL schema is not ready for this gateway build` | Step 4 has not run, or ran against another database |
| The new replica starts and `/readyz` answers `503` | The answer names the [reason](postgres.md#the-readyz-reason-chain). After an upgrade it is most often a missing grant or a setting that differs |
| The old version says `it was written by a newer gateway` | You are past the point of no return. Start the new version |

Don't restore the backup to get the old version running. That brings back tokens and permissions someone has revoked since. Restore it only after a disaster, with the [recovery runbook](backup-and-recovery.md).

## Rehearse it first

Restore a recent backup into a separate database, and run step 4 against it with the new image. That gives you the real migration time and shows a missing permission before it costs you an outage. Never point a second set of gateways at the production database.

For the details of each database version, see [the PostgreSQL guide](postgres.md#schema-migrations).
