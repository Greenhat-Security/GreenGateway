# Run several replicas

Two or more gateways behind a load balancer, sharing one PostgreSQL 16 database. If one gateway stops, the others keep serving. This page is the path. The [PostgreSQL guide](postgres.md) holds the detail behind each step.

**Do you need it?** One gateway with SQLite is simpler, and right for a pilot or one team. You can [move to a cluster](cutover.md) later and keep your policy, tokens and audit log.

## What you provide

- **PostgreSQL 16**, with its own backups and failover. Every gateway writes to one primary. The gateway does not elect a new one, and while the database is unreachable protected requests get `503`.
- **A load balancer** that sends traffic only to gateways whose `/readyz` answers `200`.
- **A place for secrets** that can mount the same files on every replica.

Use a direct connection to the primary, not a connection pooler or a read replica.

## Rehearse it first

On a Linux machine with Docker, from the repository root:

```sh
docker build -t greengateway:bootstrap .
sudo python3 scripts/check-ha-bootstrap.py --image greengateway:bootstrap
```

It creates a throwaway database, starts two gateways against it, backs up and restores the database, starts them again, and removes everything. The last line of a good run starts with `PASS`. The [script](../../scripts/check-ha-bootstrap.py) is short, and shows every step below in order.

## Set it up

1. **Create two database roles.** One changes the schema and is used only for upgrades and imports. The other serves traffic and can't change the schema. [Statements to copy](roles-and-grants.md#provisioning-once)

2. **Give the replicas these settings.** They must match on every replica, or a replica refuses to become ready.

   ```ini
   STATE_BACKEND=postgres
   DEPLOYMENT_ID=deploy-prod-eu
   DATABASE_URL_FILE=/run/secrets/greengateway/database-url
   CONNECTION_SECRETS_ROOT=/run/greengateway-keys
   RATE_LIMIT_KEYRING=[{"id":"rate-v1","file":"rate-limit.primary","role":"primary"}]
   ```

   - The [database URL file](roles-and-grants.md#the-dsn-files) and the [key file](roles-and-grants.md#shared-keyring-and-file-ownership) must be readable by the gateway's user (10001) and nobody else.
   - The gateway checks the database's certificate. For a private certificate authority, set [`DATABASE_TLS_CA_FILE`](tls.md#case-2-a-private-or-provider-ca).
   - Leave out `POLICY_FILE`, `TOOLS_FILE` and every `*_SQLITE_PATH`. The database replaces them, and the gateway refuses to start with both.
   - For browser sign-in, also set [`ADMIN_SESSION_MODE=cluster_postgres`](../configuration.md#admin_session_mode) and [`ADMIN_LOGIN_KEYRING`](../configuration.md#admin_login_keyring).

3. **Create the tables.** Run `gateway migrate up` once, with the schema role's database URL. Then [grant the serving role access](roles-and-grants.md#build-the-schema-then-grant) to them.

4. **Load a policy.** A cluster won't start without one. Put your `policy.json` beside a `standalone.env` file that names it:

   ```ini
   POLICY_FILE=/standalone/policy.json
   ```

   Then import it, with the schema role's database URL. The first command changes nothing and shows what would be imported:

   ```sh
   gateway import-standalone --from /standalone/standalone.env --dry-run
   gateway import-standalone --from /standalone/standalone.env --apply
   ```

   Moving an existing gateway? Use its real settings file and follow the [cutover runbook](cutover.md) instead, because the old gateway has to stop first.

5. **Start one replica, then the rest.** Wait for `/readyz` to answer `200` before you add more. If it answers `503`, the response names the [reason](postgres.md#the-readyz-reason-chain).

For Docker, [`docker-compose.ha.yml`](docker-compose.ha.yml) runs all of this on one machine as an example. For Kubernetes, [`ggctl deploy render`](../ggctl.md#deploy-render) writes the manifests from a [configuration bundle](../configuration-bundles.md).

## Before you rely on it

- [ ] [Database connections](pool-sizing.md) fit your replica count.
- [ ] You have [restored a backup](backup-and-recovery.md) and know how long it took.
- [ ] You have [failed the database over](failover.md) and seen the gateways recover.
- [ ] [Alerts](operational-alerts.md) reach a person.
- [ ] You have run the [go-live drills](qualification.md) on your own platform.
- [ ] You have read [what is and isn't proven](postgres.md#supported-cluster-operation) about running a cluster.

## Upgrades

Read the changelog first. A release that doesn't change the database schema can roll out one replica at a time, if the [upgrade matrix](postgres.md#the-supported-matrix) lists that pair of releases. Most schema changes need every replica stopped, then `gateway migrate up`, then the new version. After a migration the old version can't come back, so [back up first](backup-and-recovery.md) and follow [the upgrade guide](postgres.md#upgrading-a-cluster). The [short version](../upgrade.md#a-cluster) says when you can go back.
