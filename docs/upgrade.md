# Upgrade and roll back

Read this before you change the version of a gateway you care about. It covers one gateway with SQLite files, and points clusters to their own steps.

## Before every upgrade

1. **Read the [changelog](../CHANGELOG.md)** from your version up to the new one. Each release starts with what to do when you upgrade to it. Look for "Breaking", "Upgrade note" and "Coordinated upgrade".
2. **Write down the image you run now,** with its digest. You need it to go back:

   ```sh
   docker compose images gateway
   ```

3. **Check your settings against the new version,** if you use [`ggctl`](ggctl.md): `ggctl validate --env gateway.env`.
4. **Try it on a copy** first if you can.

## One gateway

These steps assume the folder from [Protect your API](protect-an-api.md): `compose.yaml` with the gateway's data in `./state`. Traffic stops for as long as the copy and the restart take.

```sh
docker compose pull                      # after you put the new image in compose.yaml
docker compose stop gateway
sudo cp -a state state-before-upgrade    # policy, audit log, tokens and Connections
docker compose up -d gateway
curl https://gateway.example.com/readyz  # {"status":"ready"}
```

The gateway updates its own database files when it starts. Copy them only while it is stopped, or the copy may be incomplete.

Then check three things: sign in to the admin UI, send one request that must be allowed, and send one that must be denied.

If the gateway does not start, `docker compose logs gateway` names every setting it refused.

### Go back

Put the old image back in `compose.yaml`, then restore the copy:

```sh
docker compose stop gateway
sudo mv state state-failed-upgrade
sudo cp -a state-before-upgrade state
docker compose up -d gateway
```

Restore the copy even if the old version seems to start without it. An older version is not tested with files a newer one has changed.

**Going back also undoes what happened since the copy.** Do these again:

- service tokens you revoked, which work again
- policy changes
- changes to Connections

The audit events recorded after the upgrade are in `state-failed-upgrade`. Keep that folder.

## A cluster

What you can do depends on whether the release changes the database. The changelog says so.

| The release | How to upgrade | How to go back |
| --- | --- | --- |
| Leaves the database schema alone | One replica at a time, if the [upgrade matrix](deployment/postgres.md#the-supported-matrix) lists the pair | Put the old version back, one replica at a time |
| Says **Coordinated upgrade required** | Back up, stop every replica, run `gateway migrate up` with the new version, start one replica, then the rest | You can't. The old version refuses the new schema. Fix the problem with a newer version |

Follow the steps for your pair of versions in the [PostgreSQL guide](deployment/postgres.md#upgrading-a-cluster). A database backup is for disasters, not for going back: restoring it also undoes every later revocation. See [the rollback boundary](deployment/rollback-boundary.md).

## Cloudflare

The container keeps its records on a temporary disk, so each deployment starts with none. See the [Cloudflare guide](deployment/cloudflare.md).
