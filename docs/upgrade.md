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

Coming from 1.0.1? Do [these preparations](#coming-from-101) first. Coming from a release candidate? [What is new in 2.0.0](whats-new.md#if-you-come-from-a-release-candidate) lists what behaves differently since each of them.

## One gateway

These steps assume the folder from [Protect your API](protect-an-api.md): `compose.yaml` with the gateway's data in `./state`. Traffic stops for as long as the copy and the restart take.

```sh
backup="state-before-$(date +%Y%m%d-%H%M%S)"   # a new folder for every upgrade
docker compose pull                      # after you put the new image in compose.yaml
docker compose stop gateway
sudo cp -a state "$backup"               # policy, audit log, tokens and Connections
docker compose up -d gateway
curl https://gateway.example.com/readyz  # {"status":"ready"}
echo "$backup"                           # write this name down
```

The gateway updates its own database files when it starts. Copy them only while it is stopped, or the copy may be incomplete.

Then check three things: sign in to the admin UI, send one request that must be allowed, and send one that must be denied.

If the gateway does not start, `docker compose logs gateway` names every setting it refused.

### Go back

Put the old image back in `compose.yaml`, then restore the copy this upgrade made:

```sh
backup=state-before-20261225-093000      # the name you wrote down
docker compose stop gateway
sudo mv -T state "$backup-failed"
sudo cp -a "$backup" state
docker compose up -d gateway
```

Restore the copy even if the old version seems to start without it. An older version is not tested with files a newer one has changed.

**Going back also undoes what happened since the copy.** Do these again:

- service tokens you revoked, which work again
- policy changes
- changes to Connections

The audit events recorded after the upgrade are in the folder that ends in `-failed`. Keep that folder.

## Coming from 1.0.1

2.0.0 reads the files of 1.0.1: the policy and its history, the audit log, service tokens and identities. Two things stop it from starting until you prepare them, and others change what callers get.

**Before the first start:**

1. **Give the files to user 10001.** The image of 1.0.1 ran as another user, so 2.0.0 can't open them: `unable to open database file`. Do this after you make the backup and before `docker compose up`:

   ```sh
   sudo chown -R 10001:10001 state
   ```

2. **Name the audience of your tokens.** Set `JWT_AUDIENCE` if you set `JWT_JWKS_URL`. If you use `AUTH_PROVIDERS`, give each `jwt` entry an `audience`. Use the audience your sign-in provider puts in its tokens. Tokens made out to another audience are refused.
3. **Set [`AUDIT_SQLITE_PATH`](configuration.md)** to a file on storage that lasts. 2.0.0 refuses a request when it can't store the audit record. To keep serving without the record, set `AUDIT_DURABILITY=best_effort` instead.

**Check these too:**

- **Shadow rules.** In 1.0.1 a shadow rule let a request through. Now it only records. See [the next section](#shadow-rules-only-record).
- **Deny rules** cover a path [with and without its final slash](#deny-rules-and-final-slashes).
- **Your admin roles.** Many admin pages are new, and a policy that denies by default refuses them until a route allows them. [`dev/policy.json`](../dev/policy.json) lists the routes.
- **The development signing key** that came with 1.0.1 is refused. If you copied it, every request gets `503` until you use a provider with a key of its own.
- **The container has no shell.** Replace health checks that run `sh` or `curl` inside it. The image has its own.

To go back, restore the copy you made and run 1.0.1 again. Its user must own the files, so restore with `cp -a`, which keeps the owner.

A gateway older than 1.0.1 was not tested.

<a id="shadow-rules-after-200-rc3"></a>

## Shadow rules only record

Before 2.0.0, a shadow rule let through every request it matched first, even one that a route, a later deny rule or the default would refuse. Now it only records, so those requests are refused. (This changed in 2.0.0-rc.4.)

Before you upgrade, look at each shadow rule on the **Rules** page. If callers depend on the traffic it matches, make sure a route or an `allow` rule lets them in. In a cluster, replicas on the old and the new version answer such a request differently until all of them are upgraded.

<a id="deny-rules-and-final-slashes-after-200-rc4"></a>

## Deny rules and final slashes

Before 2.0.0, a deny rule for `/orders` did not cover `/orders/`. Now it covers both, whichever of the two the rule names. (This changed in 2.0.0-rc.5.) Shadow rules do the same, so **Shadow review** can list more requests. Allow rules and routes don't change.

Before you upgrade, look for a deny rule on a path whose other spelling your callers need. Put an allow rule for that spelling before it. In a cluster, replicas on the old and the new version answer such a request differently until all of them are upgraded.

## A cluster

What you can do depends on whether the release changes the database. The changelog says so.

| The release | How to upgrade | How to go back |
| --- | --- | --- |
| Leaves the database schema alone | One replica at a time, if the [upgrade matrix](deployment/postgres.md#the-supported-matrix) lists the pair | First undo any change the old version can't read, such as a policy v1 document or a role description. Use a replica of the new version for that. Then put the old version back, one replica at a time. See [aborting a rollout](deployment/postgres.md#aborting-a-rollout) and [the rollback cutoff](deployment/postgres.md#the-rollback-cutoff) |
| Says **Coordinated upgrade required** | [Upgrade with a planned full stop](deployment/upgrade-cluster.md): the steps in order, how long each takes and what callers see | You can't. The old version refuses the new schema. Fix the problem with a newer version |

The [PostgreSQL guide](deployment/postgres.md#upgrading-a-cluster) has the details of every pair of versions. A database backup is for disasters, not for going back: restoring it also undoes every later revocation. See [the rollback boundary](deployment/rollback-boundary.md).

## Cloudflare

The container keeps its records on a temporary disk, so each deployment starts with none. See the [Cloudflare guide](deployment/cloudflare.md).
