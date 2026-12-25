# Moving from environment variables to a bundle

Status: alpha (issue #242). A gateway configured by environment variables keeps working, and nothing rewrites its configuration. This guide is for moving one to a [configuration bundle](configuration-bundles.md), which can be reviewed, compared and rolled back as a unit.

## 1. Get the bundle

From the environment file, offline:

```sh
ggctl convert --env gateway.env --policy policy.json --tools tools.json --output deploy/bundle
```

Or from the running gateway, which also exports the policy and tools as they are now, edits made in the admin UI included:

```sh
ggctl export --server https://gateway.example.test/v1/admin --token-file admin.token --output deploy/bundle
```

Both exit `3` when something needs your attention, and name it. The bundle is written all the same, and [`validate`](ggctl.md#validate) refuses it until every placeholder is replaced, so a half-finished conversion cannot be deployed.

## 2. Replace what could not be carried over

A bundle never holds a secret. What was one, or could be one, becomes a placeholder:

| Placeholder | It was | Replace it with |
| --- | --- | --- |
| `{ unresolved: legacy_inline_secret }` on a client secret | A secret written in `AUTH_PROVIDERS` | `{ secret: ALIAS }`, and a secret file (below) |
| `{ unresolved: legacy_inline_secret }` on an upstream address | Any upstream address, even one that holds no secret | `{ secret: ALIAS }`. A bundle never holds an upstream address itself |
| `{ unresolved: legacy_inline_secret }` on another URL | A URL with a user name, a query or a fragment, any of which can hold a credential | The plain URL if nothing in it is secret, otherwise `{ secret: ALIAS }` |
| `{ unresolved: legacy_inline_secret }` on `add_request_headers` | A fixed header sent to an upstream, often an API key | `{}`, and a [managed Connection](connections/admin-guide.md) that sends the credential |
| `{ unresolved: not_representable }` | A value this document version has no form for, such as a host path | What [the settings reference](configuration-bundles.md#settings) says for that field |
| `{ unresolved: template_value }` | A value that names one environment, left out because you asked for `--template` | This environment's value |

`ALIAS` is a name you choose. The host says what it reads, in [`CONNECTION_SECRET_ALIASES`](configuration.md#connection_secret_aliases):

```sh
CONNECTION_SECRET_ALIASES='[{"id":"idp-client","label":"Sign-in client","source":{"type":"file","key":"idp-client"}}]'
CONNECTION_SECRETS_ROOT=/run/secrets/greengateway
```

The gateway reads each one once, when it starts ([the rules](configuration-bundles.md#secret-references-at-startup)). The file is used exactly as it is, so write it without a trailing newline. An alias for a deployment document can read a file or a variable. The encrypted store, Vault, the cloud secret managers and the Kubernetes API serve [Connections](connections/admin-guide.md) only.

If a secret was ever committed with the environment file, replace the secret itself. Moving it does not make the old copy safe.

## 3. Set what stays with the host

Some settings describe the machine, not the deployment, and stay outside the bundle: the state directory, certificate and key paths, the database's connection string and the secret aliases. The report lists the ones you had set under `bootstrapInputs`, by name ([bootstrap inputs](configuration-bundles.md#starting-from-a-bundle)).

**A bundle and the setting it replaces cannot both be set.** The gateway refuses to start and names the variable, so remove each one the bundle now holds.

A standalone gateway in bundle mode keeps its stores under fixed names in `GATEWAY_STATE_DIR`, where environment mode has one path for each. To keep existing audit records, service tokens or Connections, stop the gateway and move each file, with any `-wal` and `-shm` file beside it, to [its name in the state directory](configuration-bundles.md#the-state-directory).

## 4. Check, then switch

```sh
ggctl validate deploy/bundle --strict
ggctl doctor deploy/bundle
```

Nothing compares an environment file with a bundle, so read `deployment.yaml` against the old file once. Both routes compile the environment with the gateway's own compiler before they write anything.

The converted bundle uses the `migration` profile, which allows some settings the `production` profile refuses. Change `spec.profile` to `production` once `validate` accepts it.

Then [deploy the bundle](deployment/bundle-rollouts.md), or [seed a ledger](configuration-ledger.md#starting-from-the-ledger) from it to go on making changes through the admin API.

To go back, stop the gateway, move each store file from the state directory back to the path its old setting names, with any `-wal` and `-shm` file beside it, and start with the old environment. Policy and tools changes made since the move are not in the old files.

The old environment file can hold secrets. Until you are sure, keep it where only the gateway's account can read it, then delete it.

## Export and import rules

- **An export holds references, never what they refer to.** That includes secret values, encrypted values, token hashes, key IDs, host paths and audit records. Aliases are names, and are exported.
- **Nothing is dropped silently.** A value that is left out is a placeholder, or is named in the report.
- **Importing is a change like any other.** There is no separate import: `ggctl plan` and `ggctl apply` take an exported bundle, show what it changes and its risks, and record a new revision ([how](ggctl.md#plan-apply-and-rollback)). Files on the host are never rewritten.
- **An export is not a backup.** It has no audit records, tokens, Connections or history. For those see [standalone backups](standalone-backup.md) or [PostgreSQL backup and recovery](deployment/backup-and-recovery.md).
