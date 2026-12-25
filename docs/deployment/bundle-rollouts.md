# Deploying, changing and rolling back a bundle

Status: alpha (issue #242). This guide runs a gateway from a [configuration bundle](../configuration-bundles.md) on Docker Compose or Kubernetes with the files [`ggctl deploy render`](../ggctl.md#deploy-render) writes. For Cloudflare, which mounts no bundle, see [the Cloudflare guide](cloudflare.md). For a gateway configured by its environment, see [the Compose operating notes](compose-operating-notes.md) and [deploy/kubernetes](../../deploy/kubernetes/README.md).

## Before the first deployment

```sh
ggctl init --profile production --output deploy/bundle
# Edit deployment.yaml and policy.json, then:
ggctl pin deploy/bundle
ggctl validate deploy/bundle --strict
```

You also need the gateway image by digest. Use the digest whose [provenance you verified](../RELEASING.md#verifying-image-provenance-and-retrieving-the-sbom), not a tag: `render` refuses a tag, because a tag can move.

Render into a new directory:

```sh
ggctl deploy render deploy/bundle --target compose \
  --image ghcr.io/greenhat-security/greengateway@sha256:DIGEST --output rendered/compose
ggctl deploy render deploy/bundle --target kubernetes \
  --image ghcr.io/greenhat-security/greengateway@sha256:DIGEST --output rendered/kubernetes
```

The `README.md` in each directory lists the secret files you have to supply, by name, and the commands for this bundle. No secret is ever in the rendered files. Do not edit them: change the bundle and render again.

## Docker Compose

```sh
cd rendered/compose
docker compose up -d --wait
```

`--wait` returns once `/readyz` answers `200`, and fails if the gateway does not get there. The ports are published to `127.0.0.1` when the listener has no TLS, so put a proxy that terminates TLS in front.

**Change.** Render the changed bundle into a new directory, move `secrets/` there, and run the same command in it. The project is named after the bundle, so the state volume is kept.

**Roll back.** Run the same command in the earlier directory, or render the earlier commit's bundle again: the same bundle, target and image always give the same files.

Compose replaces the container, so requests fail while the new one starts. If the gateway refuses the bundle, the container never becomes healthy and nothing serves until you roll back; `docker compose logs gateway` has the reason, by code. `ggctl validate --strict` finds almost all of these beforehand. It cannot see the host: a missing secret file or a port already in use still shows only at the start.

## Kubernetes

```sh
cd rendered/kubernetes
kubectl apply -k . --namespace gateway
kubectl rollout status deployment/greengateway --namespace gateway
```

The Deployment is named after the bundle; `greengateway` is the name `ggctl init` gives it. The bundle is an immutable ConfigMap named by its digest, so a changed bundle is a new ConfigMap and rolls the pods, and the earlier one is still there to go back to.

| | Standalone bundle (`sqlite`) | Cluster bundle (`postgres`) |
| --- | --- | --- |
| Replicas | One, because one process owns the state directory | Two. Raise it in an overlay, within [the connection budget](pool-sizing.md) |
| Change of the deployment document | The old pod stops before the new one starts: a short outage | Stop the old pods first: an outage until the new ones are ready |
| New image, no schema change | The same short outage | One pod at a time, with no outage |
| A bundle the gateway refuses | An outage until you roll back | The new pods never become ready |
| Schema migration | None | `migrate.yaml`, a separate Job you run first. `kubectl apply -k` does not start it, and the gateway pods never change the schema |

**Change.** Render into a new directory and apply it.

**Change a cluster's deployment document.** Replicas serve only beside replicas with the same static settings, such as authentication, routes, egress and rate limits. A plain `kubectl apply -k` would leave the new pods at `config_fingerprint_mismatch` while the old ones keep serving ([why](postgres.md#membership-and-maintenance)). Stop the old ones first:

```sh
kubectl scale deployment/greengateway --replicas=0 --namespace gateway
kubectl wait --for=delete pod --namespace gateway --timeout=120s \
  -l app.kubernetes.io/instance=greengateway,app.kubernetes.io/component=gateway
kubectl apply -k . --namespace gateway
```

An image that needs a newer schema takes the same path, with the migration Job after the pods are gone and before the apply. Read [the upgrade procedure](postgres.md#upgrading-a-cluster) first: it says which versions can run together. A cluster's policy and tools are in its database, not in the bundle, so changing them needs no rollout.

**Roll back.** Apply the earlier directory again, the same way you applied the change. `kubectl rollout undo` also works, because the earlier ConfigMap still exists, but then the cluster no longer matches your repository. Never delete a ConfigMap an earlier ReplicaSet names if you may need to go back to it.

A rollback restores configuration and image, and nothing else. It does not undo a database migration ([the upgrade procedure](postgres.md#upgrading-a-cluster) says which image can still run), or anything the gateway wrote to its stores.

## A database with a private CA

The gateway checks the database's certificate against the system's trusted CAs. For any other CA it needs [`DATABASE_TLS_CA_FILE`](../configuration.md#database_tls_ca_file), which is a file of your host and so not in the rendered files. Add it beside them, for the gateway and for the migration.

On Compose, write `compose.override.yaml` in the rendered directory, and copy it with `secrets/` when you render again:

```yaml
x-database-ca: &database-ca
  environment:
    DATABASE_TLS_CA_FILE: /etc/greengateway/database-ca.pem
  volumes:
    - type: bind
      source: /etc/ssl/database-ca.pem # on this host
      target: /etc/greengateway/database-ca.pem
      read_only: true
services:
  gateway: *database-ca
  migrate: *database-ca
```

On Kubernetes, create a ConfigMap from the file and patch it in from an overlay. The migration Job is not in the rendered `kustomization.yaml`, so it needs the same patch, with `kind: Job`, `apiVersion: batch/v1` and the container `migrate`, in an overlay of its own beside a copy of `migrate.yaml`:

```yaml
resources: [../rendered/kubernetes]
patches:
  - target: {kind: Deployment}
    patch: |
      apiVersion: apps/v1
      kind: Deployment
      metadata: {name: ignored}
      spec:
        template:
          spec:
            containers:
              - name: gateway
                env:
                  - {name: DATABASE_TLS_CA_FILE, value: /etc/greengateway/database-ca/ca.pem}
                volumeMounts:
                  - {name: database-ca, mountPath: /etc/greengateway/database-ca, readOnly: true}
            volumes:
              - name: database-ca
                projected:
                  sources: [{configMap: {name: database-ca}}]
```

Mount it as a projected volume, as here. The kubelet makes the root of a plain ConfigMap volume writable by every account, and the gateway refuses a file in such a directory.

## Start, ready, stop

Both platforms use the gateway's [lifecycle probes](production-data-plane.md#lifecycle-probes):

- `/startupz` answers `200` once startup has finished. Until then nothing restarts the container for being slow.
- `/readyz` decides whether it gets traffic.
- `/livez` decides whether it is restarted. It does not depend on the database or an upstream, so losing one never causes a restart loop.

On a stop, `/readyz` fails first and requests are still served for `SHUTDOWN_DRAIN_DELAY_MS`, so that load balancers notice. Requests in flight then get `SHUTDOWN_TIMEOUT_MS` to finish, and audit records `AUDIT_DRAIN_TIMEOUT_MS` to be stored. The rendered grace period is longer than the three together. If you change it in an overlay, keep it so.

## Which bundle is running?

```sh
ggctl status --server https://gateway.example.test/v1/admin --token-file admin.token
ggctl diff deploy/bundle --server https://gateway.example.test/v1/admin --token-file admin.token --check
```

`status` prints the digest of the served bundle. `diff --check` exits `4` when the gateway is configured with anything else. The objects themselves carry the labels or annotations `greengateway.dev/source-digest` and `greengateway.dev/image-digest`.

In bundle mode the gateway also notices when the mounted files change under it. It keeps serving what it started with and reports [drift](../reference/configuration-api.md#configuration-drift).

## What is tested, and what is not

CI renders both targets and checks the results with `docker compose config` and with `kubectl` offline. It also runs the rendered files, on Docker Compose and in a throwaway single-node Kubernetes cluster, following the steps in the rendered `README.md`:

- **A standalone bundle**, on both: a first deploy, a changed bundle, a bundle the gateway refuses, the way back and an orderly stop. That bundle names no secrets.
- **A cluster bundle**, on both: its secrets, the schema migration, the import of a first policy, and a start against a PostgreSQL over verified TLS with a private CA. On Kubernetes also two replicas, and a changed deployment document: the changed pod is held back while the old ones serve, and both replicas serve it after the old ones are stopped.

No test covers several nodes, your storage class, your ingress or your database service, so rehearse those before you rely on them.
