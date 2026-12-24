#!/usr/bin/env bash
# Runs the files `ggctl deploy render --target kubernetes` writes in a real,
# throwaway cluster (issue #242), following the rendered README.md's own steps.
# A standalone bundle: first deploy, a changed bundle, a bundle the gateway
# refuses, the way back from it, and an orderly stop. A cluster bundle: its
# Secrets, the migration Job, the first policy, two replicas against a
# PostgreSQL over TLS, and a changed deployment document.
#
# The current kubectl context must be a kind cluster that is yours to use, and
# IMAGE a local Docker image of this tree.
#
# Usage: scripts/check-rendered-kubernetes.sh GGCTL IMAGE KIND_CLUSTER
set -euo pipefail

ggctl="$1" image="$2" cluster="$3"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
postgres=postgres:16@sha256:f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94
# use NAME: the bundle, and so the objects, the steps below are about.
use() {
  name="$1"
  selector="app.kubernetes.io/instance=$name,app.kubernetes.io/component=gateway"
}
use greengateway
work="$(mktemp -d)"
forward=''

finish() {
  local status=$?
  [[ -z "$forward" ]] || kill "$forward" 2> /dev/null || true
  if ((status != 0)); then
    kubectl get pods,pvc,events --output wide || true
    kubectl logs --selector "app.kubernetes.io/instance=$name" --all-containers --prefix --tail 40 || true
  fi
  rm -rf "$work"
}
trap finish EXIT

[[ "$(kubectl config current-context)" == "kind-$cluster" ]] \
  || { echo "the current context is not kind-$cluster" >&2; exit 1; }

# The rendered files pin the image by digest, which a loaded image has only
# once the node's store holds it under that name.
node="$cluster-control-plane"
repository=docker.io/library/greengateway
docker tag "$image" "$repository:rendered"
kind load docker-image "$repository:rendered" --name "$cluster"
digest="$(docker exec "$node" ctr --namespace k8s.io images list "name==$repository:rendered" \
  | awk 'NR == 2 { print $3 }')"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
docker exec "$node" ctr --namespace k8s.io images tag "$repository:rendered" "$repository@$digest" > /dev/null

# render BUNDLE OUTPUT
render() {
  "$ggctl" deploy render "$1" --target kubernetes --image "$repository@$digest" --output "$2" > /dev/null
}
source_digest() {
  sed -n 's/^- Bundle: `\(sha256:[0-9a-f]*\)`$/\1/p' "$1/README.md"
}
# serves OUTPUT [REPLICAS]: that many gateway pods, one by default, started from
# the bundle OUTPUT was rendered from, and they refuse a caller with no
# credential.
serves() {
  local activated digest pod pods status
  digest="$(source_digest "$1")"
  [[ -n "$digest" ]]
  mapfile -t pods < <(kubectl get pods --selector "$selector" --output name)
  [[ "${#pods[@]}" == "${2:-1}" ]]
  for pod in "${pods[@]}"; do
    # Read whole first: grep -q would end the pipe, and pipefail the script.
    activated="$(kubectl logs "$pod" --container gateway | grep -F '"event_type":"config.activated"')"
    grep -Fq "\"source_digest\":\"$digest\"" <<< "$activated"
  done
  kubectl port-forward "service/$name" 18080:8080 > /dev/null &
  forward=$!
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' --retry 20 --retry-delay 1 \
    --retry-connrefused http://127.0.0.1:18080/anything)"
  kill "$forward"
  wait "$forward" 2> /dev/null || true
  forward=''
  [[ "$status" == 401 || "$status" == 403 ]] || { echo "an anonymous call got $status" >&2; return 1; }
}

"$ggctl" init --profile production --output "$work/first" > /dev/null
cp -R "$work/first" "$work/second"
cat >> "$work/second/deployment.yaml" <<'YAML'
  rate_limits:
    max_buckets: 5000
YAML
"$ggctl" pin "$work/second" > /dev/null
render "$work/first" "$work/first-files"
render "$work/second" "$work/second-files"

kubectl apply --kustomize "$work/first-files"
kubectl rollout status "deployment/$name" --timeout 180s
serves "$work/first-files"
volume="$(kubectl get pvc "$name-state" --output jsonpath='{.spec.volumeName}')"
echo "deployed: the gateway serves the rendered bundle"

kubectl apply --kustomize "$work/second-files"
kubectl rollout status "deployment/$name" --timeout 180s
serves "$work/second-files"
echo "changed: the pod rolled to the changed bundle"

# `render` refuses a bundle whose file no longer matches its pin, so break the
# rendered copy: a gateway that cannot trust its bundle must not serve.
cp -R "$work/second-files" "$work/broken-files"
sed -i 's/"enforcement_mode": "enforce"/"enforcement_mode": "shadow"/' "$work/broken-files/configmap.yaml"
if cmp --silent "$work/second-files/configmap.yaml" "$work/broken-files/configmap.yaml"; then
  echo "the bundle was not changed" >&2
  exit 1
fi
map="$(sed -n 's/^  name: "\(.*\)"$/\1/p' "$work/broken-files/configmap.yaml")"
sed -i "s/$map/$map-broken/" "$work/broken-files/configmap.yaml" "$work/broken-files/deployment.yaml"
kubectl apply --kustomize "$work/broken-files"
if kubectl rollout status "deployment/$name" --timeout 45s; then
  echo "a changed file was served against its pin" >&2
  exit 1
fi
refusal="$(kubectl logs "deployment/$name" --container gateway --tail 20 2>&1)"
grep -Fq bundle.digest_mismatch <<< "$refusal"
echo "refused: a bundle that does not match its pins never became ready"

kubectl apply --kustomize "$work/first-files"
kubectl rollout status "deployment/$name" --timeout 180s
serves "$work/first-files"
[[ "$(kubectl get pvc "$name-state" --output jsonpath='{.spec.volumeName}')" == "$volume" ]]
echo "rolled back: the first bundle serves again from the same volume"

# Well inside the 46 seconds after which the kubelet kills it.
started=$SECONDS
kubectl scale "deployment/$name" --replicas 0
kubectl wait --for=delete pod --selector "$selector" --timeout 40s
echo "stopped: the pod drained in $((SECONDS - started)) seconds"

# A cluster bundle, with a database of its own beside it.
use greengateway-cluster
cat > "$work/answers.yaml" <<'YAML'
apiVersion: greengateway.dev/v1alpha1
kind: GatewayInitAnswers
spec:
  topology: cluster
YAML
chmod 0600 "$work/answers.yaml"
"$ggctl" init --profile production --answers "$work/answers.yaml" --output "$work/cluster" > /dev/null
sed -i "s/^  name: \"greengateway\"\$/  name: \"$name\"/" "$work/cluster/bundle.yaml"
grep -Fq "name: \"$name\"" "$work/cluster/bundle.yaml"
cat >> "$work/cluster/deployment.yaml" <<'YAML'
  cluster:
    deployment_id: rendered-check
YAML
cp -R "$work/cluster" "$work/cluster-changed"
cat >> "$work/cluster-changed/deployment.yaml" <<'YAML'
  rate_limits:
    max_buckets: 5000
YAML
for bundle in cluster cluster-changed; do
  "$ggctl" pin "$work/$bundle" > /dev/null
  render "$work/$bundle" "$work/$bundle-files"
done

"$here/rendered-cluster-fixture.sh" "$work/fixture" rendered-database
kubectl create secret generic rendered-database \
  --from-file "$work/fixture/tls/server.key" --from-file "$work/fixture/tls/server.crt" \
  --from-file "$work/fixture/owner-password" \
  --from-file "$work/fixture/sql/roles.sql" --from-file "$work/fixture/sql/grants.sql"
kubectl apply --filename - <<YAML
apiVersion: v1
kind: Service
metadata:
  name: rendered-database
spec:
  selector: {app: rendered-database}
  ports: [{port: 5432}]
---
apiVersion: v1
kind: Pod
metadata:
  name: rendered-database
  labels: {app: rendered-database}
spec:
  automountServiceAccountToken: false
  containers:
    - name: postgres
      image: $postgres
      # The server's own account must own the key, so it gets copies.
      command:
        - /bin/sh
        - -euc
        - |
          install -o postgres -g postgres -m 0600 \\
            /fixture/server.key /fixture/server.crt /fixture/owner-password /run/postgresql
          exec docker-entrypoint.sh postgres -c ssl=on \\
            -c ssl_cert_file=/run/postgresql/server.crt -c ssl_key_file=/run/postgresql/server.key
      env:
        - {name: POSTGRES_DB, value: greengateway}
        - {name: POSTGRES_PASSWORD_FILE, value: /run/postgresql/owner-password}
      # Over TCP, which the first, initializing start does not listen on.
      readinessProbe:
        exec: {command: [pg_isready, --quiet, --host, 127.0.0.1, --username, postgres]}
        periodSeconds: 2
      volumeMounts: [{name: fixture, mountPath: /fixture, readOnly: true}]
  volumes:
    - name: fixture
      secret: {secretName: rendered-database}
YAML
kubectl wait --for=condition=Ready pod/rendered-database --timeout 180s
sql() {
  kubectl exec rendered-database -- psql --quiet --username postgres --dbname greengateway \
    --set ON_ERROR_STOP=1 --file "/fixture/$1"
}
sql roles.sql

# What the README leaves to the operator: the two Secrets, and in an overlay the
# private CA of the database.
kubectl create secret generic "$name-secrets" \
  --from-file "$work/fixture/secrets/database-url" --from-file "$work/fixture/secrets/rate-limit.key"
kubectl create secret generic "$name-migration" \
  --from-file "database-url=$work/fixture/secrets/database-url-migration"
kubectl create configmap rendered-database-ca --from-file "$work/fixture/tls/ca.pem"
kubectl create configmap rendered-standalone \
  --from-file "$work/fixture/standalone/policy.json" --from-file "$work/fixture/standalone/standalone.env"

# database_ca KIND CONTAINER API_VERSION: the patch that gives CONTAINER the CA.
database_ca() {
  cat <<YAML
  - target: {kind: $1}
    patch: |
      apiVersion: $3
      kind: $1
      metadata: {name: ignored}
      spec:
        template:
          spec:
            containers:
              - name: $2
                env:
                  - {name: DATABASE_TLS_CA_FILE, value: /etc/greengateway/database-ca/ca.pem}
                volumeMounts:
                  - {name: database-ca, mountPath: /etc/greengateway/database-ca, readOnly: true}
            volumes:
              - name: database-ca
                projected:
                  sources: [{configMap: {name: rendered-database-ca}}]
YAML
}
for bundle in cluster cluster-changed; do
  mkdir "$work/$bundle-site"
  {
    printf 'resources: [../%s]\npatches:\n' "$bundle-files"
    database_ca Deployment gateway apps/v1
  } > "$work/$bundle-site/kustomization.yaml"
done

mkdir "$work/migrate-site" "$work/import-site"
cp "$work/cluster-files/migrate.yaml" "$work/migrate-site"
{
  printf 'resources: [migrate.yaml]\npatches:\n'
  database_ca Job migrate batch/v1
} > "$work/migrate-site/kustomization.yaml"
# The cutover runbook's import runs with the migration's own settings.
cat > "$work/import-site/kustomization.yaml" <<'YAML'
resources: [../migrate-site]
nameSuffix: -import
patches:
  - target: {kind: Job}
    patch: |
      apiVersion: batch/v1
      kind: Job
      metadata: {name: ignored}
      spec:
        template:
          spec:
            containers:
              - name: migrate
                args: [import-standalone, --from, /standalone/standalone.env, --apply]
                volumeMounts:
                  - {name: standalone, mountPath: /standalone, readOnly: true}
            volumes:
              - name: standalone
                projected:
                  sources: [{configMap: {name: rendered-standalone}}]
YAML

# job SITE: runs its one Job, which tries once, to the end.
job() {
  local job ended
  job="$(kubectl apply --kustomize "$1" --output name)"
  for _ in {1..90}; do
    ended="$(kubectl get "$job" --output jsonpath='{.status.succeeded}/{.status.failed}')"
    case "$ended" in
      1/*) echo "$job succeeded"; return ;;
      */1) kubectl logs "$job" --all-containers >&2; break ;;
    esac
    sleep 2
  done
  echo "$job did not succeed" >&2
  return 1
}
kubectl apply --filename "$work/cluster-files/configmap.yaml"
job "$work/migrate-site"
sql grants.sql
job "$work/import-site"
kubectl apply --kustomize "$work/cluster-site"
kubectl rollout status "deployment/$name" --timeout 180s
serves "$work/cluster-files" 2
echo "cluster: two replicas serve from PostgreSQL after the migration and the import"

# Replicas with other static settings must not serve beside the old ones.
kubectl apply --kustomize "$work/cluster-changed-site"
if kubectl rollout status "deployment/$name" --timeout 45s; then
  echo "replicas with different static settings served side by side" >&2
  exit 1
fi
kubectl logs --selector "$selector" --container gateway --tail -1 > "$work/mixed.log"
grep -Fq config_fingerprint_mismatch "$work/mixed.log"
[[ "$(kubectl get "deployment/$name" --output jsonpath='{.status.availableReplicas}')" == 2 ]]
echo "held: a changed replica does not become ready beside the old ones, which keep serving"

# The README's way to change a cluster's deployment document.
kubectl scale "deployment/$name" --replicas 0
kubectl wait --for=delete pod --selector "$selector" --timeout 120s
kubectl apply --kustomize "$work/cluster-changed-site"
kubectl rollout status "deployment/$name" --timeout 180s
serves "$work/cluster-changed-files" 2
echo "changed: both replicas serve the changed bundle"
