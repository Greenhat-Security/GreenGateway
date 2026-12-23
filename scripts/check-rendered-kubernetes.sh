#!/usr/bin/env bash
# Runs the files `ggctl deploy render --target kubernetes` writes in a real,
# throwaway cluster (issue #242): first deploy, a changed bundle, a bundle the
# gateway refuses, the way back from it, and an orderly stop. It follows the
# rendered README.md's own steps.
#
# The current kubectl context must be a kind cluster that is yours to use, and
# IMAGE a local Docker image of this tree.
#
# Usage: scripts/check-rendered-kubernetes.sh GGCTL IMAGE KIND_CLUSTER
set -euo pipefail

ggctl="$1" image="$2" cluster="$3"
name=greengateway
selector="app.kubernetes.io/instance=$name,app.kubernetes.io/component=gateway"
work="$(mktemp -d)"
forward=''

finish() {
  local status=$?
  [[ -z "$forward" ]] || kill "$forward" 2> /dev/null || true
  if ((status != 0)); then
    kubectl get pods,pvc,events --output wide || true
    kubectl logs "deployment/$name" --all-containers --tail 40 || true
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
# The one gateway pod started from the bundle OUTPUT was rendered from, and
# refuses a caller with no credential.
serves() {
  local activated digest status
  digest="$(source_digest "$1")"
  [[ -n "$digest" ]]
  [[ "$(kubectl get pods --selector "$selector" --output name | wc -l)" == 1 ]]
  # Read whole first: grep -q would end the pipe, and pipefail the script.
  activated="$(kubectl logs "deployment/$name" --container gateway \
    | grep -F '"event_type":"config.activated"')"
  grep -Fq "\"source_digest\":\"$digest\"" <<< "$activated"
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
