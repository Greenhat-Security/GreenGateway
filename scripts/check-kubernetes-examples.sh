#!/usr/bin/env bash
# Runs the shipped Kubernetes examples (deploy/kubernetes) in a real, throwaway
# cluster with IMAGE in place of the image they pin, so that a change of the
# gateway's defaults cannot leave them unable to start.
#
# The current kubectl context must be a kind cluster that is yours to use, and
# IMAGE a local Docker image of this tree.
#
# Usage: scripts/check-kubernetes-examples.sh IMAGE KIND_CLUSTER
set -euo pipefail

image="$1" cluster="$2"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
namespace=greengateway-examples
work="$(mktemp -d)"

finish() {
  local status=$?
  if ((status != 0)); then
    kubectl get pods,pvc,events --namespace "$namespace" --output wide || true
    kubectl logs --namespace "$namespace" --selector 'app in (greengateway, greengateway-connections)' \
      --all-containers --prefix --tail 40 || true
  fi
  rm -rf "$work"
}
trap finish EXIT

[[ "$(kubectl config current-context)" == "kind-$cluster" ]] \
  || { echo "the current context is not kind-$cluster" >&2; exit 1; }
kind load docker-image "$image" --name "$cluster"
kubectl create namespace "$namespace"

# deploy NAME: the manifests on standard input, whose one gateway becomes ready,
# and becomes ready again on the volume the first pod wrote.
deploy() {
  local pinned='image: ghcr\.io/greenhat-security/greengateway:[0-9a-f]{40}@sha256:[0-9a-f]{64}$'
  cat > "$work/$1.yaml"
  [[ "$(grep -Ec "$pinned" "$work/$1.yaml")" == 1 ]]
  sed -Ei "s|$pinned|image: $image|" "$work/$1.yaml"
  kubectl apply --namespace "$namespace" --filename "$work/$1.yaml"
  kubectl rollout status "deployment/$1" --namespace "$namespace" --timeout 180s
  kubectl rollout restart "deployment/$1" --namespace "$namespace"
  kubectl rollout status "deployment/$1" --namespace "$namespace" --timeout 180s
}

kubectl kustomize "$root/deploy/kubernetes" | deploy greengateway
kubectl kustomize "$root/deploy/kubernetes-management" | kubectl apply --namespace "$namespace" \
  --dry-run=server --filename - > /dev/null
echo "the standalone example starts, and again after its pod is replaced"

umask 077
openssl rand -out "$work/local-secret-primary.key" 32
kubectl create secret generic greengateway-connection-secrets --namespace "$namespace" \
  --from-file "$work/local-secret-primary.key"
deploy greengateway-connections < "$root/deploy/kubernetes/greengateway-connections.example.yaml"
echo "the Connections example starts, and again after its pod is replaced"
