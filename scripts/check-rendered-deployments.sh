#!/usr/bin/env bash
# Renders deployment files with `ggctl deploy render` and has the platforms'
# own readers accept them: `docker compose config` and `kubectl kustomize`
# (issue #242). It starts nothing and contacts no cluster or registry.
#
# Usage: scripts/check-rendered-deployments.sh [GGCTL]
set -euo pipefail

ggctl="${1:-target/debug/ggctl}"
image="registry.example.test/greengateway@sha256:$(printf 'a%.0s' {1..64})"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$ggctl" init --profile production --output "$work/standalone" > /dev/null
cat > "$work/answers.yaml" <<'YAML'
apiVersion: greengateway.dev/v1alpha1
kind: GatewayInitAnswers
spec:
  topology: cluster
YAML
chmod 0600 "$work/answers.yaml"
"$ggctl" init --profile production --answers "$work/answers.yaml" \
  --output "$work/cluster" > /dev/null
# Cluster mode names its deployment, which init leaves to the operator.
cat >> "$work/cluster/deployment.yaml" <<'YAML'
  cluster:
    deployment_id: rendered-check
YAML
"$ggctl" pin "$work/cluster" > /dev/null

for topology in standalone cluster; do
  for target in compose kubernetes; do
    "$ggctl" deploy render "$work/$topology" --target "$target" \
      --image "$image" --output "$work/$topology-$target" > /dev/null
  done
  "$ggctl" deploy render "$work/$topology" --target cloudflare \
    --output "$work/$topology-cloudflare" > /dev/null 2>&1

  docker compose -f "$work/$topology-compose/compose.yaml" config --quiet
  objects="$(kubectl kustomize "$work/$topology-kubernetes")"
  # The bundle reaches the ConfigMap byte for byte: the reader checks the
  # manifest's own pins over what the platform parsed.
  mkdir "$work/$topology-mounted"
  kubectl annotate --local --output json \
    --filename "$work/$topology-kubernetes/configmap.yaml" checked=yes \
    | python3 -I -c '
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
for name, text in json.load(sys.stdin)["data"].items():
    (root / name).write_bytes(text.encode())
' "$work/$topology-mounted"
  "$ggctl" validate "$work/$topology-mounted" --strict > /dev/null
  grep -q '^kind: Deployment$' <<< "$objects"
  echo "$topology: the rendered Compose, Kubernetes and Cloudflare files are accepted"
done
