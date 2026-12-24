#!/usr/bin/env bash
# Runs the projects `ggctl deploy render --target compose` writes on this
# machine's Docker (issue #242), following the rendered README.md's own steps.
# A standalone bundle: first start, a changed bundle, a bundle the gateway
# refuses, the way back and an orderly stop. A cluster bundle: its secrets, the
# migration, the first policy, and a start against a PostgreSQL over TLS.
#
# IMAGE is a local Docker image of this tree. The projects publish port 8080 of
# the loopback address. Everything created is named after this run and removed.
# It needs sudo, because the README gives the secret files to the container's
# account.
#
# Usage: scripts/check-rendered-compose.sh GGCTL IMAGE
set -euo pipefail

ggctl="$(realpath "$1")" image="$2"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
run="rendered-check-$(openssl rand -hex 4)"
postgres=postgres:16@sha256:f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94
registry=registry:3@sha256:5632e29d4a6e320ed59c1a137df0eb5180f5902d27f737f7ff0e337b5c4efa04
work="$(mktemp -d)"
current=''

# In the project directory the last start used.
compose() { (cd "$current" && docker compose "$@"); }
finish() {
  local status=$?
  if [[ -n "$current" ]]; then
    if ((status != 0)); then
      compose ps --all || true
      compose logs --tail 40 || true
      docker logs --tail 40 "$run-db" 2> /dev/null || true
    fi
    compose --profile '*' down --volumes --timeout 5 > /dev/null 2>&1 || true
  fi
  docker rm --force --volumes "$run-db" "$run-registry" > /dev/null 2>&1 || true
  docker network rm "$run" > /dev/null 2>&1 || true
  sudo rm -rf "$work"
}
trap finish EXIT

# The rendered files pin the image by digest, which only a registry gives it.
docker run --detach --name "$run-registry" --publish 127.0.0.1::5000 "$registry" > /dev/null
repository="$(docker port "$run-registry" 5000/tcp)/greengateway"
docker tag "$image" "$repository:rendered"
for _ in {1..30}; do
  curl --silent --fail "http://${repository%/*}/v2/" > /dev/null && break
  sleep 1
done
docker push --quiet "$repository:rendered" > /dev/null
digest="$(docker image inspect "$repository:rendered" --format '{{range .RepoDigests}}{{println .}}{{end}}' \
  | sed -n "s|^$repository@||p")"
docker image rm "$repository:rendered" > /dev/null
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]

# render BUNDLE OUTPUT
render() {
  "$ggctl" deploy render "$1" --target compose --image "$repository@$digest" --output "$2" > /dev/null
}
# named BUNDLE NAME: the bundle's name is the Compose project's.
named() {
  sed -i "s/^  name: \"greengateway\"\$/  name: \"$2\"/" "$1/bundle.yaml"
  grep -Fq "name: \"$2\"" "$1/bundle.yaml"
}
# start OUTPUT
start() {
  current="$1"
  compose up --detach --wait
}
# The running gateway started from the bundle `current` was rendered from, and
# refuses a caller with no credential.
serves() {
  local activated digest status
  digest="$(sed -n 's/^- Bundle: `\(sha256:[0-9a-f]*\)`$/\1/p' "$current/README.md")"
  [[ -n "$digest" ]]
  # Read whole first: grep -q would end the pipe, and pipefail the script.
  activated="$(compose logs --no-log-prefix gateway | grep -F '"event_type":"config.activated"')"
  grep -Fq "\"source_digest\":\"$digest\"" <<< "$activated"
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:8080/anything)"
  [[ "$status" == 401 || "$status" == 403 ]] || { echo "an anonymous call got $status" >&2; return 1; }
}

"$ggctl" init --profile production --output "$work/first" > /dev/null
named "$work/first" "$run-standalone"
cp -R "$work/first" "$work/second"
cat >> "$work/second/deployment.yaml" <<'YAML'
  rate_limits:
    max_buckets: 5000
YAML
"$ggctl" pin "$work/second" > /dev/null
render "$work/first" "$work/first-files"
render "$work/second" "$work/second-files"

start "$work/first-files"
serves
compose exec --no-TTY gateway /usr/local/bin/gateway healthcheck http://127.0.0.1:8080/livez
echo "started: the gateway serves the rendered bundle"

start "$work/second-files"
serves
echo "changed: the project's container was replaced by one with the changed bundle"

# `render` refuses a bundle whose file no longer matches its pin, so break the
# rendered copy: a gateway that cannot trust its bundle must not serve.
cp -R "$work/second-files" "$work/broken-files"
chmod u+w "$work/broken-files/bundle/policy.json"
sed -i 's/"enforcement_mode": "enforce"/"enforcement_mode": "shadow"/' "$work/broken-files/bundle/policy.json"
if cmp --silent "$work/second-files/bundle/policy.json" "$work/broken-files/bundle/policy.json"; then
  echo "the bundle was not changed" >&2
  exit 1
fi
# The label an operator's render would have changed with the bundle.
sed -i 's/^\( *greengateway.dev\/source-digest: "sha256:\)[0-9a-f]\{8\}/\100000000/' "$work/broken-files/compose.yaml"
if start "$work/broken-files"; then
  echo "a changed file was served against its pin" >&2
  exit 1
fi
refusal="$(compose logs gateway 2>&1)"
grep -Fq bundle.digest_mismatch <<< "$refusal"
if curl --silent --output /dev/null http://127.0.0.1:8080/livez; then
  echo "a gateway answers although its bundle was refused" >&2
  exit 1
fi
echo "refused: a bundle that does not match its pins never became healthy"

start "$work/first-files"
serves
[[ "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$run-standalone" | wc -l)" == 1 ]]
echo "rolled back: the first bundle serves again from the same volume"

# Well inside the 46 seconds after which Docker kills it.
started=$SECONDS
compose stop gateway
[[ "$(compose ps --all --format '{{.ExitCode}}' gateway)" == 0 ]]
echo "stopped: the gateway drained in $((SECONDS - started)) seconds"
compose down --volumes

# A cluster bundle. The database is another project's, with a private CA.
cat > "$work/answers.yaml" <<'YAML'
apiVersion: greengateway.dev/v1alpha1
kind: GatewayInitAnswers
spec:
  topology: cluster
YAML
chmod 0600 "$work/answers.yaml"
"$ggctl" init --profile production --answers "$work/answers.yaml" --output "$work/cluster" > /dev/null
named "$work/cluster" "$run-cluster"
cat >> "$work/cluster/deployment.yaml" <<'YAML'
  cluster:
    deployment_id: rendered-check
YAML
"$ggctl" pin "$work/cluster" > /dev/null
render "$work/cluster" "$work/cluster-files"

"$here/rendered-cluster-fixture.sh" "$work/fixture" "$run-db"
docker network create "$run" > /dev/null
# The server's own account must own the key, so it gets copies.
docker create --name "$run-db" --network "$run" \
  --env POSTGRES_DB=greengateway --env POSTGRES_PASSWORD_FILE=/run/postgresql/owner-password \
  --entrypoint /bin/sh "$postgres" -euc '
    install -o postgres -g postgres -m 0600 \
      /fixture/tls/server.key /fixture/tls/server.crt /fixture/owner-password /run/postgresql
    exec docker-entrypoint.sh postgres -c ssl=on \
      -c ssl_cert_file=/run/postgresql/server.crt -c ssl_key_file=/run/postgresql/server.key' > /dev/null
chmod 0755 "$work/fixture"
docker cp "$work/fixture" "$run-db:/fixture" > /dev/null
docker start "$run-db" > /dev/null
# Over TCP, which the server's first, initializing start does not listen on.
timeout 90 sh -c "until docker exec $run-db pg_isready --quiet --host 127.0.0.1 --username postgres; do sleep 1; done"
docker exec "$run-db" psql --quiet --username postgres --dbname greengateway \
  --set ON_ERROR_STOP=1 --file /fixture/sql/roles.sql

# What the README leaves to the operator: the secret files, and in an override
# the way to a database on another network with a private CA.
cp -R "$work/fixture/secrets" "$work/cluster-files/secrets"
sudo chown -R 10001:10001 "$work/cluster-files/secrets"
sudo chmod 0700 "$work/cluster-files/secrets"
sudo sh -c "chmod 0400 '$work/cluster-files/secrets'/*"
cat > "$work/cluster-files/compose.override.yaml" <<YAML
x-database: &database
  environment:
    DATABASE_TLS_CA_FILE: /etc/greengateway/database-ca.pem
  volumes:
    - type: bind
      source: $work/fixture/tls/ca.pem
      target: /etc/greengateway/database-ca.pem
      read_only: true
  networks: [default, database]
services:
  gateway: *database
  migrate: *database
networks:
  database:
    name: $run
    external: true
YAML

current="$work/cluster-files"
compose run --rm migrate
docker exec "$run-db" psql --quiet --username postgres --dbname greengateway \
  --set ON_ERROR_STOP=1 --file /fixture/sql/grants.sql
chmod 0755 "$work" "$work/fixture/standalone"
chmod 0644 "$work/fixture/standalone"/*
compose run --rm --volume "$work/fixture/standalone:/standalone:ro" migrate \
  import-standalone --from /standalone/standalone.env --apply > /dev/null
start "$work/cluster-files"
serves
echo "cluster: the gateway serves from PostgreSQL after the migration and the import"

# The rendered project holds no credential of its own.
for secret in database-url database-url-migration; do
  password="$(sed -n 's|^postgresql://[^:]*:\([^@]*\)@.*|\1|p' "$work/fixture/secrets/$secret")"
  [[ -n "$password" ]]
  if sudo grep --recursive --fixed-strings --quiet --exclude-dir secrets "$password" "$work/cluster-files"; then
    echo "a rendered file holds the password in $secret" >&2
    exit 1
  fi
done
compose stop gateway
[[ "$(compose ps --all --format '{{.ExitCode}}' gateway)" == 0 ]]
echo "stopped: the cluster gateway drained"
