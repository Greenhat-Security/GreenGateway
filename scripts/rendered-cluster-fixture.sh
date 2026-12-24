#!/usr/bin/env bash
# Writes what an operator brings to a cluster bundle rendered by `ggctl deploy
# render` (issue #242): a private CA with a certificate for the database, the
# connection strings and rate-limit key the rendered README asks for, the SQL
# of the documented role split, and the standalone policy the cutover imports.
# Every credential is random and for one throwaway database.
#
# Usage: scripts/rendered-cluster-fixture.sh OUTPUT DATABASE_HOST
set -euo pipefail

output="$1" host="$2"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
umask 077
mkdir "$output" "$output/tls" "$output/secrets" "$output/sql" "$output/standalone"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Rendered check CA' \
  -keyout "$output/tls/ca.key" -out "$output/tls/ca.pem" 2> /dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" \
  -keyout "$output/tls/server.key" -out "$output/tls/server.csr" 2> /dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$host" > "$output/tls/extensions"
openssl x509 -req -in "$output/tls/server.csr" -CA "$output/tls/ca.pem" -CAkey "$output/tls/ca.key" \
  -CAcreateserial -days 2 -extfile "$output/tls/extensions" -out "$output/tls/server.crt" 2> /dev/null
chmod 0644 "$output/tls/ca.pem" "$output/tls/server.crt"

owner="$(openssl rand -hex 24)" runtime="$(openssl rand -hex 24)" migrator="$(openssl rand -hex 24)"
printf '%s' "$owner" > "$output/owner-password"
printf 'postgresql://greengateway:%s@%s:5432/greengateway\n' "$runtime" "$host" \
  > "$output/secrets/database-url"
printf 'postgresql://greengateway_migrator:%s@%s:5432/greengateway\n' "$migrator" "$host" \
  > "$output/secrets/database-url-migration"
openssl rand -out "$output/secrets/rate-limit.key" 32

# The roles and grants are the ones the shipped cluster example uses.
docker compose --file "$root/docs/deployment/docker-compose.ha.yml" --profile bootstrap \
  config --no-interpolate --format json > "$output/sql/example.json"
example_sql() {
  python3 -I -c '
import json, sys
print(json.load(open(sys.argv[1]))["configs"][sys.argv[2]]["content"])
' "$output/sql/example.json" "$1"
}
{
  printf '\\set runtime_password %s\n\\set migration_password %s\n' "$runtime" "$migrator"
  example_sql bootstrap-roles-sql
} > "$output/sql/roles.sql"
example_sql bootstrap-grants-sql > "$output/sql/grants.sql"

cat > "$output/standalone/policy.json" <<'JSON'
{"schema_version": "0.1.0", "default_action": "deny", "enforcement_mode": "enforce", "roles": {}, "routes": [], "rules": []}
JSON
printf 'POLICY_FILE=/standalone/policy.json\n' > "$output/standalone/standalone.env"
