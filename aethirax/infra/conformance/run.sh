#!/usr/bin/env bash
# OpenID Foundation conformance run (Phase 13): Basic OP and Config OP plans
# against a local Aethirax stack over TLS. Results go to docs/conformance/.
#
#   infra/conformance/run.sh
#
# Needs: Docker, Bun, Python 3, git; Postgres and Redis as for the E2E suite.
# The OP is served at https://op.aethirax.test:9443 (a name the suite's
# container maps to this host); the suite at https://localhost.emobix.co.uk:8443
# (public DNS for 127.0.0.1, as the suite expects).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$here/.work"
mkdir -p "$work"
SUITE_TAG="release-v5.3.1"
OP="https://op.aethirax.test:9443"
CALLBACK="https://localhost.emobix.co.uk:8443/test/a/aethirax/callback"

cleanup() {
  [ -n "${stack_pid:-}" ] && kill "$stack_pid" 2>/dev/null || true
  docker compose -f "$here/docker-compose.yml" down >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# 1. The conformance suite.
docker compose -f "$here/docker-compose.yml" up -d
for _ in $(seq 1 120); do
  [ "$(curl -sk -o /dev/null -w '%{http_code}' 'https://localhost.emobix.co.uk:8443/api/plan?length=1')" = "200" ] && break
  sleep 3
done

# 2. Aethirax (E2E stack over TLS, with the two conformance clients).
E2E_PUBLIC_ORIGIN="$OP" E2E_CADDYFILE="$here/Caddyfile.op" E2E_CONFORMANCE_REDIRECT_URI="$CALLBACK" \
  bun "$root/apps/web/e2e/stack.ts" > "$work/stack.log" 2>&1 &
stack_pid=$!
for _ in $(seq 1 150); do
  grep -qE "stack ready|failed|did not start" "$work/stack.log" && break
  sleep 1
done
grep -q "stack ready" "$work/stack.log" || { cat "$work/stack.log"; exit 1; }
bun "$here/configure.ts" "$root/apps/web/e2e/.stack/state.json" "$work/aethirax-oidcc.json"

# 3. The suite's runner (same release as the images).
if [ ! -d "$work/conformance-suite" ]; then
  git clone -q --depth 1 --branch "$SUITE_TAG" https://gitlab.com/openid/conformance-suite.git "$work/conformance-suite"
fi
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q -r "$work/conformance-suite/scripts/requirements.txt"

export CONFORMANCE_SERVER="https://localhost.emobix.co.uk:8443/"
export CONFORMANCE_SERVER_MTLS="https://localhost.emobix.co.uk:8444/"
export CONFORMANCE_DEV_MODE=1
results="$work/results"
mkdir -p "$results"
rm -f "$results"/*.zip   # summarize only this run
cd "$work/conformance-suite"
set +e
"$work/venv/bin/python" scripts/run-test-plan.py --export-dir "$results" --no-parallel \
  --expected-failures-file "$here/expected-warnings.json" --expected-skips-file "$here/expected-skips.json" \
  "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" "$work/aethirax-oidcc.json" \
  "oidcc-config-certification-test-plan" "$work/aethirax-oidcc.json" 2>&1 | tee "$work/run.log"
status=${PIPESTATUS[0]}
set -e
# 4. The committed record: results without the logs' secrets.
bun "$here/summarize.ts" "$results" "$root/docs/conformance/results.json"
echo "[conformance] runner exit status: $status (raw results in $results, log in $work/run.log)"
# Non-zero on any failure, or on a warning or skip not listed (with its reason)
# in expected-warnings.json / expected-skips.json.
exit "$status"
