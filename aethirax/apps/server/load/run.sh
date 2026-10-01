#!/usr/bin/env bash
# Runs a k6 scenario against a running Aethirax server (§14.8).
#   ./load/run.sh login|token|grpc   (BASE_URL, GRPC_TARGET, SERVICE_SECRET, RATE, VUS, DURATION)
# k6 runs from the pinned grafana/k6 image (v2.1.0) on the host network.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
proto="$(cd "$here/../../../packages/proto" && pwd)"
scenario="${1:?usage: run.sh login|token|grpc}"
mkdir -p "$here/results"
exec docker run --rm --network host --user "$(id -u):$(id -g)" \
  -v "$here:/load:ro" -v "$proto:/proto:ro" -v "$here/results:/results" -w /load \
  -e BASE_URL -e ORIGIN -e GRPC_TARGET -e SERVICE_SECRET -e RATE -e VUS -e DURATION \
  grafana/k6@sha256:e7eeddf1ce2361df6920d925297f487c0ba549c44be242c6a9c22f28d9b08efa \
  run --summary-export "/results/${scenario}.json" "/load/${scenario}.js"
