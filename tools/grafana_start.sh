#!/usr/bin/env bash
# Start Grafana in rootless Podman, using this check-out's provisioning.
# Requires: podman, a ~/.config/grafana.env with GF_SECURITY_ADMIN_PASSWORD.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

podman rm -f grafana >/dev/null 2>&1 || true

podman run -d \
  --name grafana \
  --restart=always \
  --network=host \
  --user 0:0 \
  --env-file "${HOME}/.config/grafana.env" \
  -v "$ROOT/grafana/provisioning:/etc/grafana/provisioning:ro,Z" \
  -v "$ROOT/grafana/dashboards:/var/lib/grafana/dashboards:ro,Z" \
  -v grafana-data:/var/lib/grafana \
  docker.io/grafana/grafana-oss:13.0.2

echo "waiting for grafana..."
for _ in $(seq 1 90); do
  if curl -fsS -o /dev/null http://127.0.0.1:3000/grafana/api/health 2>/dev/null; then
    echo "grafana up on http://127.0.0.1:3000/grafana/"
    exit 0
  fi
  sleep 2
done
echo "grafana did not come up; logs:" >&2
podman logs --tail 40 grafana >&2
exit 1
