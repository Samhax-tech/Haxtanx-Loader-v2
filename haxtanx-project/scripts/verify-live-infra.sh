#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export POSTGRES_USER="${POSTGRES_USER:-haxtanx_test}"
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-haxtanx_test_password}"
export POSTGRES_DB="${POSTGRES_DB:-haxtanx_test}"
export REDIS_PASSWORD="${REDIS_PASSWORD:-haxtanx_test_redis_password}"
export STAGE0_PG_PORT="${STAGE0_PG_PORT:-55432}"
export STAGE0_REDIS_PORT="${STAGE0_REDIS_PORT:-56379}"
export STAGE0_PROXY_PORT="${STAGE0_PROXY_PORT:-58080}"

export DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:${STAGE0_PG_PORT}/${POSTGRES_DB}"
export REDIS_URL="redis://:${REDIS_PASSWORD}@127.0.0.1:${STAGE0_REDIS_PORT}"
export RUN_LIVE_INFRA_TESTS="1"
export LIVE_PROXY_URL="http://127.0.0.1:${STAGE0_PROXY_PORT}"

cleanup() {
  docker compose -f docker-compose.test.yml down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[stage0] Starting ephemeral PostgreSQL 16 and Redis 7..."
docker compose -f docker-compose.test.yml up -d --wait postgres redis

echo "[stage0] Building workspace packages and applying Drizzle migrations (0000..0004)..."
pnpm build:packages
pnpm db:migrate

echo "[stage0] Starting api-1, api-2, and Nginx proxy containers..."
docker compose -f docker-compose.test.yml up -d --build --wait api-1 api-2 nginx

echo "[stage0] Verifying proxy readiness at ${LIVE_PROXY_URL}/health/ready..."
for i in $(seq 1 30); do
  if command -v curl >/dev/null 2>&1 && curl -fsS "${LIVE_PROXY_URL}/health/ready" >/dev/null 2>&1; then
    break
  fi
  if node -e "fetch('${LIVE_PROXY_URL}/health/ready').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))" >/dev/null 2>&1; then
    break
  fi
  if [ "$i" -eq 30 ]; then
    echo "[stage0] Timed out waiting for ${LIVE_PROXY_URL}/health/ready" >&2
    exit 1
  fi
  sleep 1
done

echo "[stage0] Running live infrastructure verification tests..."
pnpm test:live

echo "[stage0] Live infrastructure verification passed."
