#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: docker CLI is not installed or not in PATH." >&2
  exit 1
fi

if [[ ! -f ".env" ]]; then
  echo "Error: .env file not found in $ROOT_DIR. Copy .env.example to .env and set your values first." >&2
  exit 1
fi

docker compose up -d --build "$@"
