#!/usr/bin/env bash
set -euo pipefail

BRANCH="${1:-main}"
SERVICE_NAME="${SERVICE_NAME:-one-api}"
PORT="${PORT:-3456}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

remote_url="$(git -C "$REPO_ROOT" remote get-url origin)"
case "$remote_url" in
  *woolik/one-api*) ;;
  *)
    echo "error: origin must point to woolik/one-api, got: $remote_url" >&2
    exit 1
    ;;
esac

git -C "$REPO_ROOT" fetch --prune origin
git -C "$REPO_ROOT" checkout "$BRANCH"
git -C "$REPO_ROOT" reset --hard "origin/$BRANCH"
git -C "$REPO_ROOT" clean -fd

commit="$(git -C "$REPO_ROOT" rev-parse --short HEAD)"
echo "deploying woolik/one-api@$commit"

(
  cd "$REPO_ROOT/web/default"
  npm install --legacy-peer-deps --no-audit --no-fund
  DISABLE_ESLINT_PLUGIN=true REACT_APP_VERSION="$commit" npm run build
)

go -C "$REPO_ROOT" test . ./controller ./model
CGO_ENABLED=1 go -C "$REPO_ROOT" build \
  -trimpath \
  -ldflags "-s -w -X 'github.com/songquanpeng/one-api/common.Version=$commit'" \
  -o "/tmp/one-api-$commit"

backup="/opt/one-api/one-api.bak-$commit-$(date +%Y%m%d-%H%M%S)"
if [ -f /opt/one-api/one-api ]; then
  cp -a /opt/one-api/one-api "$backup"
else
  backup=""
  echo "no existing binary to back up"
fi
install -m 0755 "/tmp/one-api-$commit" /opt/one-api/one-api
sudo systemctl restart "$SERVICE_NAME"

ready=0
for _ in $(seq 1 60); do
  body="$(curl -fsS --max-time 3 "http://127.0.0.1:$PORT/api/status" 2>/dev/null || true)"
  if printf '%s' "$body" | grep -q "\"version\":\"$commit\""; then
    ready=1
    break
  fi
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo "deployment failed; rolling back to $backup" >&2
  if [ -n "$backup" ]; then
    install -m 0755 "$backup" /opt/one-api/one-api
    sudo systemctl restart "$SERVICE_NAME"
  fi
  exit 1
fi

echo "deployed $commit successfully; backup: ${backup:-none}"
