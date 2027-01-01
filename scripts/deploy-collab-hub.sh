#!/usr/bin/env bash
set -euo pipefail

BRANCH="${1:-main}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE_NAME="collab-hub"
INSTALL_DIR="/opt/collab-hub"
STATE_DIR="/var/lib/collab-hub"
STATE_FILE="$STATE_DIR/state.json"

read_env_value() {
  local file="$1"
  local key="$2"
  sudo awk -v key="$key" -F= '$1 == key { sub(/^[^=]*=/, ""); print; exit }' "$file"
}

remote_url="$(git -C "$REPO_ROOT" remote get-url origin)"
case "$remote_url" in
  *woolik/one-api*) ;;
  *)
    echo "error: origin must point to woolik/one-api, got: $remote_url" >&2
    exit 1
    ;;
esac

DATABAG_URL="$(read_env_value /etc/default/collab-hub DATABAG_URL)"
DATABAG_ADMIN_TOKEN="$(read_env_value /etc/default/collab-hub DATABAG_ADMIN_TOKEN)"
SQL_DSN="$(read_env_value /etc/default/one-api SQL_DSN)"

case "$DATABAG_URL" in
  https://*) ;;
  http://127.0.0.1:*|http://localhost:*) ;;
  *)
    echo "error: DATABAG_URL must use HTTPS outside localhost" >&2
    exit 1
    ;;
esac
if [ -z "$DATABAG_ADMIN_TOKEN" ] || [ -z "$SQL_DSN" ]; then
  echo "error: DATABAG_ADMIN_TOKEN and SQL_DSN must be set" >&2
  exit 1
fi

git -C "$REPO_ROOT" fetch --prune origin
git -C "$REPO_ROOT" checkout "$BRANCH"
git -C "$REPO_ROOT" reset --hard "origin/$BRANCH"
git -C "$REPO_ROOT" clean -fd -e 'one-api.bak-*'

commit="$(git -C "$REPO_ROOT" rev-parse --short HEAD)"
echo "deploying collab-hub from woolik/one-api@$commit"

go -C "$REPO_ROOT" test ./cmd/collab-hub
CGO_ENABLED=1 go -C "$REPO_ROOT" build \
  -trimpath \
  -o "/tmp/collab-hub-$commit" \
  ./cmd/collab-hub

sudo mkdir -p "$INSTALL_DIR" "$STATE_DIR"
sudo chmod 0755 "$INSTALL_DIR"
sudo chmod 0700 "$STATE_DIR"
sudo install -m 0755 "/tmp/collab-hub-$commit" "$INSTALL_DIR/collab-hub"
sudo install -m 0644 "$REPO_ROOT/scripts/collab-hub.service" "/etc/systemd/system/collab-hub.service"
sudo systemctl daemon-reload
started_epoch="$(date +%s)"
sudo systemctl restart "$SERVICE_NAME"

ready=0
for _ in $(seq 1 120); do
  state="$(systemctl is-active "$SERVICE_NAME")"
  if [ "$state" != "active" ]; then
    sleep 1
    continue
  fi
  if curl -fsS http://127.0.0.1:18080/healthz >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo "collab-hub deployment failed readiness check" >&2
  sudo journalctl -u "$SERVICE_NAME" -n 50 --no-pager
  exit 1
fi

echo "deployed $SERVICE_NAME from $commit successfully"
