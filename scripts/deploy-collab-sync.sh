#!/usr/bin/env bash
set -euo pipefail

BRANCH="${1:-main}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE_NAME="collab-sync"
INSTALL_DIR="/opt/collab-sync"
STATE_DIR="/var/lib/collab-sync"
STATE_FILE="$STATE_DIR/state.json"

remote_url="$(git -C "$REPO_ROOT" remote get-url origin)"
case "$remote_url" in
  *woolik/one-api*) ;;
  *)
    echo "error: origin must point to woolik/one-api, got: $remote_url" >&2
    exit 1
    ;;
esac

if [ ! -f /etc/default/collab-sync ]; then
  echo "error: /etc/default/collab-sync is required" >&2
  exit 1
fi
if [ ! -f /etc/default/one-api ]; then
  echo "error: /etc/default/one-api is required for SQL_DSN" >&2
  exit 1
fi

git -C "$REPO_ROOT" fetch --prune origin
git -C "$REPO_ROOT" checkout "$BRANCH"
git -C "$REPO_ROOT" reset --hard "origin/$BRANCH"
git -C "$REPO_ROOT" clean -fd -e 'one-api.bak-*'

commit="$(git -C "$REPO_ROOT" rev-parse --short HEAD)"
echo "deploying collab-sync from woolik/one-api@$commit"

go -C "$REPO_ROOT" test ./cmd/collab-sync
CGO_ENABLED=0 go -C "$REPO_ROOT" build \
  -trimpath \
  -o "/tmp/collab-sync-$commit" \
  ./cmd/collab-sync

sudo mkdir -p "$INSTALL_DIR" "$STATE_DIR"
sudo chmod 0755 "$INSTALL_DIR"
sudo chmod 0700 "$STATE_DIR"
sudo install -m 0755 "/tmp/collab-sync-$commit" "$INSTALL_DIR/collab-sync"
sudo install -m 0644 "$REPO_ROOT/scripts/collab-sync.service" "/etc/systemd/system/collab-sync.service"
sudo systemctl daemon-reload
started_epoch="$(date +%s)"
sudo systemctl restart "$SERVICE_NAME"

ready=0
for _ in $(seq 1 300); do
  state="$(systemctl is-active "$SERVICE_NAME")"
  if [ "$state" != "active" ]; then
    sleep 1
    continue
  fi
  if sudo test -f "$STATE_FILE" && [ "$(sudo stat -c %Y "$STATE_FILE")" -ge "$started_epoch" ]; then
    ready=1
    break
  fi
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo "collab-sync deployment failed readiness check" >&2
  sudo journalctl -u "$SERVICE_NAME" -n 50 --no-pager
  exit 1
fi

echo "deployed $SERVICE_NAME from $commit successfully"
