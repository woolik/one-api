# Collab Hub

Collab Hub is the only server-side Databag proxy used by Dongbuddy clients. It runs on the one-api host and is exposed through the existing HTTPS Nginx endpoint under `/collab/`.

## Security boundaries

- Client traffic to Collab Hub must use HTTPS.
- Hub-to-Databag traffic must use HTTPS outside localhost. For a private Databag address, use a certificate trusted through `DATABAG_CA_CERT_FILE`.
- Collab Hub accepts one-api access tokens only for `/collab/v1/session`; all other routes require a Databag app token in the `Authorization: Bearer` header.
- The Hub checks one-api user status, Databag account status, and conversation membership on every request.
- Logs contain only method, path, status, and duration. Tokens, message bodies, attachment names, and paths are never logged.
- Conversation state is `/var/lib/collab-hub/state.json` mode 0600 and is replaced atomically.
- Databag itself must use `scripts/databag-logger-redaction.patch` so query keys `token`, `agent`, and `contact` are redacted before request logging. The included test was executed against upstream `balzack/databag` before recording this requirement.

## Configuration

The service reads:

- `/etc/default/one-api`: existing `SQL_DSN`
- `/etc/default/collab-hub`: `DATABAG_URL`, `DATABAG_ADMIN_TOKEN`, optional `DATABAG_CA_CERT_FILE`, and optional `COLLAB_ROSTER_DB_PATH`

Optional settings:

- `COLLAB_HUB_ADDR` (default `127.0.0.1:18080`)
- `COLLAB_HUB_STATE_PATH` (default `/var/lib/collab-hub/state.json`)
- `COLLAB_SYNC_STATE_PATH` (default `/var/lib/collab-sync/state.json`)
- `COLLAB_ROSTER_DB_PATH` (unset by default): read-only SQLite roster used to resolve contact names by `kb_username` or normalized phone

Contact responses contain `userId`, `username`, `displayName`, and `phone`. `displayName` prefers the roster name and falls back to the one-api display name.

## Deployment

From the production checkout:

```sh
bash scripts/deploy-collab-hub.sh main
```

Nginx should include `scripts/nginx-collab-hub.conf` in the existing 443 and 3455 server blocks and forward `/collab/` to `http://127.0.0.1:18080/collab/`. The 110 MB body limit and 900-second timeouts keep the 100 MB Hub share limit effective behind the proxy.

Validate:

```sh
systemctl is-active collab-hub
curl -fsS http://127.0.0.1:18080/healthz
curl -fsS https://token-hub.szeastroc.com/collab/healthz
```
