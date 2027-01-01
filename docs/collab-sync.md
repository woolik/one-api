# Collab Sync

Collab Sync keeps Databag accounts aligned with one-api users. It runs on the one-api host, reads the existing `users` table read-only, and never writes to the one-api database.

## Behavior

- Enabled one-api users (`status = 1`) get a Databag account named `oneapi-<user-id>`.
- Disabled and deleted users are disabled in Databag; disabled users without an existing Databag account are not created.
- Account mappings are stored only in `/var/lib/collab-sync/state.json` as mode `0600`.
- Databag passwords are generated in memory and are not persisted, logged, or distributed by this service.
- Existing Databag accounts using the service-owned `oneapi-<user-id>` naming convention are adopted instead of duplicated.

## Configuration

The service uses two environment files:

- `/etc/default/one-api` supplies the existing `SQL_DSN`.
- `/etc/default/collab-sync` supplies `DATABAG_URL` and `DATABAG_ADMIN_TOKEN`.

Optional settings:

- `COLLAB_SYNC_INTERVAL` defaults to `60s`.
- `COLLAB_SYNC_STATE_PATH` defaults to `/var/lib/collab-sync/state.json`.

Both environment files must remain root-only. Do not copy their values into the repository, logs, or transcripts.

## Deployment and validation

From the production checkout on the one-api host, run:

```sh
bash scripts/deploy-collab-sync.sh main
```

The script builds from `origin/main`, installs `/opt/collab-sync/collab-sync`, installs the service, and waits for a successful synchronization log.

Validate with:

```sh
systemctl is-active collab-sync
journalctl -u collab-sync -n 50 --no-pager
curl -fsS http://127.0.0.1:3456/api/status >/dev/null
```

Rollback by stopping `collab-sync`, restoring the previous binary if one was retained, and restarting the service. Databag account changes are not automatically reversed; use the Databag admin API for account-level rollback.
