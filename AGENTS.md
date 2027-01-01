# AGENTS.md — Token Hub / one-api

## Scope and authority

- This file applies to the entire repository.
- `CLAUDE.md` is the detailed deployment and incident archive. Codex automatically loads this file, not `CLAUDE.md`; consult `CLAUDE.md` only when its historical context is relevant.
- If this file, `CLAUDE.md`, and current source or an executed command disagree, current source and the executed result win. Update this file as part of the change.

## Source and branches

- The deployable repository is the private fork `git@github.com:woolik/one-api.git`, not upstream `songquanpeng/one-api`. The Go module path remains the upstream path; do not infer deployment authority from it.
- Production deploys only from `origin/main`. Merge or fast-forward a fix into `main`, push it, and verify `git status --short --branch` shows no divergence before deploying.
- Do not deploy untracked source, local patches, Docker images, or files copied from another checkout.
- Use the one-api GitHub SSH key for Git operations against `woolik/one-api`; do not confuse it with the deployment-host key or the Dongbuddy repository key.

## Local validation

- Run the deterministic Go gate used by deployment:

```sh
go test . ./controller ./model
```

- Build the production-shaped binary with:

```sh
CGO_ENABLED=1 go build -trimpath -o /tmp/one-api-local
```

- The default frontend is the legacy React tree in `web/default`. It intentionally has no tracked lockfile; `web/default/package-lock.json` is ignored. Install with:

```sh
cd web/default
npm install --legacy-peer-deps --no-audit --no-fund
DISABLE_ESLINT_PLUGIN=true npm run build
```

- Do not run package installation or frontend builds that require network access as part of the Go deployment gate.

## Production deployment

- Production is a Go binary plus systemd, not Docker: `/opt/one-api/one-api` runs as service `one-api`, listens locally on port 3456, and is exposed by Nginx at `https://token-hub.szeastroc.com`.
- `docker-compose.yml` is only a drift guard and must build `one-api:local`; it is not the production topology.
- Deploy only with the standard script from the production checkout:

```sh
cd /opt/one-api
bash scripts/deploy-token-hub.sh main
```

- The script verifies the remote, resets to `origin/main`, cleans untracked non-ignored files, builds the default frontend, runs the Go gate, builds with `CGO_ENABLED=1`, backs up the current binary, installs the new binary, restarts the service, and rolls back if readiness fails.
- The script-managed backup is `/opt/one-api/one-api.bak-<commit>-<timestamp>`. It may appear as an untracked file after deployment; that is expected and is not a server-side source patch. Keep manually created binaries, databases, logs, and archives outside the tracked worktree.
- The production server has no GitHub SSH key. Do not copy a private key to it. For the standard script's `git fetch`, temporarily load the one-api key into the local ssh-agent, connect with agent forwarding, run the deployment, then remove the identity with `ssh-add -D`.
- Before deployment, ensure the production checkout is on `main` and has no source modifications other than a script-generated backup. The script's `git reset --hard` and `git clean -fd` are authorized only as part of this controlled deployment.
- After deployment, require all of:
  - `systemctl show one-api -p ActiveState -p SubState` reports `active/running`.
  - `GET http://127.0.0.1:3456/api/status` returns `data.version` equal to the deployed short commit SHA.
  - `POST /api/dongbuddy/sync-account` with `{}` returns HTTP 401 and `invalid ticket`.
  - Startup logs show database migration completed with no `FATAL` or panic.

## Secrets and systemd

- Production uses MySQL. `SQL_DSN` is supplied by `/etc/default/one-api`, referenced by `/etc/systemd/system/one-api.service.d/mysql.conf`; `/etc/default/one-api` was verified as mode `0600 root:root`.
- Never print DSNs, tokens, passwords, keys, environment files, `/proc/<pid>/environ`, shell history, or secret-bearing systemd lines into logs or transcripts.
- Inspect unit structure without environment values with:

```sh
systemctl show one-api -p FragmentPath -p DropInPaths -p ExecStart
```

- If `systemctl cat` is unavoidable, pipe secret-bearing lines through a redaction filter first. Read-only commands still leak secrets when their output is transcribed.
- Known pending violation (verified 2026-12-31): `DONGBUDDY_RECOVER_SECRET` is still an inline `Environment=` in the mode-0644 main unit. The fix is to move the existing value unchanged into the 0600 environment file; do not rotate it casually.
- `DONGBUDDY_RECOVER_SECRET` is coupled to the recover-key blob built into Dongbuddy clients. Rotating only the server value silently disables cross-machine token recovery for existing clients. Coordinate any rotation with a client blob rebuild and release.

## Collab Sync

- Collab Sync is a separate Go service on the one-api host: `/opt/collab-sync/collab-sync`, systemd unit `collab-sync`, source `cmd/collab-sync`, deployed from `origin/main` with `bash scripts/deploy-collab-sync.sh main`.
- `/etc/default/collab-sync` is 0600 and supplies `DATABAG_URL` and `DATABAG_ADMIN_TOKEN`; it reuses `SQL_DSN` from `/etc/default/one-api`. Never duplicate those values in source, logs, or transcripts.
- The service reads the one-api `users` table only. Mappings live in `/var/lib/collab-sync/state.json` (0600); Databag account passwords are generated in memory and are not persisted or distributed.
- Enabled users map to Databag accounts named `oneapi-<user-id>`; disabled/deleted users are disabled in Databag. Do not create accounts for disabled users.
- Verified 2027-01-01: `collab-sync` and `one-api` active, 436 one-api users, 378 mappings and Databag accounts, Databag healthy, public registration 0, and public port 7000 blocked. Re-verify these facts after upgrades.

## Collab Hub

- Collab Hub is a separate Go service on the one-api host: source `cmd/collab-hub`, service `collab-hub`, deployed from `origin/main` with `bash scripts/deploy-collab-hub.sh main`.
- `/etc/default/collab-hub` must be mode 0600 and supplies `DATABAG_URL`, `DATABAG_ADMIN_TOKEN`, and optional `DATABAG_CA_CERT_FILE`; it reuses `SQL_DSN` from `/etc/default/one-api`. Never duplicate secrets in source or logs.
- `/etc/default/collab-hub` may also set `COLLAB_ROSTER_DB_PATH=/opt/dongbuddy-manage/data/manage.db`. Hub reads that SQLite roster read-only to resolve contact names by `kb_username` or normalized phone; contact responses include both roster name and one-api phone.
- The deploy script reads the 0600 environment files through `sudo awk`; run it as the deployment user with SSH agent forwarding, not as root, so `git fetch` can use the forwarded one-api key.
- Client-facing Hub traffic is HTTPS through Nginx `/collab/` using `scripts/nginx-collab-hub.conf`; health is exposed at both `/healthz` and `/collab/healthz`. Hub-to-Databag must use HTTPS outside localhost.
- The public gateway reaches the local Nginx on port 3455, so `/collab/` must be included in both the 443 and 3455 server blocks.
- Every authenticated Hub call revalidates the one-api user status, Databag mapping/status, and conversation membership. Disabled users must receive 401/403/410 so clients invalidate local tokens.
- Databag contact tokens are `<ownerDatabagGUID>.<recipient-held owner-card inToken>`. A recipient must query that card under the recipient's app token; never use the recipient GUID or a numeric account ID as the prefix.
- Databag has one global admin session and `PUT /admin/access` invalidates the previous session. Hub must refresh its cached admin session and retry once when account-auth returns 401; `collab-sync` re-authenticates at the start of each cycle.
- Conversation list responses carry the persisted `topicRevision`; message requests accept a nonnegative `revision` query. Databag revision queries return changed topic markers only, so Hub must fetch each changed topic detail from `/content/channels/{channelID}/topics/{topicID}/detail` and persist the returned topic revision.
- Hub request logs contain only method, path, status, and duration. Conversation state is `/var/lib/collab-hub/state.json`, mode 0600, written atomically.
- Databag deployment must apply `scripts/databag-logger-redaction.patch`; its logger must redact query keys `token`, `agent`, and `contact`. The patch and its test were verified against upstream `balzack/databag` on 2027-01-01.
- Build Databag images from the official Alpine image as both builder and runtime; `golang:bookworm` produces an incompatible glibc binary.
- Collab Hub builds with `CGO_ENABLED=1` because its read-only roster source uses `github.com/mattn/go-sqlite3`; do not switch that build to CGO-disabled without replacing the roster source.
- Verified 2027-01-01: Collab Hub deployed from `origin/main@3407bc6`, Databag HTTPS on `172.17.3.182:7443`, firewall allows only `172.17.3.183`, and `https://token-hub.szeastroc.com/collab/healthz` returns 200. Re-verify after upgrades.
- Hub changes require `go test ./cmd/collab-hub`; deployment also requires the standard gate `go test . ./controller ./model`.

## Dongbuddy account invariants

- The server has many live users. Database migration and account-management changes must preserve existing users, quotas, tokens, and bans; do not perform broad cleanup SQL during a code fix.
- A disabled Dongbuddy account must not block service startup. `MigrateDongbuddyPhoneLinks` skips migration for a phone linked to a disabled user, preserves that user's status and data, and does not allow a later enabled account to bypass the ban.
- An orphan `dongbuddy_phone_links` row may be removed during startup migration and replaced with a link to a valid canonical account; missing user data itself is not fatal.
- Changes in this area must cover `model/dongbuddy_phone_link_test.go`, including disabled-canonical and orphan-link migration cases, plus the standard `go test . ./controller ./model` gate.

## Archive and rollback

- The pre-Git-unification emergency archive is `/opt/one-api-archive/pre-git-unify-20261221-164727.tar.gz` with SHA256 `9d2b6f276bfc3d39ac15f1d9bbfd6a2875bbcec672738255b769e228c48df26e`.
- Use that archive only for historical emergency recovery. Normal rollback uses the binary backup created by the deployment script.

## AGENTS.md maintenance contract

- At the end of every development session that changes code, tests, configuration, documentation, deployment procedure, or a verified operational conclusion, perform one maintenance pass over this file before yielding.
- Add a rule only when it is verified against current source or an executed command, reusable in a later session, and changes a future decision. Include a stable path, command, or dated external fact.
- Do not add session logs, one-off status, remembered counts, unverified assumptions, or task plans.
- Prefer updating or deleting a stale rule over appending a duplicate. Search this file first and keep it concise enough to load wholesale.
- External server and deployment facts must carry their verification date and a re-verification requirement after upgrades.
- Uncertain or review-required items belong in an issue or a candidate document, not in this file.
- If no new durable fact exists, do not invent one; state that there is nothing to consolidate.
