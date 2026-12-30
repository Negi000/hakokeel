# Changelog

## 0.7.0 — agent-ops foundation: MCP server, Supabase backups/restore/verify, migrations & DB advisors
> **Daemon restart required**: no (all new commands and the `hakokeel mcp` stdio server run client-side against the existing daemon and PostgreSQL cluster).

- **MCP server (`hakokeel mcp`)**: built-in JSON-RPC 2.0 Model Context Protocol server over stdio (`2024-11-05`). Read-only by default (`hakokeel_status`, `hakokeel_doctor`, `hakokeel_logs`, `hakokeel_supabase_doctor`, `hakokeel_supabase_backups`, `hakokeel_supabase_sql_read` enforced with `default_transaction_read_only=on` and psql meta-command blocking). Write tools (`hakokeel_service_restart`, `hakokeel_supabase_backup`, `hakokeel_supabase_sql_write`) require explicit `--allow-write`. Supports `--allowed-services` scoping, `--expires-secs` session TTL, and `0600` audit logging (`~/.hakokeel/mcp-audit.log`).
- **Supabase backups, restore & non-destructive verify**: added `hakokeel supabase backup` (SHA-256 sidecar, `0600` atomic write, `--keep` rotation), `backups`, `restore <file> --yes`, and `verify-backup <file>` (verifies SHA-256 and test-restores into a temporary PostgreSQL database that is always dropped afterwards).
- **Supabase SQL migrations**: added `hakokeel supabase migrate [--dir supabase/migrations] [--status]` applying `*.sql` files in order, recording versions & SHA-256 checksums in `hakokeel.schema_migrations` (with drift detection), and triggering `NOTIFY pgrst, 'reload schema'`.
- **Supabase database advisors (`hakokeel supabase doctor`)**: read-only CLI advisor checking RLS-disabled `public` tables, write privileges granted to `anon`, unindexed foreign keys, and key extension availability (`pgcrypto`, `pg_trgm`, `uuid-ossp`, `vector`) with exact enable commands.

## 0.6.5 — daemon version visibility, clean PostgreSQL shutdown & ready/dependency ordering
> **Daemon restart required**: yes (for `DaemonInfo` IPC reporting, dependency-ordered startup/shutdown, `SIGINT` fast shutdown, and live `ready` tracking). Binary-only updates still keep running services uninterrupted and now surface a clear `restart required` warning until restarted.

- Daemon version & stale-daemon visibility: `Response` now carries `daemon` metadata (`version`, `pid`, `uptime_secs`). `status`, `doctor`, and `top` display the running daemon's version/PID/uptime and warn when it differs from the CLI binary or its `/proc/<pid>/exe` is `(deleted)` (including older `<0.6.5` daemons). `status --json` now outputs a structured object containing `daemon_running`, `binary_version`, `daemon_version`, `daemon_pid`, `daemon_uptime_secs`, `restart_required`, `proxy`, and `services`. `hakokeel update` (without `--restart`) explicitly states that the running daemon remains on the previous version and prints the restart command.
- Clean PostgreSQL shutdown & dependency-ordered stop: added `ServiceConfig.depends_on`, `stop_signal` (`SIGTERM`/`SIGINT`/`SIGQUIT`), and `stop_timeout_secs` (default `10`; also exposed via `--depends-on`, `--stop-signal`, `--stop-timeout-secs` on `hakokeel run`). `supabase up` now configures `supabase-db` with `stop_signal = "SIGINT"` (PostgreSQL fast shutdown) and `stop_timeout_secs = 15`, and sets `depends_on = ["supabase-db"]` on `supabase-auth` and `supabase-rest`. `stop_all_services` stops in reverse dependency order, signals the full process tree (including `su`-wrapped descendants in separate sessions), waits up to `stop_timeout_secs`, and explicitly logs any escalation to `SIGKILL`.
- Readiness & ordered startup: added `ServiceStatus.ready` (`Option<bool>`) driven by `health_port` TCP probes (with a client-side fallback for older daemons). `status` and `top` distinguish `ready` vs `starting` vs `running`, and `reload_services` starts services in topological dependency order, waiting for `depends_on` services to reach `ready`.

## 0.6.4 — systemd integration, HOME fallback, secret separation & real-host polish
- `HOME` resolution & explicit missing-config error: when `HOME` is unset (e.g. systemd system services or `env -i`), `hakokeel` now resolves the user's home directory from `getpwuid_r` / `/etc/passwd` (falling back to `/tmp/.hakokeel-<uid>` only with a warning) and propagates resolved `HOME` into the daemon and child services. `hakokeel up` now exits non-zero with a clear path message when `hakokeel.toml` is missing (pass `--allow-empty` to start empty intentionally), and `status` shows the queried state directory and effective UID when stopped or empty.
- `hakokeel supabase sql`: automatically appends a trailing `;` (on its own line so trailing `-- comments` cannot swallow it) before `NOTIFY pgrst, 'reload schema';`.
- Native `systemd` integration: added `hakokeel up --foreground` and `hakokeel systemd {print,install,uninstall,status}` (`--name`, `--mode simple|oneshot`, `--user`, `--requires-mount`, `--now`), automatically detecting non-root mount points via `/proc/mounts` (including symlinked data disks) for `RequiresMountsFor=`. `autostart --enable` now recommends `hakokeel systemd install` when systemd is present.
- Debian/Ubuntu `apt` cleanup: when `supabase up` itself freshly installs PostgreSQL via `apt-get` on a systemd host, it disables and stops the unused default system `postgresql.service` (port 5432); pre-existing PostgreSQL installations are left untouched.
- Secret separation: added `ServiceConfig.env_file` (`--env-file` on `hakokeel run`) and `ProxyConfig.supabase_api_keys_file` (JSON or dotenv). `supabase up` now stores Auth/PostgREST env secrets in `0600` files under `~/.hakokeel/supabase/` (`auth.env`, `rest.env`) and references `secrets.json` instead of embedding secrets in `hakokeel.toml` (legacy inline configs remain supported).
- Symlink-safe config writes: `save_config` and `write_secret_file` now resolve symlinks before atomic sibling temp-file replacement and enforce `0600` permissions before rename.

## 0.6.3 — process-tree memory, cgroup working-set stats & SHA-256 self-update
- Process-tree memory: `read_rss_bytes` now scans `/proc` to aggregate the full descendant + process-group tree (including `setsid` grandchildren), preferring kernel PSS from `smaps_rollup` to avoid double-counting shared pages (e.g. Postgres workers). Refreshed client-side in `status`, `supabase status`, `systemctl status`, and `top` for seamless compatibility with older running daemons; table column labeled `MEM(TREE)`.
- cgroup v2 memory clarity: `doctor` and `top` now parse `/sys/fs/cgroup/memory.stat` to report working set (`current - inactive_file`) alongside `anon` and reclaimable `cache` instead of misleading raw page-cache totals.
- Update detection & self-update: added `src/update.rs`, `hakokeel update` (`--check`, `--json`, `--version`, `--restart`, `--force`), 6h cached startup check in interactive `hakokeel top` (`HAKOKEEL_NO_UPDATE_CHECK=1` to opt out), yellow header update badge, and `U` key background self-update. Verifies `.sha256` + `--version` smoke test and atomically replaces the canonical executable without interrupting running services unless `--restart` is passed.
- `install.sh`: atomic same-directory staging rename to prevent `ETXTBSY` when upgrading a running host.

## 0.6.2 — project renamed to hakokeel
- Renamed crate, binary, GitHub repository, config directory (`~/.hakokeel`), config/socket filenames (`hakokeel.toml`, `hakokeel.sock`), health endpoint (`/__hakokeel/health`), PG paths (`/var/lib/hakokeel`, `/tmp/hakokeel-pg*`), tunnel service (`hakokeel-tunnel`), and env vars (`HAKOKEEL_*`) from `boxpilot` to `hakokeel`.
- Upgrade compatibility: `install-shims` cleanly replaces a legacy `/usr/local/bin/systemctl -> boxpilot` symlink, and `autostart` strips legacy `# >>> boxpilot autostart >>>` blocks from `~/.profile`.

## 0.6.1 — supervisor resilience & honest scope
- Daemon survival: restored `panic = "unwind"` in release builds so a task panic cannot abort the supervisor daemon; eliminated all non-test `.unwrap()` / `.expect()` calls across `src/*.rs` (including CRLF-safe `redirect_response`).
- Supervisor resilience: added exponential backoff (`max_restart_delay_ms`), `max_restarts` limit transitioning to `failed` state (not auto-started by unrelated reloads; `--max-restarts` CLI flag), `stable_window_secs` reset, runtime TCP health-port monitoring (`--health-check-interval-secs`), and `failed` reporting in TUI and `systemctl` shim.
- Process cleanup: replaced immediate post-exit `SIGKILL` with graceful grandchild `SIGTERM` (1s wait) before escalating to `SIGKILL`, using group-only signaling after `child.wait()`.
- Supabase portability: dynamic localhost port fallback (`pick_available_port`) instead of fixed ports; multi-distro PostgreSQL binary discovery (Debian/Ubuntu, Fedora/Rocky/RHEL, Alpine, and `PATH`) with distro-specific install hints; documented why `PgLayout::resolve` intentionally uses userspace `geteuid()` under `proot -0`.
- Tests: added unit tests for backoff, redirect CRLF rejection, port fallback, and multi-distro PG discovery, plus integration tests for crash-loop `failed` state, runtime health-port restart, and graceful grandchild `SIGTERM`.
- Docs: clarified early-stage status, Supabase Core scope & missing features, auto-install distro limits, comparison table, "when not to use", and best-effort security response.

## 0.6.0 — security hardening
- Proxy: hop-by-hop stripping, WebSocket-only upgrades, header/connection limits & timeouts, constant-time API-key check, no `?apikey=` outside WebSocket, XFF spoof protection, static symlink/dotfile guard, default listen 127.0.0.1.
- IPC: request size cap + timeout, peer-uid check, umask-safe socket bind; 0700 state dir, 0600 config/logs.
- Supply chain: pinned + SHA-256-verified downloads (PostgREST, Supabase Auth, cloudflared).
- Supabase: autoconfirm/anonymous off by default, no default anon grants.

## 0.5.0 — Docker-free Supabase core · 0.4.0 TUI · 0.3.0 proxy/tunnel · 0.2.0 supervisor · 0.1.0 doctor
