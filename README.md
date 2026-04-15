# CTFd Docker Challenges

A CTFd plugin that lets players spin up per-team Docker challenges on demand — either a single container or a multi-service `docker-compose`-style stack — with resource limits, automatic cleanup, audit logging, and optional dynamic per-team flags.

## Features

- **Single-container and compose challenges.** Admins can back a challenge with either one Docker image or a compose YAML that defines multiple services on a private bridge network.
- **Per-team isolation.** Each team (or user, in user mode) gets its own container or stack. Host ports are randomly allocated from a configurable range.
- **Resource limits.** Plugin-wide defaults plus per-challenge overrides for memory, CPU, PIDs, and read-only rootfs. `CapDrop=ALL` and `no-new-privileges` are always applied.
- **Internal-only network.** Compose challenges can opt into an internal bridge so services can talk to each other but not the internet.
- **Per-team concurrent-container quota** plus a short per-session burst cooldown.
- **Background reaper.** A leader-leased APScheduler job auto-cleans containers older than the configured TTL.
- **Audit log.** Append-only record of every start, stop, revert, nuke, reap, and config save, visible in the admin UI.
- **Dynamic flags (opt-in).** When enabled on a challenge, a unique flag is derived per team via `HMAC-SHA256(SECRET_KEY, ...)` and injected as an environment variable. Static flags remain the default and are untouched on challenges that don't opt in.
- **TLS-authenticated Docker API** client, with cert material stored in `Text` columns (no silent truncation). All calls go through a single `_docker_request` helper that handles TLS material, JSON bodies, and temp-file cleanup.
- **Player endpoints gated** by `@authed_only`, `@during_ctf_time_only`, and `@require_verified_emails` — no spawning before the event starts or from unverified accounts.

## Installation

1. Copy this directory into `CTFd/plugins/docker_challenges/`.
2. Install dependencies:
   ```
   pip install -r CTFd/plugins/docker_challenges/requirements.txt
   ```
3. Restart CTFd. The plugin creates its tables and migrates existing installs on startup.

## Configuring the Docker host

Visit **Admin → Plugins → Docker Config** (`/admin/docker_config`).

| Field | Notes |
| --- | --- |
| Hostname | `host:port` of the Docker HTTP API (e.g. `10.0.0.5:2376`). |
| TLS Enabled | Required if Docker is exposed over TCP. |
| CA Cert / Client Cert / Client Key | Uploaded once; stored in `Text` columns. |
| Repositories | Multi-select of images on the host that admins may attach to challenges. |
| Port range | Host port window for random allocation (default `6000`–`7000`). Clamped to `[1024, 65535]`. |
| Container TTL | Seconds before the background reaper cleans up a container. Default `7200`. |
| Max concurrent containers per team | Default `3`. Applies across distinct challenges. |
| Default memory / CPU / PIDs | Plugin defaults applied to every challenge unless overridden. |
| Default read-only rootfs | Mounts `/tmp` and `/run` as tmpfs when enabled. |

All numeric fields are server-clamped. Certs/keys are stored as text in the DB — add filesystem-level protection and treat `SECRET_KEY` as a secret.

## Creating a challenge

Admin → Challenges → New → **docker**.

### Single-image mode

Select an image from the drop-down. The image must exist on the Docker host and be in the plugin's allowed repositories. The container is created per team; ports are auto-allocated from the configured range.

### Compose mode

Paste a compose-style YAML:

```yaml
services:
  web:
    image: nginx:1.25
    ports:
      - "80"
    environment:
      BACKEND: "http://db:{{PORT_db_5432}}"
  db:
    image: mariadb:10.11
    environment:
      MARIADB_ROOT_PASSWORD: "secret"
    ports:
      - "5432"
```

Supported:

- `image`, `environment`, `ports`, `depends_on`, `command`, `entrypoint`.
- Short (`"8080:80"`, `"80"`) and long (`{target: 80, protocol: tcp}`) port syntax.
- Each stack gets its own bridge network; services reach each other by service name.

Blocked for safety (compose files using any of these keys are rejected):
`build`, `cap_add`, `cap_drop`, `cgroup_parent`, `container_name`, `devices`,
`dns`, `extra_hosts`, `ipc`, `network_mode`, `pid`, `privileged`, `runtime`,
`security_opt`, `sysctls`, `tmpfs`, `userns_mode`, `volumes`, `volumes_from`.

Rationale: these keys can bypass the plugin's resource limits, host-network
policy, tmpfs placement, container-name uniqueness, or user-namespace remap,
or escape to the host filesystem.

#### Placeholders

Substituted in `environment`, `command`, and `entrypoint` values:

| Placeholder | Resolves to |
| --- | --- |
| `{{HOST}}` | Public Docker host (no port). |
| `{{PORT}}` | This service's first published host port. |
| `{{PORT_<svc>}}` | First published host port of named service. |
| `{{PORT_<svc>_<target>}}` | Published host port for a specific target. |
| `{{FLAG}}` or whatever env-var you configured | Dynamic flag, if enabled on the challenge. |

### Resource limits (per challenge)

Collapsible panel on the challenge create/update page. Blank fields inherit the plugin defaults. Bounded server-side:

| Field | Range |
| --- | --- |
| Memory (MB) | 16 – 16384 |
| CPU % | 1 – 800 (100 = 1 full core) |
| PIDs limit | 16 – 16384 |
| Read-only rootfs | Boolean — adds tmpfs on `/tmp` and `/run`. |
| Internal network only | Compose-only. Bridge created with `Internal: true`. |

### Dynamic flags (opt-in)

**Off by default.** When a challenge toggles `Enable dynamic flag`, the plugin:

1. Derives `HMAC-SHA256(SECRET_KEY, "docker-flag:<challenge_id>:<session_id>")`.
2. Truncates to the configured hex length, wraps with prefix/suffix.
3. Injects the result into every container of the challenge as the configured env var (default `FLAG`).
4. Validates submissions with `hmac.compare_digest` — static flags on the same challenge are bypassed while dynamic is on.

Toggling dynamic off restores the static flag path; nothing in the static `Flags` table is deleted.

Notes:

- `session_id` is the team id in teams mode, user id in user mode. Switching modes mid-CTF invalidates previously derived flags.
- Derived flags are never included in any HTTP response. They only leave CTFd as a Docker API `Env` entry on container creation.
- Challenge images should avoid exposing `/proc/<pid>/environ` to players. `readonly_rootfs=True` plus running as a non-root user is recommended.

## Admin pages

| Page | Purpose |
| --- | --- |
| `/admin/docker_config` | Host / TLS / plugin defaults. |
| `/admin/docker_status` | Live list of tracked containers; nuke-one and nuke-all. |
| `/admin/docker_audit` | Append-only audit trail, paginated. |

## Player flow

1. Open a docker challenge. If no container is running, a **Start** button appears.
2. Start → the plugin creates the container (or stack) and records a tracker row with a 5-minute revert cooldown.
3. Connection info renders with the host/port filled in; `{{HOST}}`/`{{PORT}}` tokens in the description are substituted automatically.
4. Revert (after 5 minutes) or Stop are always available.
5. The reaper removes abandoned containers after the configured TTL.

## Security notes

- Every mutating endpoint is gated by CTFd's `@authed_only` / `@admins_only`. Player endpoints additionally require `@during_ctf_time_only` and `@require_verified_emails`, so containers can't be spawned before the event starts or from unverified accounts.
- Players can only launch the exact image(s) bound to the challenge they're starting — arbitrary image launches are rejected.
- Compose YAML parses through `yaml.safe_load` and enforces the key allow-list above.
- Image and service-name values that flow into Docker API path segments are URL-escaped, so names containing `/` or `:` (registry-qualified refs, for instance) don't corrupt the request path.
- Numeric admin inputs are clamped server-side; text inputs that feed env vars are length-capped.
- The plugin does **not** ship a `docker exec`, attach, or interactive-shell endpoint. Admins who need that should use the Docker host directly.
- `/api/v1/container` accepts both GET and POST; the POST handler shares the same auth stack as GET. Both rely on the CTFd session cookie for CSRF — set `SESSION_COOKIE_SAMESITE=Lax` (or stricter). A future change will move the state-changing paths to POST-only with CSRF tokens.

## API response shape

Player-facing and admin-facing endpoints return consistent JSON:

| Endpoint | Success | Failure |
| --- | --- | --- |
| `GET/POST /api/v1/container` | `{"success": true}` (start) or `{"success": true, "message": "Container stopped"}` (stop) | `abort(<code>, "<reason>")` — standard CTFd error envelope |
| `GET /api/v1/docker_status` | `{"success": true, "data": [...]}` | same |
| `GET /api/v1/nuke` (admin) | `{"success": true}` | `{"success": false, "message": "..."}, 404` |
| `GET /api/v1/docker` (admin) | `{"success": true, "data": [...]}` | `{"success": false, "data": [...]}, 400` |

`abort()`-originated errors use CTFd's default `{"message": "..."}` envelope — the frontend already handles both shapes via `response.ok` + `json.message`.

## Development

- Plugin entry point: `__init__.py`
- Reaper: `reaper.py` (APScheduler, leader-leased)
- Admin templates: `templates/`
- Challenge-type templates + JS: `assets/`

All Docker Engine API traffic goes through a single helper, `_docker_request`, which handles HTTP(S), TLS material, JSON encoding, temp-file cleanup, and error envelopes. `do_request` and `do_request_with_body` are thin shims kept for backwards compatibility. If you need a new Docker API call, use `_docker_request` directly.

### Schema migration

On startup, `_ensure_columns` additively migrates any missing columns on:

- `docker_config` (plugin defaults, reaper lease)
- `docker_challenge` (resource overrides, dynamic-flag config)
- `docker_challenge_tracker` (stack/network linkage)

Cert columns on `docker_config` are widened to `TEXT` on MySQL/Postgres. SQLite is dynamically typed and ignores the change.

### Tests

There is no automated test harness in this repo. Manual-test checklist lives in the plugin design notes; at minimum verify after any schema change:

1. Start a static single-image challenge, submit flag, stop.
2. Start a compose challenge with `{{PORT_svc}}` and `{{HOST}}` placeholders.
3. Toggle dynamic flag on a challenge, start a container, read `$FLAG` from inside, submit it; from a second team, submit team A's flag — must be rejected.
4. Hit the per-team quota, confirm 429.
5. Lower the TTL to 60 s, leave a tracker idle, confirm reaper clears it within a minute and writes an audit row.
6. With CTF `start_time` in the future, hit `/api/v1/container` as an authed player — expect 403.
7. As an authed player with an unverified email, hit `/api/v1/container` — expect 403.
8. Admin submits a compose YAML containing `container_name:` or `volumes_from:` — expect rejection with a clear error.
9. Start a challenge whose image is registry-qualified (e.g. `ghcr.io/org/app:tag`) — container spawns normally.
10. POST (not GET) to `/api/v1/container?name=...&challenge=...` — expect the same behavior as GET, not a 405.

## License

Inherits the license of the upstream repository from which this plugin is derived.
