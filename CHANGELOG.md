## 0.2.22-r1

- HTTP/2 server read-idle ping (30s/15s) so stale client connections are
  detected and closed instead of hanging app requests.
- Header JSON sanitized to valid UTF-8 before storage.

## 0.2.21-r1 - 2026-12-28

- Full code review fixes: rewrite oversize no longer truncates, flow list bodies capped at 2KB preview, script type in RPC/MCP schema, status rewrite int64, UTF8 sanitize path/host, original-destination family check, long-lived connections no longer killed at 75s, script $httpClient HTTP/2.

## 0.2.20-r1 - 2026-12-28

- Cache upstream Transports per target/host (keep-alive and HTTP/2 reuse across connections); flow storage moved off the response path.

## 0.2.19-r1 - 2026-12-28

- Do not drop connections when SO_ORIGINAL_DST is refused (some IPv6 conntrack entries); fall back to dialing the SNI/Host name.

## 0.2.18-r1 - 2026-12-28

- Shadowrocket-style rewrite scripts: http-request/http-response types with $request/$response and $done({headers, body, url, status}); 3s timeout and 1 MiB cap, fail-open. Observe scripts unchanged.

## 0.2.17-r1 - 2026-12-28

- IPv6 capture: ip6 DNAT rules, [::1] listeners, IPv6 original-destination and dual-stack upstream dial.

## 0.2.16-r1 - 2026-12-28

- Binary response bodies no longer fail flow storage (valid-UTF8 rendering); header limit 16 KiB to 64 KiB; stored body sample 8 KiB to 1 MiB.

## 0.2.15-r1 - 2026-12-28

- HTTP/2 on both sides of the interceptor (ALPN h2), matching mitmproxy; fixes apps whose search/streaming responses hang over HTTP/1.1.

## 0.2.14-r1 - 2026-12-28

- Service/capture/storage status cards only show on the Overview tab.

## 0.2.13-r1 - 2026-12-28

- Overview: CA certificate install section with QR code and per-platform steps; LAN CA download endpoint on MCP port + 1 (public certificate only).
- Fix Release workflow asset staging.

## 0.2.12-r1 - 2026-12-28

- Fix Settings tab crash ("{} is not iterable") when flattening domain suggestions.

## 0.2.11-r1 - 2026-12-28

- LuCI: tag-style domain/MAC inputs with type-ahead suggestions, device
  checkboxes for scripts, grouped settings, folded run results.
- Fresh installs ship with no domain presets.

## 0.2.5-r1 - 2026-12-27

- LuCI overview tab by default, settings last; native single-column form fixing Argon misalignment.
- Flow/run filters use device/script dropdowns; devices and scripts toggle inline.
- Backend behavior, auth and MCP token unchanged.

## 0.2.4-r1 — 2026-12-27

### Changed

- Management is now native LuCI only. The former standalone panel, `/api`, CGI proxy and panel paths on `18090` were removed.
- All management features moved into the LuCI JS view over rpcd/ubus with read/write ACL separation; full flow details, script source and run output require write permission.
- `18090` is loopback MCP only and still requires a Bearer token. LuCI sessions and MCP tokens are not interchangeable.
- Added the inherited LuCI login declaration required for `sysauth_http(s)` sessions, corrected rpcd numeric/boolean signature types, and fixed isolated smoke startup/session handling.

### Fixed

- rpcd rejected integer and boolean arguments because schema type codes were emitted as strings.
- The LuCI menu node did not inherit the admin login methods, so authenticated sessions still received the login page.
- Test tooling now waits on rpcd readiness without the unsupported BusyBox `ubus wait_for` path.

# Changelog

## 0.2.3-r1 — 2026-12-26

- Added LuCI device/domain suggestions: adding a device offers a read-only LAN
  device list merged from `/tmp/dhcp.leases`, the ARP/neighbor table and
  `ip neigh show` (hostname, IPv4/IPv6 and MAC shown); selecting one fills the
  name and MAC fields and manual entry still works. Domain inputs now offer
  grouped suggestions from existing device/script domains, the editable
  `domain_presets` UCI option (public examples) and hosts seen in recent
  stored flows, while allowing free-form input.
- Added the read-only `lan_devices` rpcd method and `/api` action, plus tests
  for DHCP/ARP/ip-neigh parsing, deduplication, IPv4 preference, name
  normalisation and the 256-device cap.
- Reworked the LuCI page styling around LuCI native form classes and CSS theme
  variables only (no private palette), with restrained status cards, dark-mode
  support and a single-column mobile layout. Expanded Simplified Chinese
  translations and Chrome acceptance checks/screenshots.
- Panel and `/api` authentication now uses the LuCI `sysauth` session cookie
  validated through OpenWrt `ubus session get` and `session access`, requiring
  the `luci-app-capture-manager` ACL group. Unauthenticated browser requests
  receive a 401 page linking to `/cgi-bin/luci/`; API requests receive JSON
  with a `login_url`.
- `/mcp` now requires `Authorization: Bearer <token>` from UCI `panel_key`
  (with optional `mcp_token` alias) when `auth_enabled=1`. A LuCI session does
  not authorize MCP and a Bearer token does not authorize the panel.
- Added local Host/Origin compatibility for nginx reverse proxy on port 18090
  forwarding to the loopback backend on 18091, while still rejecting external
  hosts and origins.
- Authentication is now secure by default: fresh installs ship
  `auth_enabled=1`, missing `auth_enabled` defaults to enabled, and an empty or
  shorter-than-12-byte MCP token denies `/mcp` with 401 instead of preventing
  service startup or allowing access. Disabling requires explicit
  `auth_enabled=0`; LuCI shows a warning when unchecked and README documents
  the risk.
- Added LuCI MCP token generation (32 random bytes / 64 hex chars) and token
  rotation guidance; token matching remains constant-time. All panel/MCP 401
  responses use generic bodies that do not reveal configuration or credential
  state. Updated LuCI labels, help text and Simplified Chinese translations.
- Added unit tests for session/ACL parsing, cookie handling, proxy Host/Origin
  rules, token separation, default-auth/missing-token/uniform-401 behavior and
  isolated chain checks with a real ubus session, token provisioning and hot
  token rotation. README security section documents cookie exposure, the auth
  model and reverse-proxy cookie-path requirements.
- Fixed a watchdog false positive under scheduling stalls: a dead manager PID
  still removes the nft table immediately, while a live process with a stale
  heartbeat now needs a sustained 1.5 s stale grace after a 2 s heartbeat age
  and restarts grace after long watchdog pauses.
- Panel HTML/JS now use relative asset and `api` URLs so the standalone panel
  works behind a same-host nginx prefix under the OpenWrt sysauth cookie path;
  documented nginx `18090` -> `18091` deployment and direct access behavior.

## 0.2.2-r1 — 2026-12-26

- Script results now record IIFE/top-level return values and explicit skip
  strings in `script_runs.result`; uncaught exceptions, callback throws,
  timeouts and cancellations are recorded in `script_runs.error` instead of
  being swallowed. Failed runs do not commit `$persistentStore` writes.
- Restored the legacy trusted-script network model: removed the loopback,
  link-local and unspecified destination rejection that blocked local/LAN
  reporters, and fixed `$httpClient` so methods are sent uppercase, JSON object
  bodies are marshalled with `Content-Type: application/json`, numeric
  `timeout`/`timeout_ms` options are applied, callbacks run synchronously, and
  callback-less calls return the result object. Responses over 1 MiB are
  truncated with `truncated: true` as in the legacy service.
- Run recording uses a bounded background context so a client disconnect or
  canceled flow context cannot drop the `script_runs` audit record.
- Added real TCP/HTTP receiver tests for loopback/LAN reporting, IIFE results,
  callback errors, timeout handling, persistent-store commit/rollback, and
  proxy-driven flows; isolated SQLite and PostgreSQL chain acceptance now
  exercises both LAN and router-loopback receivers plus a failing report path.

## 0.2.1-r1 — 2026-12-26

- Removed header redaction so scripts, storage, the panel and MCP receive real
  request/response headers, matching the legacy service behavior.
- Added gzip/deflate/brotli/zstd response decoding before scripts and storage;
  responses above 1 MiB still stream without caching or storage.
- Restored the legacy 8 KiB flow body sample limit and 1 MiB script HTTP limit;
  scripts now allow 128 requests and run for up to 15 seconds.

## 0.2.0-r1 — 2026-12-26

- Added Go transparent HTTP/HTTPS proxy with SNI/Host selective capture and raw
  passthrough for non-selected destinations.
- Added CA generation/download, per-device loopback listeners, MAC-based nft
  DNAT, fail-open watchdog and incremental firewall updates.
- Added real flow storage and Shadowrocket-style `$httpClient`, `$persistentStore`,
  `$notification`, `log` and `$done` script APIs.
- Kept SQLite as the default embedded backend and PostgreSQL as the optional
  large-volume backend.
- Added LuCI service page, simplified Chinese translation, retention controls
  and optional panel authentication.
- Updated isolated acceptance to cover selected decryption, passthrough,
  CA/download, script reporting and firewall lifecycle.
