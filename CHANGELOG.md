# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- A crafted page can no longer stall the server. Some filter regexes, such as
  one in `@stackone/defender`, take minutes on crafted text: 6,000 characters
  blocked every session and OAuth for about 10 seconds, and twice as much
  text takes eight times as long. Each page is now extracted and screened in
  its own process with a time limit (`SCREENING_TIMEOUT_MS`) and a memory
  limit. A page that exceeds one, or crashes the process, is withheld. Found
  while reviewing the window fix below on 2026-12-11.
- Strict mode now also screens text past the 50,000 characters that the
  `@stackone/defender` regex tier reads per input, in overlapping windows
  (16,000 characters, 4,000 overlap) over the raw and normalized text and a
  compact copy without combining marks and control codes. Before, an injection
  that only the defender detects passed when it sat behind a long filler. A
  match spanning more than 4,000 characters, and count-based escalation across
  windows, are still not guaranteed. More long pages are withheld as a result,
  because the defender's false positives now count across the whole text.
  Found in a code audit on 2026-10-31.
- The container image runs the Chrome for Testing headless shell
  159.0.8154.59 instead of Playwright's bundled Chromium, which trails Chrome
  security releases. Playwright 1.64.1 bundled 156.0.8078.4, without the fixes
  for CVE-2026-118306 (critical, code execution outside the sandbox),
  CVE-2026-118331, CVE-2026-118344, and CVE-2026-118348 from Chrome
  156.0.8078.73. Chrome 157 to 159 fixed further security bugs, including
  critical ones such as CVE-2026-121035, code execution outside the sandbox.
  Playwright 1.65.2 bundles 159.0.8154.6, while NVD names 159.0.8154.58 as
  the first fixed version for the Chrome 159 fixes. The build is pinned by
  version and SHA-256, and the bundled Chromium is deleted from the image
  filesystem. Rebuild the image to pick it up.
- The image build installs the Ubuntu and Node.js updates published since the
  base image. On 2026-12-11 the previous image had 65 pending Ubuntu security
  updates and lacked the Node.js 26.15.0 security release.
- cross-spawn 7.1.2, pulled in by the MCP SDK, fixes GHSA-ghv9-86vm-4v8m,
  GHSA-m6qr-m48x-3xhh, and GHSA-w3gc-668g-rf8f, which affect Windows only.
- CI runs the real-browser tests against the pinned Chrome for Testing build
  and fails once Playwright bundles a Chromium at least as new as the pin. A
  daily `chrome-pin` workflow fails when Chrome stable moves past the pin.
- hono 4.13.18 and @hono/node-server 2.1.8, both pulled in by the MCP SDK,
  fix GHSA-46wx-v44x-9hh2, GHSA-4m76-xfj5-7975, GHSA-3gg2-335m-rxc6,
  GHSA-4h7h-rv7c-7m2v, GHSA-h7mg-cq63-vhpq, GHSA-qv5m-9pm6-hqp3, and
  GHSA-jpvv-r467-5p4w.
- CI checks out the repository with `persist-credentials: false`.

### Added

- `SCREENING_TIMEOUT_MS` (default 10000) bounds the time to extract and
  screen one page; past it the page is withheld.
- `CHROMIUM_EXECUTABLE_PATH` selects the browser binary. Outside the image,
  empty keeps Playwright's bundled Chromium; the image sets it, so leave it
  unset there.
- The `chromium launched` log line includes the browser version.

### Changed

- `actions/checkout` and `actions/setup-node` are bumped to v7 and pinned to
  commit SHAs.
- Playwright 1.65.2 and the `playwright:v1.65.2-noble` base image, which
  runs Node.js 26 in the container.
- `build.sh` passes its arguments to `podman build`.
- Dependencies: @stackone/defender 0.9.6 (renderfetch's strict-mode block
  decisions are unchanged), better-sqlite3 13.2.0, express-rate-limit 8.7.4,
  jose 6.2.18, turndown 7.2.5, jsdom 31 (same extraction and sanitizer output
  as jsdom 30 on scripts, stylesheets, and hidden content).
- The test suite uses Vitest 5.1, and CI runs it on Node.js 22, 24, and 26.
- Dependabot ignores TypeScript major updates.
- The Quadlet install comment now includes `mkdir -p` and
  `loginctl enable-linger`.

## [2.0.0] - 2026-10-28

Security hardening release with breaking configuration and output changes.
Read [Upgrading from 1.0.0](#upgrading-from-100) before you roll it out.

### Security

- Each render gets a loopback-only egress proxy that checks the DNS answer
  and connects to a pinned numeric IP. This closes DNS rebinding.
- Service workers, WebSockets, downloads, extra pages, QUIC, and
  non-proxied WebRTC UDP are blocked. On plain HTTP the egress proxy
  allows only GET, HEAD, and OPTIONS. On HTTPS, Playwright rejects write
  methods in its route handler and counts requests through its request
  events. Neither is an absolute guarantee.
- Every output format is sanitized the same way, and the bounded document
  is screened before truncation.
- OAuth requires `mcp:fetch`. Sessions bind to the auth kind, the user, and
  the client. Refresh tokens use families, replay detection, and a fixed
  absolute expiry. Revocation is client-bound. Consent is one-use and
  survives a restart.
- Consent allows 10 failed attempts per 15 minutes. Only a failed
  same-origin credential attempt counts, so anonymous junk cannot lock the
  owner out.
- The hourly job deletes dynamic clients that never obtained a token and
  are older than `OAUTH_UNUSED_CLIENT_TTL`.
- Secret comparisons no longer leak the secret's length.
- Container deployments sandbox Chromium's renderers with
  `deploy/seccomp-chromium.json`.
- Dependencies: MCP SDK 1.32.2, Playwright 1.64.1, zod 4, jose 6, jsdom 30,
  express 5.3.

### Added

- `cookie_banner` (`hide` by default) removes recognized consent overlays
  from the output snapshot without clicking.
- Settings: `ALLOWED_ORIGINS`, `TRUST_PROXY`, `FETCH_ALLOWED_PORTS`,
  `FETCH_TIMEOUT_MS`, `FETCH_MAX_REQUESTS`, `FETCH_MAX_HTML_BYTES`,
  `FETCH_MAX_TRANSFER_BYTES`, `BROWSER_MAX_QUEUE`, `MCP_SESSION_TTL_MS`,
  `MCP_MAX_SESSIONS`, `MCP_MAX_SESSIONS_PER_CLIENT`, `OAUTH_MAX_CLIENTS`,
  `OAUTH_UNUSED_CLIENT_TTL`, and `CLIENT_SECRET_TTL`.
- Real-browser security regression tests run in CI.

### Changed

- Page text is returned in both `content` and `structuredContent.text`. Some
  clients, including the claude.ai connector, render only
  `structuredContent`.
- Dynamic-registration client secrets default to one year
  (`CLIENT_SECRET_TTL`) instead of the SDK's 30 days.
- Registrations are logged by `client_id` only, without client-supplied
  names or redirect URIs.
- Invalid configuration fails at startup. An empty `STATIC_BEARER_TOKEN`
  disables static bearer auth.

### Removed

- `structuredContent.title` and `structuredContent.final_url`.

### Upgrading from 1.0.0

- Before you replace the running container, add
  `deploy/seccomp-chromium.json` and set `CHROMIUM_NO_SANDBOX=false`. In
  1.0.0 the code default and example `.env` were `true` (unsandboxed), so
  a setup that never set the variable also changes.
- Use Node 22 (22.22.2 or later), Node 24 (24.15 or later), or Node 26 and
  later. Node 23 and 25 are not supported. Use the committed lockfile.
- Back up the OAuth database first. 1.0.0 deleted revoked refresh tokens in
  its hourly prune, so those tombstones cannot be rebuilt and a replay of
  one goes undetected. Surviving chains are migrated in place, and a replay
  of a stored row is detected. Reauthorize clients if that history matters.
- Existing tokens without `mcp:fetch` must reconnect. Refresh requires
  `offline_access`.
- Read the title and the source URL from the fenced text. This replaces the
  removed `structuredContent.title` and `structuredContent.final_url`.
- Configuration is validated at startup. Example `change-me…` secrets are
  rejected, and the error names any rejected setting.
- Clients registered under 1.0.0 keep their 30-day secret and may need one
  re-link when it expires. New secrets follow `CLIENT_SECRET_TTL`.
- Browser tools such as MCP Inspector need an explicit `ALLOWED_ORIGINS`
  entry.
- Behind a reverse proxy, set `TRUST_PROXY` to the proxy address seen inside
  the container.
- Nonstandard destination ports require `FETCH_ALLOWED_PORTS`.
- On HTTPS, Playwright's route handler rejects write methods it sees, but
  misses some requests. Plain HTTP is also limited at the egress proxy.
  Some POST-backed pages render incompletely.
- Cookie cleanup defaults to `hide`. Pass `cookie_banner: "off"` for the
  unmodified consent text.

## [1.0.0] - 2026-06-04

First public release: a headless-Chromium `fetch_url` MCP tool with
readability extraction to Markdown, a self-contained OAuth 2.1 server
(dynamic client registration, PKCE, refresh-token rotation, SQLite store),
prompt-injection screening, an SSRF guard, and rootless-Podman deployment
examples. The `v1.0.0` tag was created on 2026-10-28 and points at this
2026-06-04 tree.

[Unreleased]: https://github.com/lalbers/renderfetch-mcp/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/lalbers/renderfetch-mcp/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/lalbers/renderfetch-mcp/releases/tag/v1.0.0
