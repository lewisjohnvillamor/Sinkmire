# Changelog

All notable changes to Sinkmire. Versions follow [Semantic Versioning](https://semver.org/).

## 0.14.0 — unreleased

### Added
- **Scripts posing as browsers are treated as scripts.** Current Chrome, Edge, Firefox and Safari send `Sec-Fetch-*` headers with every request to an HTTPS site. A client that calls itself one of them and leaves them out needs only one bait to be contained (`contain_reads`), and changing its browser identity no longer shakes containment off. It is never flagged or contained for this alone. The check starts once two addresses have shown the headers on that app, and is off for plain HTTP, older browsers, in-app web views, phone apps and bots.

## 0.13.0 — 2026-12-23

Read containment: a confirmed attacker can no longer read your data. Until now its writes were swallowed but its reads went to the app.

### Added
- **`contain_reads`**: clients that are clearly attackers get made-up records in the app's own format, pages as an anonymous visitor sees them, and the app's "not found" page for the rest. On in new installs. **Existing configs are unchanged until you add `contain_reads = true`**; the log then already shows `would_contain` events. A config with the setting still loads in older versions.
- `clients_contained` and `reads_contained` in `/stats`, `contained` in `/sessions`, `contain` events, and a "Contained view" check in `sinkmire audit`.

### Changed
- README: the section "What only Sinkmire does" claimed things other tools also do. It is now "What sets it apart" and says who else does what.

## 0.12.0 — 2026-12-22

Detection that holds up on attacks it wasn't written for, and connection reuse. Measured on public payload lists, on a half never looked at: attack payloads noticed 54% → 92%, harmless technical text wrongly acted on 0.2% → 0.1% ([docs/accuracy.md](docs/accuracy.md)).

### Changed
- **New signature engine** (`src/sigs.rs`). Requests are taken apart into values, disguises are undone (nested percent-encoding, `\u0027`, HTML entities, overlong UTF-8, SQL comments, shell quoting, base64), and rules match structure: a SQL tokenizer instead of a list of strings, tags that run code, separators followed by commands.
- **Payloads in JSON count fully.** They were only ever look-alikes, whatever they contained; now prose around the payload decides, in JSON and forms alike.
- **Connections to the app are reused** for `GET` and `HEAD` (`upstream_keepalive`, default 16, 0 turns it off): about 50% more requests per second in the benchmark, a third less CPU in both Sinkmire and the app. Writes, uploads, WebSockets and NTLM/Kerberos logins still get a connection of their own, so nothing is ever sent twice.
- Response head and body go out together; about ten fewer system calls per request.

### Added
- **Path scans are recognised by behaviour:** 25 missing pages within a minute with almost nothing found, whatever the names.
- Any hidden file, and config, log, key and database file types, count as guessed paths when the app doesn't have them.
- LDAP injection, server-side includes, PHP/Node code injection, script uploads, Oracle/MSSQL/PostgreSQL function abuse, unquoted NoSQL operators; payloads in cookies, `Referer` and custom headers.
- `tests/accuracy/external.py`: scores detection on OWASP CRS, SecLists, MDN and other public data.

### Fixed
- The accuracy documentation quoted 99%, measured on the set the rules were tuned on. It now leads with the independent number.

## 0.11.0 — 2026-12-22

Accuracy: measured on realistic normal and attack traffic ([docs/accuracy.md](docs/accuracy.md)). False alarms 11 of 57 normal clients → 0; attack requests noticed 54% → 99%.

### Changed
- **Two kinds of signature.** Unambiguous attacks act at once. Look-alikes that also turn up in ordinary text (a search for "<script> tag", SQL words in a JSON body, one `../`) pass through untouched; a second one from the same client flags it. Before, any match blocked the request and flagged the client, which broke real searches, an editor saving an article about SQL, and a webhook containing `../`.
- **Guessed paths flag only when the app doesn't have them:** `/server-status`, `.DS_Store`, `web.config`, `.htaccess`, `.svn`, `docker-compose.yml`, backup archives, `*.bak`, SSH keys, router/VPN/appliance admin paths, `/phpmyadmin`, `/admin`... count when the app answers 403/404. An app with a real `/admin` is unaffected.
- `python-httpx` is no longer taken for the `httpx` scanner.
- AI-agent verdicts: browsers that fire requests in bursts or pause to read are no longer called scripts or agents; rate-limited tools are recognised by their steady beat; search engines, link previews and monitors are named `known-bot`; ChatGPT-User and similar are `ai-assistant` unless they act on bait.

### Added
- Detection of NoSQL operators, prototype pollution, CRLF injection, XXE, Java/PHP/.NET deserialization, Struts OGNL, Spring4Shell, ThinkPHP, PHP stream wrappers, encoded metadata-SSRF forms (decimal, hex, IPv6, `gopher://`, `file://`), error-based SQL injection, nested Log4Shell lookups, `${IFS}` and newline command injection, Jinja internals; Log4Shell and Shellshock in headers; the Next.js `x-middleware-subrequest` bypass. Missing scanner names (`Fuzz Faster U Fool`, commix, XSStrike, dalfox).
- `tests/accuracy/`: the traffic sets and scorer.

### Fixed
- Text with multi-byte characters at a cut point could crash a connection thread in the new tag and template checks (found by fuzzing before release).

## 0.10.0 — 2026-12-21

Five things no other honeypot combines. Off-by-default where they need setup; zero third-party libraries still.

### Added
- **`sinkmire audit`** plays a careful attacker against your own install and lists every difference between decoys and your real app (404 page, file headers, ETag format, `Range`, cache revalidation, timing, made-up file names, writes before and after taking bait, `.git`, fake keys, a consistent world with `--write`, anything naming the tool), with a believability score. `--json` and `--strict` for CI. Its requests are signed with the install secret and come from 192.0.2.x: logged, never alerted on, never shared or exported, never written to the app.
- **A consistent world per attacker:** what a flagged client "creates" through a swallowed write appears in its own later reads (the item by id, list endpoints with counts updated) and can be changed or deleted; nobody else sees it. In memory, bounded.
- **AI agent identification:** each client gets a verdict (`ai-agent`, `script`, `ai-crawler`, `person`) with confidence, evidence and often the model's name, from its HTTP library, request rhythm, how soon it uses planted keys, MCP/SDK headers, and a harmless lure in the fake API docs and MCP server asking automated clients to name their run and model (header names differ per install). An `agent` event is raised when an AI agent is identified.
- **Fleet** (`[fleet]`): your installs ask each other about key-shaped values they don't recognise, so a key taken from one server and used on another is traced to who took it, and share flagged addresses. Direct, over a private network, encrypted and authenticated with a shared key, replay-protected. Canary secrets never leave their install; real users' tokens are never sent.
- **Threat-intel export:** `/export/stix` (STIX 2.1 bundle) and `/export/misp` (MISP event) on the admin address.

### Changed
- The fake MCP server's version is per install (was the same everywhere).
- Headers starting `X-Sinkmire-` are never passed to the app.

## 0.9.1 — 2026-12-21

Faster and lighter: measured, profiled and fixed. See [docs/performance.md](docs/performance.md).

### Changed
- **Worker threads are reused** instead of one new thread per connection: forwarding costs about half the CPU (0.14 → 0.08 ms per request) and throughput at 100 connections rose by about 50%. Idle workers exit after 10 s, so memory comes back after a burst or an attack.
- **Hashing without allocation:** SHA-256 and HMAC hash in place and keep the secret's key state, and a client's canary keys are made once and remembered. A decoy response costs about 45% less CPU (0.44 → 0.24 ms).
- Decoys no longer copy the learned style on every response.

### Fixed
- After heavy load, decoys kept waiting as long as the app had taken under that load (up to 250 ms) until fresh requests came in. Sinkmire now follows the app's normal speed (it takes faster answers quickly and slower ones slowly), and a decoy waits at most 50 ms.

## 0.9.0 — 2026-12-21

Harder to fingerprint: a review of what a careful scanner or AI agent could compare, and a fix for each.

### Changed
- **Decoys copy the app's response style:** header order, `ETag` format (Express SHA-1 ETags byte for byte, nginx and Apache formats), charset spelling, `Server` and `X-Powered-By`, learned from one page, one static file and one 404 of the app. The fixed nginx-style file headers and `Cache-Control: no-store` on pages are gone.
- **Files behave like files:** `Range` (206 / 416), `If-None-Match` and `If-Modified-Since` (304). A write to a fake file gets the app's own answer (`Cannot POST /.env`), not nginx's 405, when the app's 404 is known.
- **Timing:** decoys and replayed 404s take about as long as the app's own answers (moving average of real responses). The fixed 1.5 s wait on SQL dumps is gone.
- **Only plausible files exist:** random `*.sql` names, `*/.env` in any directory and every `.env.*` variant were all served. Now `/.env` always, a per-install handful of variants and dumps, nested copies only in usual directories; the rest get the app's 404 (still flagged). `/.ENV`, `/.env/` and `/%252eenv` get a 404 as on a real server.
- **Coherent `.git`:** `HEAD`, `refs/heads/main`, `packed-refs`, `logs/HEAD`, `ORIG_HEAD`, `description`, `info/exclude` agree with each other; `/.git` itself and unknown files are 404 instead of 403.
- **Swallowed writes answer like the app did for that route** (status, headers, body; JSON reshaped so no real data is shown; a fresh session cookie). Before, a flagged client got `201 {"ok":true}` even for routes the app 404s — easy to spot by comparing.
- **Canary keys no longer share a visible run:** the watermark is masked per key kind. The planted password's prefix, the admin cookie name, the fake API's version and the git commit message differ per install (the old `Rk7` prefix was the same everywhere). Keys handed out by older versions are still recognised.
- `.env.local` / `.env.development` / `.env.staging` look like those environments; SQL dumps are `mysqldump` output on PHP stacks; machine host names and the default "Acme" are replaced by the site's domain name inside decoys.

## 0.8.2 — 2026-12-21

Safer updates, and fixes from a bug hunt (fuzzing, slow clients, broken apps).

### Added
- **Safe updates.** Re-running the installer stages the new binary, checks that it accepts the current config before replacing anything, keeps the old one as `sinkmire.prev`, and puts it back automatically if the new version does not come up healthy within 10 seconds.
- **Opt-in automatic updates:** `--auto-update` checks weekly and installs patch releases (bug fixes) only; `--auto-update=minor` also takes feature releases; `--no-auto-update` turns it off. Host installs only; it installs exactly the version it checked.
- **Forward-compatible config.** Unknown settings and sections are warnings, not errors, so a config written for a newer version still runs on an older one (rollback). `sinkmire check` and the installer print the warnings.
- CI loads the example config of every earlier release with the new binary.

### Fixed
- The fake API crashed a connection thread (debug builds) or wrapped around (release) on `?page=18446744073709551615`; out-of-range pages now get a 400.
- Absorbed requests replayed the app's own 404 page with Sinkmire's random probe path in it (`Cannot GET /43djk…`): the probe path is now replaced by the requested one.
- Chunked uploads from flagged clients waited for the read timeout (about 5 s) before the reply; the end of the body is now recognised.
- `HEAD` on a decoy returned a body; `POST` to a fake file returned 200 instead of nginx's 405.
- Malformed request lines (`GET /`, unknown protocol) were passed to the app; they now get a 400.
- A slow client could hold a connection thread indefinitely by sending headers one byte at a time; headers must now arrive within 20 seconds.
- An app that keeps chunked replies open after `Connection: close` held a thread until timeout; chunked replies are now relayed by their chunk sizes.
- DNS lookups for the upstream ran under a lock shared by all requests; IP addresses are no longer re-resolved.
- If the app was down when Sinkmire started, the 404 page it imitates was never learned; it now retries every 30 seconds.
- A re-run of the installer on a Traefik install with no options fell through to the host install.

## 0.8.1 — 2026-12-21

### Fixed
- `--traefik` re-run on an existing install could remove a working route: right after the container was recreated, Traefik's health check still sent the installer's test request to the fallback. The check now retries for about 30 seconds before rolling back.

## 0.8.0 — 2026-12-21

### Added
- **Coolify / Traefik in one command:** `install.sh --traefik --domain <host>` finds the app behind the hostname from its Traefik labels, starts the Sinkmire container on the app's network, writes a route file that fails over to the app's own route, checks the site through it and removes the route again if the check fails. Stops with the exact Coolify setting to add when a single-container app has no stable network name.
- **npm:** `npx sinkmire install | configure | status | uninstall` downloads the installer of the matching release (SHA-256 checked) and runs it. Published by the release workflow once an `NPM_TOKEN` secret exists.
- **Configure by re-running:** `--mode`, `--profile`, `--allow-ip` and the new `--upstream-timeout` change an existing install.
- `--wazuh` (agent log source, removed again on uninstall), `--dry-run`, `--status`, `--upstream`, `--image`.
- The release stamps its version into `install.sh`, so `--traefik` runs the container image of the same release.

### Fixed
- `--cloudflare` added a second real-IP config on servers that already restore the visitor IP: the `real_ip_header` check failed under `pipefail` (`grep -q` closing the pipe early).
- Uninstalling restores each patched nginx line to its original target (`# sinkmire-was: …`), named upstream blocks included, and removes the X-Real-IP header the installer added. Lines patched by older versions still go back to the app's address.

## 0.7.0 — 2026-12-20

Believability: the bait now adapts to the app it protects.

### Added
- **Stack-aware bait.** `stack = "auto"` detects the app's technology (Node, PHP, WordPress, Laravel, Java, Python, Ruby, .NET) and serves only bait that fits it. `.env` and config decoys are written in that stack's style.
- **Selective admin login.** Only the password planted in the fake files works; the pages behind it need the session cookie.
- **Token-protected fake API and MCP server** (`lure_auth`, on by default). Datasets are finite and consistent, with per-record pages.
- **Realistic key formats**, including a valid GitHub token checksum.
- **Static-file headers** on file decoys (`Last-Modified`, `ETag`, `Accept-Ranges`).
- **Native-looking absorption.** Attack payloads in a query string are stripped and the app answers; otherwise the app's own "not found" page is replayed.
- `canary_scope` (`client` / `ip` / `site`), per-app `shadow_json` / `shadow_status`, per-app `stack`.

### Installing
- **One-command install.** `curl -fsSL …/releases/latest/download/install.sh | sudo bash -s -- --app web=3000 --patch-nginx` downloads the binary, config template, service file and uninstaller from the release (SHA-256 verified) into `/opt/sinkmire`. Nothing to clone or build.
- New installer options: `--domain` (public hostname for decoys), `--allow-ip` (repeatable), and `--cloudflare` now recognises a server that already restores the real visitor IP.
- **Installer:** `--patch-nginx` also patches sites that reach the app through a named `upstream` block (`proxy_pass http://app_backend;` where the block lists only `127.0.0.1:<port>`), and finds `X-Real-IP` set in an `include`d file instead of warning or adding a second one. Tests in `tests/install-nginx.sh`, run by CI.
- **Coolify:** `docs/coolify.md` section 4b and `deploy/coolify/traefik-existing-app.yaml` put Sinkmire in front of an app that already runs in Coolify without changing its settings, falling back to Coolify's own route; covers network aliases for single-container apps.
- **Wazuh:** agent snippet, rules and guide (`deploy/wazuh/`, `docs/wazuh.md`).
- `.gitattributes` keeps LF line endings, so a Windows clone copied to a server still runs.

### Changed
- `/wp-login.php`, `/wp-admin` and `/xmlrpc.php` are never served as decoys. Off WordPress they flag the client; on WordPress they are left to the real site.
- Bait for another technology flags the client and lets the app answer, instead of serving a decoy.
- The fake API no longer answers without the planted token. Set `lure_auth = false` for the old behaviour.
- The fake Stripe variable in `.env` decoys is now `STRIPE_SECRET_KEY`.

## 0.6.0 — 2026-12-20

- **Real canary keys:** `canary_aws_key_id` / `canary_aws_secret` serve a provider-issued canary AWS key pair in decoys, so you are alerted when a stolen key is tried against AWS itself.
- Docs: setup for HAProxy, Apache httpd and Caddy (`docs/proxies.md`); figures updated for "any reverse proxy".

## 0.5.0 — 2026-12-20

### Added
- **Runs behind a proxy in Docker** (Coolify, Traefik, Caddy): `trusted_proxies` sets which proxies' client-IP headers are believed. See `docs/coolify.md`.
- The app's address is looked up by name and followed across redeploys; the app no longer has to be up when Sinkmire starts.
- `health_path` (a health check on the app port) and `sinkmire health` (for container health checks).
- Config can be passed in the `SINKMIRE_CONFIG_TOML` environment variable.
- Container image definition (`Dockerfile`), Coolify Compose example and a Traefik fail-open example.
- README figures, `CONTRIBUTING.md`, this changelog, and CI (tests, clippy, zero-dependency check).

### Changed
- A request whose only known address is a trusted proxy is never flagged.
- With several proxies in `X-Forwarded-For`, the last address that is not a trusted proxy is used.

## 0.4.0 — 2026-12-20

First public release.

- Deception reverse proxy: tripwire paths, per-client decoys, HMAC-watermarked canary keys, shadow writes, attack-signature absorption.
- Endless drip-fed fake internal API and fake MCP server; `light` / `standard` / `heavy` / `max` profiles.
- Resource caps: sessions, tarpit slots, connections, log size and rate, alert rate.
- Flags follow the client IP (IPv6 by /64), not only the User-Agent.
- Installer for nginx on Ubuntu/Debian with fail-open backup route, `--cloudflare` real-IP setup, uninstaller.
- Zero third-party libraries.
