# Changelog

All notable changes to Sinkmire. Versions follow [Semantic Versioning](https://semver.org/).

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
