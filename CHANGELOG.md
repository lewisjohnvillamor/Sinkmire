# Changelog

All notable changes to Sinkmire. Versions follow [Semantic Versioning](https://semver.org/).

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
