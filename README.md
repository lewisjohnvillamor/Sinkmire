# <img src="docs/img/icon.svg" alt="" width="36" align="top"> Sinkmire

[![Latest release](https://img.shields.io/github/v/release/lewisjohnvillamor/sinkmire?sort=semver)](https://github.com/lewisjohnvillamor/sinkmire/releases/latest)
[![CI](https://github.com/lewisjohnvillamor/sinkmire/actions/workflows/ci.yml/badge.svg)](https://github.com/lewisjohnvillamor/sinkmire/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

<p align="center"><img src="docs/img/hero.svg" alt="Sinkmire: tell attack bots yes, give them nothing. Zero third-party libraries, ~1.2 MB static binary, about 1 MB of RAM when idle, no telemetry." width="100%"></p>

A deception reverse proxy for servers you already run. Instead of telling AI attack agents and scanners "403, try the next door", it tells them **yes**: fake `.env` files, fake admin panels, a fake internal API and MCP server, and fake keys. Every one of those keys is watermarked, so you can trace it back. Once a client touches bait, **its writes are swallowed**: it gets `200 OK`, but nothing reaches your app.

One static binary of about 1.2 MB, about 1 MB of RAM when idle. **Zero third-party libraries**: `Cargo.lock` lists only Sinkmire itself. No LLM in the request path, no telemetry.

<p align="center"><img src="docs/img/attacker-journey.svg" alt="What an attacker gets: five steps that each look like progress and are all fake, while a normal visitor passes straight through." width="100%"></p>

## Where it sits

<p align="center"><img src="docs/img/architecture.svg" alt="Visitors reach your reverse proxy (optionally through Cloudflare), the proxy sends traffic to Sinkmire, Sinkmire passes normal requests to your app. If Sinkmire is down, the proxy uses a backup route straight to the app." width="100%"></p>

<p align="center"><img src="docs/img/supports.svg" alt="Runs on Ubuntu and Debian, Droplets or any VPS, systemd or Docker, x86-64 and ARM64. Sits behind nginx, Apache, HAProxy, Caddy, Traefik and Coolify, with Cloudflare in front. Alerts through Discord, Slack, Telegram or any JSON webhook. Exports nginx deny lists and WAF IP lists." width="100%"></p>

**Contents:** [Where it sits](#where-it-sits) · [Reverse proxies](#works-behind-any-reverse-proxy) · [Install](#install-one-command) · [What it does](#what-it-does) · [Believability](#believability) · [Toughness and profiles](#toughness-wasting-bots-time-not-yours) · [Resource limits](#resource-limits-what-an-attacker-cannot-make-you-spend) · [Cloudflare](#behind-cloudflare) · [Real canary keys](#real-canary-keys-optional) · [Operating it](#operating-it) · [Coolify / Docker](#coolify-traefik-and-other-proxies-in-docker) · [Limits](#limits-honest)

## Works behind any reverse proxy

Sinkmire speaks plain HTTP on a local port, so any proxy that can forward to it will do.

| Proxy | Setup | Status |
|---|---|---|
| nginx | automatic, below | tested |
| HAProxy, Apache httpd | a few lines: [docs/proxies.md](docs/proxies.md) | tested |
| Traefik / Coolify | `install.sh --traefik` ([docs/coolify.md](docs/coolify.md)) | in production in front of existing Coolify apps; the Compose-resource setup is not yet tested live |
| Caddy | [docs/proxies.md](docs/proxies.md) | not yet tested |

It does not fit serverless or edge hosting (no server to run on), Windows/IIS, or a site with no reverse proxy in front (Sinkmire does not do TLS).

## Install (one command)

Run it on the server, as root. Everything starts in **observe mode** (log only, the app answers every request) and fails open: if Sinkmire stops, the proxy sends traffic straight to the app.

**nginx on the host** (your app listens on `127.0.0.1:3000`):

```bash
curl -fsSL https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download/install.sh \
  | sudo bash -s -- --app web=3000 --patch-nginx
```

**Coolify, or any Traefik in Docker** (protect the app served at `api.example.com`):

```bash
curl -fsSL https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download/install.sh \
  | sudo bash -s -- --traefik --domain api.example.com
```

**With npm** (same installer, same options): `npx sinkmire install --app web=3000 --patch-nginx` or `npx sinkmire install --traefik --domain api.example.com`.

Nothing to clone or build: the installer downloads the static binary for your CPU (x86-64 or ARM64) or the container image, the config template and the uninstaller from the [latest release](https://github.com/lewisjohnvillamor/sinkmire/releases/latest), verifies their SHA-256, and keeps its files in `/opt/sinkmire`. Prefer to read it first? Clone the repo and run `sudo ./install.sh …`; it is the same script. Add `--dry-run` to see what would change without changing anything.

| Option | What it does |
|---|---|
| `--app name=port` | an app to protect; repeat for several, or run again later to add one (with `--traefik`: just a name) |
| `--patch-nginx` | point your nginx sites at Sinkmire, including sites that use a named `upstream` block (backup, `nginx -t`, automatic rollback) |
| `--traefik` | Coolify/Traefik: run Sinkmire as a container beside the app and add a fail-open route for it (alias `--coolify`) |
| `--domain host` | the app's public hostname: required with `--traefik`; used inside decoys (read from nginx when patching) |
| `--cloudflare` | the sites are behind Cloudflare's proxy: use the real visitor IP (skipped if nginx already restores it) |
| `--allow-ip addr` | an IP or CIDR that skips every check: monitors, your office, the server itself; repeatable |
| `--profile name` | `light`, `standard`, `heavy` or `max` (default: picked from the server's RAM and CPUs) |
| `--mode shadow` | deception on instead of observe-only |
| `--upstream-timeout s` | how long to wait for the app (default 120 s); raise it for slow reports or exports |
| `--upstream url` | `--traefik` only: the app address, if the detected one is wrong |
| `--wazuh` | let this server's Wazuh agent read the event log ([docs/wazuh.md](docs/wazuh.md)) |
| `--dry-run` | show what would change, change nothing |
| `--status` | print the running install's counters |

**Changing settings later:** run the installer again with just the options to change, e.g. `sudo /opt/sinkmire/install.sh --mode shadow` (or `npx sinkmire configure --mode shadow`). `--mode`, `--profile`, `--allow-ip` and `--upstream-timeout` are applied to the existing config and the service is restarted.

What the installer does on an **nginx** server:
- Installs `/usr/local/bin/sinkmire`, a locked-down systemd service and `/etc/sinkmire/config.toml` (fresh secrets, **observe mode**).
- Writes `/etc/nginx/conf.d/sinkmire-upstreams.conf`. Each app gets an `upstream sinkmire_<name>` whose backup server is the app itself (fail-open).
- With `--patch-nginx`: rewrites `proxy_pass http://127.0.0.1:3000;` (or `proxy_pass http://<upstream block for that port>;`) to `proxy_pass http://sinkmire_web;` and notes the original target at the end of the line (`# sinkmire-was: …`) so uninstalling restores it exactly. It backs the files up first, runs `nginx -t`, and rolls back automatically if the test fails.
- Without `--patch-nginx`, it prints the one-line change for you to make yourself.

What it does on a **Coolify/Traefik** server:
- Finds the container whose Traefik router serves `--domain`, its port, its compression middleware, and a network name for it that survives redeploys. If the app has none (single-container Coolify apps), it stops and says which Network Alias to add in Coolify.
- Starts the `sinkmire` container (image of the same release) on the app's network, with `/etc/sinkmire` and `/var/lib/sinkmire` from the host.
- Writes `sinkmire-<app>.yaml` into Traefik's dynamic config folder: a route for the domain that goes through Sinkmire and **fails over to the app's own Coolify route** if Sinkmire's health check fails. The app's Coolify settings are not touched.
- Requests the site through Traefik; if that fails, it deletes the route again so the site stays on its own route.

Remove everything with `sudo /opt/sinkmire/uninstall.sh` (or `npx sinkmire uninstall`). nginx lines get their original targets back; on Traefik the route files are deleted first, so the app is back on its own route before the container goes.

### Rollout
1. **Observe** (default) for a few days. Everything reaches your app. Watch `journalctl -u sinkmire -f` or `/var/lib/sinkmire/events.jsonl` for tripwire hits that come from your own tools.
2. Fix false positives: add the IPs of monitors and your office to `allow_ips`, and add any paths your app really serves to `disable_tripwires`.
3. **Shadow**: `sudo sed -i 's/^mode = .*/mode = "shadow"/' /etc/sinkmire/config.toml && sudo systemctl restart sinkmire`

### Requirement: real client IP
nginx must send the visitor IP: `proxy_set_header X-Real-IP $remote_addr;`. The installer adds it when it's safe to. Without it, every visitor looks like 127.0.0.1. Sinkmire then **refuses to flag anyone** (it still serves decoys on bait paths) and counts the requests under `unidentified_client_ip` in `/stats`.

Behind the Cloudflare proxy, install with `--cloudflare`: see [Behind Cloudflare](#behind-cloudflare).

## What it does

<p align="center"><img src="docs/img/decoys.svg" alt="Twelve built-in decoys: .env, git config, cloud credentials, admin login, database admin, Spring actuator, SQL dump, OpenAPI spec, MCP server, app config files, phpinfo and an endless internal API." width="100%"></p>

| Stage | Trigger | Observe mode | Shadow mode |
|---|---|---|---|
| Tripwire that fits your app | `/.env*`, `/.git/`, `/.aws/`, `*.sql`, `/swagger.json`, `/.well-known/mcp.json`, the lure area, plus stack-specific bait (`sinkmire check` lists them) | log + alert, app answers | client flagged, decoy served |
| Tripwire for another technology | e.g. `/wp-login.php` or `/actuator` on a Node app | log | client flagged; the app's own "not found" answers |
| Signature | SQLi, traversal, XSS, log4shell, SSTI, SSRF metadata, command injection | log | flagged; the app answers without the payload, or its own "not found" page is replayed. **The app never sees the payload** |
| Scanner UA | sqlmap, nuclei, ffuf, wpscan, strix… | log | flagged, request passes |
| Canary reuse | a fake key, token or planted password shows up in any header, query string or body | alert | alert + flag |
| Flagged client writes | POST/PUT/PATCH/DELETE | logged as `would_shadow` | swallowed: answered with `shadow_json` (your API's own shape), or `201 {"ok":true}`; forms get `303` back to the referer |

**Breadcrumbs:** the fake files point to an internal API, an admin login and an MCP server under the lure path, and hand over the token and password that unlock them. An agent that bites keeps going deeper into fake territory, and every step it takes with those credentials is an alert.

**Decoys are per session:** values come from the session id, so a re-fetch shows the same "secrets". Fake people use **your own domain** for emails, so no real outside person ever appears. Decoys contain no scripts or payloads. There is no hack-back.

### Confirmed attackers read made-up data

Swallowing writes is half the job: an attacker who found a way to read other people's orders could be flagged and still collect them. With `contain_reads = true` (the default in new installs), a client that is **clearly** an attacker stops reading your data too:

- **JSON routes** answer with invented records in your app's own format: same fields, same kinds of values, same headers, the same record on every read, and a list that matches its records. Another attacker gets different ones.
- **Pages and static files** that ordinary visitors open still load, fetched as an anonymous visitor: no cookies, no credentials, no query string.
- **Everything else** gets your app's own "not found" page, and your app is not asked.

Being flagged takes one hit. Containment takes proof: a fake key used, two different baits, a bait and an attack, one bait taken by a script or command-line tool, or three different kinds of attack. A client that claims to be a current browser but leaves out the `Sec-Fetch-*` headers those send counts as a script (only on sites where real browsers have been seen sending them). It follows the client (address and User-Agent) for 24 hours; a browser or phone app that merely shares the attacker's address is left alone.

In a test with a small shop app, a contained attacker tried 41 order numbers, 12 of them real customers' orders. None of those requests reached the app; before this change every such request did. None of the 57 normal clients in the test traffic was contained, nor was any of 3,018 clients who each sent one harmless technical text full of SQL, shell and HTML.

To learn the format, Sinkmire notes field names and the kind and length of each value while people use your app ("e-mail address", "4 digits"). It never keeps the values, except single words under fields such as `status` or `currency`. All of it is in memory and gone on restart.

**Upgrading?** Nothing changes until you add `contain_reads = true` to your config. Until then, `contain` events in the log say which clients it would have contained.

## What sets it apart

- **It checks itself.** `sinkmire audit` plays a careful attacker against your own install: it compares the decoys with your real app (headers, ETags, timing, `Range`, cache revalidation, made-up file names, writes before and after taking bait, `.git`, the fake keys) and lists every difference with a believability score. Run it after setup and after app changes.
- **Each attacker gets a consistent world.** What a flagged client "creates" shows up in its own later reads (`GET /api/orders/4821`, the order list) and nowhere else.
- **It learns your app by itself:** headers, 404 page, timing, answers to writes and the format of your data. There are no policies or decoy templates to write.
- **Its detection is measured on other people's attack data**, misses included: [docs/accuracy.md](docs/accuracy.md).
- **It tells you what drove the attack.** AI agent, script, crawler or person, with the evidence and often the model's own name.
- **Your servers compare notes.** A fake key taken from one of your installs and tried on another is traced back to who took it.
- **What it catches goes straight into your intel tools** as STIX 2.1 or a MISP event.

All of it with zero third-party libraries, no LLM bill and no telemetry.

None of these ideas belongs to Sinkmire alone. [Chicane](https://github.com/manifold-security/chicane) also identifies AI agents, traces fake keys, shares state between replicas and exports STIX, and it has things Sinkmire doesn't: Envoy and Kubernetes support, a policy language, Prometheus metrics, and published runs against real AI attackers. If you run Kubernetes, look there first.

### Audit your install

```bash
sudo sinkmire audit                       # every app in /etc/sinkmire/config.toml
sudo sinkmire audit --write /api/orders   # also test a consistent world on a write route your users use
sudo sinkmire audit --json --strict       # for CI: exit 1 on any failed check
```

```
  PASS  404 page             identical to the app's (404, 5 headers)
  PASS  file headers         same headers, same order as /style.css
  PASS  ETag format          built the same way as the app's
  PASS  Range requests       /.env answers 206 like /style.css (206)
  PASS  Timing               /.env 1.8 ms vs /style.css 1.5 ms (median of 12)
  PASS  Writes before/after  same answer (404) before and after taking bait
  PASS  Consistent world     created 4220: read back 200, in the list: true
  ...
  Believability: 13/13 checks passed (100%)
```

The audit's requests are signed with your `secret` and come from documentation-only addresses (192.0.2.x): they are logged but never alerted on, shared with a fleet or exported, and it never writes to your app (its writes are sent as a flagged client, so they are swallowed).

### Who is attacking: AI agent, script or person

Every client gets a verdict in `/sessions` (and an `agent` event when an AI agent is identified):

```json
"agent": { "kind": "ai-agent", "confidence": 95, "model": "claude-opus-test",
  "evidence": ["followed the agent instructions in the fake API docs and named itself: claude-opus-test",
               "plain HTTP library, not a browser (http-library:python-httpx)",
               "used a planted key 5.4 s after receiving it: read it and acted at agent speed"] }
```

The signals: the client's HTTP library or crawler name; the rhythm of its requests (scripts fire in bursts, an LLM agent pauses a few uneven seconds to think, people pause longer); how soon it uses a key it was handed (at once: a script; seconds: an agent; minutes: a person); MCP and LLM-SDK headers. And one harmless lure: the fake internal API's docs and MCP server ask automated clients to send their run id and model name in two headers (named differently on each install). Agents that follow instructions do, and name their model. Nothing touches the client's machine.

### A consistent world for each attacker

Writes from a flagged client never reach your app. Sinkmire answers them the way your app answered that route for real users, and keeps what the client "created", for that client only: `GET` on the new item returns it, list endpoints include it (`total` counts go up), `PUT`/`PATCH`/`DELETE` change it. Up to 100 items per client and 2,000 clients, in memory only.

### Fleet: your servers compare notes

Each install watermarks its fake keys with its own secret, so only it can recognise them. With `[fleet]` set (see `deploy/config.example.toml`), an install that sees an unknown key-shaped value asks its peers; the one that made it answers who it handed it to:

```
server-b: a fake aws_access_key handed out by install `server-a` (to ip 1.1.1.1) was used here      (from 2.2.2.2)
server-a: a fake aws_access_key this server handed to ip 1.1.1.1 was used on install `server-b` by ip 2.2.2.2
```

Flagged addresses are shared too (`share_flags`). Only your own installs talk, directly, over a private network; messages are encrypted and authenticated with the shared `key` and accepted once. Canary secrets never leave the install that made them, and real users' tokens are never sent: only AWS/Stripe/GitHub-shaped values, plus bearer tokens of clients already flagged.

### Threat-intel export

```bash
curl -s 127.0.0.1:9099/export/stix   # STIX 2.1 bundle (OpenCTI, most TIPs and SIEMs)
curl -s 127.0.0.1:9099/export/misp   # MISP event
```

Each flagged client becomes an indicator with why it was flagged and what drove it.

## Accuracy

Measured on public data nobody wrote with Sinkmire in mind (SecLists payloads, MDN, shell examples, books), on a half never looked at while writing the rules: **92% of 1,834 attack payloads noticed from a single request, 5 of 7,508 harmless texts wrongly acted on**. An attacker rarely sends just one. Look-alikes in ordinary text pass through untouched unless a client repeats them, and guessed paths only count when your app doesn't have them. Method, limits and a script to repeat it: [docs/accuracy.md](docs/accuracy.md).

## Believability

A decoy only wastes an attacker's time while it passes for real. Sinkmire adapts its bait to the app it protects:

- **It matches your technology.** Sinkmire works out what the app is built with from its own responses (or you set `stack`), then serves only bait that belongs: a Spring actuator on a Java app, `phpinfo` on a PHP app, a `.env` written the way that framework writes one. Bait for any other technology still flags the client, but the app's own "not found" page answers. On WordPress, the real `/wp-login.php` is left alone.
- **Logins are selective.** The fake admin rejects guessed passwords like a real one. Only the password planted in the fake files gets in, and it sets a session cookie the pages behind it require.
- **The internal API wants a token.** It answers `401` until the token from the fake files is presented. Datasets are large but finite, page counts add up, and a record looks the same in a list and on its own page.
- **Keys survive offline checks.** Right prefixes, lengths and alphabets; the GitHub token carries a valid checksum. The watermark is masked per key, so one client's keys share no visible characters, and nothing (password prefix, cookie name, API version, commit message) repeats between installs.
- **Decoys are written in the app's own style.** Sinkmire records one page, one static file and one "not found" answer from the app and copies them: header order, `ETag` format (Express's SHA-1 ETags exactly), charset spelling, `Server` / `X-Powered-By`. Files answer `Range` (206/416) and `If-None-Match` / `If-Modified-Since` (304) like real ones, and decoys take about as long as the app does.
- **Only plausible files exist.** `/.env` always; a few of its variants and dumps, chosen per install; nested copies only in directories that usually exist. A random name, another case (`/.ENV`), a trailing slash or double encoding gets the app's own 404, as on a real server (the client is still flagged). An exposed `.git` is coherent: `HEAD` → `refs/heads/main` → a commit in `logs/HEAD`.
- **Absorbed attacks look native.** A payload in a query string is stripped and the app answers the clean request; otherwise the app's own "not found" page is replayed.
- **Swallowed writes answer like the app.** Sinkmire remembers how the app answered each write route (`POST /login` → `401 {"error":"Invalid credentials"}`), the client's own earlier tries included, and gives a flagged client the same answer, so before/after comparisons match. Successful answers are reshaped (same JSON keys, new values) so no real user's data is shown; a route the app never took a write on gets its 404. `shadow_json` still overrides this.
- **Consistency is your choice.** `canary_scope = "client"` gives every visitor unique secrets (best tracing, but two visitors can compare notes); `"site"` shows everyone the same.

See what was detected with `curl -s localhost:9099/stats` (the `apps` list).

What still gives it away: data "saved" by a swallowed write never shows up on a later read; the fake keys do not work against the real services (unless you set a [real canary](#real-canary-keys-optional)); the fake area lives under a path the real app would not have; with `canary_scope = "client"` two clients see the same file at different sizes; and a framework that never serves dotfiles (Express's default) is shown serving one. Sinkmire has not yet been measured against a live attack agent.

## Toughness (wasting bots' time, not yours)

Measured numbers (throughput, memory, slowloris and bot-swarm tests) are in [docs/performance.md](docs/performance.md).


<p align="center"><img src="docs/img/profiles.svg" alt="Tokens per fake API page by profile: light about 1,400, standard 3,400, heavy 11,300, max 28,300." width="100%"></p>

Pick a profile by server size. The installer chooses one from the server's RAM and CPU count; override with `--profile` or in the config.

| Profile | Fake API page | ≈ tokens per page | Drip | Bots held at once | Good for |
|---|---|---|---|---|---|
| `light` | 25 records | 1,400 | 10 s | 50 | 1 vCPU / 512 MB–1 GB |
| `standard` | 60 records | 3,400 | 20 s | 200 | 1–2 vCPU / 2 GB |
| `heavy` | 200 records | 11,000 | 30 s | 1,000 | 4 vCPU / 8 GB |
| `max` | 500 records | 28,000 | 40 s | 4,000 | big box, unmetered bandwidth |

Bigger pages cost attackers more tokens and cost you bandwidth (a `max` page is about 110 KB). `maze_page_size`, `drip_secs` and `max_tarpit` can each be set on their own.

- **Drip-feed:** fake API pages and SQL dumps arrive a few bytes at a time, passed through nginx unbuffered. `/stats` shows `bot_seconds_wasted` and a rough `attacker_tokens_wasted_est`.
- **Capped:** when all tarpit slots are busy, further bots get instant answers, so a botnet can't use the tarpit to use up your connections.
- **Deep:** five fake datasets of up to 900,000 records each; at 60 records a page that is tens of thousands of slow pages, each linking to the rest.
- **Per-install randomness:** the installer picks a random `lure_prefix` (e.g. `/_private`) and `token_prefix` (e.g. `srv_sk_`). Every key and decoy value is derived from your server's own secret. Reading this source code doesn't tell an attacker what your bait looks like.
- **Looks native:** decoys copy the real app's security headers (`X-Powered-By`, CSP, HSTS…) and set a cookie with the same name as your app's session cookie.

## Resource limits (what an attacker cannot make you spend)

| Resource | Limit |
|---|---|
| Memory | 50k tracked sessions max (about 30 MB at a full table in testing); when full, newcomers are simply not tracked. systemd `MemoryMax=512M` on top. |
| CPU | No per-request scans of the session table; sweeps run at most every 30 s. Detection is plain linear string matching: there is no regex engine to backtrack. |
| Connections | `max_conns` (4,096 by default). Above it Sinkmire hangs up at once and nginx uses its backup route to the app, so overload fails open. |
| Tarpit | `max_tarpit` slowed responses at once (by profile). |
| Disk | `max_events_per_sec` (50) lines, `max_log_mb` (200) file cap, logrotate daily, 14 days kept. |
| Alerts | per attacker IP every 10 min, plus `max_per_min` (20) globally. |
| Network | No telemetry. Outbound connections go only to your app and, if you configure one, your alert webhook. The service file has two commented lines that make the kernel enforce this. |

A flag sticks to the client **IP** for `ip_flag_secs` (1 h; IPv6 by /64), so rotating the User-Agent doesn't shake it off. Trade-off: other people behind the same NAT IP have their writes swallowed for that hour too. Lower it or set 0 if your users are mostly on shared mobile IPs.

## Behind Cloudflare

```
visitor ─► Cloudflare (TLS, DDoS, WAF, cache) ─► Droplet nginx ─► Sinkmire ─► app
```

- Install with `--cloudflare`. nginx then takes the real visitor IP from `CF-Connecting-IP`, but only on connections that really come from Cloudflare's ranges, so it can't be spoofed. Leave `behind_cloudflare = false`.
- Lock the Droplet's firewall (ports 80/443) to Cloudflare's IP ranges so nobody can skip Cloudflare and hit the origin directly.
- Decoys are sent with `Cache-Control: no-store`, so Cloudflare never caches a fake `.env` and serves it to someone else.
- Don't add Cloudflare WAF rules that block the bait paths, or the traps never get touched. Do feed `curl localhost:9099/intel?format=json` into a Cloudflare IP list to block repeat offenders at the edge.
- Apps hosted entirely on Cloudflare (Workers/Pages) never pass through the Droplet, so Sinkmire doesn't cover them.

## Real canary keys (optional)

Sinkmire's own fake keys only tell you something when they come back to *your* server. To also hear when a stolen key is tried against **AWS itself**, paste a real canary key pair into the config:

```toml
canary_aws_key_id = "AKIA…"
canary_aws_secret = "…"
```

Sinkmire then serves that pair in every decoy (`.env`, `.aws/credentials`, config files, the fake MCP server…) in place of its made-up AWS key. The pair is a real AWS credential with no permissions; its provider watches for any use and alerts you.

Where to get one, free:

| Source | Notes |
|---|---|
| [canarytokens.org](https://canarytokens.org) → "AWS keys" | No account. Alerts by email or webhook, typically a few minutes after use. Its key format is publicly recognisable, so careful attackers can skip it. |
| Tracebit Community Edition | Free tier with a limited number of canary credentials. |
| Your own AWS account | A user with no permissions plus an alert on any use of its key. Most control, most setup. |

**Only ever put a canary here.** This key is handed to attackers on purpose; a key with any real access would be a breach.

The pair is the same for everyone who takes bait, so the provider's alert says *that* it was used, not by whom. Sinkmire's event log marks each client that fetched it (`+real_aws_canary`), which narrows it down. The Stripe, GitHub and internal keys stay unique per client.

## Operating it

```bash
curl -s localhost:9099/stats                      # counters
curl -s localhost:9099/sessions                   # flagged sessions + what they touched
curl -s localhost:9099/shadow-writes              # what attackers tried to write
curl -s 'localhost:9099/intel?format=nginx'       # deny lines, or ?format=json for a WAF/Cloudflare list
sinkmire check                                   # validate config, list tripwires per app
sinkmire sign                                    # X-Sinkmire-Pass header (valid 5 min) for CI/your bots
```

Alerts: set `[alerts]` to `discord`, `slack`, `telegram` or `generic` (raw JSON event). They are sent with the system's `curl`, at most one per attacker IP and event type every 10 minutes (a reused canary key: every minute), and 20 a minute overall.

Admin endpoints bind to `127.0.0.1:9099` only. Never expose them.

## Updating

Run the same install command again, with no options:

```bash
curl -fsSL https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download/install.sh | sudo bash
```

Your config, apps and nginx changes stay as they are. The new binary has to accept your config before it replaces the running one, and if it is not healthy within 10 seconds the previous version is put back. Nginx sends traffic straight to the app while Sinkmire restarts, so the site stays up.

Nothing updates by itself unless you ask for it: add `--auto-update` to check weekly and install bug-fix releases (0.8.1 → 0.8.2) only, or `--auto-update=minor` for feature releases too. `--no-auto-update` turns it off; `journalctl -t sinkmire-update` shows what it did.

Configs are compatible both ways: a config from any earlier release loads in a newer one (CI checks this for every release), and from 0.8.2 on, settings an older version does not know are warnings instead of errors, so rolling back works too.

## Coolify, Traefik and other proxies in Docker

Sinkmire also runs as a container between a Docker-based proxy and your app: **Traefik (Coolify's proxy) → Sinkmire → app**. `install.sh --traefik --domain <host>` sets this up in one command (see [Install](#install-one-command)). Sinkmire follows the app to its new address on every redeploy.

What it does by hand, and other ways to wire it (Compose resource, Cloudflare, fail-open): **[docs/coolify.md](docs/coolify.md)**. Example files are in [`deploy/coolify/`](deploy/coolify/).

Sending events to Wazuh (agent snippet and rules): **[docs/wazuh.md](docs/wazuh.md)**.

This path is newer than the nginx installer and has not yet been run on a live Coolify server; try it on a non-production app first.

## Docker with nginx on the host

`docker compose -f deploy/docker-compose.yml up -d` (host networking, same config file as the systemd install). The image is built from the `Dockerfile` in the repo root; each release also publishes it as `ghcr.io/lewisjohnvillamor/sinkmire`.

## No dependencies

Everything is in `src/` and uses only the Rust standard library: the HTTP handling, SHA-256/HMAC for the canary watermarks (checked against the published test vectors), the config reader and the JSON writer. That means no supply chain to audit and no library updates to chase.

Trade-offs you should know:

- **Alerts use the system `curl`** for HTTPS, so TLS stays with your OS and its security updates. No curl, no alerts (`sinkmire check` warns you).
- **Hand-written HTTP** is kept deliberately dumb: requests are forwarded with the same request line and headers nginx sent, bodies and responses are relayed byte for byte, and anything with ambiguous framing is refused with a 400. It is meant to sit behind nginx, not face the internet directly.
- **One thread per connection** instead of an async runtime: about 3,500 requests/second through Sinkmire on a 2-core test box. Plenty for a Droplet; put a busier site on a bigger profile and server.

## Limits (honest)
- A determined human can still work out that the fake area is fake (see [Believability](#believability)); by then they have already set off the alert.
- Containment follows an address and User-Agent. An attacker who drives a real browser, or claims to be a very old one, and switches identity reads real data again until it takes bait again. Whatever an attacker reads before its first bait is real. JSON routes nobody has used since the last restart answer "not found" instead of made-up records, and an attacker who compares a record it read *before* being contained can see that it changed.
- A careful attacker who only uses legitimate paths never trips anything. This doesn't replace patching, auth or a WAF.
- The fake Stripe/GitHub/internal keys are dead strings, and so is the AWS key unless you set a [real canary](#real-canary-keys-optional). An agent that tests a dead key against the real service learns it is fake. You still got the alert the moment they took it.
- A flag follows the client IP for an hour (`ip_flag_secs`). People sharing that IP (offices, mobile carriers) have their writes swallowed too for that hour; lower it if your users are mostly on shared IPs.
- Sinkmire talks plain HTTP to the app and does not do TLS itself, so it belongs behind a reverse proxy, never directly on the internet.
- Linux only (x86-64 and ARM64).

## Build from source

```bash
cargo build --release        # needs only a Rust toolchain; downloads nothing
cargo test --release
```

For a fully static binary: `rustup target add x86_64-unknown-linux-musl && cargo build --release --target x86_64-unknown-linux-musl`.

The installer looks for a binary in `bin/`, then downloads the latest release binary (SHA-256 verified), then falls back to `cargo build`.

## Contributing

Bug reports and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go through [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Apache-2.0. Copyright 2026 Lewis John Villamor. Inspired by Manifold's open-source Chicane.

Use it only on servers and sites you own or are authorised to protect.
