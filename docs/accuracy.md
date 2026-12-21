# Accuracy

How often Sinkmire flags someone it shouldn't, and how much real attack traffic it notices. Measured on 0.11.0 with the traffic sets in [`tests/accuracy/`](../tests/accuracy/), in front of an Express app.

| | 0.10.0 | 0.11.0 |
|---|---:|---:|
| Normal clients flagged (false alarms) | 11 of 57 | **0 of 57** |
| Attack requests noticed | 54% (66 of 121) | **99% (129 of 130)** |
| Attackers flagged | 17 of 25 | **27 of 28** |

**Normal traffic** (57 clients, 331 requests): browsers loading pages and assets; searches that look like attacks ("&lt;script&gt; tag", "or 1=1 sql lesson", "salt & vinegar; crisps", "C:\Users", "{{handlebars}}"); logins, orders, password-reset and OAuth links; an editor saving an article about SQL and shell commands; a Stripe webhook; Googlebot, Bingbot, link previews, an uptime monitor, a `curl` health check, `python-httpx` and Go clients, feed readers, Let's Encrypt, ChatGPT fetching a page, and `/.well-known/` files.

**Attack traffic** (28 clients, 130 requests): 49 exposure probes (`.env`, `.git`, backups, `server-status`, `web.config`, `.DS_Store`, router and VPN admin paths, `phpunit eval-stdin`...); SQL injection (union, time-based, error-based, stacked, comment), XSS (event handlers, `srcdoc`, entity-encoded), path traversal (encoded, doubled, Windows), Log4Shell (incl. nested lookups), command injection (newline, `${IFS}`), SSTI (Jinja internals, `#{}`), SSRF (decimal, hex and IPv6 forms of the metadata address, `gopher://`, `file://`), NoSQL operators, prototype pollution, CRLF, XXE, Java and PHP deserialization, Struts OGNL, Spring4Shell, ThinkPHP; payloads in JSON bodies, forms and headers (Shellshock, Log4Shell in `Referer`, the Next.js `x-middleware-subrequest` bypass); scanner user agents; and double-encoded, mixed-case and whitespace-substituted variants.

The one miss is a spoofed `X-Forwarded-Host`, left alone on purpose: real proxies send it too.

## How it decides

- **Unambiguous attacks** (SQL syntax with quotes and comments, Log4Shell, metadata SSRF, deserialization, framework exploits) are acted on at once.
- **Look-alikes** that also appear in ordinary text (a search for "&lt;script&gt; tag", SQL words in a JSON body, a single `../`) pass through untouched; a second one from the same client flags it.
- **Guessed paths** (`/server-status`, `/backup.zip`, `/phpmyadmin`) flag only when the app answers 403/404: a client asking for files you don't have is guessing. If your app has a real `/admin`, asking for it is fine.

## Who is behind a client

Tested on 2,000 simulated clients with randomised timing (`cargo test accuracy -- --nocapture`): people browsing, fast scanners, rate-limited scanners, AI agents with and without the header lure, search-engine bots.

| | right |
|---|---:|
| person | 100% |
| script / scanner | 99% |
| AI agent | 99% |
| known bot | 100% |

No person was ever called a bot. These are simulations built from how each kind behaves, not recordings of real agents; treat the verdict as evidence to read, not proof.

## Reproduce

```bash
sinkmire run -c your-test-config.toml &          # mode = "shadow", in front of a test app
python3 tests/accuracy/score.py /path/to/data_dir/events.jsonl
```

The scorer sends both traffic sets with a distinct `X-Real-IP` per client and reads `/sessions?all` from the admin address (127.0.0.1:9299 in the script).
