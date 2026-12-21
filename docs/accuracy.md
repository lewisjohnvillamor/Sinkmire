# Accuracy

How often Sinkmire reacts to someone it shouldn't, and how much attack traffic it notices.

## On other people's data

The number that matters: requests nobody wrote with Sinkmire in mind, scored on a half that was never looked at while improving the rules ([`tests/accuracy/external.py`](../tests/accuracy/external.py)). One request per client, so nothing is helped by an earlier hit.

| | requests | 0.11.0 | 0.12.0 |
|---|---:|---:|---:|
| **Attack payloads noticed** (SecLists: SQL injection, login bypass, XSS, file paths, command injection, XXE, SSI, templates) | 1,834 | 54% | **92%** |
| &nbsp;&nbsp;of those, acted on at the first request | | 34% | **90%** |
| Sensitive paths noticed at the first request (SecLists quickhits) | 1,322 | 22% | **57%** |
| OWASP Core Rule Set test cases noticed | 1,011 | 12% | **42%** |
| Wrongly acted on: technical writing (MDN, Rust book, shell examples) | 2,982 | 0.2% | **0.1%** |
| Wrongly acted on: ordinary prose | 4,526 | 0% | **0.02%** (1) |
| Wrongly acted on: dead links to a documentation site | 996 | 0% | **0%** |

By kind, acted on at once: XSS 96%, command injection 96%, login bypass 92%, file paths 90%, XXE 85%, SQL injection 80%, SSI 100%, templates 9% (that list is mostly variable names and comments).

What is still missed, and why: the payload lists contain comments, plain passwords and bare words. The OWASP tests check a firewall's rules one token at a time (`SIN(`, `java.io.File`, `while(Infinity)`); Sinkmire deliberately ignores a lone token, because it also appears in ordinary requests and a real attack never stops at one. Sinkmire is a decoy, not a firewall: it doesn't need to stop every request, it needs to recognise the client. A path scanner that avoids every known name is still caught by its behaviour: 25 missing pages in a minute with almost nothing found.

Up to 0.11.0 this page quoted 99%. That was measured on the set below, which the rules had been tuned on, and did not hold for other people's payloads.

## On the built-in set

A regression test, not an estimate: it was used to write the rules.

| | 0.10.0 | 0.11.0 | 0.12.0 |
|---|---:|---:|---:|
| Normal clients flagged (false alarms) | 11 of 57 | 0 of 57 | **0 of 57** |
| Attack requests noticed | 54% | 99% | **99% (129 of 130)** |

**Normal traffic** (57 clients, 331 requests): browsers loading pages and assets; searches that look like attacks ("&lt;script&gt; tag", "or 1=1 sql lesson", "salt & vinegar; crisps", "C:\Users", "{{handlebars}}"); logins, orders, password-reset and OAuth links; an editor saving an article about SQL and shell commands; a Stripe webhook; Googlebot, Bingbot, link previews, an uptime monitor, a `curl` health check, `python-httpx` and Go clients, feed readers, Let's Encrypt, ChatGPT fetching a page, and `/.well-known/` files.

**Attack traffic** (28 clients, 130 requests): 49 exposure probes (`.env`, `.git`, backups, `server-status`, `web.config`, `.DS_Store`, router and VPN admin paths, `phpunit eval-stdin`...); SQL injection (union, time-based, error-based, stacked, comment), XSS (event handlers, `srcdoc`, entity-encoded), path traversal (encoded, doubled, Windows), Log4Shell (incl. nested lookups), command injection (newline, `${IFS}`), SSTI (Jinja internals, `#{}`), SSRF (decimal, hex and IPv6 forms of the metadata address, `gopher://`, `file://`), NoSQL operators, prototype pollution, CRLF, XXE, Java and PHP deserialization, Struts OGNL, Spring4Shell, ThinkPHP; payloads in JSON bodies, forms and headers (Shellshock, Log4Shell in `Referer`, the Next.js `x-middleware-subrequest` bypass); scanner user agents; and double-encoded, mixed-case and whitespace-substituted variants.

The one miss is a spoofed `X-Forwarded-Host`, left alone on purpose: real proxies send it too.

## How it decides

- **One value at a time.** The request is taken apart into parameters, form fields and JSON strings; an attack lives in one of them.
- **Disguises come off first:** repeated percent-encoding, `\u0027`, HTML entities, overlong UTF-8, full-width letters, SQL comments inside words, shell quoting (`c''at${IFS}`), base64.
- **Then structure, not spellings:** a small SQL tokenizer looks for a closed quote followed by logic or a comment; the HTML rules look for a tag that runs code; the shell rules for a separator followed by a command.
- **Prose is recognised.** The same payload inside a paragraph is only a look-alike, in a form as well as in JSON.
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
python3 tests/accuracy/score.py /path/to/data_dir/events.jsonl            # the built-in set
python3 tests/accuracy/external.py /tmp/data /path/to/data_dir/events.jsonl  # other people's data (downloads 500 MB)
```

The scorer sends both traffic sets with a distinct `X-Real-IP` per client and reads `/sessions?all` from the admin address (127.0.0.1:9299 in the script).
