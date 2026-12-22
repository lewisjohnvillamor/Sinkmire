# Sending Sinkmire events to Wazuh

Sinkmire writes one JSON line per event to `/var/lib/sinkmire/events.jsonl`:

```json
{"ts":"2026-12-20T14:32:23Z","kind":"tripwire","mode":"observe","action":"would_decoy","app":"web","session":"f0d71c91aea17725","ip":"203.0.113.9","method":"GET","path":"/.git/config","detail":"decoy=git","user_agent":"curl/8.5.0"}
```

| `kind` | What happened | `action` in observe / shadow mode |
|---|---|---|
| `tripwire` | a bait path was requested | `would_decoy` / `decoy` |
| `signature` | an attack payload (SQLi, traversal, …) | `logged` / `flagged`, `absorbed` |
| `canary_reuse` | a fake key Sinkmire handed out came back | `logged` / `flagged` |
| `contain` | a client is clearly an attacker, and what its reads got | `would_contain` / `contained`, then `made_up`, `not_found`, `withheld` |
| `shadow_write` | a flagged client sent a write | `would_shadow` / `swallowed` |

## 1. Agent

`install.sh --wazuh` (or `npx sinkmire install ... --wazuh`) does this step for you, and `uninstall.sh` takes it out again. By hand: on each server that runs Sinkmire, append [`deploy/wazuh/agent-localfile.xml`](../deploy/wazuh/agent-localfile.xml) to `/var/ossec/etc/ossec.conf`, test and restart:

```bash
/var/ossec/bin/wazuh-logcollector -t && systemctl restart wazuh-agent
grep sinkmire /var/ossec/logs/ossec.log | tail -1   # "Analyzing file: '/var/lib/sinkmire/events.jsonl'"
```

The agent runs as root and can read the file. With Sinkmire in Docker, mount the container's `/var/lib/sinkmire` from the host (as in [docs/coolify.md](coolify.md), section 4b) so the file is on the host.

## 2. Manager

Copy [`deploy/wazuh/sinkmire_rules.xml`](../deploy/wazuh/sinkmire_rules.xml) to `/var/ossec/etc/rules/` (in the Docker single-node setup: `docker cp` it into the manager container, then `chown wazuh:wazuh`). Check it **before** restarting, because a broken rules file stops the manager from starting:

```bash
echo '{"kind":"tripwire","action":"would_decoy","ip":"203.0.113.9","app":"web","path":"/.git/config","integration":"sinkmire"}' \
  | /var/ossec/bin/wazuh-logtest          # expect rule 100861, level 5
/var/ossec/bin/wazuh-control restart
```

(When running `wazuh-logtest` through `docker exec`, pass `-i` or it gets no input.)

| Rule | Level | Event |
|---|---|---|
| 100861 | 5 | bait path probed |
| 100862 | 7 | attack payload |
| 100863 | 12 (emails by default) | canary key reused |
| 100864 | 3 | write that would be swallowed (observe) |
| 100865 | 8 | write swallowed (shadow) |
| 100866 | 10 | 20+ bait paths from one IP in 10 minutes |
| 100867 | 10 | 10+ attack payloads from one IP in 10 minutes |

Renumber the rules if 100860–100867 are already taken on your manager.

## 3. Check end to end

Request a bait path from outside (`curl https://your-site/.git/config`) and look for rule 100861 in `/var/ossec/logs/alerts/alerts.json` on the manager within a minute. If a Cloudflare rule blocks bait paths at the edge, the request never reaches Sinkmire: test on a hostname the rule does not cover.
