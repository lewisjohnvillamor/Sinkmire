# Sinkmire on Coolify (Traefik in Docker)

On a plain server, nginx on the host sends traffic to Sinkmire and `install.sh` wires it up. On Coolify the proxy is a container (Traefik by default), so Sinkmire runs as a container too:

```
visitor ─► Cloudflare (optional) ─► Traefik (coolify-proxy) ─► sinkmire:8101 ─► app:3000
```

> Status: the Sinkmire behaviour below (trusted proxies, finding the app again after a redeploy, health checks) is covered by tests. The Coolify and Traefik wiring has not yet been run on a live Coolify server. Try it on a non-production app first.

## 1. Deploy Sinkmire next to the app

Use [`deploy/coolify/docker-compose.yml`](../deploy/coolify/docker-compose.yml) as a Docker Compose resource in Coolify, with your app as the second service.

- Give the **domain to the `sinkmire` service** (port 8101). The app gets no public domain; it is only reachable through Sinkmire.
- Set `SINKMIRE_SECRET` in the resource's environment variables (`openssl rand -hex 32`).
- Set `upstream` to the app's service name and port, and `public_host` to your domain.

Coolify then generates the normal Traefik route to Sinkmire by itself. Nothing is edited by hand, so a Coolify update has nothing to undo.

If the app is a separate Coolify resource rather than part of the same Compose file, put both on the same Docker network and use the app's container name as the `upstream` host. Check the name in Coolify; it differs per install.

## 2. Tell Sinkmire which proxy to believe

In Docker, every request reaches Sinkmire from Traefik's container address. `trusted_proxies` lists the address ranges whose `X-Real-Ip` / `X-Forwarded-For` headers Sinkmire believes, so it can tell visitors apart.

```toml
trusted_proxies = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

Narrow this to your proxy network if you know it. If a request arrives with no usable client address, Sinkmire still serves decoys on bait paths but **never flags** it, so one attacker can't get every visitor's writes swallowed. Watch `unidentified_client_ip` in the stats: it should stay near zero.

**Behind Cloudflare:** by default Traefik reports Cloudflare's address as the visitor. Either add Cloudflare's ranges to Traefik's `forwardedHeaders.trustedIPs` (then `X-Forwarded-For` carries the real visitor), or set `behind_cloudflare = true` so Sinkmire reads `CF-Connecting-IP`. Only use the second option if the server's firewall accepts web traffic from Cloudflare alone, otherwise that header can be forged.

## 3. Redeploys

`upstream = "http://app:3000"` is looked up by name, at most every 5 seconds, and again immediately if the app stops answering. When Coolify redeploys the app and it gets a new container address, Sinkmire follows without a restart.

## 4. Fail-open (optional)

With the setup above, if the Sinkmire container is down, the site is down until Docker restarts it (`restart: unless-stopped`). To make Traefik fall back to the app instead, use [`deploy/coolify/traefik-failover.yaml`](../deploy/coolify/traefik-failover.yaml):

1. Set a random `health_path` in Sinkmire's config, e.g. `health_path = "/_hc-6b1f0c93a7e2"`.
2. Add the file under **Servers → your server → Proxy → Dynamic Configurations**, with your hostname, service names and the same health path.
3. Remove the domain from the `sinkmire` service in Coolify, so the file's router is the only one for that hostname.

This is file-based proxy configuration, which Coolify keeps separate from the labels it generates.

## 5. Checking on it

The admin endpoints listen on `127.0.0.1:9099` inside the container:

```bash
docker exec <sinkmire-container> sinkmire health && echo healthy
docker exec <sinkmire-container> curl -s localhost:9099/stats
docker logs <sinkmire-container>            # one JSON line per event
```

Start in `observe` mode, read the events for a few days, add your monitors to `allow_ips`, then switch to `shadow`.

## Cloudflare rules and Sinkmire together

If a Cloudflare rule already blocks probes for `/.env` and friends, those requests never reach Sinkmire. That's fine: the two are layers. Sinkmire still covers attack payloads sent to real pages, anything that reaches the server without passing through Cloudflare, and everything if the rule is ever off. If you would rather see and trap those probes, exclude this hostname from the rule.
