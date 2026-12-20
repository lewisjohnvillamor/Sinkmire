# Sinkmire on Coolify (Traefik in Docker)

On a plain server, nginx on the host sends traffic to Sinkmire and `install.sh` wires it up. On Coolify the proxy is a container (Traefik by default), so Sinkmire runs as a container too:

```
visitor ─► Cloudflare (optional) ─► Traefik (coolify-proxy) ─► sinkmire:8101 ─► app:3000
```

**One command:** `curl -fsSL https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download/install.sh | sudo bash -s -- --traefik --domain api.example.com` (or `npx sinkmire install --traefik --domain api.example.com`) does section 4b below for you: it finds the app behind that hostname, starts Sinkmire beside it and adds the fail-open route. Add `--cloudflare` behind Cloudflare, `--dry-run` to see the plan first. The rest of this page explains what it does and the manual alternatives.

> Status: the Sinkmire behaviour below (trusted proxies, finding the app again after a redeploy, health checks) is covered by tests. The "existing app" setup in section 4b (what `--traefik` does) runs in front of two production APIs on Coolify (Traefik v3.6), installed, uninstalled and reinstalled with `--traefik`, including the fail-open test. Sections 1 and 4 (Compose resource with the domain moved to Sinkmire) have not yet been run on a live server: try them on a non-production app first.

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

## 4b. An app that already runs in Coolify (keep its settings)

Sections 1 and 4 have you move the domain from the app to Sinkmire. For an app that is already live you can leave the app exactly as it is in Coolify and add Sinkmire beside it instead. Nothing in the app's Coolify settings changes except, for some apps, one network alias (step 2 below), and deleting one file undoes everything.

```
visitor ─► Traefik ─► [route file] ─► sinkmire:8101 ─► app
                           └─ if Sinkmire fails its health check ─► Coolify's own route to the app
```

1. **Run Sinkmire as a container on the proxy's network**, with a config file and a host directory for its events (so a log shipper on the host can read them):

   ```bash
   install -d -m 0750 -o root -g 65534 /etc/sinkmire
   install -d -m 0750 -o 65534 -g 65534 /var/lib/sinkmire
   # write /etc/sinkmire/config.toml (see section 2 and the notes below), chown root:65534, chmod 0640
   docker run -d --name sinkmire --restart unless-stopped --network coolify \
     --memory 512m --log-opt max-size=20m --log-opt max-file=3 \
     -v /etc/sinkmire:/etc/sinkmire:ro -v /var/lib/sinkmire:/var/lib/sinkmire \
     ghcr.io/lewisjohnvillamor/sinkmire:latest run -c /etc/sinkmire/config.toml
   ```

   If the app is a Compose resource, also attach Sinkmire to that resource's network (`docker network connect <network> sinkmire`) so it can use the service name.

2. **Give `upstream` a name that survives redeploys.**
   - *Compose resource:* the service name (e.g. `http://api:8382`) is stable. Use it.
   - *Single-container app (Dockerfile, Nixpacks, image):* Coolify names the container `<uuid>-<timestamp>`, so the name changes on every deploy and Sinkmire would lose the app. Add a **network alias** in the app's settings (Coolify: *Network Aliases*; database column `applications.custom_network_aliases`), redeploy once, then use `upstream = "http://<alias>:<port>"`. If you write the column directly, the value must be a JSON list such as `["my-app-api"]`: a plain string is silently ignored and the container gets no alias.

   Check from the proxy network before routing any traffic:
   `docker run --rm --network coolify --entrypoint sh ghcr.io/lewisjohnvillamor/sinkmire:latest -c 'curl -s -o /dev/null -w "%{http_code}\n" http://<alias>:<port>/'`

3. **Add the route file** [`deploy/coolify/traefik-existing-app.yaml`](../deploy/coolify/traefik-existing-app.yaml) under **Servers → your server → Proxy → Dynamic Configurations** (or as a file in `/data/coolify/proxy/dynamic/`). It differs from section 4's file in three ways:
   - `priority: 10000`, so it wins over the router Coolify generates for the same hostname. The domain stays on the app in Coolify.
   - The fallback is **Coolify's own service for the app** (`https-0-<uuid>@docker`, or `https-0-<uuid>-<service>-<id>@docker` for a Compose service; read the exact name from the app container's `traefik.http.services.*` labels). It follows redeploys by itself.
   - It reuses the compression middleware Coolify already defines for the app (e.g. `gzip@docker`), so responses stay compressed.

   List **only hostnames that have DNS records**. Traefik asks Let's Encrypt for one certificate covering every hostname in the rule, and a name without DNS makes every attempt fail (failed validations also count against Let's Encrypt's rate limits).

4. **Check it:** a page or API call answers as before, WebSockets still upgrade (`101`), and the stats count requests (`docker exec sinkmire curl -s localhost:9099/stats`). Then test fail-open: `docker stop sinkmire`, keep requesting the site (expect at most a few seconds of 502 until the health check notices), `docker start sinkmire`.

To undo, delete the route file: Traefik reloads it at once and Coolify's own route takes over.

**Config notes for this setup**

- `behind_cloudflare = true` is safe only if the server refuses web traffic that does not come from Cloudflare. Check from outside: `curl -k https://<server-ip>/` should time out or be refused.
- `trusted_proxies` must include the proxy network (Coolify uses `10.0.0.0/8` by default).
- `upstream_timeout_secs` defaults to 120. Raise it if the app has slow endpoints (reports, exports), or those requests are cut off.
- Add the server's own public IP, and any uptime monitor, to `allow_ips`: health checks that go out through Cloudflare and back count as visitors.
- Pick a `profile` and container CPU/memory limits that fit what is left on the server after the app.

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
