# Using Sinkmire with any reverse proxy

Sinkmire speaks plain HTTP on a local port. Anything that can forward requests to `127.0.0.1:8101` can sit in front of it. The pattern is always the same:

1. The proxy sends traffic to **Sinkmire** (`127.0.0.1:8101`), and Sinkmire forwards normal requests to your app (`127.0.0.1:3000`).
2. The proxy keeps the **app as a backup**, used only when Sinkmire is down, so a Sinkmire failure never takes the site down.
3. The proxy passes the **visitor's address** in `X-Real-IP` or `X-Forwarded-For`.

| Proxy | Setup | Status |
|---|---|---|
| nginx | automatic: `install.sh --patch-nginx` | tested |
| HAProxy | snippet below | tested |
| Apache httpd | snippet below | tested |
| Traefik / Coolify | [coolify.md](coolify.md) | Sinkmire side tested; not yet run on a live Coolify server |
| Caddy | snippet below | not yet tested |

For the proxies without an installer, install the binary and service with `sudo ./install.sh --app web=3000` (it skips the nginx step when nginx isn't there), then add the snippet.

Health checks below use `health_path`. Set a hard-to-guess one in `/etc/sinkmire/config.toml`:

```toml
health_path = "/_hc-6b1f0c93a7e2"
```

## HAProxy

```haproxy
backend site
    option httpchk GET /_hc-6b1f0c93a7e2
    option forwardfor
    http-request set-header X-Real-IP %[src]
    server sinkmire 127.0.0.1:8101 check inter 2s fall 1 rise 1
    server app      127.0.0.1:3000 backup
```

## Apache httpd

Needs `proxy`, `proxy_http`, `proxy_balancer`, `lbmethod_byrequests` and `headers` (`a2enmod …`).

```apache
<Proxy "balancer://site">
    BalancerMember "http://127.0.0.1:8101" retry=5
    BalancerMember "http://127.0.0.1:3000" status=+H
</Proxy>
ProxyPreserveHost On
RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"
ProxyPass        "/" "balancer://site/"
ProxyPassReverse "/" "balancer://site/"
```

`status=+H` makes the app a hot standby: it only receives traffic while Sinkmire is unreachable.

## Caddy

```caddyfile
example.com {
    reverse_proxy 127.0.0.1:8101 127.0.0.1:3000 {
        lb_policy first
        health_uri /_hc-6b1f0c93a7e2
        health_interval 5s
        fail_duration 10s
        header_up X-Real-IP {remote_host}
    }
}
```

`lb_policy first` always picks the first healthy upstream, so the app is used only while Sinkmire is down.

## Proxy on another machine or in a container

Sinkmire believes client-address headers only from localhost unless you list the proxy in `trusted_proxies`. Set `listen = "0.0.0.0:8101"` and firewall that port to the proxy.

```toml
trusted_proxies = ["10.0.0.5"]        # or the proxy's network, e.g. "172.16.0.0/12"
```

## What it does not fit

- **No reverse proxy at all.** Sinkmire does not handle TLS, so it should not face the internet directly. Put any of the proxies above in front.
- **PHP or static sites served straight by nginx/Apache** (no `proxy_pass`). Move the site to a local port and proxy to it, then put Sinkmire in between.
- **Serverless and edge hosting** (Cloudflare Workers/Pages, Vercel, Netlify). There is no server to run it on.
- **Windows / IIS.** Sinkmire is built for Linux.
