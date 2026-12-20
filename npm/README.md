# sinkmire (npm installer)

Installs [Sinkmire](https://github.com/lewisjohnvillamor/sinkmire), a deception reverse proxy, on the Linux server you run it on. The package contains only a small script: it downloads the installer from the GitHub release with the same version, checks it against the release's SHA-256 sums and runs it as root.

```bash
# nginx on the host, app on 127.0.0.1:3000
npx sinkmire install --app web=3000 --patch-nginx

# Coolify / Traefik in Docker: protect the app served at api.example.com
npx sinkmire install --traefik --domain api.example.com --cloudflare

npx sinkmire configure --mode shadow   # change settings later
npx sinkmire status                    # counters
npx sinkmire uninstall                 # remove; the proxy goes straight back to the app
```

Everything starts in observe mode (log only). See the [main README](https://github.com/lewisjohnvillamor/sinkmire#readme) for what Sinkmire does and every option.
