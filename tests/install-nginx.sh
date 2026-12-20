#!/usr/bin/env bash
# Tests for the helpers in install.sh (no root, no nginx or Docker needed):
#   bash tests/install-nginx.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../install.sh
source "$here/../install.sh"

fails=0
check() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/nginx/sites-available"

# A site that reaches its app through a named upstream, with the proxy headers
# in a shared include (the layout that --patch-nginx used to miss).
cat > "$t/nginx/app_proxy_params" <<'NGX'
proxy_http_version 1.1;
proxy_set_header X-Real-IP $remote_addr;
NGX
cat > "$t/nginx/sites-available/site" <<'NGX'
upstream app_backend {
    server 127.0.0.1:3000;
    keepalive 32;
}
upstream app.v2 { server localhost:3000 max_fails=1; }
upstream balanced {
    server 127.0.0.1:3000;
    server 10.0.0.7:3000;
}
upstream other_port { server 127.0.0.1:30001; }
upstream sinkmire_web { server 127.0.0.1:8101; server 127.0.0.1:3000 backup; }
server {
    location = / { proxy_pass http://app_backend; include app_proxy_params; }
    location /v2/ { proxy_pass http://app.v2/v2/; }
    location /lb { proxy_pass http://balanced; }
    location /x { proxy_pass http://app_backend_x; }
    location /direct { proxy_pass http://127.0.0.1:3000; }
    location /other { proxy_pass http://127.0.0.1:30001; }
}
NGX
site="$t/nginx/sites-available/site"

check "upstreams that only point at the port" "$(nginx_upstreams_for_port 3000 "$site" | tr '\n' ' ')" "app.v2 app_backend "
check "no upstreams for an unused port" "$(nginx_upstreams_for_port 4000 "$site")" ""
check "no files, no output" "$(nginx_upstreams_for_port 3000)" ""

targets=$(nginx_proxy_targets 3000 "$site")
check "targets" "$targets" '127\.0\.0\.1:3000|localhost:3000|app\.v2|app_backend'

# The same substitution install.sh --patch-nginx runs.
sed -E "s#proxy_pass([[:space:]]+)http://($targets)(/[^;]*)?;#proxy_pass\1http://sinkmire_web\3;#" "$site" > "$t/patched"
check "named upstream patched" "$(grep -c 'location = / { proxy_pass http://sinkmire_web; include' "$t/patched")" 1
check "path kept on dotted upstream" "$(grep -c 'proxy_pass http://sinkmire_web/v2/;' "$t/patched")" 1
check "direct address patched" "$(grep -c 'location /direct { proxy_pass http://sinkmire_web;' "$t/patched")" 1
check "load-balanced upstream untouched" "$(grep -c 'proxy_pass http://balanced;' "$t/patched")" 1
check "longer upstream name untouched" "$(grep -c 'proxy_pass http://app_backend_x;' "$t/patched")" 1
check "other port untouched" "$(grep -c 'proxy_pass http://127.0.0.1:30001;' "$t/patched")" 1

check "includes are followed" "$(nginx_site_and_includes "$site" "$t/nginx" | tr '\n' ' ')" "$site $t/nginx/app_proxy_params "
# shellcheck disable=SC2046
if grep -qiE 'X-Real-IP|X-Forwarded-For' $(nginx_site_and_includes "$site" "$t/nginx"); then found=yes; else found=no; fi
check "X-Real-IP found in an include" "$found" yes

# ---------- patch + exact restore ----------
cp "$site" "$t/orig"
cp "$site" "$t/work"
nginx_patch_file "$t/work" web "$targets"
check "patched line keeps what follows it" "$(grep -c 'location = / { proxy_pass http://sinkmire_web; include app_proxy_params; } # sinkmire-was: app_backend$' "$t/work")" 1
check "patched path line records the target" "$(grep -c 'proxy_pass http://sinkmire_web/v2/; } # sinkmire-was: app.v2$' "$t/work")" 1
check "direct address recorded" "$(grep -c '# sinkmire-was: 127.0.0.1:3000$' "$t/work")" 1
nginx_restore_file "$t/work" web 127.0.0.1:3000
check "restore gives back the original file" "$(diff -q "$t/orig" "$t/work" >/dev/null && echo same || diff "$t/orig" "$t/work")" same

# with the X-Real-IP header added by the installer
printf 'server {\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n    }\n}\n' > "$t/plain"
cp "$t/plain" "$t/plainwork"
nginx_patch_file "$t/plainwork" web "$(nginx_proxy_targets 3000 "$t/plainwork")" 1
check "header added and marked" "$(grep -c 'proxy_pass http://sinkmire_web; proxy_set_header X-Real-IP $remote_addr; # sinkmire-was: 127.0.0.1:3000 +xrealip$' "$t/plainwork")" 1
nginx_restore_file "$t/plainwork" web 127.0.0.1:3000
check "restore removes the added header" "$(diff -q "$t/plain" "$t/plainwork" >/dev/null && echo same || diff "$t/plain" "$t/plainwork")" same

# lines patched by an older installer (no comment) go back to the app address
printf '        proxy_pass http://sinkmire_web/x/;\n' > "$t/legacy"
nginx_restore_file "$t/legacy" web 127.0.0.1:3000
check "legacy line restored to the app address" "$(cat "$t/legacy")" '        proxy_pass http://127.0.0.1:3000/x/;'

# ---------- config edits ----------
printf 'mode = "observe"\nsecret = "x"\n\n[alerts]\nkind = "none"\n\n[[app]]\nname = "web"\n' > "$t/cfg"
cfg_set_top "$t/cfg" mode '"shadow"'
cfg_set_top "$t/cfg" behind_cloudflare true
check "existing key replaced" "$(grep -c '^mode = "shadow"$' "$t/cfg")" 1
check "new key lands above the first section" "$(awk '/^behind_cloudflare = true$/{print NR}; /^\[alerts\]$/{print NR}' "$t/cfg" | tr "\n" " ")" "4 5 "
check "sections untouched" "$(tail -2 "$t/cfg" | tr '\n' '|')" '[[app]]|name = "web"|'

# ---------- Traefik / Coolify labels ----------
cat > "$t/labels" <<'LBL'
coolify.managed=true
traefik.enable=true
traefik.http.middlewares.gzip.compress=true
traefik.http.middlewares.redirect-to-https.redirectscheme.scheme=https
traefik.http.routers.http-0-abc123.entryPoints=http
traefik.http.routers.http-0-abc123.middlewares=redirect-to-https
traefik.http.routers.http-0-abc123.rule=Host(`api.example.com`) && PathPrefix(`/`)
traefik.http.routers.https-0-abc123.entryPoints=https
traefik.http.routers.https-0-abc123.middlewares=gzip
traefik.http.routers.https-0-abc123.rule=Host(`api.example.com`) && PathPrefix(`/`)
traefik.http.routers.https-0-abc123.tls=true
traefik.http.routers.https-0-abc123.tls.certresolver=letsencrypt
traefik.http.routers.https-1-abc123.rule=Host(`other.example.com`) && PathPrefix(`/`)
traefik.http.routers.https-1-abc123.tls=true
traefik.http.services.http-0-abc123.loadbalancer.server.port=3301
traefik.http.services.https-0-abc123.loadbalancer.server.port=3301
LBL
r=$(traefik_router_for_host api.example.com < "$t/labels")
check "HTTPS router chosen for the host" "$r" https-0-abc123
check "no router for an unknown host" "$(traefik_router_for_host nope.example.com < "$t/labels")" ""
check "middlewares" "$(traefik_label routers "$r" middlewares < "$t/labels")" gzip
check "cert resolver" "$(traefik_label routers "$r" tls.certresolver < "$t/labels")" letsencrypt
svc=$(traefik_service_for_router "$r" < "$t/labels")
check "service named like the router" "$svc" https-0-abc123
check "service port" "$(traefik_label services "$svc" loadbalancer.server.port < "$t/labels")" 3301
printf 'traefik.http.routers.web.rule=Host(`a.example.com`)\ntraefik.http.routers.web.service=websvc\n' > "$t/labels2"
check "explicit service label wins" "$(traefik_service_for_router web < "$t/labels2")" websvc

check "compose service alias preferred" "$(pick_stable_alias api-abc123-20261220T083331 api api-abc123-20261220T083331 api)" api
check "custom alias accepted" "$(pick_stable_alias abc123-20261220T144704 '' abc123-20261220T144704 my-app-api)" my-app-api
check "Compose service named like the timestamped container is skipped" "$(pick_stable_alias abc123-20261220T144704 abc123-20261220T144704 abc123-20261220T144704 my-app-api)" my-app-api
check "only timestamped names: none stable" "$(pick_stable_alias abc123-20261220T144704 '' abc123-20261220T144704 0123456789ab)" ""

[[ $fails -eq 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
