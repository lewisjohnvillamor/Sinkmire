#!/usr/bin/env bash
# Tests for the nginx helpers in install.sh (no root, no nginx needed):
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

[[ $fails -eq 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
