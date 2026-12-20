#!/usr/bin/env bash
# Sinkmire installer for an existing Ubuntu/Debian server (e.g. a DigitalOcean Droplet)
# running nginx in front of one or more apps.
#
#   sudo ./install.sh --app web=3000                    # install, observe mode, print nginx change
#   sudo ./install.sh --app web=3000 --app api=8080 --patch-nginx
#   sudo ./install.sh --app shop=4000                   # later: add another app
#   sudo ./install.sh --app web=3000 --patch-nginx --cloudflare   # sites are behind Cloudflare's proxy
#   sudo ./install.sh --app web=3000 --profile heavy    # light|standard|heavy|max (default: picked from this server's RAM)
#
# Safe by default: starts in OBSERVE mode, and nginx keeps a backup route straight
# to your app, so if Sinkmire is stopped or crashes your site keeps working.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/sinkmire
ETC=/etc/sinkmire
CFG=$ETC/config.toml
DATA=/var/lib/sinkmire
NGINX_UP=/etc/nginx/conf.d/sinkmire-upstreams.conf
APPS=()
PATCH=0
CF=0
PROFILE=""
NGINX_CF=/etc/nginx/conf.d/sinkmire-cloudflare-realip.conf
MODE=observe
SITE="$(hostname -s 2>/dev/null || hostname)"

c_ok()   { printf '\033[32m✔\033[0m %s\n' "$*"; }
c_warn() { printf '\033[33m!\033[0m %s\n' "$*"; }
c_err()  { printf '\033[31m✘\033[0m %s\n' "$*" >&2; }

# ---------- nginx helpers (also used by tests/install-nginx.sh) ----------
# Names of nginx `upstream` blocks whose servers are all 127.0.0.1:<port> or
# localhost:<port>, e.g. `upstream app { server 127.0.0.1:3000; keepalive 32; }`.
# A site that does `proxy_pass http://app;` reaches the app through such a block.
# Blocks that also list other servers (real load balancing) are left alone.
nginx_upstreams_for_port() {
  local port=$1 f; shift
  for f in "$@"; do
    # one statement per line, so `upstream x { server ...; }` on one line works too
    sed 's/[{};]/&\n/g' "$f" 2>/dev/null | awk -v p="$port" '
      match($0, /^[[:space:]]*upstream[[:space:]]+[A-Za-z0-9_.-]+/) {
        name = substr($0, RSTART, RLENGTH); sub(/^[[:space:]]*upstream[[:space:]]+/, "", name)
        inup = 1; ok = 1; n = 0; next
      }
      inup && /^[[:space:]]*server[[:space:]]/ {
        n++
        if ($0 !~ ("server[[:space:]]+(127\\.0\\.0\\.1|localhost):" p "([[:space:];]|$)")) ok = 0
      }
      inup && /}/ { if (ok && n > 0 && name !~ /^sinkmire_/) print name; inup = 0 }
    '
  done | sort -u
}

# Extended regex (no capture groups) for the proxy_pass targets that reach the
# app on <port>: the address itself plus any upstream block naming only it.
nginx_proxy_targets() {
  local port=$1; shift
  local t="127\\.0\\.0\\.1:$port|localhost:$port" u
  for u in $(nginx_upstreams_for_port "$port" "$@"); do t="$t|${u//./\\.}"; done
  printf '%s' "$t"
}

# A site file plus the files its `include` lines pull in (relative to /etc/nginx),
# so headers set in a shared include (proxy_params and the like) are seen.
nginx_site_and_includes() {
  local f=$1 root=${2:-/etc/nginx} inc g
  echo "$f"
  grep -Eo '(^|[[:space:];{])include[[:space:]]+[^;]+' "$f" 2>/dev/null | awk '{print $NF}' | while read -r inc; do
    [[ $inc == /* ]] || inc="$root/$inc"
    for g in $inc; do [[ -f $g ]] && echo "$g"; done
  done
}

# Stop here when sourced by the tests: only the helpers above are wanted.
[[ ${BASH_SOURCE[0]} != "$0" ]] && return 0

usage() { sed -n '2,14p' "$0"; exit 1; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APPS+=("$2"); shift 2 ;;
    --patch-nginx) PATCH=1; shift ;;
    --cloudflare) CF=1; shift ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --site) SITE="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) c_err "unknown option $1"; usage ;;
  esac
done
[[ $EUID -eq 0 ]] || { c_err "run with sudo"; exit 1; }
[[ ${#APPS[@]} -gt 0 || -f $CFG ]] || { c_err "give at least one --app name=port"; usage; }
[[ $MODE == observe || $MODE == shadow ]] || { c_err "--mode must be observe or shadow"; exit 1; }
if [[ -z $PROFILE ]]; then
  # pick by RAM and CPU count; "max" is only ever chosen by hand
  mem_mb=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo); cpus=$(nproc 2>/dev/null || echo 1)
  if   (( mem_mb < 1500 )); then PROFILE=light
  elif (( mem_mb < 6000 || cpus < 4 )); then PROFILE=standard
  else PROFILE=heavy; fi
  AUTO_PROFILE=" (auto: ${mem_mb} MB RAM, ${cpus} CPU)"
fi
[[ $PROFILE =~ ^(light|standard|heavy|max)$ ]] || { c_err "--profile must be light, standard, heavy or max"; exit 1; }

# ---------- binary ----------
ARCH="$(uname -m)"
if [[ -x "$DIR/bin/sinkmire-$ARCH" ]]; then
  install -m 0755 "$DIR/bin/sinkmire-$ARCH" "$BIN.new" && mv -f "$BIN.new" "$BIN"
elif REL="https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download" && t=$(mktemp -d) \
     && curl -fsSL --max-time 60 -o "$t/sinkmire-$ARCH" "$REL/sinkmire-$ARCH" 2>/dev/null \
     && curl -fsSL --max-time 30 -o "$t/SHA256SUMS" "$REL/SHA256SUMS" 2>/dev/null \
     && (cd "$t" && grep " sinkmire-$ARCH\$" SHA256SUMS | sha256sum -c --status); then
  install -m 0755 "$t/sinkmire-$ARCH" "$BIN"; rm -rf "$t"
  c_ok "downloaded release binary (checksum verified)"
elif command -v cargo >/dev/null; then
  c_warn "no prebuilt binary for $ARCH, building from source (takes a few minutes)…"
  (cd "$DIR" && cargo build --release) && install -m 0755 "$DIR/target/release/sinkmire" "$BIN"
else
  c_err "no prebuilt binary for $ARCH and cargo not installed (https://rustup.rs)"; exit 1
fi
c_ok "binary installed: $($BIN --version)"

# ---------- user + dirs ----------
id sinkmire >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sinkmire
install -d -m 0750 -o root -g sinkmire "$ETC"
install -d -m 0750 -o sinkmire -g sinkmire "$DATA"

# ---------- config ----------
if [[ ! -f $CFG ]]; then
  sed -e "s/^mode = .*/mode = \"$MODE\"/" \
      -e "s/^secret = .*/secret = \"$($BIN gen-secret)\"/" \
      -e "s/^pass_secret = .*/pass_secret = \"$($BIN gen-secret)\"/" \
      -e "s/^site_name = .*/site_name = \"$SITE\"/" \
      -e "s/^profile = .*/profile = \"$PROFILE\"/" \
      -e "s#^lure_prefix = .*#lure_prefix = \"$(shuf -n1 -e /_internal /_svc /_ops /_private /_mgmt /_backoffice /_staff /_corp /_intranet)\"#" \
      -e "s/^token_prefix = .*/token_prefix = \"$(shuf -n1 -e sk-int- svc_live_ ops_tok_ int_key_ srv_sk_ mgmt_pat_)\"/" \
      -e '/^\[\[app\]\]/,$d' \
      "$DIR/deploy/config.example.toml" > "$CFG"
  c_ok "config created: $CFG (mode=$MODE, profile=$PROFILE${AUTO_PROFILE:-})"
fi

next_port() {
  local p=8101
  while grep -q "127.0.0.1:$p\"" "$CFG" || ss -ltn "sport = :$p" | grep -q LISTEN; do p=$((p+1)); done
  echo $p
}
for spec in "${APPS[@]}"; do
  name="${spec%%=*}"; port="${spec#*=}"
  [[ $name =~ ^[a-zA-Z0-9_]+$ && $port =~ ^[0-9]+$ ]] || { c_err "bad --app '$spec' (want name=port)"; exit 1; }
  if grep -q "^name = \"$name\"" "$CFG"; then
    c_warn "app '$name' already configured, skipping"; continue
  fi
  lp=$(next_port)
  # drop the commented example app the first time, then append the real one
  printf '\n[[app]]\nname = "%s"\nlisten = "127.0.0.1:%s"\nupstream = "http://127.0.0.1:%s"\n' "$name" "$lp" "$port" >> "$CFG"
  c_ok "app '$name': nginx -> 127.0.0.1:$lp (Sinkmire) -> 127.0.0.1:$port"
done
chown root:sinkmire "$CFG"; chmod 0640 "$CFG"
$BIN check -c "$CFG" >/dev/null || { $BIN check -c "$CFG"; exit 1; }

# ---------- log rotation ----------
if [[ -d /etc/logrotate.d ]]; then
  install -m 0644 "$DIR/deploy/sinkmire.logrotate" /etc/logrotate.d/sinkmire
fi

# ---------- systemd ----------
install -m 0644 "$DIR/deploy/sinkmire.service" /etc/systemd/system/sinkmire.service
systemctl daemon-reload
systemctl enable sinkmire >/dev/null 2>&1
systemctl restart sinkmire
sleep 1
systemctl is-active --quiet sinkmire && c_ok "service running (journalctl -u sinkmire -f)" || { c_err "service failed:"; journalctl -u sinkmire -n 20 --no-pager; exit 1; }

# ---------- nginx ----------
if ! command -v nginx >/dev/null; then
  c_warn "nginx not found. Point your reverse proxy at the listen ports above, keeping a fallback to the app."
  exit 0
fi
{ echo "# generated by sinkmire install.sh — regenerate with: sinkmire nginx"; $BIN nginx -c "$CFG" | grep -v '^# .*point your'; } > "$NGINX_UP"
nginx -t 2>/dev/null || { nginx -t; c_err "nginx config test failed after adding $NGINX_UP"; rm -f "$NGINX_UP"; exit 1; }
c_ok "nginx upstreams written: $NGINX_UP"

# ---------- Cloudflare: restore the real visitor IP ----------
# nginx only trusts CF-Connecting-IP when the connection really comes from a
# Cloudflare address, so the header can't be spoofed by someone hitting the Droplet directly.
if [[ $CF -eq 1 ]]; then
  CF_BASE="${CF_IPS_BASE:-https://www.cloudflare.com}"
  tmp=$(mktemp)
  if { curl -fsS --max-time 15 "$CF_BASE/ips-v4"; echo; curl -fsS --max-time 15 "$CF_BASE/ips-v6"; echo; } > "$tmp" 2>/dev/null \
     && [[ $(grep -Ec '^[0-9a-fA-F:.]+/[0-9]+$' "$tmp") -ge 5 ]]; then
    { echo "# generated by sinkmire install.sh --cloudflare on $(date +%F) — re-run to refresh the ranges"
      grep -E '^[0-9a-fA-F:.]+/[0-9]+$' "$tmp" | sed 's/^/set_real_ip_from /; s/$/;/'
      echo "real_ip_header CF-Connecting-IP;"; } > "$NGINX_CF"
    if nginx -t 2>/dev/null; then
      systemctl reload nginx
      c_ok "Cloudflare real-IP config written: $NGINX_CF ($(grep -c set_real_ip_from "$NGINX_CF") ranges)"
    else
      rm -f "$NGINX_CF"
      c_warn "nginx rejected the Cloudflare real-IP config (you probably already set real_ip_header yourself) — skipped, nothing changed"
    fi
  else
    c_warn "could not download Cloudflare IP ranges from $CF_BASE — skipped. Re-run later with --cloudflare."
  fi
  rm -f "$tmp"
fi

mapfile -t PAIRS < <(awk -F'"' '/^name = /{n=$2} /^upstream = /{u=$2; sub("http://","",u); print n" "u}' "$CFG")
SITES=$(ls /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf 2>/dev/null | grep -v sinkmire-upstreams || true)

if [[ $PATCH -eq 1 ]]; then
  BK="$ETC/nginx-backup-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$BK"
  changed=0; BACKED=(); need_restart=0
  for pair in "${PAIRS[@]}"; do
    name="${pair%% *}"; hp="${pair#* }"; port="${hp##*:}"
    # shellcheck disable=SC2086
    targets=$(nginx_proxy_targets "$port" $(for f in $SITES; do readlink -f "$f"; done))
    for u in $(nginx_upstreams_for_port "$port" $(for f in $SITES; do readlink -f "$f"; done)); do
      c_ok "nginx upstream '$u' only points at port $port: its proxy_pass lines move to sinkmire_$name (the block itself is left in place, unused)"
    done
    for f in $SITES; do
      real="$(readlink -f "$f")"
      if grep -Eq "proxy_pass[[:space:]]+http://($targets)(/[^;]*)?;" "$real"; then
        if [[ ! " ${BACKED[*]} " == *" $real "* ]]; then
          cp -a "$real" "$BK/$(basename "$real")"; BACKED+=("$real"); echo "$real" >> "$BK/manifest"
        fi
        sed -E -i "s#proxy_pass([[:space:]]+)http://($targets)(/[^;]*)?;#proxy_pass\1http://sinkmire_$name\3;#" "$real"
        # shellcheck disable=SC2046
        if ! grep -qiE 'X-Real-IP|X-Forwarded-For' $(nginx_site_and_includes "$real"); then
          if ! grep -q 'proxy_set_header' "$real"; then
            sed -E -i "s#(proxy_pass[[:space:]]+http://sinkmire_$name[^;]*;)#\1 proxy_set_header X-Real-IP \$remote_addr;#" "$real"
            c_ok "added X-Real-IP header in $real"
          else
            c_warn "$real sets proxy headers but no X-Real-IP. Add inside the location:  proxy_set_header X-Real-IP \$remote_addr;"
            c_warn "  (until then Sinkmire can't tell visitors apart and will only log, never flag)"
          fi
        fi
        sn=$(grep -Eo 'server_name[[:space:]]+[^;]+' "$real" | head -1 | awk '{for(i=2;i<=NF;i++) if($i!="_" && $i!~/^www\./){print $i; exit}}')
        if [[ -n $sn ]] && ! awk -v n="$name" -F'"' '/^name = /{c=($2==n)} c && /^public_host = "[^"]/{f=1} END{exit !f}' "$CFG"; then
          awk -v n="$name" -v h="$sn" -F'"' '{print} /^name = /{if($2==n) print "public_host = \"" h "\""}' "$CFG" > "$CFG.tmp" && mv "$CFG.tmp" "$CFG"
          chown root:sinkmire "$CFG"; chmod 0640 "$CFG"; need_restart=1
        fi
        c_ok "patched $real -> sinkmire_$name"; changed=1
      fi
    done
  done
  [[ $need_restart -eq 1 ]] && systemctl restart sinkmire
  if [[ $changed -eq 0 ]]; then
    c_warn "no 'proxy_pass http://127.0.0.1:<port>;' (or upstream block for that port) found to patch — edit manually (below)"
  elif nginx -t 2>/dev/null; then
    systemctl reload nginx && c_ok "nginx reloaded (backup of originals: $BK)"
  else
    nginx -t || true
    for f in "${BACKED[@]}"; do cp -a "$BK/$(basename "$f")" "$f"; done
    c_err "nginx test failed — originals restored from $BK"; exit 1
  fi
else
  echo
  echo "Last step — in each site's nginx location, change proxy_pass to the Sinkmire upstream:"
  for pair in "${PAIRS[@]}"; do echo "   proxy_pass http://${pair#* };   →   proxy_pass http://sinkmire_${pair%% *};"; done
  echo "and make sure that location has:  proxy_set_header X-Real-IP \$remote_addr;"
  echo "then: sudo nginx -t && sudo systemctl reload nginx"
  echo "(or re-run this installer with --patch-nginx to do it automatically, with backup + rollback)"
fi

echo
c_ok "done. mode=$(awk -F'"' '/^mode =/{print $2}' "$CFG")"
echo "   stats:      curl -s localhost:9099/stats"
echo "   test:       curl -s http://YOUR_DOMAIN/.env   (observe mode: your app answers, event is logged)"
echo "   go live:    sudo sed -i 's/^mode = .*/mode = \"shadow\"/' $CFG && sudo systemctl restart sinkmire"
echo "   alerts:     edit [alerts] in $CFG"
