#!/usr/bin/env bash
# Sinkmire installer for a Linux server, in front of one or more web apps.
#
# One command, nothing to clone or build:
#
#   # nginx on the host, app on 127.0.0.1:3000
#   curl -fsSL https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download/install.sh \
#     | sudo bash -s -- --app web=3000 --patch-nginx
#
#   # Coolify / Traefik in Docker: protect the app served at api.example.com
#   curl -fsSL https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download/install.sh \
#     | sudo bash -s -- --traefik --domain api.example.com
#
# Or: npx sinkmire install ...   or, from a clone:  sudo ./install.sh ...
# Run it again with other options to change an existing install (e.g. --mode shadow).
#
# Safe by default: starts in OBSERVE mode, and the proxy keeps a backup route
# straight to your app, so if Sinkmire is stopped or crashes your site keeps working.
set -euo pipefail

usage() {
  cat <<'USAGE'
Sinkmire installer

  sudo ./install.sh --app name=port [--app ...] [--patch-nginx] [options]   nginx on the host
  sudo ./install.sh --traefik --domain host [options]                         Coolify / Traefik in Docker
  sudo ./install.sh [options]          change an existing install (mode, profile, allow list...)
  sudo ./install.sh --status           counters of the running install

  --app name=port     an app to protect; repeat for more (with --traefik: just a name)
  --patch-nginx       point your nginx sites at Sinkmire (backup, test, automatic rollback)
  --traefik           run Sinkmire as a container beside a Coolify/Traefik app (alias: --coolify)
  --domain host       the app's public hostname (required with --traefik; used inside decoys)
  --upstream url      with --traefik: the app address to use instead of the one detected
  --image ref         with --traefik: container image (default: this release's image)
  --cloudflare        the sites are behind Cloudflare's proxy: use the real visitor IP
  --allow-ip addr     an IP or CIDR that skips every check; repeatable
  --profile name      light | standard | heavy | max
  --mode name         observe (default) | shadow
  --upstream-timeout  seconds to wait for the app (default 120)
  --site name         a name for decoys to use
  --auto-update       install new patch releases (bug fixes) by itself, checked weekly;
                      --auto-update=minor for feature releases too, --no-auto-update to stop
  --wazuh             let this server's Wazuh agent read the event log
  --dry-run           show what would change, change nothing

Update: run the same command again with no options. The new version must
accept your config before it replaces the old one, and if it does not come up
healthy the previous version is put back.
USAGE
  exit 1
}

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/sinkmire
ETC=/etc/sinkmire
CFG=$ETC/config.toml
DATA=/var/lib/sinkmire
NGINX_UP=/etc/nginx/conf.d/sinkmire-upstreams.conf
STATE=$ETC/install.state
CONTAINER=sinkmire
SINKMIRE_VERSION=""   # set by the release workflow; picks the matching container image
TRAEFIK=0; WAZUH=0; DRY=0; STATUS=0; MODE_SET=0; PROFILE_SET=0
UPSTREAM=""; UP_TIMEOUT=""; IMAGE=""
AUTO_UPDATE=""; AUTO_RUN=0; FETCH_LATEST=0; EXPECT=""
REL="${SINKMIRE_RELEASE_BASE:-https://github.com/lewisjohnvillamor/sinkmire/releases/latest/download}"
ORIG_ARGS=("$@")
APPS=()
ALLOW=()
DOMAIN=""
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

# Point the proxy_pass lines of one site file that reach <targets> at
# sinkmire_<name>. The original target is kept in a comment at the end of the
# line ("# sinkmire-was: <target>") so uninstall.sh can put back exactly what
# was there, named upstream blocks included. With add_header=1 an
# X-Real-IP header is added after the proxy_pass and marked "+xrealip".
nginx_patch_file() {
  local f=$1 name=$2 targets=$3 add_header=${4:-0}
  if [[ $add_header -eq 1 ]]; then
    sed -E -i "s#proxy_pass([[:space:]]+)http://($targets)(/[^;]*)?;(.*)\$#proxy_pass\1http://sinkmire_$name\3; proxy_set_header X-Real-IP \$remote_addr;\4 \# sinkmire-was: \2 +xrealip#" "$f"
  else
    sed -E -i "s#proxy_pass([[:space:]]+)http://($targets)(/[^;]*)?;(.*)\$#proxy_pass\1http://sinkmire_$name\3;\4 \# sinkmire-was: \2#" "$f"
  fi
}

# Undo nginx_patch_file for sinkmire_<name>. Lines patched by older installers
# (no "sinkmire-was" comment) go back to <fallback> (the app's host:port).
nginx_restore_file() {
  local f=$1 name=$2 fallback=$3
  sed -E -i \
    -e "s#(http://sinkmire_$name[^;]*;) proxy_set_header X-Real-IP \\\$remote_addr;(.*) \\+xrealip\$#\1\2#" \
    -e "s#http://sinkmire_$name(/[^;]*)?;(.*) \# sinkmire-was: ([^ ]+)\$#http://\3\1;\2#" \
    -e "s#http://sinkmire_$name([/;])#http://$fallback\1#" "$f"
}

# Set a top-level key in a Sinkmire config (above the first [section]), adding
# it there if it is missing. <value> is written as is: quote strings yourself.
cfg_set_top() {
  local f=$1 key=$2 value=$3
  awk -v k="$key" -v v="$value" '
    BEGIN { done = 0 }
    !done && /^\[/ { print k " = " v; done = 1 }
    !done && $0 ~ "^" k " = " { print k " = " v; done = 1; next }
    { print }
    END { if (!done) print k " = " v }
  ' "$f" > "$f.tmp" && cat "$f.tmp" > "$f" && rm -f "$f.tmp"
}

# ---------- Traefik / Coolify helpers ----------
# They read Docker labels as "key=value" lines on stdin
# (docker inspect -f '{{range $k,$v := .Config.Labels}}{{$k}}={{$v}}{{"\n"}}{{end}}').

# The router whose rule serves <host>; an HTTPS router (tls=true, or an
# https/websecure entry point) wins over a plain-HTTP redirect router.
traefik_router_for_host() {
  awk -v h="$1" -F= '
    /^traefik\.http\.routers\.[^.]+\.rule=/ {
      split($1, k, "."); r = k[4]; v = substr($0, index($0, "=") + 1)
      if (index(v, "`" h "`") || index(v, "\"" h "\"")) cand[r] = 1
    }
    /^traefik\.http\.routers\.[^.]+\.tls=true$/ { split($1, k, "."); tls[k[4]] = 1 }
    /^traefik\.http\.routers\.[^.]+\.entrypoints=/ { split($1, k, "."); if ($2 ~ /https|websecure/) tls[k[4]] = 1 }
    END {
      for (r in cand) if (tls[r]) { print r; exit }
      for (r in cand) { print r; exit }
    }
  '
}

# Value of label traefik.http.<kind>.<name>.<suffix> (kind: routers or services).
traefik_label() {
  local kind=$1 name=$2 suffix=$3
  awk -v p="traefik.http.$kind.$name.$suffix=" 'index($0, p) == 1 { print substr($0, length(p) + 1); exit }'
}

# The service a router sends to: its explicit service label, else the service
# with the router's own name (how Coolify labels its apps).
traefik_service_for_router() {
  local r=$1 labels svc
  labels=$(cat)
  svc=$(printf '%s\n' "$labels" | traefik_label routers "$r" service)
  if [[ -z $svc ]] && printf '%s\n' "$labels" | grep -q "^traefik\.http\.services\.$r\."; then svc=$r; fi
  printf '%s' "$svc"
}

# A network alias that survives redeploys: the Compose service name if the
# container answers to it, else any alias that is not the container's own
# (timestamped) name or id. Prints nothing if there is none.
pick_stable_alias() {
  local cname=$1 svc=$2 a; shift 2
  unstable() { [[ $1 == "$cname" || $1 =~ ^[0-9a-f]{12}$ || $1 =~ -[0-9]{8}T[0-9]{6}$ ]]; }
  # (Coolify runs single-container apps through Compose with the service named
  # after the timestamped container, so the service name is not always stable.)
  if [[ -n $svc ]] && ! unstable "$svc"; then
    for a in "$@"; do [[ $a == "$svc" ]] && { echo "$a"; return; }; done
  fi
  for a in "$@"; do unstable "$a" || { echo "$a"; return; }; done
}

# Stop here when sourced by the tests: only the helpers above are wanted.
if (return 0 2>/dev/null); then return 0; fi

die() { c_err "$*"; exit 1; }
state_set() { touch "$STATE"; grep -v "^$1=" "$STATE" > "$STATE.tmp" || true; echo "$1=$2" >> "$STATE.tmp"; mv "$STATE.tmp" "$STATE"; }
state_get() { [[ -f $STATE ]] && sed -n "s/^$1=//p" "$STATE" | tail -1; }
gen_secret() { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APPS+=("$2"); shift 2 ;;
    --patch-nginx) PATCH=1; shift ;;
    --traefik|--coolify) TRAEFIK=1; shift ;;
    --cloudflare) CF=1; shift ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --allow-ip) ALLOW+=("$2"); shift 2 ;;
    --profile) PROFILE="$2"; PROFILE_SET=1; shift 2 ;;
    --mode) MODE="$2"; MODE_SET=1; shift 2 ;;
    --site) SITE="$2"; shift 2 ;;
    --upstream) UPSTREAM="$2"; shift 2 ;;
    --upstream-timeout) UP_TIMEOUT="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --wazuh) WAZUH=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --auto-update|--auto-update=patch) AUTO_UPDATE="patch"; shift ;;
    --auto-update=minor) AUTO_UPDATE=minor; shift ;;
    --no-auto-update) AUTO_UPDATE=off; shift ;;
    --auto-update-run) AUTO_RUN=1; shift ;;
    --expect-version) EXPECT="$2"; shift 2 ;;
    --status) STATUS=1; shift ;;
    -h|--help) usage ;;
    *) c_err "unknown option $1"; usage ;;
  esac
done
[[ $EUID -eq 0 ]] || die "run with sudo"

# ---------- --status: counters of the running install ----------
if [[ $STATUS -eq 1 ]]; then
  if command -v docker >/dev/null && [[ -n $(docker ps -q -f name=^/$CONTAINER\$ 2>/dev/null) ]]; then
    docker exec "$CONTAINER" curl -s localhost:9099/stats
  else
    curl -s localhost:9099/stats || die "Sinkmire is not running here"
  fi
  echo; exit 0
fi

# A re-run (to update or change settings) follows the kind of the first
# install: a container behind Traefik must never fall through to the host
# install (systemd service, nginx edits).
if [[ $TRAEFIK -eq 0 && $(state_get KIND) == traefik ]]; then
  TRAEFIK=1
  [[ -n $DOMAIN ]] || DOMAIN=$(state_get DOMAIN)
  [[ -n $DOMAIN ]] || die "Sinkmire runs here as a container behind Traefik: re-run with --traefik --domain <your app's hostname>"
fi
[[ $AUTO_RUN -eq 0 || $(state_get KIND) == host ]] || die "automatic updates are only for host installs"

# ---------- scheduled update check (--auto-update) ----------
# Patch releases (0.8.1 -> 0.8.2) are bug fixes and are installed; feature
# releases only with --auto-update=minor, otherwise they are logged for a person.
if [[ $AUTO_RUN -eq 1 ]]; then
  note() { echo "$*"; command -v logger >/dev/null && logger -t sinkmire-update "$*"; true; }
  installed=$("$BIN" --version 2>/dev/null | awk '{print $2}')
  latest=$(curl -fsSL --max-time 30 "$REL/install.sh" 2>/dev/null | sed -n 's/^SINKMIRE_VERSION="\([0-9][0-9.]*\)".*/\1/p' | head -1)
  [[ -n $installed && -n $latest ]] || { note "update check failed (installed: ${installed:-?}, latest: ${latest:-?})"; exit 1; }
  if [[ $(printf '%s\n%s\n' "$installed" "$latest" | sort -V | tail -1) == "$installed" ]]; then
    note "Sinkmire $installed is up to date"; exit 0
  fi
  policy=$(state_get AUTO_UPDATE)
  if [[ $policy != minor && ${installed%.*} != "${latest%.*}" ]]; then
    note "Sinkmire $latest is available (installed: $installed). Feature releases are not installed automatically: re-run the installer to upgrade."
    exit 0
  fi
  note "updating Sinkmire $installed -> $latest"
  FETCH_LATEST=1; ORIG_ARGS=(--expect-version "$latest")
fi

[[ ${#APPS[@]} -gt 0 || -f $CFG || $TRAEFIK -eq 1 ]] || { c_err "give at least one --app name=port (or --traefik --domain host)"; usage; }
[[ $MODE == observe || $MODE == shadow ]] || die "--mode must be observe or shadow"
if [[ -z $PROFILE ]]; then
  # pick by RAM and CPU count; "max" is only ever chosen by hand
  mem_mb=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo); cpus=$(nproc 2>/dev/null || echo 1)
  if   (( mem_mb < 1500 )); then PROFILE=light
  elif (( mem_mb < 6000 || cpus < 4 )); then PROFILE=standard
  else PROFILE=heavy; fi
  AUTO_PROFILE=" (auto: ${mem_mb} MB RAM, ${cpus} CPU)"
fi
[[ $PROFILE =~ ^(light|standard|heavy|max)$ ]] || die "--profile must be light, standard, heavy or max"
[[ -z $DOMAIN || $DOMAIN =~ ^[A-Za-z0-9.-]+$ ]] || die "--domain must be a hostname like example.com"
[[ -z $UP_TIMEOUT || $UP_TIMEOUT =~ ^[0-9]+$ ]] || die "--upstream-timeout must be a number of seconds"
for a in ${ALLOW[@]+"${ALLOW[@]}"}; do [[ $a =~ ^[0-9A-Fa-f:./]+$ ]] || die "--allow-ip '$a' is not an IP address or CIDR"; done
[[ $TRAEFIK -eq 0 || -n $DOMAIN ]] || die "--traefik needs --domain (the hostname of the app to protect)"

# ---------- one-command install: fetch the installer's own files ----------
# Piped from curl there is no repository beside this script, so the config
# template, service file and uninstaller come from the same release (checksum
# verified) and are kept in /opt/sinkmire. Then the installer runs from there.
if [[ ! -f "$DIR/deploy/config.example.toml" || $FETCH_LATEST -eq 1 ]]; then
  command -v curl >/dev/null || die "curl is needed to download Sinkmire"
  HOME_DIR=/opt/sinkmire; t=$(mktemp -d)
  if curl -fsSL --max-time 60 -o "$t/sinkmire-deploy.tar.gz" "$REL/sinkmire-deploy.tar.gz" \
     && curl -fsSL --max-time 30 -o "$t/SHA256SUMS" "$REL/SHA256SUMS" \
     && (cd "$t" && grep " sinkmire-deploy.tar.gz\$" SHA256SUMS | sha256sum -c --status); then
    mkdir -p "$HOME_DIR" && tar -xzf "$t/sinkmire-deploy.tar.gz" -C "$HOME_DIR" --no-same-owner
    rm -rf "$t"
    c_ok "installer files downloaded to $HOME_DIR (checksum verified)"
    exec bash "$HOME_DIR/install.sh" "${ORIG_ARGS[@]}"
  fi
  rm -rf "$t"
  c_err "could not download the installer files from $REL"
  die "clone https://github.com/lewisjohnvillamor/sinkmire and run ./install.sh from there instead"
fi

# ---------- shared steps ----------
# Write the config from the template the first time (fresh secrets, random
# bait names). Owner group: the service user, or 65534 for the container.
new_config() {
  local group=$1
  sed -e "s/^mode = .*/mode = \"$MODE\"/" \
      -e "s/^secret = .*/secret = \"$(gen_secret)\"/" \
      -e "s/^pass_secret = .*/pass_secret = \"$(gen_secret)\"/" \
      -e "s/^site_name = .*/site_name = \"$SITE\"/" \
      -e "s/^profile = .*/profile = \"$PROFILE\"/" \
      -e "s#^lure_prefix = .*#lure_prefix = \"$(shuf -n1 -e /_internal /_svc /_ops /_private /_mgmt /_backoffice /_staff /_corp /_intranet)\"#" \
      -e "s/^token_prefix = .*/token_prefix = \"$(shuf -n1 -e sk-int- svc_live_ ops_tok_ int_key_ srv_sk_ mgmt_pat_)\"/" \
      -e '/^\[\[app\]\]/,$d' \
      "$DIR/deploy/config.example.toml" > "$CFG"
  chown "root:$group" "$CFG"; chmod 0640 "$CFG"
  c_ok "config created: $CFG (mode=$MODE, profile=$PROFILE${AUTO_PROFILE:-})"
}

# Re-running the installer also configures an existing install: --mode,
# --profile, --allow-ip and --upstream-timeout are applied to the config.
apply_settings() {
  [[ $MODE_SET -eq 1 ]] && { cfg_set_top "$CFG" mode "\"$MODE\""; c_ok "mode = $MODE"; }
  [[ $PROFILE_SET -eq 1 ]] && { cfg_set_top "$CFG" profile "\"$PROFILE\""; c_ok "profile = $PROFILE"; }
  [[ -n $UP_TIMEOUT ]] && { cfg_set_top "$CFG" upstream_timeout_secs "$UP_TIMEOUT"; c_ok "upstream_timeout_secs = $UP_TIMEOUT"; }
  local a
  for a in ${ALLOW[@]+"${ALLOW[@]}"}; do
    grep -q "^allow_ips = .*\"$a\"" "$CFG" && continue
    if grep -q '^allow_ips = \[\]' "$CFG"; then sed -i "s#^allow_ips = \[\]#allow_ips = [\"$a\"]#" "$CFG"
    else sed -i "s#^allow_ips = \[\(.*\)\]#allow_ips = [\1, \"$a\"]#" "$CFG"; fi
    c_ok "allow list: $a skips every check"
  done
  return 0
}

# Next free Sinkmire listen port in the config (and, for host installs, on the machine).
next_port() {
  local p=8101
  while grep -q ":$p\"" "$CFG" 2>/dev/null || { [[ $TRAEFIK -eq 0 ]] && ss -ltn "sport = :$p" | grep -q LISTEN; }; do p=$((p+1)); done
  echo $p
}


# --wazuh: the local Wazuh agent reads the event log (rules: deploy/wazuh/).
wazuh_add() {
  local conf=/var/ossec/etc/ossec.conf
  [[ -f $conf ]] || { c_warn "--wazuh: no Wazuh agent on this server ($conf); skipped"; return 0; }
  if grep -q "<location>$DATA/events.jsonl</location>" "$conf"; then c_ok "Wazuh agent already reads $DATA/events.jsonl"; return 0; fi
  cp -a "$conf" "$conf.bak-sinkmire-$(date +%Y%m%d%H%M%S)"
  printf '\n<!-- sinkmire:begin (added by sinkmire install.sh --wazuh; removed by uninstall.sh) -->\n<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>%s/events.jsonl</location>\n    <label key="integration">sinkmire</label>\n  </localfile>\n</ossec_config>\n<!-- sinkmire:end -->\n' "$DATA" >> "$conf"
  if /var/ossec/bin/wazuh-logcollector -t >/dev/null 2>&1; then
    systemctl restart wazuh-agent && c_ok "Wazuh agent now reads $DATA/events.jsonl (manager rules: deploy/wazuh/sinkmire_rules.xml)"
    state_set WAZUH 1
  else
    sed -i '/<!-- sinkmire:begin/,/<!-- sinkmire:end -->/d' "$conf"
    c_warn "the Wazuh agent rejected the change; ossec.conf restored, nothing added"
  fi
}

# ======================================================================
# Traefik / Coolify: Sinkmire as a container beside the app, with a route
# file that fails over to the app's own route (docs/coolify.md, 4b).
# ======================================================================
install_traefik() {
  command -v docker >/dev/null || die "--traefik: docker is not installed here"
  local proxy dyn_in host_dyn c labels="" r="" appc="" svc port mws resolver entries tls csvc shared aliases alias name lp hc img file
  proxy=$(docker ps --format '{{.Names}}' | grep -x coolify-proxy || true)
  [[ -n $proxy ]] || proxy=$(docker ps --format '{{.Names}} {{.Image}}' | awk 'tolower($2) ~ /traefik/ { print $1; exit }')
  [[ -n $proxy ]] || die "no running Traefik container found"
  dyn_in=$(docker inspect -f '{{join .Args "\n"}}{{"\n"}}{{join .Config.Cmd "\n"}}' "$proxy" | sed -n 's/^--providers\.file\.directory=//p' | head -1)
  [[ -n $dyn_in ]] || die "Traefik ($proxy) has no file provider directory (--providers.file.directory)"
  host_dyn=$(docker inspect -f '{{range .Mounts}}{{.Source}}|{{.Destination}}{{"\n"}}{{end}}' "$proxy" \
    | awk -F'|' -v d="${dyn_in%/}" '$2 != "" && index(d "/", $2 "/") == 1 && length($2) > best { best = length($2); s = $1 substr(d, length($2) + 1) } END { print s }')
  [[ -n $host_dyn && -d $host_dyn ]] || die "could not find Traefik's dynamic config directory ($dyn_in) on this host"

  for c in $(docker ps --format '{{.Names}}'); do
    [[ $c == "$proxy" || $c == "$CONTAINER" ]] && continue
    labels=$(docker inspect -f '{{range $k,$v := .Config.Labels}}{{$k}}={{$v}}{{"\n"}}{{end}}' "$c")
    r=$(printf '%s\n' "$labels" | traefik_router_for_host "$DOMAIN")
    [[ -n $r ]] && { appc=$c; break; }
  done
  [[ -n $appc ]] || die "no container serves $DOMAIN through Traefik (looked for a Host(\`$DOMAIN\`) router label)"
  svc=$(printf '%s\n' "$labels" | traefik_service_for_router "$r")
  port=$(printf '%s\n' "$labels" | traefik_label services "$svc" loadbalancer.server.port)
  [[ -n $svc && -n $port ]] || die "router $r on $appc has no service port label"
  mws=$(printf '%s\n' "$labels" | traefik_label routers "$r" middlewares)
  resolver=$(printf '%s\n' "$labels" | traefik_label routers "$r" tls.certresolver)
  entries=$(printf '%s\n' "$labels" | traefik_label routers "$r" entrypoints)
  [[ -n $entries ]] || entries=$(printf '%s\n' "$labels" | traefik_label routers "$r" entryPoints)
  [[ -n $entries ]] || entries=https
  tls=$(printf '%s\n' "$labels" | traefik_label routers "$r" tls)
  [[ -n $resolver ]] && tls=true
  csvc=$(printf '%s\n' "$labels" | sed -n 's/^com\.docker\.compose\.service=//p')

  # networks the app shares with the proxy, and the app's aliases on them
  shared=$(comm -12 <(docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}}{{"\n"}}{{end}}' "$appc" | sort) \
                    <(docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}}{{"\n"}}{{end}}' "$proxy" | sort) | grep -v '^$' || true)
  [[ -n $shared ]] || die "$appc and $proxy share no Docker network"
  # shellcheck disable=SC2016
  aliases=$(for n in $shared; do docker inspect -f "{{with index .NetworkSettings.Networks \"$n\"}}{{join .Aliases \" \"}}{{end}}" "$appc"; done | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')
  # shellcheck disable=SC2086
  alias=$(pick_stable_alias "$appc" "$csvc" $aliases)
  name=${APPS[0]:-}; name=${name%%=*}
  [[ -n $name ]] || name=$(printf '%s' "${DOMAIN%%.*}" | tr -c 'A-Za-z0-9_' '_')
  [[ $name =~ ^[A-Za-z0-9_]+$ ]] || die "bad app name '$name'"

  echo "  domain:      $DOMAIN"
  echo "  app:         container $appc, router $r, service $svc@docker, port $port"
  echo "  networks:    $(echo $shared)"
  echo "  route file:  $host_dyn/sinkmire-$name.yaml  (Traefik container: $proxy)"
  if [[ -n $UPSTREAM ]]; then
    :
  elif [[ -n $alias ]]; then
    UPSTREAM="http://$alias:$port"
  else
    c_err "$appc has no network name that survives a redeploy (its name changes on every deploy)."
    if printf '%s\n' "$labels" | grep -q '^coolify\.'; then
      echo "   In Coolify: open the app > Advanced > Network Aliases, add e.g. ${name//_/-}-app, redeploy, then run this again."
      echo "   (If you set it in Coolify's database, the value must be a JSON list: [\"${name//_/-}-app\"].)"
    else
      echo "   Give the container a network alias (docker run --network-alias / compose 'aliases:'), or pass --upstream http://host:port."
    fi
    exit 2
  fi
  echo "  upstream:    $UPSTREAM"

  img=${IMAGE:-ghcr.io/lewisjohnvillamor/sinkmire:${SINKMIRE_VERSION:-latest}}
  if [[ $DRY -eq 1 ]]; then c_ok "dry run: nothing changed (image would be $img)"; exit 0; fi

  docker pull -q "$img" >/dev/null || die "could not pull $img"
  install -d -m 0750 -o root -g 65534 "$ETC"
  install -d -m 0750 -o 65534 -g 65534 "$DATA"
  [[ -f $CFG ]] || new_config 65534
  # in Docker every request arrives from the proxy's address: believe its headers
  grep -q '^trusted_proxies = ' "$CFG" || cfg_set_top "$CFG" trusted_proxies '["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]'
  [[ $CF -eq 1 ]] && cfg_set_top "$CFG" behind_cloudflare true
  hc=$(sed -n 's/^health_path = "\(.*\)"/\1/p' "$CFG")
  [[ -n $hc ]] || { hc="/_hc-$(gen_secret | cut -c1-16)"; cfg_set_top "$CFG" health_path "\"$hc\""; }
  apply_settings
  if grep -q "^name = \"$name\"" "$CFG"; then
    lp=$(awk -F'"' -v n="$name" '/^name = /{c=($2==n)} c && /^listen = /{sub(/.*:/, "", $2); print $2; exit}' "$CFG")
    c_ok "app '$name' already configured (port $lp)"
  else
    lp=$(next_port)
    printf '\n[[app]]\nname = "%s"\nlisten = "0.0.0.0:%s"\nupstream = "%s"\npublic_host = "%s"\n' "$name" "$lp" "$UPSTREAM" "$DOMAIN" >> "$CFG"
    c_ok "app '$name': Traefik -> $CONTAINER:$lp -> $UPSTREAM"
  fi
  chown root:65534 "$CFG"; chmod 0640 "$CFG"
  docker run --rm -v "$ETC:$ETC:ro" "$img" check -c "$CFG" >/dev/null || { docker run --rm -v "$ETC:$ETC:ro" "$img" check -c "$CFG"; exit 1; }

  # (re)start the container on every network it needs
  local nets n first
  nets=$(printf '%s\n' $(state_get NETWORKS | tr ',' ' ') $shared | grep -v '^$' | sort -u)
  first=$(echo "$nets" | head -1)
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$CONTAINER" --restart unless-stopped --network "$first" --memory 512m \
    --log-opt max-size=20m --log-opt max-file=3 \
    -v "$ETC:$ETC:ro" -v "$DATA:$DATA" "$img" run -c "$CFG" >/dev/null
  for n in $nets; do [[ $n == "$first" ]] || docker network connect "$n" "$CONTAINER"; done
  state_set KIND traefik; state_set DOMAIN "$DOMAIN"; state_set CONTAINER "$CONTAINER"; state_set DYN_DIR "$host_dyn"; state_set PROXY "$proxy"
  state_set NETWORKS "$(echo $nets | tr ' ' ',')"; state_set IMAGE "$img"
  for _ in $(seq 1 20); do docker exec "$CONTAINER" sinkmire health >/dev/null 2>&1 && break; sleep 1; done
  docker exec "$CONTAINER" sinkmire health >/dev/null 2>&1 || { docker logs --tail 20 "$CONTAINER"; die "the Sinkmire container did not become healthy"; }
  c_ok "container $CONTAINER running ($img)"
  if docker exec "$proxy" sh -c "command -v wget" >/dev/null 2>&1; then
    [[ $(docker exec "$proxy" wget -q -O - -T 5 "http://$CONTAINER:$lp$hc" 2>/dev/null) == ok ]] || die "Traefik cannot reach $CONTAINER:$lp (nothing routed yet; site unchanged)"
    c_ok "Traefik reaches $CONTAINER:$lp"
  fi

  # the route file: priority over Coolify's router, fallback to the app's own service
  file="$host_dyn/sinkmire-$name.yaml"
  {
    echo "# generated by sinkmire install.sh --traefik on $(date +%F) for $DOMAIN"
    echo "# Traffic: Traefik -> $CONTAINER:$lp -> $UPSTREAM. If Sinkmire fails its"
    echo "# health check, Traefik uses the app's own route ($svc@docker)."
    echo "# ROLLBACK: delete this file (or run uninstall.sh)."
    echo "http:"
    echo "  routers:"
    echo "    sinkmire-$name:"
    echo "      rule: Host(\`$DOMAIN\`)"
    echo "      entryPoints:"
    for e in ${entries//,/ }; do echo "        - $e"; done
    echo "      priority: 10000"
    if [[ -n $resolver ]]; then
      echo "      tls:"
      echo "        certResolver: $resolver"
    elif [[ $tls == true ]]; then
      echo "      tls: {}"
    fi
    if [[ -n $mws ]]; then
      echo "      middlewares:"
      for m in ${mws//,/ }; do [[ $m == *@* ]] && echo "        - $m" || echo "        - $m@docker"; done
    fi
    echo "      service: sinkmire-$name-failover"
    echo "  services:"
    echo "    sinkmire-$name-failover:"
    echo "      failover:"
    echo "        service: sinkmire-$name-proxy"
    echo "        fallback: $svc@docker"
    echo "    sinkmire-$name-proxy:"
    echo "      loadBalancer:"
    echo "        healthCheck:"
    echo "          path: $hc"
    echo "          interval: 5s"
    echo "          timeout: 2s"
    echo "        servers:"
    echo "          - url: http://$CONTAINER:$lp"
  } > "$file.tmp"
  mv "$file.tmp" "$file"
  c_ok "route file written: $file"

  # check through Traefik; undo the route if the site breaks
  # Traefik health-checks the container every 5 s: right after the container is
  # (re)created it may still send traffic to the fallback for a few seconds,
  # so retry for about 30 s before deciding the route does not work.
  local before after code ok=0
  before=$(docker exec "$CONTAINER" curl -s localhost:9099/stats | sed -n 's/.*"requests": *\([0-9]*\).*/\1/p')
  for _ in 1 2 3 4 5 6 7 8; do
    sleep 4
    code=$(curl -sk -o /dev/null -m 20 -w '%{http_code}' --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/" || true)
    after=$(docker exec "$CONTAINER" curl -s localhost:9099/stats | sed -n 's/.*"requests": *\([0-9]*\).*/\1/p')
    if [[ ! $code =~ ^(000|502|503|504)$ ]] && (( ${after:-0} > ${before:-0} )); then ok=1; break; fi
  done
  if [[ $ok -eq 0 ]]; then
    rm -f "$file"
    die "check through Traefik failed (HTTP $code, Sinkmire requests ${before:-?} -> ${after:-?}); route file removed, the site is back on its own route"
  fi
  c_ok "https://$DOMAIN/ answers through Sinkmire (HTTP $code)"
  [[ $CF -eq 1 ]] && c_warn "behind_cloudflare = true: make sure this server only accepts web traffic from Cloudflare, or the visitor IP can be forged"
  [[ $WAZUH -eq 1 ]] && wazuh_add

  echo
  c_ok "done. mode=$(awk -F'"' '/^mode =/{print $2}' "$CFG")"
  echo "   stats:      sudo $DIR/install.sh --status"
  echo "   go live:    sudo $DIR/install.sh --traefik --domain $DOMAIN --mode shadow"
  echo "   remove:     sudo $DIR/uninstall.sh"
}

if [[ $TRAEFIK -eq 1 ]]; then install_traefik; exit 0; fi

# ======================================================================
# Host install: systemd service behind nginx (or another proxy on the host)
# ======================================================================
SITES=$(ls /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf 2>/dev/null | grep -v sinkmire- || true)
site_files() { for f in $SITES; do readlink -f "$f"; done; }

if [[ $DRY -eq 1 ]]; then
  for spec in ${APPS[@]+"${APPS[@]}"}; do
    port="${spec#*=}"
    # shellcheck disable=SC2046
    targets=$(nginx_proxy_targets "$port" $(site_files))
    echo "app ${spec%%=*} (port $port): proxy_pass lines that --patch-nginx would change:"
    # shellcheck disable=SC2046
    grep -nE "proxy_pass[[:space:]]+http://($targets)(/[^;]*)?;" $(site_files) 2>/dev/null | sed 's/^/   /' || echo "   (none found)"
  done
  c_ok "dry run: nothing changed"; exit 0
fi

# ---------- binary ----------
# Staged: the new binary must accept the current config before it replaces the
# running one; the old one is kept as sinkmire.prev for the rollback below.
ARCH="$(uname -m)"
NEW="$BIN.new"
if [[ -x "$DIR/bin/sinkmire-$ARCH" ]]; then
  install -m 0755 "$DIR/bin/sinkmire-$ARCH" "$NEW"
elif t=$(mktemp -d) \
     && curl -fsSL --max-time 60 -o "$t/sinkmire-$ARCH" "$REL/sinkmire-$ARCH" 2>/dev/null \
     && curl -fsSL --max-time 30 -o "$t/SHA256SUMS" "$REL/SHA256SUMS" 2>/dev/null \
     && (cd "$t" && grep " sinkmire-$ARCH\$" SHA256SUMS | sha256sum -c --status); then
  install -m 0755 "$t/sinkmire-$ARCH" "$NEW"; rm -rf "$t"
  c_ok "downloaded release binary (checksum verified)"
elif command -v cargo >/dev/null; then
  c_warn "no prebuilt binary for $ARCH, building from source (takes a few minutes)…"
  (cd "$DIR" && cargo build --release) && install -m 0755 "$DIR/target/release/sinkmire" "$NEW"
else
  die "no prebuilt binary for $ARCH and cargo not installed (https://rustup.rs)"
fi
# An automatic update installs only the exact version it decided on.
if [[ -n $EXPECT && $("$NEW" --version 2>/dev/null | awk '{print $2}') != "$EXPECT" ]]; then
  rm -f "$NEW"; die "the downloaded binary is not version $EXPECT; nothing was changed"
fi
if [[ -f $CFG ]] && ! "$NEW" check -c "$CFG" >/dev/null 2>&1; then
  "$NEW" check -c "$CFG" || true
  NV=$("$NEW" --version 2>/dev/null || echo "the new version"); rm -f "$NEW"
  die "$NV does not accept your config ($CFG). Nothing was changed; the running version keeps going."
fi
OLD_VER=""
if [[ -x $BIN ]]; then OLD_VER=$("$BIN" --version 2>/dev/null | awk '{print $2}'); cp -p "$BIN" "$BIN.prev"; fi
mv -f "$NEW" "$BIN"
NEW_VER=$("$BIN" --version | awk '{print $2}')
c_ok "binary installed: sinkmire $NEW_VER${OLD_VER:+ (was $OLD_VER)}"

# ---------- user + dirs ----------
id sinkmire >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sinkmire
install -d -m 0750 -o root -g sinkmire "$ETC"
install -d -m 0750 -o sinkmire -g sinkmire "$DATA"

# ---------- config ----------
[[ -f $CFG ]] || new_config sinkmire
apply_settings
for spec in ${APPS[@]+"${APPS[@]}"}; do
  name="${spec%%=*}"; port="${spec#*=}"
  [[ $name =~ ^[a-zA-Z0-9_]+$ && $port =~ ^[0-9]+$ ]] || die "bad --app '$spec' (want name=port)"
  if grep -q "^name = \"$name\"" "$CFG"; then
    c_warn "app '$name' already configured, skipping"; continue
  fi
  lp=$(next_port)
  printf '\n[[app]]\nname = "%s"\nlisten = "127.0.0.1:%s"\nupstream = "http://127.0.0.1:%s"\n' "$name" "$lp" "$port" >> "$CFG"
  [[ -n $DOMAIN ]] && printf 'public_host = "%s"\n' "$DOMAIN" >> "$CFG"
  c_ok "app '$name': nginx -> 127.0.0.1:$lp (Sinkmire) -> 127.0.0.1:$port"
done
chown root:sinkmire "$CFG"; chmod 0640 "$CFG"
$BIN check -c "$CFG" >/dev/null || { $BIN check -c "$CFG"; exit 1; }
$BIN check -c "$CFG" | grep '^warning' >&2 || true
state_set KIND host

# ---------- log rotation ----------
if [[ -d /etc/logrotate.d ]]; then
  install -m 0644 "$DIR/deploy/sinkmire.logrotate" /etc/logrotate.d/sinkmire
fi

# ---------- systemd ----------
install -m 0644 "$DIR/deploy/sinkmire.service" /etc/systemd/system/sinkmire.service
systemctl daemon-reload
systemctl enable sinkmire >/dev/null 2>&1
systemctl restart sinkmire
healthy=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  if systemctl is-active --quiet sinkmire && "$BIN" health -c "$CFG"; then healthy=1; break; fi
done
if [[ $healthy -eq 1 ]]; then
  c_ok "service running and healthy (journalctl -u sinkmire -f)"
elif [[ -n $OLD_VER && -x $BIN.prev && $OLD_VER != "$NEW_VER" ]]; then
  c_err "sinkmire $NEW_VER did not come up healthy:"
  journalctl -u sinkmire -n 15 --no-pager || true
  mv -f "$BIN.prev" "$BIN"; systemctl restart sinkmire; sleep 2
  if systemctl is-active --quiet sinkmire; then c_warn "rolled back: sinkmire $OLD_VER is running again"
  else c_err "the rollback to $OLD_VER did not start either; nginx is sending traffic straight to the app"; fi
  exit 1
else
  c_err "service failed:"; journalctl -u sinkmire -n 20 --no-pager || true; exit 1
fi

# ---------- automatic updates (opt-in) ----------
if [[ $AUTO_UPDATE == off ]]; then
  systemctl disable --now sinkmire-update.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/sinkmire-update.service /etc/systemd/system/sinkmire-update.timer
  systemctl daemon-reload; state_set AUTO_UPDATE off
  c_ok "automatic updates turned off"
elif [[ -n $AUTO_UPDATE ]]; then
  cat > /etc/systemd/system/sinkmire-update.service <<UNIT
[Unit]
Description=Sinkmire update check
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $DIR/install.sh --auto-update-run
UNIT
  cat > /etc/systemd/system/sinkmire-update.timer <<'UNIT'
[Unit]
Description=Weekly Sinkmire update check

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload; systemctl enable --now sinkmire-update.timer >/dev/null 2>&1 || true
  state_set AUTO_UPDATE "$AUTO_UPDATE"
  c_ok "automatic updates on ($([[ $AUTO_UPDATE == minor ]] && echo 'patch and feature releases' || echo 'patch releases only')), checked weekly: journalctl -t sinkmire-update"
fi
[[ $WAZUH -eq 1 ]] && wazuh_add

# ---------- nginx ----------
if ! command -v nginx >/dev/null; then
  c_ok "Sinkmire is installed and running (mode=$MODE)."
  c_warn "nginx was not found, so nothing was wired up. Point your reverse proxy at the Sinkmire port(s) above and keep the app as its fallback:"
  echo "   HAProxy, Apache, Caddy:  https://github.com/lewisjohnvillamor/sinkmire/blob/main/docs/proxies.md"
  echo "   Traefik / Coolify:       sudo $DIR/install.sh --traefik --domain your.domain   (docs/coolify.md)"
  echo "   remove it again:         sudo $DIR/uninstall.sh"
  exit 0
fi
{ echo "# generated by sinkmire install.sh — regenerate with: sinkmire nginx"; $BIN nginx -c "$CFG" | grep -v '^# .*point your'; } > "$NGINX_UP"
nginx -t 2>/dev/null || { nginx -t; rm -f "$NGINX_UP"; die "nginx config test failed after adding $NGINX_UP"; }
c_ok "nginx upstreams written: $NGINX_UP"

# ---------- Cloudflare: restore the real visitor IP ----------
# nginx only trusts CF-Connecting-IP when the connection really comes from a
# Cloudflare address, so the header can't be spoofed by someone hitting the Droplet directly.
# (grep without -q: with pipefail, -q quitting early makes `nginx -T` fail on SIGPIPE)
if [[ $CF -eq 1 ]] && nginx -T 2>/dev/null | grep -E '^[[:space:]]*real_ip_header[[:space:]]' >/dev/null; then
  c_ok "nginx already restores the real visitor IP (real_ip_header is set) — nothing to add for Cloudflare"
elif [[ $CF -eq 1 ]]; then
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

if [[ $PATCH -eq 1 ]]; then
  BK="$ETC/nginx-backup-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$BK"
  changed=0; BACKED=(); need_restart=0
  for pair in "${PAIRS[@]}"; do
    name="${pair%% *}"; hp="${pair#* }"; port="${hp##*:}"
    # shellcheck disable=SC2046
    targets=$(nginx_proxy_targets "$port" $(site_files))
    # shellcheck disable=SC2046
    for u in $(nginx_upstreams_for_port "$port" $(site_files)); do
      c_ok "nginx upstream '$u' only points at port $port: its proxy_pass lines move to sinkmire_$name (the block itself is left in place, unused)"
    done
    for real in $(site_files); do
      if grep -Eq "proxy_pass[[:space:]]+http://($targets)(/[^;]*)?;" "$real"; then
        if [[ ! " ${BACKED[*]} " == *" $real "* ]]; then
          cp -a "$real" "$BK/$(basename "$real")"; BACKED+=("$real"); echo "$real" >> "$BK/manifest"
        fi
        add_header=0
        # shellcheck disable=SC2046
        if ! grep -qiE 'X-Real-IP|X-Forwarded-For' $(nginx_site_and_includes "$real"); then
          if ! grep -q 'proxy_set_header' "$real"; then
            add_header=1; c_ok "adding X-Real-IP header in $real"
          else
            c_warn "$real sets proxy headers but no X-Real-IP. Add inside the location:  proxy_set_header X-Real-IP \$remote_addr;"
            c_warn "  (until then Sinkmire can't tell visitors apart and will only log, never flag)"
          fi
        fi
        nginx_patch_file "$real" "$name" "$targets" "$add_header"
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
    die "nginx test failed — originals restored from $BK"
  fi
else
  # shellcheck disable=SC2046
  if ! grep -q "http://sinkmire_" $(site_files) 2>/dev/null; then
    echo
    echo "Last step — in each site's nginx location, change proxy_pass to the Sinkmire upstream:"
    for pair in "${PAIRS[@]}"; do echo "   proxy_pass http://${pair#* };   →   proxy_pass http://sinkmire_${pair%% *};"; done
    echo "and make sure that location has:  proxy_set_header X-Real-IP \$remote_addr;"
    echo "then: sudo nginx -t && sudo systemctl reload nginx"
    echo "(or re-run this installer with --patch-nginx to do it automatically, with backup + rollback)"
  fi
fi

echo
c_ok "done. mode=$(awk -F'"' '/^mode =/{print $2}' "$CFG")"
echo "   stats:      sudo $DIR/install.sh --status"
echo "   test:       curl -s http://YOUR_DOMAIN/.env   (observe mode: your app answers, event is logged)"
echo "   go live:    sudo $DIR/install.sh --mode shadow"
echo "   alerts:     edit [alerts] in $CFG"
echo "   remove:     sudo $DIR/uninstall.sh"
