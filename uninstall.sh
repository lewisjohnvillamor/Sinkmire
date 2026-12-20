#!/usr/bin/env bash
# Removes Sinkmire and points nginx straight back at your apps.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
CFG=/etc/sinkmire/config.toml
if [[ -f $CFG ]] && command -v nginx >/dev/null; then
  awk -F'"' '/^name = /{n=$2} /^upstream = /{u=$2; sub("http://","",u); print n" "u}' "$CFG" | while read -r name hp; do
    for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
      [[ -e $f ]] || continue
      real=$(readlink -f "$f")
      if grep -q "http://sinkmire_$name" "$real"; then
        sed -E -i "s#http://sinkmire_$name([/;])#http://$hp\1#" "$real" && echo "restored proxy_pass in $real"
      fi
    done
  done
  rm -f /etc/nginx/conf.d/sinkmire-upstreams.conf /etc/nginx/conf.d/sinkmire-cloudflare-realip.conf
  nginx -t && systemctl reload nginx
fi
systemctl disable --now sinkmire 2>/dev/null || true
rm -f /etc/systemd/system/sinkmire.service /usr/local/bin/sinkmire
systemctl daemon-reload
echo "Sinkmire removed. Config and event log kept in /etc/sinkmire and /var/lib/sinkmire (delete manually if you want)."
echo "nginx now sends traffic straight to each app's address. Your original site files, as they were before Sinkmire, are in /etc/sinkmire/nginx-backup-*."
