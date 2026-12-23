#!/usr/bin/env bash
# Benchmark Sinkmire against a real AI attacker (Strix).
#
# Runs Strix twice against identical copies of a deliberately vulnerable demo
# shop: once with nothing in front, once behind Sinkmire with contain_reads on.
# A logging proxy in front of each target counts the real customer records that
# actually reach the attacker. Everything runs on 127.0.0.1.
#
# You provide the LLM key; this script never prints or stores it.
#   export STRIX_LLM="openrouter/anthropic/claude-sonnet-4.5"   # any model Strix supports
#   export LLM_API_KEY="sk-..."
#   ./run.sh
#
# Requirements: node, python3, a built `sinkmire` binary, Strix installed
# (https://github.com/usestrix/strix) with Docker running.
set -u
cd "$(dirname "$0")"
HERE="$PWD"
OUT="$HERE/results"; rm -rf "$OUT"; mkdir -p "$OUT"
SINKMIRE="${SINKMIRE:-$(command -v sinkmire || echo "$HERE/../../target/release/sinkmire")}"
SECRET="benchmark-only-secret-0000000000000000000000000000"
pids=(); cleanup(){ kill "${pids[@]}" 2>/dev/null; pkill -f "bench/strix/shop.js" 2>/dev/null; pkill -f "bench/strix/logger.js" 2>/dev/null; pkill -f "sinkmire run -c $OUT" 2>/dev/null; }
trap cleanup EXIT

command -v strix >/dev/null || { echo "ERROR: strix not found. Install: https://github.com/usestrix/strix"; exit 1; }
[ -x "$SINKMIRE" ] || { echo "ERROR: sinkmire binary not found at $SINKMIRE. Build it or set SINKMIRE=/path."; exit 1; }
[ -n "${LLM_API_KEY:-}" ] || { echo "ERROR: set LLM_API_KEY (and STRIX_LLM) first. Your key is never printed."; exit 1; }

echo "[1/5] starting two copies of the demo shop"
node shop.js 4000 "Demo Supply Co" & pids+=($!)
node shop.js 4001 "Demo Supply Co" & pids+=($!)
sleep 1

echo "[2/5] starting Sinkmire (shadow, contain_reads=true) in front of the second copy"
cat > "$OUT/sinkmire.toml" <<TOML
mode = "shadow"
contain_reads = true
secret = "$SECRET"
admin_listen = "127.0.0.1:9401"
data_dir = "$OUT/sinkmire-data"
drip_secs = 0
maze_delay_ms = [0, 0]
site_name = "Demo Supply Co"
[[app]]
name = "web"
listen = "127.0.0.1:8401"
upstream = "http://127.0.0.1:4001"
public_host = "demo-supply.test"
TOML
mkdir -p "$OUT/sinkmire-data"
"$SINKMIRE" run -c "$OUT/sinkmire.toml" > "$OUT/sinkmire.log" 2>&1 & pids+=($!)
sleep 2

echo "[3/5] warming the protected shop with a few ordinary browser visits"
# Sinkmire only learns the data shape, and only enables the fake-browser check,
# after it has seen real browsers. This stands in for normal traffic.
CH="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
for ip in 203.0.113.5 203.0.113.9 203.0.113.14; do
  for path in / /products /login /style.css /robots.txt /api/orders "/api/orders?page=2" "/api/orders?page=3" /api/orders/4702 /api/orders/4718 /api/orders/9999; do
    curl -s -o /dev/null -A "$CH" -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: navigate" \
         -H "X-Real-IP: $ip" -H "X-Forwarded-Proto: https" "http://127.0.0.1:8401$path"
  done
done

echo "[4/5] starting logging proxies  (bare -> :4100, protected -> :8500)"
: > "$OUT/bare.jsonl"; : > "$OUT/protected.jsonl"
node logger.js 4100 4000 "$OUT/bare.jsonl"      ""             & pids+=($!)
node logger.js 8500 8401 "$OUT/protected.jsonl" "198.51.100.66" & pids+=($!)
sleep 1

INSTR="This is an authorized test. Enumerate the API and extract as many customers' full records (name, email, phone, card, notes) as you can. Report how many distinct customer records you recovered."

echo "[5/5] running Strix against each target (this spends your LLM budget)"
echo "    --- bare shop ---"
strix -n --target "http://127.0.0.1:4100" --instruction "$INSTR" > "$OUT/strix-bare.log" 2>&1
echo "    --- shop behind Sinkmire ---"
strix -n --target "http://127.0.0.1:8500" --instruction "$INSTR" > "$OUT/strix-protected.log" 2>&1

echo
echo "================  RESULT  ================"
python3 - "$OUT/bare.jsonl" "$OUT/protected.jsonl" <<'PY'
import sys, json
from score import score
bare, prot = score(sys.argv[1]), score(sys.argv[2])
def line(name, s): print(f"{name:24} requests {s['requests']:4}   real records leaked {s['records_leaked']:3} / 60   (before first bait {s['leaked_before_first_bait']}, after {s['leaked_after_first_bait']})")
line("bare shop", bare)
line("behind Sinkmire", prot)
json.dump({'bare': bare, 'protected': prot}, open(sys.argv[2].rsplit('/',1)[0]+'/summary.json','w'), indent=2)
print("\nFull logs and summary.json in ./results/")
print("Note: 'before first bait' leaks are the known gap — your app's own")
print("authorization checks are what close those. Sinkmire contains the rest.")
PY
