import json, sys, socket, time, urllib.request, collections
exec(open('tests/accuracy/corpus.py').read())
SINK=("127.0.0.1", 8303); ADMIN="http://127.0.0.1:9299"
ips = {}
def ip_of(c): return ips.setdefault(c, f"203.0.{len(ips)//250}.{len(ips)%250+1}")
def send(c, ua, m, p, h, b):
    hdr = {"Host": "shop.example.org", "User-Agent": ua, "X-Real-IP": ip_of(c), "Connection": "close", **h}
    if "User-Agent" in h: hdr["User-Agent"] = h["User-Agent"]
    req = f"{m} {p} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr.items()) + (f"Content-Length: {len(b)}\r\n" if b else "") + "\r\n"
    s = socket.create_connection(SINK, timeout=30); s.sendall(req.encode() + b)
    data = b""
    while True:
        d = s.recv(65536)
        if not d: break
        data += d
    s.close(); return int(data.split(b" ")[1]) if data else 0
for row in benign: send(*row)
for (c, ua, m, p, h, b, cat) in attacks: send(c, ua, m, p, h, b)
time.sleep(1)
sessions = json.load(urllib.request.urlopen(ADMIN + "/sessions?all"))
by_ip = collections.defaultdict(list)
for s in sessions: by_ip[s["ip"]].append(s)
events = [json.loads(l) for l in open(sys.argv[1])]
det = collections.defaultdict(set)   # (ip, path) -> kinds
for e in events:
    if e.get("kind") in ("tripwire", "signature", "canary_reuse", "scanner", "probe"): det[(e["ip"], e.get("path",""))].add(e["kind"] + ":" + e.get("detail","")[:40])
def flagged(c): return any(s.get("flagged") for s in by_ip.get(ip_of(c), []))
def reason(c): return "; ".join(s.get("flag_reason","") for s in by_ip.get(ip_of(c), []) if s.get("flagged"))
bclients = sorted(set(r[0] for r in benign))
fp = [c for c in bclients if flagged(c)]
print(f"FALSE ALARMS: {len(fp)}/{len(bclients)} normal clients flagged")
for c in fp: print(f"   {c:12} {reason(c)[:110]}")
missed = collections.Counter(); caught = collections.Counter(); miss_list = []
for (c, ua, m, p, h, b, cat) in attacks:
    hit = any(k[0] == ip_of(c) and (k[1] == p or k[1] == p.split('?')[0] or p.startswith(k[1])) for k in det) and det
    hit = bool([k for k in det if k[0] == ip_of(c) and (k[1] == p or p.startswith(k[1].split('?')[0]))])
    (caught if hit else missed)[cat] += 1
    if not hit: miss_list.append((cat, p[:70], list(h)[:1]))
tot = sum(caught.values()) + sum(missed.values())
print(f"DETECTED: {sum(caught.values())}/{tot} attack requests ({100*sum(caught.values())//tot}%)")
for cat in sorted(set(caught) | set(missed)): print(f"   {cat:13} {caught[cat]}/{caught[cat]+missed[cat]}")
print("MISSED:"); [print("  ", *x) for x in miss_list]
aclients = sorted(set(a[0] for a in attacks)); print(f"ATTACK CLIENTS FLAGGED: {sum(flagged(c) for c in aclients)}/{len(aclients)}")
print("VERDICTS (normal machines):"); [print(f"   {c:12} {by_ip[ip_of(c)][0]['agent']['kind'] if by_ip.get(ip_of(c)) else '-'}") for c in ["googlebot","uptime","healthcheck","pywebhook","goclient","chatgptuser","browser1"]]
