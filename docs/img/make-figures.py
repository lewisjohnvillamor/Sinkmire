# Generates the README figures. Dark self-contained cards so they read the same
# on GitHub's light and dark themes. System fonts only.
import html, os
OUT = os.path.dirname(os.path.abspath(__file__))
BG, PANEL, LINE = "#191919", "#242424", "#3a3a3a"
INK, INK2 = "#efefef", "#9c9c9c"
BLUE, AQUA, GOOD, WARN, CRIT = "#338ced", "#00a888", "#0aac23", "#fbb315", "#dc3c3d"
SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace"
W = 960

def e(s): return html.escape(str(s))
def t(x, y, s, size=15, fill=INK, weight=400, anchor="start", font=SANS):
    return f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{e(s)}</text>'
def box(x, y, w, h, fill=PANEL, stroke=LINE, r=10, sw=1):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
def arrow(x1, y1, x2, y2, color=INK2, dash=False, sw=2):
    d = ' stroke-dasharray="6 5"' if dash else ''
    m = {INK2: "a0", GOOD: "a1", CRIT: "a2", AQUA: "a3"}[color]
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d} marker-end="url(#{m})"/>'
def path(d, color=INK2, dash=False, sw=2):
    ds = ' stroke-dasharray="6 5"' if dash else ''
    m = {INK2: "a0", GOOD: "a1", CRIT: "a2", AQUA: "a3"}[color]
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{ds} marker-end="url(#{m})"/>'
def svg(name, h, body, title):
    defs = "".join(f'<marker id="a{i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
                   for i, c in enumerate([INK2, GOOD, CRIT, AQUA]))
    s = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" role="img" aria-label="{e(title)}">'
         f'<title>{e(title)}</title><defs>{defs}</defs><rect width="{W}" height="{h}" rx="14" fill="{BG}"/>{"".join(body)}</svg>\n')
    open(os.path.join(OUT, name), "w").write(s)

# ---------- 1. hero ----------
b = [t(48, 92, "Sinkmire", 54, INK, 700),
     t(48, 132, "Tell attack bots yes. Give them nothing.", 22, AQUA, 600),
     t(48, 166, "A deception proxy for servers you already run: fake secrets, fake admin panels and a fake", 15.5, INK2),
     t(48, 188, "internal API that waste an AI attack agent's time and tokens while your real app stays untouched.", 15.5, INK2)]
tiles = [("0", "third-party libraries"), ("0.86 MB", "static binary"), ("~1 MB", "RAM when idle"), ("0", "telemetry")]
for i, (big, small) in enumerate(tiles):
    x = 48 + i * 219
    b += [box(x, 222, 207, 92), t(x + 20, 266, big, 30, INK, 700), t(x + 20, 292, small, 14, INK2)]
svg("hero.svg", 346, b, "Sinkmire: a deception proxy with zero third-party libraries, a 0.86 MB binary, about 1 MB of idle RAM and no telemetry")

# ---------- 2. architecture ----------
b = [t(48, 50, "Where it sits", 22, INK, 700), t(48, 76, "Between your reverse proxy and your app. If Sinkmire stops, the proxy goes straight to the app.", 15, INK2)]
nodes = [(48, "Visitors", "and bots"), (236, "Cloudflare", "optional"), (424, "Your proxy", "any reverse proxy"), (612, "Sinkmire", "127.0.0.1:8101"), (800, "Your app", "127.0.0.1:3000")]
for i, (x, a, s2) in enumerate(nodes):
    hl = a == "Sinkmire"
    b += [box(x, 150, 132, 76, "#12332d" if hl else PANEL, AQUA if hl else LINE, 10, 2 if hl else 1),
          t(x + 66, 183, a, 17, INK, 700, "middle"), t(x + 66, 206, s2, 12.5, INK2, 400, "middle", MONO if ":" in s2 else SANS)]
    if i < 4: b.append(arrow(x + 136, 188, x + 184, 188))
# fail-open backup route: nginx -> app, arcing over Sinkmire
b += [path("M490 146 C490 104, 866 104, 866 146", GOOD, True),
      t(678, 100, "backup route: used only if Sinkmire is down (fail-open)", 13.5, GOOD, 600, "middle")]
# what branches off inside Sinkmire
b += [arrow(678, 230, 678, 268, AQUA),
      box(424, 272, 508, 96, PANEL, LINE),
      t(444, 300, "Bait path, attack payload or flagged client?", 15, INK, 600),
      t(444, 324, "Sinkmire answers with a decoy itself. The request never reaches your app.", 13.5, INK2),
      t(444, 346, "Everything else is passed through byte for byte.", 13.5, INK2)]
b += [box(48, 272, 340, 96, PANEL, LINE), t(68, 300, "Alerts", 15, INK, 600),
      t(68, 324, "Discord, Slack, Telegram or any webhook,", 13.5, INK2), t(68, 346, "rate-limited per attacker.", 13.5, INK2)]
b.append(arrow(420, 320, 392, 320, AQUA))
svg("architecture.svg", 400, b, "Architecture: visitors, optional Cloudflare, your reverse proxy (nginx, Traefik, Caddy, Apache or HAProxy), Sinkmire, your app, with a fail-open backup route from the proxy straight to the app")

# ---------- 3. attacker journey ----------
b = [t(48, 50, "What an attacker gets", 22, INK, 700), t(48, 76, "Each step looks like progress. None of it is real, and every step tells you more about them.", 15, INK2)]
steps = [
    ("1", "Probes for secrets", "GET /.env", "Gets a convincing fake file. Every key in it is watermarked for this one client. You get an alert."),
    ("2", "Follows the breadcrumbs", "GET /_private/api/v1/users", "The fake file points to an internal API, admin panel and MCP server. Its stolen token and password unlock them."),
    ("3", "Drinks from the firehose", "?page=2, 3, 4 …", "Hundreds of pages per dataset, dripped over 20 seconds each. Thousands of tokens per page."),
    ("4", "Tries to change something", "POST /api/users", "Gets \"201 saved\". The write was swallowed, so your app never sees it."),
    ("5", "Uses a stolen key", "Authorization: Bearer srv_sk_…", "The watermark shows which client was handed that key. You get an alert."),
]
y = 108
for n, head, code, desc in steps:
    b += [box(48, y, 864, 70), f'<circle cx="84" cy="{y+35}" r="16" fill="{CRIT}"/>', t(84, y + 41, n, 16, "#ffffff", 700, "middle"),
          t(116, y + 29, head, 16, INK, 700), t(116, y + 52, code, 12.5, INK2, 400, "start", MONO)]
    # wrap description into two lines
    words, l1, l2 = desc.split(), "", ""
    for w in words:
        if len(l1) + len(w) < 60 and not l2: l1 += w + " "
        else: l2 += w + " "
    b += [t(400, y + 29, l1.strip(), 13.5, INK2), t(400, y + 50, l2.strip(), 13.5, INK2)]
    y += 80
b += [box(48, y + 8, 864, 60, "#132a16", GOOD, 10, 1.5), f'<circle cx="84" cy="{y+38}" r="16" fill="{GOOD}"/>',
      f'<path d="M77 {y+38} l5 5 l9 -10" fill="none" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>',
      t(116, y + 34, "Meanwhile, a normal visitor", 16, INK, 700), t(116, y + 55, "never requests bait, so nothing changes for them", 13, INK2),
      t(520, y + 44, "Pages, forms, uploads and WebSockets pass straight through.", 13.5, INK2)]
svg("attacker-journey.svg", y + 100, b, "Five steps of an attacker's session against Sinkmire, each answered with a decoy, while a normal visitor passes straight through")

# ---------- 4. decoys ----------
b = [t(48, 50, "Built-in bait", 22, INK, 700), t(48, 76, "Paths real visitors never request. Sinkmire serves only the bait that fits your app's technology.", 15, INK2)]
decoys = [
    ("/.env", "Environment file", "DB, AWS, Stripe, GitHub keys"), ("/.git/config", "Git config", "repo URL with a deploy token"),
    ("/.aws/credentials", "Cloud credentials", "access key + secret"), ("/_private/admin", "Admin login", "only the planted password works"),
    ("/phpmyadmin", "Database admin", "served on PHP apps only"), ("/actuator/env", "Spring actuator", "served on Java apps only"),
    ("/backup.sql", "SQL dump", "staff table + service keys"), ("/swagger.json", "OpenAPI spec", "maps the fake internal API"),
    ("/.well-known/mcp.json", "MCP server", "tools that hand out more keys"), ("/config.json", "App config files", ".npmrc, appsettings, YAML"),
    ("/phpinfo.php", "phpinfo page", "secrets in $_ENV"), ("/_private/api/…", "Internal API", "needs the planted token; huge"),
]
for i, (p, name, what) in enumerate(decoys):
    x, y = 48 + (i % 3) * 292, 104 + (i // 3) * 92
    b += [box(x, y, 280, 80), t(x + 16, y + 28, p, 14, AQUA, 600, "start", MONO), t(x + 16, y + 50, name, 14.5, INK, 600), t(x + 16, y + 69, what, 12.5, INK2)]
b += [t(48, 494, "Also detected in any request: SQL injection, path traversal, XSS, Log4Shell, template and command injection,", 13.5, INK2),
      t(48, 514, "cloud-metadata SSRF, and the User-Agents of common scanners. Add your own bait paths in the config.", 13.5, INK2)]
svg("decoys.svg", 540, b, "Twelve built-in decoys, from fake .env files and git configs to a fake MCP server and internal API")

# ---------- 5. profiles (bar chart: one series, one hue, direct labels) ----------
b = [t(48, 50, "Turn it up on bigger servers", 22, INK, 700), t(48, 76, "Tokens an attacker's AI agent has to read for each fake API page, by profile.", 15, INK2)]
rows = [("light", 1400, "10 s", "50", "512 MB – 1 GB"), ("standard", 3400, "20 s", "200", "2 GB"), ("heavy", 11300, "30 s", "1,000", "8 GB, 4 CPUs"), ("max", 28300, "40 s", "4,000", "large, unmetered")]
x0, full = 150, 380
b += [t(x0, 116, "≈ tokens per fake page", 12.5, INK2), t(640, 116, "drip", 12.5, INK2), t(712, 116, "bots held", 12.5, INK2), t(808, 116, "server size", 12.5, INK2),
      f'<line x1="{x0}" y1="126" x2="{x0}" y2="338" stroke="{LINE}" stroke-width="1"/>']
for i, (name, tok, drip, slots, size) in enumerate(rows):
    y = 138 + i * 50
    w = max(4, full * tok / 28300)
    # square at the baseline, 4px rounded data end
    b += [t(x0 - 14, y + 23, name, 15, INK, 600, "end", MONO),
          f'<path d="M{x0} {y} h{w-4:.1f} a4 4 0 0 1 4 4 v26 a4 4 0 0 1 -4 4 h-{w-4:.1f} z" fill="{BLUE}"/>',
          t(x0 + w + 10, y + 23, f"{tok:,}", 15, INK, 600),
          t(640, y + 23, drip, 14, INK), t(712, y + 23, slots, 14, INK), t(808, y + 23, size, 13, INK2)]
b += [t(48, 366, "standard, heavy and max were measured on real responses; light is estimated from its page size (about 4 characters per token).", 12.5, INK2),
      t(48, 386, "Bigger pages also use your bandwidth: a max page is about 110 KB. The installer picks a profile from the server's RAM and CPUs.", 12.5, INK2)]
svg("profiles.svg", 410, b, "Bar chart of tokens per fake API page by profile: light about 1,400, standard 3,400, heavy 11,300, max 28,300")

# ---------- 6. supports ----------
b = [t(48, 50, "Works with what you already have", 22, INK, 700)]
cols = [("Runs on", ["Ubuntu and Debian", "Droplets or any VPS", "systemd or Docker", "x86-64 and ARM64"]),
        ("Sits behind", ["nginx (auto-installed)", "Apache, HAProxy, Caddy", "Traefik and Coolify", "Cloudflare in front"]),
        ("Tells you via", ["Discord", "Slack", "Telegram", "any JSON webhook"]),
        ("Feeds", ["nginx deny lists", "WAF and Cloudflare IP lists", "JSON-lines event log", "local stats endpoint"])]
for i, (head, items) in enumerate(cols):
    x = 48 + i * 219
    b += [box(x, 76, 207, 168), t(x + 16, 106, head, 15, AQUA, 700)]
    for j, it in enumerate(items):
        b += [f'<circle cx="{x+20}" cy="{132 + j*27}" r="2.5" fill="{INK2}"/>', t(x + 30, 137 + j * 27, it, 13, INK)]
svg("supports.svg", 270, b, "What Sinkmire works with: Ubuntu and Debian servers; nginx, Apache, HAProxy, Caddy, Traefik and Coolify, with Cloudflare in front; Discord, Slack, Telegram and webhook alerts; IP list exports")
print("ok")
