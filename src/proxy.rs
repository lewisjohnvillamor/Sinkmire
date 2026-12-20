//! The request path. One short-lived thread per connection, plain blocking
//! sockets from the standard library.
//!
//! Forwarding is deliberately dumb: the request head is passed on as received
//! (same HTTP version, same headers) and bodies are relayed byte for byte, so
//! Sinkmire never re-frames a message. Whatever nginx sent is what the app
//! parses — there is no second interpretation for a smuggling attack to exploit.

use crate::canary;
use crate::config::{App, Mode};
use crate::decoys::{self, Ctx, Out};
use crate::detect::{self, Decoy, Stack, Tripwires};
use crate::state::{inc, ip_key, Event, Permit, ShadowWrite, State};
use crate::util::{ct_eq, hex, hmac, http_date, now, ts, Rng};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

const MAX_HEAD: usize = 128 * 1024;

pub struct AppCtx {
    pub app: App,
    pub trips: Tripwires,
    /// Security headers + session cookie name learned from the real app, so decoys look native
    pub mimic: RwLock<Mimic>,
    /// Where the app was last found: (looked up at, addresses)
    pub addrs: Mutex<(u64, Vec<SocketAddr>)>,
}

/// Connect to the real app. Its name is looked up at most every 5 seconds; if the
/// known address stops answering (the app was redeployed and got a new container
/// IP), it is looked up again straight away.
fn connect(app: &AppCtx) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "can't resolve upstream address");
    for fresh in [false, true] {
        let addrs = {
            let mut c = app.addrs.lock().unwrap();
            if fresh || c.1.is_empty() || now() >= c.0 + 5 {
                *c = (now(), app.app.upstream.to_socket_addrs().map(|a| a.collect()).unwrap_or_default());
            }
            c.1.clone()
        };
        for a in &addrs {
            match TcpStream::connect_timeout(a, Duration::from_secs(5)) {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
    }
    Err(last)
}

#[derive(Default, Clone)]
pub struct Mimic {
    pub headers: Vec<(String, String)>,
    pub cookie: Option<String>,
    /// the app's technology, guessed from its own responses
    pub stack: Option<Stack>,
    /// the app's own "not found" page (status, content type, body), replayed when an attack is absorbed
    pub not_found: Option<(u16, String, Vec<u8>)>,
}

const MIMIC: &[&str] = &[
    "x-powered-by", "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy", "x-xss-protection",
    "cross-origin-opener-policy", "cross-origin-resource-policy", "cross-origin-embedder-policy",
];

// ---------- HTTP message heads ----------
pub struct Head {
    /// request: method / target / version — response: version / status / reason
    pub line: [String; 3],
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn get(&self, name: &str) -> &str {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("")
    }
    pub fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

// Bytes <-> String without loss (each byte becomes one char), so headers we
// pass on are bit-identical even when they aren't valid UTF-8.
fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}
fn bytes(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u32 as u8).collect()
}

/// Read up to the blank line. Returns (head bytes, bytes already read past it).
fn read_head(s: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 8192];
    loop {
        let from = buf.len().saturating_sub(3);
        let n = s.read(&mut chunk).ok().filter(|n| *n > 0)?;
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(from + p + 4);
            return Some((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
    }
}

fn parse_head(raw: &[u8]) -> Option<Head> {
    let text = latin1(raw);
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.splitn(3, ' ');
    let line = [first.next()?.to_string(), first.next()?.to_string(), first.next().unwrap_or("").to_string()];
    if line[0].is_empty() || line[1].is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            break;
        }
        // no obsolete line folding, no space before the colon, no bare CR/LF/NUL
        let (k, v) = l.split_once(':')?;
        if k.is_empty() || k.chars().any(|c| c <= ' ' || c as u32 >= 127) || v.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return None;
        }
        headers.push((k.to_string(), v.trim().to_string()));
    }
    Some(Head { line, headers })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK", 201 => "Created", 202 => "Accepted", 302 => "Found", 303 => "See Other", 400 => "Bad Request",
        403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 502 => "Bad Gateway", 503 => "Service Unavailable",
        _ => "OK",
    }
}

fn head_bytes(status: u16, ctype: &str, len: usize, extra: &[(String, String)]) -> Vec<u8> {
    let mut h = format!("HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nConnection: close\r\n", reason(status));
    for (k, v) in extra {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("\r\n");
    bytes(&h)
}

fn simple(s: &mut TcpStream, status: u16, body: &str) {
    let mut out = head_bytes(status, "text/plain", body.len(), &[]);
    out.extend_from_slice(body.as_bytes());
    let _ = s.write_all(&out);
}

fn read_exact_into(s: &mut TcpStream, mut have: Vec<u8>, total: usize) -> Option<Vec<u8>> {
    have.truncate(total);
    let start = have.len();
    have.resize(total, 0);
    s.read_exact(&mut have[start..]).ok()?;
    Some(have)
}

/// Copy until EOF or error. Returns bytes copied.
fn pump(from: &mut TcpStream, to: &mut TcpStream, mut limit: Option<u64>) -> u64 {
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0;
    loop {
        let want = limit.map(|l| l.min(buf.len() as u64) as usize).unwrap_or(buf.len());
        if want == 0 {
            return total;
        }
        match from.read(&mut buf[..want]) {
            Ok(0) | Err(_) => return total,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    return total;
                }
                total += n as u64;
                if let Some(l) = limit.as_mut() {
                    *l -= n as u64;
                }
            }
        }
    }
}

// ---------- who is this ----------
/// The real client IP. Forwarding headers are only believed when the direct peer
/// is a proxy we trust: localhost (nginx on the same box) or `trusted_proxies`.
fn client_ip(st: &State, peer: SocketAddr, h: &Head) -> IpAddr {
    let p = peer.ip();
    if !st.cfg.is_proxy(&p) {
        return p;
    }
    if st.cfg.behind_cloudflare {
        if let Ok(ip) = h.get("cf-connecting-ip").parse() {
            return ip;
        }
    }
    if let Ok(ip) = h.get(&st.cfg.ip_header).parse() {
        return ip;
    }
    // proxies append to X-Forwarded-For: take the last hop that isn't one of ours
    h.get("x-forwarded-for").rsplit(',').filter_map(|l| l.trim().parse::<IpAddr>().ok()).find(|ip| !st.cfg.is_proxy(ip)).unwrap_or(p)
}

fn valid_pass(st: &State, h: &Head) -> bool {
    let secret = &st.cfg.pass_secret;
    if secret.len() < 16 {
        return false;
    }
    let Some((t, sig)) = h.get("x-sinkmire-pass").split_once('.') else { return false };
    let Ok(t_num) = t.parse::<u64>() else { return false };
    now().abs_diff(t_num) <= 300 && ct_eq(hex(&hmac(secret.as_bytes(), &[b"pass", t.as_bytes()])).as_bytes(), sig.as_bytes())
}

pub fn sign_pass(secret: &str) -> String {
    let t = now().to_string();
    format!("{t}.{}", hex(&hmac(secret.as_bytes(), &[b"pass", t.as_bytes()])))
}

/// One plain GET to the app, as an anonymous visitor. HTTP/1.0 so the body
/// comes back unchunked. Returns the head and up to 256 KB of body.
fn probe(app: &AppCtx, path: &str) -> Option<(Head, Vec<u8>)> {
    let mut s = connect(app).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let host = if app.app.public_host.is_empty() { "localhost" } else { &app.app.public_host };
    s.write_all(format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html,*/*\r\n\r\n").as_bytes()).ok()?;
    let (raw, mut body) = read_head(&mut s)?;
    let head = parse_head(&raw)?;
    let mut buf = [0u8; 8192];
    while body.len() < 256 * 1024 {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    Some((head, body))
}

/// Look at the real app and remember what its responses look like: its
/// security headers and session cookie, what it is built with, and its own
/// "not found" page.
pub fn learn_mimic(st: &State, app: &AppCtx) {
    let Some((h, body)) = probe(app, "/") else { return };
    let mut m = Mimic { stack: Some(Stack::detect(&h.headers, &String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]))), ..Mimic::default() };
    // a path that can't exist, to capture the app's 404
    if let Some((nf, nf_body)) = probe(app, &format!("/{}", Rng::jitter().word(14).to_lowercase())) {
        let status: u16 = nf.line[1].parse().unwrap_or(0);
        if (400..500).contains(&status) && !nf.has("transfer-encoding") && nf_body.len() < 200 * 1024 {
            let ctype = if nf.has("content-type") { nf.get("content-type").to_string() } else { "text/html".into() };
            m.not_found = Some((status, ctype, nf_body));
        }
    }
    for (k, v) in &h.headers {
        let kl = k.to_ascii_lowercase();
        if MIMIC.contains(&kl.as_str()) && v.len() < 2048 {
            m.headers.push((k.clone(), v.clone()));
        }
        if kl == "set-cookie" && m.cookie.is_none() {
            let name = v.split('=').next().unwrap_or("").trim();
            if !name.is_empty() && name.len() < 64 && name.bytes().all(|c| c.is_ascii_graphic() && c != b';') {
                m.cookie = Some(name.to_string());
            }
        }
    }
    let _ = st;
    *app.mimic.write().unwrap() = m;
}

// ---------- the request path ----------
enum Body {
    None,
    /// Whole body in memory (small, declared length) — scanned for attacks.
    Buffered(Vec<u8>),
    /// Large or chunked: relayed without inspection. `Vec` = bytes read so far, `Option` = declared length.
    Stream(Vec<u8>, Option<u64>),
}

pub fn handle(st: &Arc<State>, app: &Arc<AppCtx>, mut client: TcpStream, peer: SocketAddr) {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));
    let Some((raw, leftover)) = read_head(&mut client) else { return };
    let Some(req) = parse_head(&raw) else { return simple(&mut client, 400, "Bad Request") };
    let mimic_stack = app.mimic.read().unwrap().stack;
    let stack = app.app.stack.or(st.cfg.stack).or(mimic_stack).unwrap_or(Stack::Generic);
    if !st.cfg.health_path.is_empty() && req.line[1] == st.cfg.health_path {
        return simple(&mut client, 200, "ok");
    }
    inc(&st.stats.requests);

    // Message framing. Anything ambiguous is refused outright.
    let chunked = req.has("transfer-encoding");
    let lens: Vec<&str> = req.all("content-length").collect();
    if (chunked && !lens.is_empty()) || lens.windows(2).any(|w| w[0] != w[1]) {
        return simple(&mut client, 400, "Bad Request");
    }
    let len: Option<u64> = match lens.first() {
        Some(l) if l.bytes().all(|c| c.is_ascii_digit()) && !l.is_empty() => match l.parse() {
            Ok(n) => Some(n),
            Err(_) => return simple(&mut client, 400, "Bad Request"),
        },
        Some(_) => return simple(&mut client, 400, "Bad Request"),
        None => None,
    };

    let shadow = st.cfg.mode == Mode::Shadow;
    let ip = client_ip(st, peer, &req);
    // If no header told us who the visitor is, all we have is the proxy's own address:
    // never flag that, or one attacker would get every visitor's writes swallowed.
    let identified = !st.cfg.is_proxy(&ip);
    let ua = req.get("user-agent").to_string();
    let method = req.line[0].as_str();
    let is_write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    let (raw_path, query) = req.line[1].split_once('?').unwrap_or((req.line[1].as_str(), ""));
    let path = detect::normalize(raw_path);

    // 0. trusted clients skip everything
    if st.cfg.is_allowed_ip(&ip) || valid_pass(st, &req) {
        inc(&st.stats.allowlisted);
        let body = if chunked || len.unwrap_or(0) > 0 { Body::Stream(leftover, len) } else { Body::None };
        return forward(st, app, client, &req, body, None);
    }
    if !identified {
        inc(&st.stats.unidentified);
    }

    // Small bodies are read in full so they can be scanned (and so MCP decoys can read JSON-RPC).
    let mut body = match len {
        Some(0) | None if !chunked => Body::None,
        Some(n) if n as usize <= st.cfg.max_scan_bytes => match read_exact_into(&mut client, leftover, n as usize) {
            Some(b) => Body::Buffered(b),
            None => return,
        },
        _ => Body::Stream(leftover, len),
    };
    let body_text = match &body {
        Body::Buffered(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    };

    let sid = st.session_id(&ip, &ua);
    st.touch(&sid, &ip, &ua);
    let mk = |kind: &'static str, action: &'static str, detail: String| Event {
        ts: ts(),
        kind,
        mode: st.mode_str(),
        action,
        app: app.app.name.clone(),
        session: sid.clone(),
        ip: if identified { ip.to_string() } else { "unidentified".into() },
        method: method.chars().take(12).collect(),
        path: req.line[1].chars().take(400).collect(),
        detail,
        user_agent: ua.chars().take(200).collect(),
    };

    // 1. canary reuse: one of our fake keys came back
    let mut scan = String::with_capacity(raw.len() + body_text.len());
    scan.push_str(&req.line[1]);
    scan.push('\n');
    for (k, v) in &req.headers {
        if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("user-agent") {
            scan.push_str(v);
            scan.push('\n');
        }
    }
    scan.push_str(&body_text);
    // the real (provider-issued) canary key, if one is configured, coming back to us
    if !st.cfg.canary_aws_key_id.is_empty() && scan.contains(st.cfg.canary_aws_key_id.as_str()) {
        inc(&st.stats.canary_reuse);
        if identified {
            st.record_hit(&sid, &ip, "canary_reuse real_aws_canary".into(), true);
        }
        let detail = "the real AWS canary key was sent back to this server (it is shared by every client that took bait; see earlier `+real_aws_canary` events for who fetched it)".to_string();
        st.emit(mk("canary_reuse", if shadow { "flagged" } else { "logged" }, detail), true);
    }
    if let Some(reuse) = canary::find(st.cfg.secret.as_bytes(), &scan, &st.cfg.token_prefix) {
        inc(&st.stats.canary_reuse);
        let origin_ip = st.canary_origin_ip(&reuse.owner).unwrap_or_else(|| "unknown/expired".into());
        let detail = format!("{} handed out under id {} (first fetched by ip {}) was used here", canary::kind_name(reuse.kind), hex(&reuse.owner), origin_ip);
        if identified {
            st.record_hit(&sid, &ip, format!("canary_reuse {}", canary::kind_name(reuse.kind)), true);
        }
        st.emit(mk("canary_reuse", if shadow { "flagged" } else { "logged" }, detail), true);
    }

    // 2. tripwires
    let hit = app.trips.matches(&path, stack);
    if let Some((decoy, false)) = hit {
        // Bait for some other technology: serving it here would give the game away.
        // The client is still flagged, and the app answers with its own "not found".
        inc(&st.stats.tripwire_hits);
        let newly = identified && st.record_hit(&sid, &ip, format!("tripwire {method} {path}"), true);
        st.emit(mk("tripwire", if shadow { "flag_only" } else { "logged" }, format!("decoy={} not served on a {} app", decoy.name(), stack.name())), newly);
    }
    if let Some((decoy, true)) = hit {
        inc(&st.stats.tripwire_hits);
        let newly = identified && st.record_hit(&sid, &ip, format!("tripwire {method} {path}"), true);
        if !shadow {
            st.emit(mk("tripwire", "would_decoy", format!("decoy={}", decoy.name())), true);
            return forward(st, app, client, &req, body, None);
        }
        // Who shares one set of fake secrets: this client, this address, or the whole site.
        let owner = match st.cfg.canary_scope.as_str() {
            "site" => "site".to_string(),
            "ip" => ip_key(&ip),
            _ => sid.clone(),
        };
        let seed = hmac(st.cfg.secret.as_bytes(), &[b"seed", owner.as_bytes()]);
        let oh = hmac(st.cfg.secret.as_bytes(), &[b"owner", owner.as_bytes()]);
        let sid4 = [oh[0], oh[1], oh[2], oh[3]];
        let session = hex(&hmac(st.cfg.secret.as_bytes(), &[b"adm", owner.as_bytes()])[..20]);
        let secret = st.cfg.secret.as_bytes();
        let creds = format!("{}\n{}\n{}", req.get("authorization"), req.get("x-api-key"), query);
        let authed = canary::find_kind(secret, &creds, &st.cfg.token_prefix, Some(canary::KIND_API)).is_some();
        let login_ok = method == "POST" && canary::find_kind(secret, &body_text, &st.cfg.token_prefix, Some(canary::KIND_PASSWORD)).is_some();
        let has_session = req.get("cookie").contains(&format!("{}={session}", decoys::ADMIN_COOKIE));
        let mut keys = canary::mint_all(st.cfg.secret.as_bytes(), sid4, &st.cfg.token_prefix);
        let real_canary = !st.cfg.canary_aws_key_id.is_empty();
        if real_canary {
            keys.aws_key_id = st.cfg.canary_aws_key_id.clone();
            keys.aws_secret = st.cfg.canary_aws_secret.clone();
        }
        // Decoys are written against the canonical "/_internal" area; map this install's
        // random lure prefix onto it, then rewrite links back on the way out.
        let lure = st.cfg.lure_prefix.as_str();
        let render_path = match path.strip_prefix(lure) {
            Some(rest) if lure != "/_internal" && (rest.is_empty() || rest.starts_with('/')) => format!("/_internal{rest}"),
            _ => path.clone(),
        };
        let host = public_host(st, app, &req);
        drain(&mut client, &mut body, st.cfg.max_shadow_body);
        let empty = Vec::new();
        let ctx = Ctx {
            host: &host,
            site: &st.cfg.site_name,
            method,
            path: &render_path,
            query,
            body: if let Body::Buffered(b) = &body { b } else { &empty },
            page_size: st.cfg.maze_page_size,
            seed,
            keys: &keys,
            stack,
            authed,
            lure_auth: st.cfg.lure_auth,
            login_ok,
            has_session,
            session: &session,
        };
        let mut out = decoys::render(decoy, &ctx);
        if lure != "/_internal" {
            out.body = out.body.replace("/_internal", lure);
            out.location = out.location.map(|l| l.replace("/_internal", lure));
        }
        inc(&st.stats.decoys_served);
        st.stats.decoy_bytes.fetch_add(out.body.len() as u64, Relaxed);
        if out.canaries {
            inc(&st.stats.canaries_served);
            if identified {
                st.note_canary(sid4, &ip);
            }
            st.with_session(&sid, |s| s.canaries_served += 1);
        }
        let mut detail = format!("decoy={} status={}{}{}", decoy.name(), out.status, if out.canaries { " +canaries" } else { "" },
            if out.canaries && real_canary { " +real_aws_canary" } else { "" });
        if is_write && !body_text.is_empty() {
            detail.push_str(&format!(" body={}", body_text.chars().take(300).collect::<String>()));
        }
        st.emit(mk("tripwire", "decoy", detail), newly || decoy == Decoy::Mcp || is_write);
        if decoy == Decoy::Internal && out.delay_ms == 0 {
            let [lo, hi] = st.cfg.maze_delay_ms;
            out.delay_ms = Rng::jitter().range(lo, hi + 1);
        }
        let drip = st.cfg.drip_secs > 0 && out.status == 200 && method == "GET" && matches!(decoy, Decoy::Internal | Decoy::Sql);
        return respond(st, app, &mut client, out, drip, &path);
    }

    // 3. attack signatures
    if st.cfg.signatures {
        let target = format!("{}?{}\n{}", detect::percent_decode(raw_path), detect::percent_decode(query), body_text);
        if let Some(sig) = detect::signature(&target, &ua) {
            inc(&st.stats.signature_hits);
            let newly = identified && st.record_hit(&sid, &ip, format!("signature {sig}"), true);
            // a scanner User-Agent alone is not an exploit attempt: flag, but let it through
            if shadow && sig != "scanner_user_agent" {
                // Answer the way the app itself would, minus the attack:
                //  - payload only in the query string of a GET: the app gets the same path with
                //    the query removed, so its real page comes back and it never sees the payload
                //  - otherwise: the app's own "not found" page, learned earlier
                let clean_path = detect::signature(&detect::percent_decode(raw_path), "").is_none();
                if matches!(method, "GET" | "HEAD") && clean_path && matches!(body, Body::None) {
                    st.emit(mk("signature", "absorbed", format!("signature={sig} (query removed, app answered)")), true);
                    return forward(st, app, client, &req, Body::None, Some(raw_path));
                }
                st.emit(mk("signature", "absorbed", format!("signature={sig}")), true);
                drain(&mut client, &mut body, st.cfg.max_shadow_body);
                let learned = app.mimic.read().unwrap().not_found.clone();
                if let Some((status, ctype, page)) = learned {
                    let mut msg = head_bytes(status, &ctype, page.len(), &app.mimic.read().unwrap().headers);
                    msg.extend_from_slice(&page);
                    let _ = client.write_all(&msg);
                    return;
                }
                let json = req.get("accept").contains("json") || req.get("content-type").contains("json");
                return respond(st, app, &mut client, decoys::signature_reply(json), false, &path);
            }
            st.emit(mk("signature", if shadow { "flagged" } else { "logged" }, format!("signature={sig}")), newly);
        }
    }

    // 4. flagged clients
    if identified && st.is_flagged(&sid, &ip) {
        if is_write {
            if shadow {
                return shadow_write(st, app, &mut client, &req, &sid, ip, body, &mk);
            }
            st.emit(mk("shadow_write", "would_shadow", String::new()), false);
        } else if shadow && st.cfg.slow_flagged_reads {
            if let Some(_permit) = st.tarpit.try_enter() {
                let [lo, hi] = st.cfg.maze_delay_ms;
                std::thread::sleep(Duration::from_millis(Rng::jitter().range(lo, hi + 1)));
            }
        }
    }

    forward(st, app, client, &req, body, None);
}

/// Public hostname to show inside decoys. nginx sends Host=sinkmire_<app> unless the
/// site sets `proxy_set_header Host $host`, so fall back to the configured public_host.
fn public_host(st: &State, app: &AppCtx, req: &Head) -> String {
    let v = if req.has("x-forwarded-host") { req.get("x-forwarded-host") } else { req.get("host") };
    let bare = v.split(':').next().unwrap_or("");
    let internal = bare.is_empty() || bare.starts_with("sinkmire_") || bare == "localhost" || bare.parse::<IpAddr>().is_ok();
    let ok = v.len() < 256 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b".-:_[]".contains(&c));
    if !internal && ok {
        v.to_string()
    } else if !app.app.public_host.is_empty() {
        app.app.public_host.clone()
    } else {
        format!("{}.com", st.cfg.site_name.to_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), ""))
    }
}

/// Finish reading a request body we are not going to forward, so the client
/// gets a clean response instead of a reset. Bounded in size and time.
fn drain(client: &mut TcpStream, body: &mut Body, cap: usize) {
    if let Body::Stream(got, len) = body {
        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 16 * 1024];
        let want = len.map(|l| l as usize).unwrap_or(usize::MAX).min(cap);
        let mut have = got.len();
        while have < want {
            match client.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    have += n;
                    if got.len() < 4096 {
                        got.extend_from_slice(&buf[..n.min(4096)]);
                    }
                }
            }
        }
    }
}

/// Send a decoy. With `drip`, the body goes out a few bytes at a time while a
/// tarpit slot is held — unless all slots are busy, in which case it goes out at once.
fn respond(st: &State, app: &AppCtx, client: &mut TcpStream, out: Out, drip: bool, path: &str) {
    let mimic = app.mimic.read().unwrap().clone();
    let mut extra: Vec<(String, String)> = Vec::new();
    if out.file && out.status == 200 {
        // What a web server sends for a file on disk. The "modified" time is fixed per
        // file and install (derived from the secret), and always in the past.
        let h = hmac(st.cfg.secret.as_bytes(), &[b"mtime", path.as_bytes()]);
        let mtime = 1_700_000_000 + u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as u64 % 80_000_000;
        extra.push(("Last-Modified".into(), http_date(mtime)));
        extra.push(("ETag".into(), format!("\"{:x}-{:x}\"", mtime, out.body.len())));
        extra.push(("Accept-Ranges".into(), "bytes".into()));
    } else {
        extra.push(("Cache-Control".into(), "no-store".into()));
    }
    extra.extend(out.headers.iter().cloned());
    if let Some(loc) = &out.location {
        extra.push(("Location".into(), loc.clone()));
    }
    extra.extend(mimic.headers);
    if let (Some(name), true) = (&mimic.cookie, out.ctype.starts_with("text/html")) {
        extra.push(("Set-Cookie".into(), format!("{name}={}; Path=/; HttpOnly; SameSite=Lax", Rng::jitter().word(40).to_lowercase())));
    }
    let permit: Option<Permit> = if out.delay_ms > 0 || drip { st.tarpit.try_enter() } else { None };
    if permit.is_none() && (out.delay_ms > 0 || drip) {
        inc(&st.stats.tarpit_skipped);
    }
    if permit.is_some() && out.delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(out.delay_ms));
        st.stats.tarpit_ms.fetch_add(out.delay_ms, Relaxed);
    }
    let body = out.body.as_bytes();
    if permit.is_some() && drip && !body.is_empty() {
        // tell nginx to pass bytes through as they come instead of buffering the whole response
        extra.push(("X-Accel-Buffering".into(), "no".into()));
        if client.write_all(&head_bytes(out.status, out.ctype, body.len(), &extra)).is_err() {
            return;
        }
        // one piece every ~1.5s, well inside any proxy read timeout
        let steps = ((st.cfg.drip_secs * 2) / 3).max(1) as usize;
        let gap = st.cfg.drip_secs * 1000 / steps as u64;
        for (i, piece) in body.chunks(body.len().div_ceil(steps).max(1)).enumerate() {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(gap));
                st.stats.tarpit_ms.fetch_add(gap, Relaxed);
            }
            if client.write_all(piece).is_err() {
                return; // the bot gave up
            }
        }
        return;
    }
    let mut msg = head_bytes(out.status, out.ctype, body.len(), &extra);
    msg.extend_from_slice(body);
    let _ = client.write_all(&msg);
}

#[allow(clippy::too_many_arguments)]
fn shadow_write(st: &State, app: &AppCtx, client: &mut TcpStream, req: &Head, sid: &str, ip: IpAddr, mut body: Body, mk: &dyn Fn(&'static str, &'static str, String) -> Event) {
    drain(client, &mut body, st.cfg.max_shadow_body);
    let (data, total) = match body {
        Body::Buffered(b) => { let n = b.len(); (b, n) }
        Body::Stream(b, len) => { let n = len.map(|l| l as usize).unwrap_or(b.len()); (b, n) }
        Body::None => (Vec::new(), 0),
    };
    inc(&st.stats.shadow_writes);
    let ctype = req.get("content-type").to_string();
    let preview: String = String::from_utf8_lossy(&data[..data.len().min(2048)]).into_owned();
    st.with_session(sid, |s| s.shadow_writes += 1);
    st.push_shadow(ShadowWrite {
        ts: ts(),
        app: app.app.name.clone(),
        session: sid.to_string(),
        ip: ip.to_string(),
        method: req.line[0].clone(),
        path: req.line[1].chars().take(400).collect(),
        content_type: ctype.chars().take(100).collect(),
        bytes: total,
        preview: preview.clone(),
    });
    st.emit(mk("shadow_write", "swallowed", format!("{total} bytes: {}", preview.chars().take(200).collect::<String>())), true);

    let mut rng = Rng::jitter();
    std::thread::sleep(Duration::from_millis(rng.range(120, 450)));
    let method = req.line[0].as_str();
    let out = if !app.app.shadow_json.is_empty() && !ctype.contains("form") {
        // the answer this app's own API would give, as configured
        let status = if app.app.shadow_status != 0 { app.app.shadow_status } else if method == "POST" { 201 } else { 200 };
        Out { status, body: app.app.shadow_json.replace("{id}", &rng.range(10_000, 99_999).to_string()), ..Out::new(200, "application/json", String::new()) }
    } else if ctype.contains("json") || req.get("accept").contains("json") {
        let b = crate::obj! { "ok" => true, "id" => rng.range(10_000, 99_999), "status" => if method == "DELETE" { "deleted" } else { "saved" } };
        Out::new(if method == "POST" { 201 } else { 200 }, "application/json", b.dump())
    } else if ctype.contains("form") {
        let back = req.get("referer");
        let ok = !back.is_empty() && back.len() < 2048 && back.bytes().all(|c| c.is_ascii_graphic());
        let loc = if ok { back.to_string() } else { req.line[1].split('?').next().unwrap_or("/").to_string() };
        Out { location: Some(loc), ..Out::new(303, "text/html", String::new()) }
    } else {
        Out::new(200, "text/plain", "OK".into())
    };
    respond(st, app, client, out, false, "");
}

/// Pass the request to the real app and relay the answer.
fn forward(st: &State, app: &AppCtx, mut client: TcpStream, req: &Head, body: Body, target: Option<&str>) {
    inc(&st.stats.forwarded);
    let timeout = Duration::from_secs(st.cfg.upstream_timeout_secs);
    let mut up = match connect(app) {
        Ok(s) => s,
        Err(e) => {
            inc(&st.stats.upstream_errors);
            eprintln!("upstream {} error: {e}", app.app.upstream);
            return simple(&mut client, 502, "Bad Gateway");
        }
    };
    let _ = up.set_nodelay(true);
    let _ = up.set_read_timeout(Some(timeout));
    let _ = up.set_write_timeout(Some(timeout));
    let upgrade = req.has("upgrade");

    // Same request line, same headers. Only: drop our own pass header, fix the Host
    // nginx invented for the upstream block, and ask for one request per connection.
    let mut head = format!("{} {} {}\r\n", req.line[0], target.unwrap_or(&req.line[1]), req.line[2]);
    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "x-sinkmire-pass" || (!upgrade && matches!(kl.as_str(), "connection" | "keep-alive" | "proxy-connection")) {
            continue;
        }
        if kl == "host" && v.starts_with("sinkmire_") {
            head.push_str(&format!("Host: {}\r\n", app.app.upstream));
        } else {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !upgrade {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    let mut first = bytes(&head);
    let streaming = match &body {
        Body::None => false,
        Body::Buffered(b) => { first.extend_from_slice(b); false }
        Body::Stream(b, _) => { first.extend_from_slice(b); true }
    };
    if up.write_all(&first).is_err() {
        inc(&st.stats.upstream_errors);
        return simple(&mut client, 502, "Bad Gateway");
    }

    // Anything still arriving from the client (large upload, WebSocket frames) is relayed by a helper thread.
    let helper = if streaming || upgrade {
        let _ = client.set_read_timeout(Some(if upgrade { Duration::from_secs(3600) } else { timeout }));
        match (client.try_clone(), up.try_clone()) {
            (Ok(mut c), Ok(mut u)) => std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
                pump(&mut c, &mut u, None);
                let _ = u.shutdown(Shutdown::Write);
            }).ok(),
            _ => None,
        }
    } else {
        None
    };

    relay_response(&mut up, &mut client, req.line[0] == "HEAD");
    let _ = up.shutdown(Shutdown::Both);
    let _ = client.shutdown(Shutdown::Both);
    if let Some(h) = helper {
        let _ = h.join();
    }
}

/// Relay the app's response verbatim. The head is only read to learn where the
/// message ends, so we can hang up promptly even if the app keeps its side open.
fn relay_response(up: &mut TcpStream, client: &mut TcpStream, is_head: bool) {
    let mut sent_any = false;
    loop {
        let Some((raw, rest)) = read_head(up) else {
            if !sent_any {
                simple(client, 502, "Bad Gateway");
            }
            return;
        };
        if client.write_all(&raw).is_err() {
            return;
        }
        sent_any = true;
        let Some(h) = parse_head(&raw) else {
            // can't interpret it: just relay bytes until the app closes
            let _ = client.write_all(&rest);
            pump(up, client, None);
            return;
        };
        let status: u16 = h.line[1].parse().unwrap_or(0);
        if status == 101 {
            let _ = up.set_read_timeout(Some(Duration::from_secs(3600)));
            let _ = client.write_all(&rest);
            pump(up, client, None);
            return;
        }
        if (100..200).contains(&status) {
            // interim response (100 Continue / 103 Early Hints): the real one follows.
            // `rest` may already hold its first bytes, so push them back by handling inline.
            if !rest.is_empty() {
                let _ = client.write_all(&rest);
                pump(up, client, None);
                return;
            }
            continue;
        }
        if is_head || status == 204 || status == 304 {
            return;
        }
        let chunked = h.has("transfer-encoding");
        let len = h.get("content-length").parse::<u64>().ok();
        match (chunked, len) {
            (false, Some(n)) => {
                let take = (rest.len() as u64).min(n) as usize;
                if client.write_all(&rest[..take]).is_ok() {
                    pump(up, client, Some(n - take as u64));
                }
            }
            _ => {
                if client.write_all(&rest).is_ok() {
                    pump(up, client, None);
                }
            }
        }
        return;
    }
}
