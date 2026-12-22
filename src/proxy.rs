//! The request path. One short-lived thread per connection, plain blocking
//! sockets from the standard library.
//!
//! Forwarding is deliberately dumb: the request head is passed on as received
//! (same HTTP version, same headers) and bodies are relayed byte for byte, so
//! Sinkmire never re-frames a message. Whatever nginx sent is what the app
//! parses — there is no second interpretation for a smuggling attack to exploit.

use crate::canary;
use crate::config::{App, Mode};
use crate::contain::{self, Answer, Asker, Book, Tee};
use crate::decoys::{self, Ctx, Out};
use crate::detect::{self, Decoy, Stack, Tripwires};
use crate::sigs;
use crate::state::{claims_modern_browser, is_tool, FetchHeaders, inc, ip_key, Event, Evidence, Permit, ShadowWrite, State};
use crate::overlay::{self, Item};
use crate::style::{self, Style};
use crate::util::{ct_eq, hex, hmac, now, ts, Rng, J};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 128 * 1024;
/// A request head must arrive within this time in total, so a client that
/// dribbles one byte every few seconds (slowloris) can't hold a thread for long.
const HEAD_DEADLINE: Duration = Duration::from_secs(20);

pub struct AppCtx {
    pub app: App,
    pub trips: Tripwires,
    /// Security headers + session cookie name learned from the real app, so decoys look native
    pub mimic: RwLock<Mimic>,
    /// Where the app was last found: (looked up at, addresses)
    pub addrs: Mutex<(u64, Vec<SocketAddr>)>,
    /// How long the app takes to answer (microseconds, moving average); decoys take as long.
    pub lat_us: AtomicU64,
    /// What the app answered for writes, by route (`POST /api/orders/:id`), so a
    /// swallowed write gets the same kind of answer the app gives.
    pub routes: Mutex<std::collections::HashMap<String, Learned>>,
    /// Open connections to the app, waiting for the next request.
    pub idle: Mutex<Vec<(Instant, TcpStream)>>,
    /// What the app's reads look like, to make up records for contained clients.
    pub book: Book,
    /// Do real browsers' `Sec-Fetch-*` headers arrive here?
    pub fetch_headers: FetchHeaders,
}

/// Idle connections are dropped before apps do it themselves (Node: 5 s).
const IDLE_MAX: Duration = Duration::from_secs(3);

/// A waiting connection that is still good: recent, open, and silent. (Some
/// servers send a 408 before closing an idle connection; that must never be
/// taken for the answer to the next request.)
fn take_idle(app: &AppCtx) -> Option<TcpStream> {
    loop {
        let s = {
            let mut idle = app.idle.lock().unwrap();
            let (at, s) = idle.pop()?;
            if at.elapsed() > IDLE_MAX {
                idle.clear(); // the rest are older still
                return None;
            }
            s
        };
        let quiet = s.set_nonblocking(true).is_ok() && matches!(s.peek(&mut [0u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
        if quiet && s.set_nonblocking(false).is_ok() {
            return Some(s);
        }
    }
}

/// How passing on a response went.
#[derive(PartialEq)]
enum Relayed {
    /// complete, and the app keeps the connection open
    Reusable,
    /// sent, but the connection is spent
    Spent,
    /// the app closed or timed out without a word
    Nothing,
    /// not passed on: the answer isn't something a contained client may see
    Refused,
}

/// One answer of the app to a write.
#[derive(Clone)]
pub struct Learned {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// the body, when it was small and arrived whole
    pub body: Option<Vec<u8>>,
    pub lat_us: u64,
}

const MAX_ROUTES: usize = 256;

/// `METHOD /path` with ids (numbers, UUIDs, long hex or tokens) replaced by `:id`.
pub fn route_key(method: &str, raw_path: &str) -> String {
    let path = raw_path.split('?').next().unwrap_or("");
    let segs: Vec<String> = path.split('/').take(12).map(|s| {
        let digits = s.bytes().filter(|c| c.is_ascii_digit()).count();
        let idlike = (!s.is_empty() && digits == s.len())
            || (s.len() >= 16 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
            || (s.len() >= 20 && digits >= 3);
        if idlike { ":id".to_string() } else { s.chars().take(64).collect() }
    }).collect();
    format!("{method} {}", segs.join("/"))
}

/// Connect to the real app. Its name is looked up at most every 5 seconds; if the
/// known address stops answering (the app was redeployed and got a new container
/// IP), it is looked up again straight away.
fn connect(app: &AppCtx) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "can't resolve upstream address");
    for fresh in [false, true] {
        // An IP address never needs looking up again. A name is looked up at most
        // every 5 s, and outside the lock, so a slow DNS answer delays only the
        // request that asked for it, not every request in flight.
        let literal = app.app.upstream.parse::<SocketAddr>().is_ok();
        let (stale, cached) = {
            let c = app.addrs.lock().unwrap();
            (c.1.is_empty() || (!literal && (fresh || now() >= c.0 + 5)), c.1.clone())
        };
        let addrs = if stale {
            let found: Vec<SocketAddr> = app.app.upstream.to_socket_addrs().map(|a| a.collect()).unwrap_or_default();
            if !found.is_empty() {
                *app.addrs.lock().unwrap() = (now(), found.clone());
                found
            } else {
                cached
            }
        } else {
            cached
        };
        if literal && fresh {
            break; // nothing new to try
        }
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
    /// how the app's pages look (headers in order, ETag format, charset)
    pub page: Style,
    /// how the app serves a static file, if one was found
    pub file: Option<Style>,
    pub cookie: Option<String>,
    /// the app's technology, guessed from its own responses
    pub stack: Option<Stack>,
    /// the app's own "not found" page (status, content type, body), replayed when an attack is absorbed
    pub not_found: Option<NotFound>,
}

/// The app's own "not found" page, captured by asking for a path that can't exist.
#[derive(Clone)]
pub struct NotFound {
    pub status: u16,
    pub ctype: String,
    pub body: Vec<u8>,
    pub style: Style,
    /// the made-up path that was asked for; many apps echo it ("Cannot GET /abc")
    pub probe: String,
}

impl NotFound {
    /// The page as the app would have answered `method path`: wherever it echoed
    /// the probe path, put the real one (escaped), so the replay doesn't repeat a
    /// tell-tale random path on every attack.
    pub fn for_request(&self, method: &str, path: &str) -> Vec<u8> {
        let json = self.ctype.contains("json");
        let esc: String = path.chars().take(300).map(|c| match c {
            '<' if !json => "&lt;".to_string(), '>' if !json => "&gt;".to_string(), '&' if !json => "&amp;".to_string(),
            '"' if json => "\\\"".to_string(), '"' => "&quot;".to_string(), '\'' if !json => "&#39;".to_string(),
            '\\' if json => "\\\\".to_string(),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => String::new(),
            c => c.to_string(),
        }).collect();
        let swap = |hay: &[u8], from: &[u8], to: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(hay.len());
            let mut i = 0;
            while i < hay.len() {
                if !from.is_empty() && hay[i..].starts_with(from) {
                    out.extend_from_slice(to);
                    i += from.len();
                } else {
                    out.push(hay[i]);
                    i += 1;
                }
            }
            out
        };
        let with_method = swap(&self.body, format!("GET {}", self.probe).as_bytes(), format!("{method} {esc}").as_bytes());
        swap(&with_method, self.probe.as_bytes(), esc.as_bytes())
    }
}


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
    read_head_by(s, None)
}

fn read_head_by(s: &mut TcpStream, deadline: Option<Instant>) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(d) = deadline {
            let left = d.checked_duration_since(Instant::now())?;
            let _ = s.set_read_timeout(Some(left.max(Duration::from_millis(1))));
        }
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
    // A request line is METHOD TARGET HTTP/1.x; a status line is HTTP/1.x CODE …
    let is_status = line[0].starts_with("HTTP/");
    if !is_status && (!matches!(line[2].as_str(), "HTTP/1.1" | "HTTP/1.0") || !line[0].bytes().all(|b| b.is_ascii_uppercase()) || line[1].contains(' ')) {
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
        200 => "OK", 201 => "Created", 202 => "Accepted", 206 => "Partial Content", 302 => "Found", 303 => "See Other",
        304 => "Not Modified", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found",
        405 => "Method Not Allowed", 416 => "Range Not Satisfiable", 502 => "Bad Gateway", 503 => "Service Unavailable",
        _ => "OK",
    }
}

/// A response head. Content-Type, Content-Length and Connection go where `extra`
/// places them (the app's own order), or first if it doesn't.
fn head_bytes(status: u16, ctype: &str, len: usize, extra: &[(String, String)]) -> Vec<u8> {
    let has = |n: &str| extra.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    let mut h = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    if !has("content-type") {
        h.push_str(&format!("Content-Type: {ctype}\r\n"));
    }
    if !has("content-length") {
        h.push_str(&format!("Content-Length: {len}\r\n"));
    }
    for (k, v) in extra {
        if k.eq_ignore_ascii_case("content-length") {
            h.push_str(&format!("{k}: {len}\r\n"));
        } else {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has("connection") {
        h.push_str("Connection: close\r\n");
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
fn pump(from: &mut TcpStream, to: &mut TcpStream, limit: Option<u64>) -> u64 {
    pump_tee(from, to, limit, &mut None)
}

fn pump_tee(from: &mut TcpStream, to: &mut TcpStream, mut limit: Option<u64>, tee: &mut Option<&mut Tee>) -> u64 {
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
                if let Some(t) = tee {
                    t.push(&buf[..n]);
                }
                total += n as u64;
                if let Some(l) = limit.as_mut() {
                    *l -= n as u64;
                }
            }
        }
    }
}

/// Relay a chunked body byte for byte, following the chunk sizes so we know
/// where it ends even if the app keeps its connection open afterwards. If the
/// framing doesn't parse, fall back to relaying until the app closes. True if
/// the body ended where it said it would.
fn pump_chunked(from: &mut TcpStream, to: &mut TcpStream, mut buf: Vec<u8>, tee: &mut Option<&mut Tee>) -> bool {
    // make sure `buf` holds at least `n` bytes; false on EOF/error
    fn fill(from: &mut TcpStream, buf: &mut Vec<u8>, n: usize) -> bool {
        let mut chunk = [0u8; 16 * 1024];
        while buf.len() < n {
            match from.read(&mut chunk) {
                Ok(0) | Err(_) => return false,
                Ok(k) => buf.extend_from_slice(&chunk[..k]),
            }
        }
        true
    }
    // index just past the next CRLF in `buf`, reading more as needed (lines are capped at 8 KB)
    fn line(from: &mut TcpStream, buf: &mut Vec<u8>) -> Option<usize> {
        loop {
            if let Some(p) = buf.windows(2).position(|w| w == b"\r\n") {
                return Some(p + 2);
            }
            if buf.len() > 8192 || !fill(from, buf, buf.len() + 1) {
                return None;
            }
        }
    }
    loop {
        let Some(end) = line(from, &mut buf) else {
            let _ = to.write_all(&buf);
            return false;
        };
        let size_text = String::from_utf8_lossy(&buf[..end - 2]).to_string();
        let size = u64::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16);
        if to.write_all(&buf[..end]).is_err() {
            return false;
        }
        buf.drain(..end);
        let Ok(size) = size else {
            // not chunked after all: relay whatever comes until the app closes
            let _ = to.write_all(&buf);
            pump(from, to, None);
            return false;
        };
        if size == 0 {
            // trailers, then the blank line that ends the message
            loop {
                let Some(end) = line(from, &mut buf) else {
                    let _ = to.write_all(&buf);
                    return false;
                };
                let blank = end == 2;
                if to.write_all(&buf[..end]).is_err() {
                    return false;
                }
                buf.drain(..end);
                if blank {
                    // nothing may follow: the next answer would start in the wrong place
                    return buf.is_empty();
                }
            }
        }
        // the chunk data and its CRLF, streamed as it arrives
        let mut left = size + 2;
        let take = (buf.len() as u64).min(left) as usize;
        if to.write_all(&buf[..take]).is_err() {
            return false;
        }
        if let Some(t) = tee {
            t.push(&buf[..take]);
        }
        buf.drain(..take);
        left -= take as u64;
        if left > 0 {
            let got = pump_tee(from, to, Some(left), tee);
            if got < left {
                return false;
            }
        }
        if let Some(t) = tee {
            // the CRLF after the chunk isn't part of the body
            let n = t.body.len().saturating_sub(2);
            t.body.truncate(n);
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

/// Header value that marks a request as `sinkmire audit` traffic (valid 5 min).
pub fn sign_audit(secret: &str) -> String {
    let t = now().to_string();
    format!("{t}.{}", hex(&hmac(secret.as_bytes(), &[b"audit", t.as_bytes()])[..16]))
}

/// A signed audit request is treated as coming from 192.0.2.<n> (TEST-NET-1,
/// never a real client), so audits never flag or alert on a real address.
fn audit_client(st: &State, h: &Head) -> Option<IpAddr> {
    let v = h.get("x-sinkmire-audit");
    let (t, mac) = v.split_once('.')?;
    let ts: u64 = t.parse().ok()?;
    let n = now();
    if ts + 300 < n || ts > n + 60 || !ct_eq(mac.as_bytes(), hex(&hmac(st.cfg.secret.as_bytes(), &[b"audit", t.as_bytes()])[..16]).as_bytes()) {
        return None;
    }
    let host: u8 = h.get("x-sinkmire-audit-client").parse().ok()?;
    Some(IpAddr::from([192, 0, 2, host]))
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
/// Returns false if the app couldn't be reached (the caller retries sooner).
pub fn learn_mimic(st: &State, app: &AppCtx) -> bool {
    let Some((h, body)) = probe(app, "/") else { return false };
    let mut m = Mimic { stack: Some(Stack::detect(&h.headers, &String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]))), ..Mimic::default() };
    // a path that can't exist, to capture the app's 404
    let probe_path = format!("/{}", Rng::jitter().word(14).to_lowercase());
    if let Some((nf, nf_body)) = probe(app, &probe_path) {
        let status: u16 = nf.line[1].parse().unwrap_or(0);
        if (400..500).contains(&status) && !nf.has("transfer-encoding") && nf_body.len() < 200 * 1024 {
            let ctype = if nf.has("content-type") { nf.get("content-type").to_string() } else { "text/html".into() };
            let style = Style::learn(&nf.headers, nf_body.len());
            m.not_found = Some(NotFound { status, ctype, body: nf_body, style, probe: probe_path });
        }
    }
    m.page = Style::learn(&h.headers, body.len());
    // a static file the page links to (or a usual one), to copy how files are served
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).into_owned();
    for path in static_candidates(&text) {
        if let Some((fh, fb)) = probe(app, &path) {
            let ok = fh.line[1] == "200" && !fh.get("content-type").starts_with("text/html") && !fh.has("transfer-encoding");
            if ok {
                m.file = Some(Style::learn(&fh.headers, fb.len()));
                break;
            }
        }
    }
    for (k, v) in &h.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "set-cookie" && m.cookie.is_none() {
            let name = v.split('=').next().unwrap_or("").trim();
            if !name.is_empty() && name.len() < 64 && name.bytes().all(|c| c.is_ascii_graphic() && c != b';') {
                m.cookie = Some(name.to_string());
            }
        }
    }
    let _ = st;
    *app.mimic.write().unwrap() = m;
    true
}

/// Same-site static files a page links to (stylesheets, scripts, icons), then the usual ones.
pub fn static_candidates(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in ["href=\"", "src=\""] {
        for (i, _) in html.match_indices(attr) {
            let v = &html[i + attr.len()..];
            let v = &v[..v.find('"').unwrap_or(0)];
            let path = v.split(['?', '#']).next().unwrap_or("");
            let is_static = [".css", ".js", ".png", ".svg", ".ico", ".woff2", ".jpg", ".webp"].iter().any(|e| path.ends_with(e));
            if is_static && path.starts_with('/') && !path.starts_with("//") && path.len() < 200 && path.bytes().all(|c| c.is_ascii_graphic()) && !out.iter().any(|p| p == path) {
                out.push(path.to_string());
            }
        }
    }
    out.truncate(2);
    out.extend(["/favicon.ico".to_string(), "/robots.txt".to_string()]);
    out
}

/// The path as a file server on Linux resolves it: percent-decoded once, `//`
/// merged, `.` and `..` resolved, case and a trailing `/` kept. A file decoy is
/// only served when this is exactly its name: `/.ENV`, `/.env/` or `/%252eenv`
/// are 404s on a real server, so they are 404s here too (and still flagged).
fn file_server_path(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut dec = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(x), Some(y)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                dec.push((x * 16 + y) as u8);
                i += 3;
                continue;
            }
        }
        dec.push(b[i]);
        i += 1;
    }
    let s = String::from_utf8_lossy(&dec);
    let mut segs: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            x => segs.push(x),
        }
    }
    let mut out = format!("/{}", segs.join("/"));
    if s.ends_with('/') && out != "/" {
        out.push('/');
    }
    out
}

/// The real spelling of a (lowercased) bait path: git's own files are upper case.
fn canonical_case(path: &str) -> String {
    let Some(rest) = path.strip_prefix("/.git/") else { return path.to_string() };
    let up = rest.split('/').map(|seg| match seg {
        "head" | "orig_head" | "fetch_head" | "commit_editmsg" => seg.to_ascii_uppercase(),
        s => s.to_string(),
    }).collect::<Vec<_>>().join("/");
    format!("/.git/{up}")
}

/// Answer as the app does for a path it doesn't have: its own 404 page and
/// headers, or nginx's page if none was learned.
fn not_found(st: &State, app: &AppCtx, client: &mut TcpStream, req: &Head, raw_path: &str) {
    let method = req.line[0].as_str();
    let learned = app.mimic.read().unwrap().not_found.clone();
    match learned {
        Some(nf) => {
            pace(app);
            let page = nf.for_request(method, raw_path);
            let mut msg = head_bytes(nf.status, &nf.ctype, page.len(), &nf.style.render(&nf.ctype, &page, 0, None));
            if method != "HEAD" {
                msg.extend_from_slice(&page);
            }
            let _ = client.write_all(&msg);
        }
        None => {
            let out = Out::new(404, "text/html", "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n".into());
            respond(st, app, client, out, false, "", Some(req));
        }
    }
}

/// Take about as long as the app does, so decoys don't stand out by being faster.
fn pace(app: &AppCtx) {
    let lat = app.lat_us.load(Relaxed);
    if lat > 0 {
        let us = (lat * Rng::jitter().range(70, 131) / 100).min(50_000);
        std::thread::sleep(Duration::from_micros(us));
    }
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
    let Some((raw, leftover)) = read_head_by(&mut client, Some(Instant::now() + HEAD_DEADLINE)) else { return };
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
    let ip = audit_client(st, &req).unwrap_or_else(|| client_ip(st, peer, &req));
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

    if len.unwrap_or(0) > 0 || chunked {
        let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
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
    let install = hmac(st.cfg.secret.as_bytes(), &[b"install"]);
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let identified_agent = st.sessions.lock().unwrap().get_mut(&sid).and_then(|s| {
        s.agent.observe(now_ms, &ua, &req.headers, raw_path, crate::agent::lure_headers(&install));
        // a full verdict only when a strong signal is in, or every 8th request
        if s.agent.reported || !(s.agent.named_model.is_some() || s.agent.sdk || s.agent.mcp || s.agent.used_after_ms.is_some() || s.hits % 8 == 0) {
            return None;
        }
        let v = s.agent.verdict();
        (!s.agent.reported && v.kind == "ai-agent" && v.confidence >= 60).then(|| {
            s.agent.reported = true;
            v
        })
    });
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

    // Evidence for containment. A request some other site made this browser send
    // (an image, a link), or a picture in a comment, is not the visitor's doing.
    let site = req.get("sec-fetch-site");
    let own_doing = matches!(site, "" | "none" | "same-origin") && matches!(req.get("sec-fetch-dest"), "" | "empty" | "document");
    // A script: by its own name, or because it says it is a current Chrome,
    // Firefox or Safari and leaves out what those send with every request.
    let modern = claims_modern_browser(&ua);
    if modern && identified && !site.is_empty() {
        app.fetch_headers.saw(&ip);
    }
    let fake_browser = modern && !req.has("sec-fetch-site") && app.fetch_headers.expected() && !req.get("x-forwarded-proto").eq_ignore_ascii_case("http");
    let tool = fake_browser || is_tool(&ua);
    let evidence = |e: Evidence| {
        if identified && own_doing && st.evidence(&sid, &ip, e, tool) {
            let what = if st.cfg.contain_reads { "clearly an attacker: reads get made-up records from here on" } else { "clearly an attacker, but its reads still reach the app (contain_reads = true stops that)" };
            st.emit(mk("contain", if shadow && st.cfg.contain_reads { "contained" } else { "would_contain" }, format!("{what}; last: {e:?}{}", if fake_browser { " by a script posing as a browser" } else { "" }).chars().take(300).collect()), shadow && st.cfg.contain_reads);
        }
    };

    if let Some(v) = identified_agent {
        let detail = format!("AI agent ({}% sure{}): {}", v.confidence, v.model.as_deref().map(|m| format!(", model: {m}")).unwrap_or_default(), v.evidence.join("; "));
        st.emit(mk("agent", "identified", detail), identified);
    }

    let contained = || shadow && st.cfg.contain_reads && identified && st.is_contained(&sid, &ip, tool);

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
            evidence(Evidence::Key);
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
            evidence(Evidence::Key);
        }
        st.with_session(&sid, |s| s.agent.used(now_ms));
        st.emit(mk("canary_reuse", if shadow { "flagged" } else { "logged" }, detail), true);
    } else if identified && !st.cfg.fleet.peers.is_empty() && !crate::state::is_audit_ip(&ip) {
        // not one of ours: maybe one of the fleet's
        let found = crate::fleet::candidates(&scan, st.is_flagged(&sid, &ip));
        if !found.is_empty() {
            crate::fleet::lookup(st.clone(), found, sid.clone(), ip, req.line[1].chars().take(200).collect(), mk("canary_reuse", "fleet_match", String::new()));
        }
    }

    // 2. tripwires
    let hit = app.trips.matches(&path, stack);
    if hit.is_some() {
        evidence(Evidence::Bait(&path));
    }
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
        if authed || login_ok {
            st.with_session(&sid, |s| s.agent.used(now_ms));
        }
        let has_session = req.get("cookie").contains(&format!("{}={session}", decoys::admin_cookie(&install)));
        let cached = st.minted.lock().unwrap().get(&sid4).cloned();
        let mut keys = cached.unwrap_or_else(|| {
            let k = canary::mint_all(st.cfg.secret.as_bytes(), sid4, &st.cfg.token_prefix);
            let mut m = st.minted.lock().unwrap();
            if m.len() >= 4096 {
                m.clear();
            }
            m.insert(sid4, k.clone());
            k
        });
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
            install,
            keys: &keys,
            stack,
            authed,
            lure_auth: st.cfg.lure_auth,
            login_ok,
            has_session,
            session: &session,
        };
        let mut out = if decoys::present(decoy, &render_path, secret) { decoys::render(decoy, &ctx) } else { Out::absent() };
        // Only the exact name a file server would resolve gets the file.
        let misspelt = out.file && file_server_path(raw_path) != canonical_case(&path);
        if out.absent || misspelt || (out.file && !matches!(method, "GET" | "HEAD") && app.mimic.read().unwrap().not_found.is_some()) {
            st.emit(mk("tripwire", "absorbed", format!("decoy={} answered as not found", decoy.name())), newly);
            return not_found(st, app, &mut client, &req, raw_path);
        }
        if out.file && !matches!(method, "GET" | "HEAD") {
            // what nginx answers for a write to a static file
            out = Out::new(405, "text/html", "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n".into());
        }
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
            st.with_session(&sid, |s| {
                s.canaries_served += 1;
                s.agent.planted(now_ms);
            });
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
        return respond(st, app, &mut client, out, drip, &path, Some(&req));
    }

    // 3. attack signatures
    if st.cfg.signatures {
        let ct = req.get("content-type").to_ascii_lowercase();
        let kind = if ct.contains("x-www-form-urlencoded") {
            sigs::BodyKind::Form
        } else if ct.contains("json") || body_text.trim_start().starts_with(['{', '[']) {
            sigs::BodyKind::Json
        } else {
            sigs::BodyKind::Other
        };
        let hit = sigs::classify(raw_path, query, &body_text, kind, &ua)
            .or_else(|| sigs::headers(&req.headers).map(|n| (n, sigs::Tier::Strong)));
        let unmistakable = matches!(hit, Some((_, sigs::Tier::Strong)));
        // A look-alike (a search for "<script> tag", an article about SQL) goes
        // through untouched; only a second one from the same client counts.
        let hit = match hit {
            Some((sig, sigs::Tier::Weak)) => {
                let n = if identified {
                    st.sessions.lock().unwrap().get_mut(&sid).map(|s| {
                        s.suspicion = s.suspicion.saturating_add(1);
                        s.suspicion
                    }).unwrap_or(1)
                } else {
                    1
                };
                if n >= 2 {
                    Some(sig)
                } else {
                    st.emit(mk("signature", "suspect", format!("signature={sig} (look-alike: passed through; a second one flags)")), false);
                    None
                }
            }
            Some((sig, sigs::Tier::Strong)) => Some(sig),
            None => None,
        };
        if let Some(sig) = hit {
            inc(&st.stats.signature_hits);
            let newly = identified && st.record_hit(&sid, &ip, format!("signature {sig}"), true);
            if unmistakable {
                evidence(Evidence::Attack(sig));
            }
            // a scanner User-Agent alone is not an exploit attempt: flag, but let it through
            if shadow && sig != "scanner_user_agent" {
                // Answer the way the app itself would, minus the attack:
                //  - payload only in the query string of a GET: the app gets the same path with
                //    the query removed, so its real page comes back and it never sees the payload
                //  - otherwise: the app's own "not found" page, learned earlier
                let clean_path = sigs::classify(raw_path, "", "", sigs::BodyKind::Other, "").is_none();
                if matches!(method, "GET" | "HEAD") && clean_path && matches!(body, Body::None) {
                    if contained() {
                        st.emit(mk("signature", "absorbed", format!("signature={sig} (contained)")), true);
                        return contain_read(st, app, client, &req, &sid, &ip, raw_path, &mk);
                    }
                    st.emit(mk("signature", "absorbed", format!("signature={sig} (query removed, app answered)")), true);
                    return forward(st, app, client, &req, Body::None, Some(raw_path));
                }
                st.emit(mk("signature", "absorbed", format!("signature={sig}")), true);
                drain(&mut client, &mut body, st.cfg.max_shadow_body);
                if app.mimic.read().unwrap().not_found.is_some() {
                    return not_found(st, app, &mut client, &req, raw_path);
                }
                let json = req.get("accept").contains("json") || req.get("content-type").contains("json");
                return respond(st, app, &mut client, decoys::signature_reply(json), false, &path, Some(&req));
            }
            st.emit(mk("signature", if shadow { "flagged" } else { "logged" }, format!("signature={sig}")), newly);
        }
    }

    // 4. contained clients: nothing they read comes from the app's data
    if !is_write && contained() {
        drain(&mut client, &mut body, st.cfg.max_shadow_body);
        return contain_read(st, app, client, &req, &sid, &ip, &req.line[1], &mk);
    }

    // flagged clients
    if identified && st.is_flagged(&sid, &ip) {
        // reads of what this client "wrote": its own world, nobody else's
        if shadow && matches!(method, "GET" | "HEAD") && st.worlds.has(&sid) {
            if let Some(item) = st.worlds.item(&sid, raw_path) {
                if item.deleted {
                    return not_found(st, app, &mut client, &req, raw_path);
                }
                return respond(st, app, &mut client, Out::new(200, "application/json", item.obj.dump()), false, &path, Some(&req));
            }
            let extra = st.worlds.list(&sid, raw_path);
            if !extra.is_empty() {
                if let Some((h, b)) = fetch_full(app, &req) {
                    let status: u16 = h.line[1].parse().unwrap_or(0);
                    let parsed = std::str::from_utf8(&b).ok().and_then(J::parse);
                    if let (200, Some(mut list)) = (status, parsed) {
                        if overlay::extend_list(&mut list, &extra, &overlay::clean(raw_path)) {
                            let body = list.dump().into_bytes();
                            let ctype = h.get("content-type").to_string();
                            let mut extra_h = Style::learn(&h.headers, body.len()).render(&ctype, &body, 0, None);
                            extra_h.retain(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"));
                            let mut msg = head_bytes(200, &ctype, body.len(), &extra_h);
                            if method != "HEAD" {
                                msg.extend_from_slice(&body);
                            }
                            let _ = client.write_all(&msg);
                            return;
                        }
                    }
                }
            }
        }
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

    // 5. a guessed path: flag only if the app doesn't have it
    let reading = identified && matches!(method, "GET" | "HEAD");
    let probe = if reading { detect::probe(raw_path) } else { None };
    LAST_STATUS.with(|c| c.set(0));
    forward_from(st, app, client, &req, body, None, (shadow && st.cfg.contain_reads && identified).then_some(ip));
    // 6. working through a list of paths: nearly everything it asks for is missing
    let asset = [".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".css", ".js", ".map", ".woff", ".woff2", ".ico"].iter().any(|e| raw_path.ends_with(e));
    if reading && !asset && LAST_STATUS.with(|c| c.get()) == 404 {
        let scan = st.sessions.lock().unwrap().get_mut(&sid).is_some_and(|s| {
            let hits = s.hits as u64;
            s.misses.note(now(), hits) && !s.flagged && s.agent.verdict().kind != "known-bot"
        });
        if scan {
            let newly = st.record_hit(&sid, &ip, "path scan".into(), true);
            st.emit(mk("probe", "flagged", "path scan: 25 or more missing pages within a minute, almost nothing found".into()), newly);
        }
    }
    if let Some(tier) = probe {
        let status = LAST_STATUS.with(|c| c.get());
        if matches!(status, 403 | 404) {
            let n = st.sessions.lock().unwrap().get_mut(&sid).map(|s| {
                s.suspicion = s.suspicion.saturating_add(if tier == sigs::Tier::Strong { 2 } else { 1 });
                s.suspicion
            }).unwrap_or(0);
            if n >= 2 {
                let newly = st.record_hit(&sid, &ip, format!("probe {}", raw_path.chars().take(80).collect::<String>()), true);
                st.emit(mk("probe", "flagged", format!("asked for {raw_path}, which the app doesn't have ({status})")), newly);
            } else {
                st.emit(mk("probe", "suspect", format!("asked for {raw_path} ({status}); a second guess flags")), false);
            }
        }
    }
}

/// Answer a read of a client that is clearly an attacker (see `contain`).
#[allow(clippy::too_many_arguments)]
fn contain_read(st: &State, app: &AppCtx, mut client: TcpStream, req: &Head, sid: &str, ip: &IpAddr, target: &str, mk: &dyn Fn(&'static str, &'static str, String) -> Event) {
    inc(&st.stats.contained_reads);
    let raw_path = target.split('?').next().unwrap_or("/");
    let method = req.line[0].as_str();
    let get = matches!(method, "GET" | "HEAD") && !req.has("upgrade");
    // reads of what this client "wrote"
    if let Some(item) = st.worlds.item(sid, raw_path).filter(|_| get) {
        if item.deleted {
            return not_found(st, app, &mut client, req, raw_path);
        }
        return respond(st, app, &mut client, Out::new(200, "application/json", item.obj.dump()), false, raw_path, Some(req));
    }
    let host = public_host(st, app, req);
    let asker = Asker {
        // per address, not per User-Agent, so a tool and a browser see the same records
        seed: hmac(st.cfg.secret.as_bytes(), &[b"contain", app.app.name.as_bytes(), ip_key(ip).as_bytes()]),
        host: &host,
        logged_in: contain::has_login(&req.headers),
        own: &|coll| st.worlds.list(sid, coll),
    };
    let answer = if get || method == "OPTIONS" { app.book.answer(target, &asker) } else { Answer::NotFound };
    match answer {
        Answer::Fake(status, ctype, headers, body) if get => {
            st.emit(mk("contain", "made_up", format!("{status}, {} bytes", body.len())), false);
            pace(app);
            let mut msg = head_bytes(status, &ctype, body.len(), &headers);
            if method != "HEAD" {
                msg.extend_from_slice(body.as_bytes());
            }
            let _ = client.write_all(&msg);
        }
        Answer::NotFound => {
            st.emit(mk("contain", "not_found", "nothing ordinary visitors open; the app was not asked".into()), false);
            not_found(st, app, &mut client, req, raw_path)
        }
        _ => {
            if !public_page(st, app, &mut client, req, raw_path) {
                st.emit(mk("contain", "withheld", "the app's answer was not a public page".into()), false);
                not_found(st, app, &mut client, req, raw_path);
            }
        }
    }
}

/// Fetch a page the way an anonymous visitor would (no cookies, credentials,
/// query or unusual headers) and pass it on if it is a page or a file pages
/// need. False if nothing was sent.
fn public_page(st: &State, app: &AppCtx, client: &mut TcpStream, req: &Head, raw_path: &str) -> bool {
    const KEEP: &[&str] = &["host", "accept", "accept-language", "accept-encoding", "user-agent", "range", "if-none-match", "if-modified-since", "if-range",
        "x-real-ip", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "cf-connecting-ip", "origin", "access-control-request-method", "access-control-request-headers"];
    let started = Instant::now();
    let mut head = format!("{} {raw_path} HTTP/1.1\r\n", req.line[0]);
    for (k, v) in req.headers.iter().filter(|(k, _)| KEEP.iter().any(|w| k.eq_ignore_ascii_case(w))) {
        if k.eq_ignore_ascii_case("host") && v.starts_with("sinkmire_") {
            head.push_str(&format!("Host: {}\r\n", app.app.upstream));
        } else {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("Connection: close\r\n\r\n");
    inc(&st.stats.forwarded);
    let Ok(mut up) = connect(app) else { return false };
    let timeout = Duration::from_secs(st.cfg.upstream_timeout_secs);
    let _ = up.set_nodelay(true);
    let _ = up.set_read_timeout(Some(timeout));
    let _ = up.set_write_timeout(Some(timeout));
    if up.write_all(&bytes(&head)).is_err() {
        return false;
    }
    let how = Relay { is_head: req.line[0] == "HEAD", timing: (req.line[0] == "GET").then_some((started, &app.lat_us)), only_public: Some((raw_path, req.has("cookie"))), ..Relay::default() };
    !matches!(relay_response(&mut up, client, how), Relayed::Refused | Relayed::Nothing)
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
        let chunked = len.is_none();
        let want = len.map(|l| l as usize).unwrap_or(usize::MAX).min(cap);
        let mut have = got.len();
        // the last few bytes seen, to spot the end of a chunked body ("0\r\n\r\n")
        let mut tail: Vec<u8> = got[got.len().saturating_sub(7)..].to_vec();
        while have < want && !(chunked && chunked_done(&tail)) {
            match client.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    have += n;
                    if got.len() < 4096 {
                        got.extend_from_slice(&buf[..n.min(4096)]);
                    }
                    tail.extend_from_slice(&buf[..n]);
                    let cut = tail.len().saturating_sub(7);
                    tail.drain(..cut);
                }
            }
        }
    }
}

/// True once the bytes seen end a chunked body without trailers ("…\r\n0\r\n\r\n",
/// or a body that is only "0\r\n\r\n").
fn chunked_done(tail: &[u8]) -> bool {
    tail.ends_with(b"\r\n0\r\n\r\n") || tail == b"0\r\n\r\n"
}

/// Content type and headers for a decoy, written the way the app writes its own:
/// files like its static files, everything else like its pages.
fn decoy_headers(st: &State, app: &AppCtx, out: &Out, path: &str) -> (String, Vec<(String, String)>) {
    let mimic = app.mimic.read().unwrap();
    let file = out.file && out.status == 200;
    let fallback;
    let style = match (file, &mimic.file) {
        (true, Some(f)) => f,
        (true, None) => {
            fallback = Style::file_from_page(&mimic.page);
            &fallback
        }
        _ => &mimic.page,
    };
    // The "modified" time is fixed per file and install (derived from the secret), and always in the past.
    let h = hmac(st.cfg.secret.as_bytes(), &[b"mtime", path.as_bytes()]);
    let mtime = 1_700_000_000 + u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as u64 % 80_000_000;
    let cookie = match (&mimic.cookie, out.ctype.starts_with("text/html") && !file) {
        (Some(name), true) => Some(format!("{name}={}; Path=/; HttpOnly; SameSite=Lax", Rng::jitter().word(40).to_lowercase())),
        _ => None,
    };
    let had_cookie_slot = style.has("set-cookie");
    let mut extra = style.render(out.ctype, out.body.as_bytes(), mtime, cookie.clone());
    extra.extend(out.headers.iter().cloned());
    if let Some(loc) = &out.location {
        extra.push(("Location".into(), loc.clone()));
    }
    if let (Some(c), false) = (cookie, had_cookie_slot) {
        extra.push(("Set-Cookie".into(), c));
    }
    (style.ctype(out.ctype), extra)
}

/// Send a decoy the way a server would: `HEAD` gets headers only, a matching
/// `If-None-Match` / `If-Modified-Since` gets 304, a `Range` on a file gets 206.
/// With `drip`, the body goes out a few bytes at a time while a tarpit slot is
/// held — unless all slots are busy, in which case it goes out at once.
fn respond(st: &State, app: &AppCtx, client: &mut TcpStream, out: Out, drip: bool, path: &str, req: Option<&Head>) {
    let (ctype, mut extra) = decoy_headers(st, app, &out, path);
    let method = req.map(|r| r.line[0].as_str()).unwrap_or("GET");
    let head_only = method == "HEAD";
    let full = out.body.as_bytes();
    let mut status = out.status;
    let mut body = full;
    if let (Some(r), 200, true) = (req, out.status, matches!(method, "GET" | "HEAD")) {
        let get = |n: &str| extra.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
        let bare = |t: &str| t.trim().trim_start_matches("W/").to_string();
        let inm = r.get("if-none-match");
        let fresh = if !inm.is_empty() {
            get("etag").is_some_and(|e| inm.trim() == "*" || inm.split(',').any(|t| bare(t) == bare(&e)))
        } else {
            match (get("last-modified").and_then(|v| style::parse_http_date(&v)), style::parse_http_date(r.get("if-modified-since"))) {
                (Some(lm), Some(since)) => lm <= since,
                _ => false,
            }
        };
        if fresh {
            pace(app);
            let mut h = "HTTP/1.1 304 Not Modified\r\n".to_string();
            let dropped = ["set-cookie", "content-type", "content-length"];
            for (k, v) in extra.iter().filter(|(k, _)| !dropped.iter().any(|d| k.eq_ignore_ascii_case(d))) {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
            if !extra.iter().any(|(k, _)| k.eq_ignore_ascii_case("connection")) {
                h.push_str("Connection: close\r\n");
            }
            h.push_str("\r\n");
            let _ = client.write_all(h.as_bytes());
            return;
        }
        let ranges = extra.iter().any(|(k, v)| k.eq_ignore_ascii_case("accept-ranges") && v.contains("bytes"));
        if ranges && !r.get("range").is_empty() {
            match style::parse_range(r.get("range"), full.len()) {
                style::Range::Part(a, b) => {
                    status = 206;
                    body = &full[a..=b];
                    // where file servers put it: just before Content-Length
                    let at = extra.iter().position(|(k, _)| k.eq_ignore_ascii_case("content-length")).unwrap_or(extra.len());
                    extra.insert(at, ("Content-Range".into(), format!("bytes {a}-{b}/{}", full.len())));
                }
                style::Range::Unsatisfiable => {
                    status = 416;
                    body = b"";
                    extra.push(("Content-Range".into(), format!("bytes */{}", full.len())));
                }
                style::Range::Full => {}
            }
        }
    }
    let drip = drip && status == 200;
    if head_only {
        pace(app);
        let _ = client.write_all(&head_bytes(status, &ctype, body.len(), &extra));
        return;
    }
    let permit: Option<Permit> = if out.delay_ms > 0 || drip { st.tarpit.try_enter() } else { None };
    if permit.is_none() && (out.delay_ms > 0 || drip) {
        inc(&st.stats.tarpit_skipped);
    }
    if permit.is_some() && out.delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(out.delay_ms));
        st.stats.tarpit_ms.fetch_add(out.delay_ms, Relaxed);
    } else {
        pace(app);
    }
    if permit.is_some() && drip && !body.is_empty() {
        // tell nginx to pass bytes through as they come instead of buffering the whole response
        extra.push(("X-Accel-Buffering".into(), "no".into()));
        if client.write_all(&head_bytes(status, &ctype, body.len(), &extra)).is_err() {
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
    let mut msg = head_bytes(status, &ctype, body.len(), &extra);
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
    let method = req.line[0].as_str();
    let learned = app.routes.lock().unwrap().get(&route_key(method, &req.line[1])).cloned();
    let sent = std::str::from_utf8(&data).ok().and_then(J::parse);
    // a change to something this client "created" earlier: keep its world consistent
    if matches!(method, "PUT" | "PATCH" | "DELETE") {
        if let Some(item) = st.worlds.change(sid, &req.line[1], method, sent.as_ref()) {
            pace(app);
            if let Some(l) = &learned {
                replay_write(app, client, l, &data);
            } else if method == "DELETE" {
                let _ = client.write_all(&head_bytes(204, "text/plain", 0, &[]));
            } else {
                respond(st, app, client, Out::new(200, "application/json", item.obj.dump()), false, "", None);
            }
            return;
        }
    }
    if app.app.shadow_json.is_empty() {
        // Answer the way the app answered this route before (for anyone, the
        // attacker's own earlier tries included); a route it has never taken a
        // write on gets its "not found" page. Never the app's real data: bodies
        // of successful writes are reshaped, cookies are fresh.
        if let Some(l) = learned {
            let us = (l.lat_us * rng.range(70, 131) / 100).min(3_000_000);
            std::thread::sleep(Duration::from_micros(us));
            let reply = replay_write(app, client, &l, &data);
            // a JSON create: remember it for this client's later reads
            if method == "POST" && (200..300).contains(&l.status) {
                let reply = std::str::from_utf8(&reply).ok().and_then(J::parse);
                if let (Some(sent @ J::O(_)), Some(reply)) = (&sent, &reply) {
                    let id = overlay::find_id(reply).unwrap_or_else(|| rng.range(10_000, 99_999).to_string());
                    let collection = overlay::clean(&req.line[1]);
                    st.worlds.add(sid, Item { obj: overlay::created_object(sent, reply, &id), collection, id, deleted: false });
                }
            }
            return;
        }
        if app.mimic.read().unwrap().not_found.is_some() {
            return not_found(st, app, client, req, req.line[1].split('?').next().unwrap_or("/"));
        }
    }
    std::thread::sleep(Duration::from_millis(rng.range(120, 450)));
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
    respond(st, app, client, out, false, "", None);
}

/// Send what the app sent for this route before, made safe to show someone else:
/// errors and redirects as they were (ids in a redirect changed), JSON with the
/// same keys and kinds of values but new values, a fresh session cookie.
fn replay_write(app: &AppCtx, client: &mut TcpStream, l: &Learned, request_body: &[u8]) -> Vec<u8> {
    let mut rng = Rng::jitter();
    let ctype = l.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_default();
    let body: Vec<u8> = match &l.body {
        Some(b) if l.status >= 300 => b.clone(),
        Some(b) if ctype.contains("json") => reshape_json(&String::from_utf8_lossy(b), &String::from_utf8_lossy(request_body), &mut rng).into_bytes(),
        Some(b) if b.len() <= 64 && b.iter().all(|c| c.is_ascii_alphabetic() || c.is_ascii_whitespace() || c.is_ascii_punctuation()) => b.clone(),
        _ if ctype.contains("json") => br#"{"ok":true}"#.to_vec(),
        _ => Vec::new(),
    };
    let cookie_name = app.mimic.read().unwrap().cookie.clone();
    let mut style = Style::learn(&l.headers, body.len());
    style.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"));
    let mut extra = style.render(&ctype, &body, 0, None);
    let had_cookie = l.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"));
    if let (true, Some(name)) = (had_cookie, cookie_name) {
        extra.push(("Set-Cookie".into(), format!("{name}={}; Path=/; HttpOnly; SameSite=Lax", rng.word(40).to_lowercase())));
    }
    if let Some((_, loc)) = l.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("location")) {
        let fresh: String = loc.chars().map(|c| if c.is_ascii_digit() { char::from(b'0' + rng.range(0, 10) as u8) } else { c }).collect();
        extra.push(("Location".into(), fresh));
    }
    let mut msg = head_bytes(l.status, &ctype, body.len(), &extra);
    msg.extend_from_slice(&body);
    let _ = client.write_all(&msg);
    body
}

/// Same JSON shape, new values: numbers keep their number of digits, short
/// lower-case words (`"saved"`, `"pending"`) and values the client sent stay,
/// other strings get random characters of the same kinds. Keys never change.
fn reshape_json(src: &str, request: &str, rng: &mut Rng) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let j = j.min(b.len() - 1);
            let s = &src[i + 1..j];
            let mut k = j + 1;
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            let is_key = k < b.len() && b[k] == b':';
            let keep = is_key || s.contains('\\') || (s.len() <= 16 && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_' || c == b'-' || c == b' '))
                || (!s.is_empty() && request.contains(s));
            out.push('"');
            if keep {
                out.push_str(s);
            } else {
                out.extend(s.chars().map(|ch| match ch {
                    'a'..='z' => char::from(b'a' + rng.range(0, 26) as u8),
                    'A'..='Z' => char::from(b'A' + rng.range(0, 26) as u8),
                    '0'..='9' => char::from(b'0' + rng.range(0, 10) as u8),
                    other => other,
                }));
            }
            out.push('"');
            i = j + 1;
        } else if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let n = i - start;
            for d in 0..n {
                out.push(char::from(b'0' + if d == 0 && n > 1 { rng.range(1, 10) } else { rng.range(0, 10) } as u8));
            }
        } else {
            out.push(c as char);
            i += 1;
        }
    }
    out
}

/// Ask the app for this (GET) request and read the whole answer, uncompressed
/// and de-chunked, up to 1 MB. For answers Sinkmire has to change.
fn fetch_full(app: &AppCtx, req: &Head) -> Option<(Head, Vec<u8>)> {
    let mut up = connect(app).ok()?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
    let mut head = format!("GET {} HTTP/1.1\r\n", req.line[1]);
    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if kl.starts_with("x-sinkmire-") || matches!(kl.as_str(), "connection" | "keep-alive" | "proxy-connection" | "accept-encoding" | "te" | "upgrade") {
            continue;
        }
        if kl == "host" && v.starts_with("sinkmire_") {
            head.push_str(&format!("Host: {}\r\n", app.app.upstream));
        } else {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    up.write_all(head.as_bytes()).ok()?;
    let (raw, mut body) = read_head(&mut up)?;
    let h = parse_head(&raw)?;
    let mut buf = [0u8; 16 * 1024];
    while body.len() < 1024 * 1024 {
        match up.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    if h.has("content-encoding") && !h.get("content-encoding").eq_ignore_ascii_case("identity") {
        return None;
    }
    if h.get("transfer-encoding").to_ascii_lowercase().contains("chunked") {
        body = dechunk(&body)?;
    } else if let Ok(n) = h.get("content-length").parse::<usize>() {
        body.truncate(n);
    }
    Some((h, body))
}

pub fn dechunk(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let line_end = i + b[i..].windows(2).position(|w| w == b"\r\n")?;
        let size_txt = std::str::from_utf8(&b[i..line_end]).ok()?.split(';').next()?.trim();
        let size = usize::from_str_radix(size_txt, 16).ok()?;
        i = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(i..i + size)?);
        i += size + 2;
    }
}

/// Pass the request to the real app and relay the answer.
fn forward(st: &State, app: &AppCtx, client: TcpStream, req: &Head, body: Body, target: Option<&str>) {
    forward_from(st, app, client, req, body, target, None)
}

/// `learner`: the visitor's address, when the answer may teach us what the
/// app's reads look like.
fn forward_from(st: &State, app: &AppCtx, mut client: TcpStream, req: &Head, body: Body, target: Option<&str>, learner: Option<IpAddr>) {
    inc(&st.stats.forwarded);
    let started = Instant::now();
    let timeout = Duration::from_secs(st.cfg.upstream_timeout_secs);
    let open = || -> Option<TcpStream> {
        match connect(app) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                Some(s)
            }
            Err(e) => {
                inc(&st.stats.upstream_errors);
                eprintln!("upstream {} error: {e}", app.app.upstream);
                None
            }
        }
    };
    let upgrade = req.has("upgrade");
    // Only reads share connections: if the app closes one at the very moment we
    // use it, a read can be sent again on a new one, a write must not be. Logins
    // that belong to a connection (NTLM, Kerberos) get one of their own.
    let auth = req.get("authorization").to_ascii_lowercase();
    let share = st.cfg.upstream_keepalive > 0 && !upgrade && matches!(req.line[0].as_str(), "GET" | "HEAD") && matches!(body, Body::None)
        && !auth.starts_with("ntlm") && !auth.starts_with("negotiate");

    // Same request line, same headers. Only: drop our own pass header, fix the Host
    // nginx invented for the upstream block, and ask for one request per connection.
    let login = learner.is_some() && contain::has_login(&req.headers);
    let (learn, plain) = match &learner {
        Some(ip) if share && req.line[0] == "GET" && !req.has("range") && !req.has("if-none-match") && !req.has("if-modified-since") => app.book.wants(&req.line[1], login, ip),
        _ => (false, false),
    };
    let mut head = format!("{} {} {}\r\n", req.line[0], target.unwrap_or(&req.line[1]), req.line[2]);
    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if plain && kl == "accept-encoding" {
            continue; // once per route: an answer we can read
        }
        if kl.starts_with("x-sinkmire-") || (!upgrade && matches!(kl.as_str(), "connection" | "keep-alive" | "proxy-connection")) {
            continue;
        }
        if kl == "host" && v.starts_with("sinkmire_") {
            head.push_str(&format!("Host: {}\r\n", app.app.upstream));
        } else {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !upgrade {
        head.push_str(if share { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
    }
    head.push_str("\r\n");
    let mut first = bytes(&head);
    let streaming = match &body {
        Body::None => false,
        Body::Buffered(b) => { first.extend_from_slice(b); false }
        Body::Stream(b, _) => { first.extend_from_slice(b); true }
    };
    if share {
        let timing = (req.line[0] == "GET").then_some((started, &app.lat_us));
        let mut waiting = take_idle(app);
        loop {
            let reused = waiting.is_some();
            let Some(mut up) = waiting.take().or_else(open) else { return simple(&mut client, 502, "Bad Gateway") };
            let sent = up.write_all(&first).is_ok();
            let mut tee = learn.then(Tee::default);
            let how = Relay { is_head: req.line[0] == "HEAD", timing, reused, tee: tee.as_mut(), ..Relay::default() };
            let r = if sent { relay_response(&mut up, &mut client, how) } else { Relayed::Nothing };
            if let Some(t) = tee.filter(|t| t.status != 0) {
                app.book.learn(&req.line[1], login, &learner.unwrap_or(IpAddr::from([0, 0, 0, 0])), t);
            }
            match r {
                // it was closed under us: once more, on a new connection
                Relayed::Nothing if reused && started.elapsed() < Duration::from_secs(2) => continue,
                Relayed::Nothing => {
                    inc(&st.stats.upstream_errors);
                    return simple(&mut client, 502, "Bad Gateway");
                }
                Relayed::Reusable => {
                    let mut idle = app.idle.lock().unwrap();
                    if idle.len() < st.cfg.upstream_keepalive {
                        idle.push((Instant::now(), up));
                    }
                }
                Relayed::Spent | Relayed::Refused => {}
            }
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
    }
    let Some(mut up) = open() else { return simple(&mut client, 502, "Bad Gateway") };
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

    let timing = (req.line[0] == "GET").then_some((started, &app.lat_us));
    let write = matches!(req.line[0].as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    let mut cap: Option<Learned> = None;
    if relay_response(&mut up, &mut client, Relay { is_head: req.line[0] == "HEAD", timing, cap: write.then_some(&mut cap), ..Relay::default() }) == Relayed::Nothing {
        simple(&mut client, 502, "Bad Gateway");
    }
    if let Some(mut l) = cap {
        l.lat_us = started.elapsed().as_micros() as u64;
        let mut routes = app.routes.lock().unwrap();
        if routes.len() >= MAX_ROUTES {
            if let Some(k) = routes.keys().next().cloned() {
                routes.remove(&k);
            }
        }
        routes.insert(route_key(&req.line[0], target.unwrap_or(&req.line[1])), l);
    }
    let _ = up.shutdown(Shutdown::Both);
    let _ = client.shutdown(Shutdown::Both);
    if let Some(h) = helper {
        let _ = h.join();
    }
}

thread_local! {
    /// The app's status for the request this thread forwarded last (0: none).
    static LAST_STATUS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
}

/// What to do besides relaying a response.
#[derive(Default)]
struct Relay<'a> {
    is_head: bool,
    timing: Option<(Instant, &'a AtomicU64)>,
    /// keep the answer to a write
    cap: Option<&'a mut Option<Learned>>,
    /// the connection has carried a request before
    reused: bool,
    /// copy the answer, to learn from it
    tee: Option<&'a mut Tee>,
    /// (path, client sent cookies): pass on only what any visitor may see
    only_public: Option<(&'a str, bool)>,
}

/// Relay the app's response verbatim. The head is only read to learn where the
/// message ends, so we can hang up promptly even if the app keeps its side open.
fn relay_response(up: &mut TcpStream, client: &mut TcpStream, how: Relay) -> Relayed {
    let Relay { is_head, timing, mut cap, reused, mut tee, only_public } = how;
    let mut sent_any = false;
    loop {
        let Some((mut raw, rest)) = read_head(up) else {
            return if sent_any { Relayed::Spent } else { Relayed::Nothing };
        };
        sent_any = true;
        let Some(mut h) = parse_head(&raw) else {
            if only_public.is_some() {
                return Relayed::Refused;
            }
            // can't interpret it: just relay bytes until the app closes
            let _ = client.write_all(&raw);
            let _ = client.write_all(&rest);
            pump(up, client, None);
            return Relayed::Spent;
        };
        let status: u16 = h.line[1].parse().unwrap_or(0);
        if reused && status == 408 {
            // the app giving up on an idle connection, not an answer to this request
            return Relayed::Nothing;
        }
        if status >= 200 {
            LAST_STATUS.with(|c| c.set(status));
        }
        if let (Some((t0, lat)), true) = (timing, (200..500).contains(&status)) {
            // How long the app takes when it isn't busy: follows faster answers
            // quickly and slower ones slowly, so a burst of load (or of slow
            // requests) doesn't leave decoys waiting long after it has passed.
            let sample = (t0.elapsed().as_micros() as u64).min(2_000_000);
            let old = lat.load(Relaxed);
            let new = if old == 0 { sample } else if sample < old { (old * 3 + sample) / 4 } else { (old * 63 + sample) / 64 };
            lat.store(new, Relaxed);
        }
        if let Some((path, had_cookie)) = only_public {
            let ok = matches!(status, 204 | 301 | 302 | 303 | 304 | 307 | 308) || (matches!(status, 200 | 206 | 404 | 416) && contain::public_type(h.get("content-type"), path));
            if !ok || h.has("content-disposition") {
                return Relayed::Refused;
            }
            if had_cookie {
                // it has a session already; a new one on every page would stand out
                h.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"));
                raw = without_cookies(&raw);
            }
        }
        if status < 200 && client.write_all(&raw).is_err() {
            return Relayed::Spent;
        }
        if status == 101 {
            let _ = up.set_read_timeout(Some(Duration::from_secs(3600)));
            let _ = client.write_all(&rest);
            pump(up, client, None);
            return Relayed::Spent;
        }
        if (100..200).contains(&status) {
            // interim response (100 Continue / 103 Early Hints): the real one follows.
            // `rest` may already hold its first bytes, so push them back by handling inline.
            if !rest.is_empty() {
                let _ = client.write_all(&rest);
                pump(up, client, None);
                return Relayed::Spent;
            }
            continue;
        }
        // Each client connection carries one request, whatever the app does with ours.
        let mut out = closing_head(&raw, &h);
        let conn = h.get("connection").to_ascii_lowercase();
        let stays = status != 401 && !conn.contains("close") && (h.line[0] == "HTTP/1.1" || conn.contains("keep-alive"));
        let done = |clean: bool| if clean && stays { Relayed::Reusable } else { Relayed::Spent };
        if is_head || status == 204 || status == 304 {
            let _ = client.write_all(&out);
            return done(rest.is_empty());
        }
        let chunked = h.get("transfer-encoding").to_ascii_lowercase().trim_end().ends_with("chunked");
        // two different lengths, or a length and chunks: don't guess where the next answer starts
        let mut lens = h.all("content-length");
        let len = lens.next().and_then(|l| l.trim().parse::<u64>().ok());
        let clear = lens.next().is_none() && !(chunked && len.is_some());
        if let Some(c) = cap.take() {
            let whole = !chunked && len.is_some_and(|n| n <= 4096 && rest.len() as u64 >= n) && !h.has("content-encoding");
            *c = Some(Learned { status, headers: h.headers.clone(), body: whole.then(|| rest[..len.unwrap_or(0) as usize].to_vec()), lat_us: 0 });
        }
        if let Some(t) = tee.as_mut() {
            t.status = status;
            t.headers = h.headers.clone();
        }
        // only JSON bodies are looked at
        let mut tee = tee.take().filter(|_| h.get("content-type").to_ascii_lowercase().contains("json"));
        let clean = match (chunked, len) {
            (true, _) => client.write_all(&out).is_ok() && pump_chunked(up, client, rest, &mut tee),
            (false, Some(n)) => {
                // head and body in one packet when the body is already here
                let take = (rest.len() as u64).min(n) as usize;
                out.extend_from_slice(&rest[..take]);
                if let Some(t) = tee.as_mut() {
                    t.push(&rest[..take]);
                }
                let left = n - take as u64;
                client.write_all(&out).is_ok() && rest.len() as u64 <= n && pump_tee(up, client, Some(left), &mut tee) == left
            }
            _ => {
                out.extend_from_slice(&rest);
                if client.write_all(&out).is_ok() {
                    pump(up, client, None);
                }
                false
            }
        };
        return done(clean && clear);
    }
}

/// A response head without its `Set-Cookie` lines.
fn without_cookies(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(p) = rest.windows(2).position(|w| w == b"\r\n") {
        let (l, r) = rest.split_at(p + 2);
        rest = r;
        if !(l.len() > 11 && l[..11].eq_ignore_ascii_case(b"set-cookie:")) {
            out.extend_from_slice(l);
        }
    }
    out
}

/// The app's response head with `Connection: close` where the app has its
/// `Connection` header (at the end if it has none) and no `Keep-Alive`; every
/// other byte as it came.
fn closing_head(raw: &[u8], h: &Head) -> Vec<u8> {
    if h.get("connection").eq_ignore_ascii_case("close") {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len() + 24);
    let mut placed = false;
    let named = |l: &[u8], n: &str| l.len() > n.len() && l[n.len()] == b':' && l[..n.len()].eq_ignore_ascii_case(n.as_bytes());
    let mut rest = raw;
    while let Some(p) = rest.windows(2).position(|w| w == b"\r\n") {
        let (l, r) = rest.split_at(p + 2);
        rest = r;
        if named(l, "keep-alive") {
            continue;
        }
        if named(l, "connection") {
            if !placed {
                out.extend_from_slice(&l[.."connection".len()]);
                out.extend_from_slice(b": close\r\n");
            }
            placed = true;
            continue;
        }
        if l == b"\r\n" && !placed {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(l);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lines() {
        assert!(parse_head(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_some());
        assert!(parse_head(b"POST /a?b=1 HTTP/1.0\r\n\r\n").is_some());
        assert!(parse_head(b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\n").is_some()); // a response head
        assert!(parse_head(b"GET /\r\n\r\n").is_none()); // no version
        assert!(parse_head(b"GET / FOO/9\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/2.0\r\n\r\n").is_none());
        assert!(parse_head(b"get / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\n folded: x\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n").is_none());
    }

    #[test]
    fn response_heads_say_close() {
        let f = |t: &str| String::from_utf8(closing_head(t.as_bytes(), &parse_head(t.as_bytes()).unwrap())).unwrap();
        assert_eq!(f("HTTP/1.1 200 OK\r\nA: 1\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nB: 2\r\n\r\n"), "HTTP/1.1 200 OK\r\nA: 1\r\nConnection: close\r\nB: 2\r\n\r\n");
        assert_eq!(f("HTTP/1.1 200 OK\r\nA: 1\r\n\r\n"), "HTTP/1.1 200 OK\r\nA: 1\r\nConnection: close\r\n\r\n");
        let same = "HTTP/1.1 200 OK\r\nConnection: close\r\nA: 1\r\n\r\n";
        assert_eq!(f(same), same);
    }

    #[test]
    fn chunked_end() {
        assert!(chunked_done(b"0\r\n\r\n"));
        assert!(chunked_done(b"o\r\n0\r\n\r\n"));
        assert!(!chunked_done(b"10\r\n\r\n")); // "10\r\n" then an empty line is not the end
        assert!(!chunked_done(b"5\r\nhello"));
    }

    #[test]
    fn not_found_replay_hides_the_probe() {
        let nf = NotFound { status: 404, ctype: "text/html".into(), body: b"<pre>Cannot GET /x7probe</pre> /x7probe".to_vec(), style: Default::default(), probe: "/x7probe".into() };
        let page = String::from_utf8(nf.for_request("POST", "/a/<b>")).unwrap();
        assert_eq!(page, "<pre>Cannot POST /a/&lt;b&gt;</pre> /a/&lt;b&gt;");
        let js = NotFound { status: 404, ctype: "application/json".into(), body: br#"{"path":"/x7probe"}"#.to_vec(), style: Default::default(), probe: "/x7probe".into() };
        assert_eq!(String::from_utf8(js.for_request("GET", "/q\"x")).unwrap(), r#"{"path":"/q\"x"}"#);
        // a page that doesn't echo the path is unchanged
        let plain = NotFound { status: 404, ctype: "text/html".into(), body: b"<h1>Not found</h1>".to_vec(), style: Default::default(), probe: "/x7probe".into() };
        assert_eq!(plain.for_request("GET", "/etc/passwd"), b"<h1>Not found</h1>");
    }
}
