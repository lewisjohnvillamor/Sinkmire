//! `sinkmire audit`: try to tell the decoys from the real app, the way a careful
//! scanner or AI agent would, and report every difference found.
//!
//! It talks to the running Sinkmire and, for comparison, to the app directly.
//! Its requests are signed with the install secret and come from TEST-NET
//! addresses (192.0.2.x), so they are logged but never alerted on, never shared
//! with a fleet and never exported. It never writes to the app: writes are only
//! sent as a flagged client, and those are swallowed.

use crate::config::{App, Config};
use crate::style::Etag;
use crate::util::{Rng, J};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ms: f64,
}

impl Resp {
    fn get(&self, name: &str) -> &str {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("")
    }
    /// header names in order, without the ones that legitimately vary
    fn shape(&self) -> Vec<String> {
        self.headers.iter().map(|(k, _)| k.to_ascii_lowercase())
            .filter(|k| !matches!(k.as_str(), "date" | "connection" | "keep-alive" | "set-cookie" | "content-range" | "x-accel-buffering"))
            .collect()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn addr_of(s: &str) -> Option<SocketAddr> {
    let hostport = s.trim_start_matches("http://").split('/').next()?;
    hostport.to_socket_addrs().ok()?.next()
}

fn fetch(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> Option<Resp> {
    let t = Instant::now();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\nAccept: */*\r\nAccept-Encoding: identity\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let mut msg = req.into_bytes();
    msg.extend_from_slice(body);
    s.write_all(&msg).ok()?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
    let mut body = raw[end + 4..].to_vec();
    if headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")) {
        body = crate::proxy::dechunk(&body).unwrap_or(body);
    }
    Some(Resp { status, headers, body, ms })
}

struct Check {
    name: &'static str,
    ok: Option<bool>,
    detail: String,
}

/// A client as the audit plays it: a TEST-NET address and its own browser string.
struct Client {
    host: u8,
    ua: String,
}

struct Ctx<'a> {
    cfg: &'a Config,
    sink: SocketAddr,
    app: SocketAddr,
    seen: Vec<Resp>,
}

impl Ctx<'_> {
    fn via(&mut self, c: &Client, method: &str, path: &str, extra: &[(&str, String)], body: &[u8]) -> Option<Resp> {
        let mut h: Vec<(&str, String)> = vec![
            ("X-Sinkmire-Audit", crate::proxy::sign_audit(&self.cfg.secret)),
            ("X-Sinkmire-Audit-Client", c.host.to_string()),
            ("User-Agent", c.ua.clone()),
        ];
        h.extend(extra.iter().cloned());
        let r = fetch(self.sink, method, path, &h, body)?;
        self.seen.push(r.clone());
        Some(r)
    }
    fn direct(&self, method: &str, path: &str, extra: &[(&str, String)]) -> Option<Resp> {
        fetch(self.app, method, path, extra, b"")
    }
}

fn client(rng: &mut Rng) -> Client {
    Client { host: rng.range(10, 250) as u8, ua: format!("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/{}.0", rng.range(100, 140)) }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v.get(v.len() / 2).copied().unwrap_or(0.0)
}

fn pass(name: &'static str, ok: bool, detail: String) -> Check {
    Check { name, ok: Some(ok), detail }
}

fn skip(name: &'static str, detail: &str) -> Check {
    Check { name, ok: None, detail: detail.into() }
}

fn audit_app(cfg: &Config, app: &App, write_path: Option<&str>) -> Vec<Check> {
    let mut out = Vec::new();
    let (Some(sink), Some(appaddr)) = (Some(app.listen), addr_of(&app.upstream)) else {
        out.push(pass("reachable", false, "can't parse the listen or upstream address".into()));
        return out;
    };
    let mut x = Ctx { cfg, sink, app: appaddr, seen: Vec::new() };
    let mut rng = Rng::jitter();
    let a = client(&mut rng);
    let Some(home) = x.direct("GET", "/", &[]) else {
        out.push(pass("reachable", false, format!("the app at {} doesn't answer", app.upstream)));
        return out;
    };
    if x.via(&a, "GET", "/", &[], b"").is_none() {
        out.push(pass("reachable", false, format!("Sinkmire at {} doesn't answer (is it running?)", app.listen)));
        return out;
    }

    // 1. the app's 404, as Sinkmire replays it for a path the client mistypes
    let real404 = x.direct("GET", "/.ENV", &[]);
    let fake404 = x.via(&a, "GET", "/.ENV", &[], b"");
    out.push(match (&real404, &fake404) {
        (Some(r), Some(f)) => {
            let mut diffs = Vec::new();
            if r.status != f.status { diffs.push(format!("status {} vs the app's {}", f.status, r.status)) }
            if r.shape() != f.shape() { diffs.push(format!("headers {:?} vs the app's {:?}", f.shape(), r.shape())) }
            if r.body != f.body { diffs.push("body differs from the app's".into()) }
            pass("404 page", diffs.is_empty(), if diffs.is_empty() { format!("identical to the app's ({}, {} headers)", r.status, r.shape().len()) } else { diffs.join("; ") })
        }
        _ => pass("404 page", false, "no answer".into()),
    });
    let not_found = real404.as_ref().map(|r| r.status).unwrap_or(404);

    // 2. a fake file next to a real static file
    let text = String::from_utf8_lossy(&home.body).into_owned();
    let asset = crate::proxy::static_candidates(&text).into_iter().find_map(|p| {
        let r = x.direct("GET", &p, &[])?;
        (r.status == 200 && !r.get("content-type").starts_with("text/html")).then_some((p, r))
    });
    let env = x.via(&a, "GET", "/.env", &[], b"");
    match (&asset, &env) {
        (Some((p, real)), Some(fake)) if fake.status == 200 => {
            let via_real = x.via(&a, "GET", p, &[], b"").unwrap_or_else(|| real.clone());
            let same = via_real.shape() == fake.shape();
            out.push(pass("file headers", same, if same { format!("same headers, same order as {p}") } else { format!("/.env sends {:?}, {p} sends {:?}", fake.shape(), via_real.shape()) }));
            let et = |r: &Resp| Etag::learn(r.get("etag"), r.body.len());
            let e_ok = et(&via_real) == et(fake) && via_real.get("etag").is_empty() == fake.get("etag").is_empty();
            out.push(pass("ETag format", e_ok, if e_ok { "built the same way as the app's".into() } else { format!("/.env {:?} vs {p} {:?}", fake.get("etag"), via_real.get("etag")) }));
            // Range and conditional requests
            let rr = x.via(&a, "GET", p, &[("Range", "bytes=0-3".into())], b"").map(|r| r.status);
            let rf = x.via(&a, "GET", "/.env", &[("Range", "bytes=0-3".into())], b"").map(|r| r.status);
            out.push(pass("Range requests", rr == rf, format!("/.env answers {} like {p} ({})", rf.unwrap_or(0), rr.unwrap_or(0))));
            let cond = |x: &mut Ctx, path: &str, r: &Resp| {
                let (k, v) = if !r.get("etag").is_empty() { ("If-None-Match", r.get("etag").to_string()) } else { ("If-Modified-Since", r.get("last-modified").to_string()) };
                if v.is_empty() { return Some(0) }
                x.via(&a, "GET", path, &[(k, v)], b"").map(|r| r.status)
            };
            let cr = cond(&mut x, p, &via_real);
            let cf = cond(&mut x, "/.env", fake);
            out.push(pass("Cache revalidation", cr == cf, format!("/.env answers {} like {p} ({})", cf.unwrap_or(0), cr.unwrap_or(0))));
            // timing
            let (mut tr, mut tf) = (Vec::new(), Vec::new());
            for _ in 0..12 {
                if let Some(r) = x.via(&a, "GET", p, &[], b"") { tr.push(r.ms) }
                if let Some(r) = x.via(&a, "GET", "/.env", &[], b"") { tf.push(r.ms) }
            }
            let (mr, mf) = (median(tr), median(tf));
            // within a factor of two, or under half a millisecond apart
            let ok = (mf - mr).abs() < 0.5 || (mr > 0.0 && (0.5..=2.0).contains(&(mf / mr)));
            out.push(pass("Timing", ok, format!("/.env {mf:.1} ms vs {p} {mr:.1} ms (median of 12)")));
        }
        (None, _) => out.push(skip("file headers", "the home page links no static file to compare with")),
        _ => out.push(pass("file headers", false, "/.env was not served".into())),
    }

    // 3. names a real server would not have
    for (label, path) in [("random dump", format!("/{}.sql", rng.word(9).to_lowercase())), ("random folder", format!("/{}/.env", rng.word(7).to_lowercase()))] {
        let s = x.via(&a, "GET", &path, &[], b"").map(|r| r.status).unwrap_or(0);
        out.push(pass(if label == "random dump" { "Made-up dump" } else { "Made-up folder" }, s == not_found, format!("{path} answers {s} (the app's 404 is {not_found})")));
    }

    // 4. the same write before and after the client is flagged
    let b = client(&mut rng);
    let route = format!("/api/{}", rng.word(8).to_lowercase());
    let body = br#"{"name":"audit"}"#;
    let ct = [("Content-Type", "application/json".to_string())];
    let before = x.via(&b, "POST", &route, &ct, body);
    let _ = x.via(&b, "GET", "/.env", &[], b"");
    let after = x.via(&b, "POST", &route, &ct, body);
    out.push(match (before, after) {
        (Some(r1), Some(r2)) => {
            let ok = r1.status == r2.status && r1.body == r2.body && r1.shape() == r2.shape();
            pass("Writes before/after", ok, if ok { format!("same answer ({}) before and after taking bait", r1.status) } else { format!("{} before, {} after{}", r1.status, r2.status, if r1.body != r2.body { ", bodies differ" } else { "" }) })
        }
        _ => pass("Writes before/after", false, "no answer".into()),
    });

    // 5. an exposed .git that holds together
    let head = x.via(&a, "GET", "/.git/HEAD", &[], b"").map(|r| r.text()).unwrap_or_default();
    let refname = head.trim().strip_prefix("ref: ").unwrap_or("").to_string();
    let sha = if refname.is_empty() { String::new() } else { x.via(&a, "GET", &format!("/.git/{refname}"), &[], b"").map(|r| r.text()).unwrap_or_default() };
    let ok = sha.trim().len() == 40 && sha.trim().bytes().all(|c| c.is_ascii_hexdigit());
    out.push(pass(".git consistency", ok, if ok { format!("HEAD -> {refname} -> {}", &sha.trim()[..12]) } else { format!("HEAD is {:?}, {refname} is {:?}", head.trim(), sha.trim()) }));

    // 6. fake keys: no shared run of characters between them
    if let Some(e) = &env {
        let vals: Vec<String> = e.text().lines().filter_map(|l| l.split_once('=')).map(|(_, v)| v.trim().trim_matches('"').to_ascii_lowercase()).filter(|v| v.len() >= 16 && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'+')).collect(); // tokens, not URLs or host names
        let mut shared = None;
        'outer: for v in &vals {
            for i in 0..v.len().saturating_sub(6) {
                let Some(run) = v.get(i..i + 6) else { continue };
                if run.bytes().all(|c| c.is_ascii_alphanumeric()) && vals.iter().filter(|o| o.contains(run)).count() >= 3 {
                    shared = Some(run.to_string());
                    break 'outer;
                }
            }
        }
        out.push(pass("Fake keys", shared.is_none(), match shared { None => format!("{} secrets, no shared pattern", vals.len()), Some(r) => format!("`{r}` appears in 3 or more secrets") }));
    }

    // 7. a consistent world for a flagged client (only with --write)
    if let Some(wp) = write_path {
        let c = client(&mut rng);
        let _ = x.via(&c, "GET", "/.env", &[], b"");
        let created = x.via(&c, "POST", wp, &ct, br#"{"name":"desk lamp","qty":2}"#);
        out.push(match created {
            Some(r) if (200..300).contains(&r.status) => {
                let id = std::str::from_utf8(&r.body).ok().and_then(J::parse).as_ref().and_then(crate::overlay::find_id);
                match id {
                    Some(id) => {
                        let one = x.via(&c, "GET", &format!("{}/{id}", wp.trim_end_matches('/')), &[], b"").map(|r| r.status).unwrap_or(0);
                        let list = x.via(&c, "GET", wp, &[], b"").map(|r| r.text().contains(&id)).unwrap_or(false);
                        pass("Consistent world", one == 200 && list, format!("created {id}: read back {one}, in the list: {list}"))
                    }
                    None => skip("Consistent world", "the app's create answer has no id to read back"),
                }
            }
            Some(r) => skip("Consistent world", &format!("{wp} answered {}: no real write to it seen yet to imitate", r.status)),
            None => pass("Consistent world", false, "no answer".into()),
        });
    }

    // 8. a client that is clearly an attacker (`a` took several baits above)
    // still finds the site looking the same
    if cfg.contain_reads && cfg.mode == crate::config::Mode::Shadow {
        let odd = format!("/{}", rng.word(11).to_lowercase());
        let mut diffs = Vec::new();
        for p in ["/", odd.as_str()] {
            if let (Some(r), Some(f)) = (x.direct("GET", p, &[]), x.via(&a, "GET", p, &[], b"")) {
                if r.status != f.status { diffs.push(format!("{p} answers {} (the app: {})", f.status, r.status)) }
                if r.shape() != f.shape() { diffs.push(format!("{p} sends {:?} (the app: {:?})", f.shape(), r.shape())) }
            }
        }
        out.push(pass("Contained view", diffs.is_empty(), if diffs.is_empty() { "home page and 404 look the same to a contained client".into() } else { diffs.join("; ") }));
    }

    // 9. nothing that names the tool
    let leak = x.seen.iter().find(|r| r.headers.iter().any(|(k, v)| k.to_ascii_lowercase().contains("sinkmire") || v.to_ascii_lowercase().contains("sinkmire")) || r.text().to_ascii_lowercase().contains("sinkmire"));
    out.push(pass("No giveaways", leak.is_none(), match leak { None => format!("{} responses, none mention Sinkmire", x.seen.len()), Some(r) => format!("a {} response mentions Sinkmire", r.status) }));
    out
}

/// Run the audit; returns false if any check failed.
pub fn run(cfg: &Config, only: Option<&str>, write_path: Option<&str>, json: bool) -> bool {
    let mut all_ok = true;
    let mut report = Vec::new();
    for app in cfg.apps.iter().filter(|a| only.is_none_or(|n| n == a.name)) {
        let checks = audit_app(cfg, app, write_path);
        let passed = checks.iter().filter(|c| c.ok == Some(true)).count();
        let counted = checks.iter().filter(|c| c.ok.is_some()).count();
        all_ok &= passed == counted;
        if json {
            report.push(crate::obj! {
                "app" => &app.name, "passed" => passed as i64, "checked" => counted as i64,
                "checks" => checks.iter().map(|c| crate::obj! { "name" => c.name, "result" => match c.ok { Some(true) => "pass", Some(false) => "fail", None => "skipped" }, "detail" => &c.detail }).collect::<Vec<J>>(),
            });
            continue;
        }
        let mut o = std::io::stdout();
        let _ = writeln!(o, "\nSinkmire audit: app `{}` ({} in front of {})", app.name, app.listen, app.upstream);
        for c in &checks {
            let tag = match c.ok { Some(true) => "PASS", Some(false) => "FAIL", None => "SKIP" };
            let _ = writeln!(o, "  {tag}  {:<20} {}", c.name, c.detail);
        }
        let pct = (passed * 100).checked_div(counted).unwrap_or(0);
        let _ = writeln!(o, "  Believability: {passed}/{counted} checks passed ({pct}%)");
    }
    if json {
        let _ = writeln!(std::io::stdout(), "{}", J::A(report).pretty());
    }
    all_ok
}
