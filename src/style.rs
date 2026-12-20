//! How the real app's responses look, so decoys don't stand out next to them.
//!
//! A careful scanner (or an AI agent) compares responses: header order, the
//! shape of `ETag`, the charset spelling in `Content-Type`, whether `Range` and
//! `If-None-Match` work, how long an answer takes. A decoy that differs from the
//! app's own pages on any of these is recognisable. So Sinkmire records one
//! response of each kind from the app (a page, a static file, a "not found") and
//! writes decoys in the same style.

use crate::util::{b64, hmac, http_date, now, sha1};

/// The shape of the app's `ETag` values.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Etag {
    weak: bool,
    /// the size part comes first (`"<size>-<x>"`), as in Express and Apache
    size_first: bool,
    unit: Unit,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Unit {
    Secs,
    Millis,
    Micros,
    /// a content hash of this many characters (Express: base64 of SHA-1, 27 chars)
    Hash(usize),
}

impl Etag {
    /// nginx and most file servers: `"<mtime hex>-<size hex>"`
    pub const NGINX: Etag = Etag { weak: false, size_first: false, unit: Unit::Secs };

    /// Work out the format from one value and the length of the body it was sent with.
    pub fn learn(v: &str, len: usize) -> Option<Etag> {
        let (weak, rest) = match v.trim().strip_prefix("W/") {
            Some(r) => (true, r),
            None => (false, v.trim()),
        };
        let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
        let (a, b) = inner.split_once('-')?;
        let size = format!("{len:x}");
        let (size_first, other) = if a.eq_ignore_ascii_case(&size) {
            (true, b)
        } else if b.eq_ignore_ascii_case(&size) {
            (false, a)
        } else {
            return None;
        };
        if other.is_empty() || other.len() > 64 {
            return None;
        }
        let unit = if other.bytes().all(|c| c.is_ascii_hexdigit()) && other.len() <= 16 {
            let t = u64::from_str_radix(other, 16).ok()?;
            match t {
                0..10_000_000_000 => Unit::Secs,
                10_000_000_000..10_000_000_000_000 => Unit::Millis,
                _ => Unit::Micros,
            }
        } else {
            Unit::Hash(other.len())
        };
        Some(Etag { weak, size_first, unit })
    }

    pub fn make(&self, body: &[u8], mtime: u64) -> String {
        let h = hmac(b"etag", &[body]);
        let frac = u64::from_be_bytes([0, 0, 0, 0, h[0], h[1], h[2], h[3]]);
        let other = match self.unit {
            Unit::Secs => format!("{mtime:x}"),
            Unit::Millis => format!("{:x}", mtime * 1000 + frac % 1000),
            Unit::Micros => format!("{:x}", mtime * 1_000_000 + frac % 1_000_000),
            // Express (the `etag` package): base64 of the body's SHA-1, first 27 characters
            Unit::Hash(27) => b64(&sha1(body)).chars().take(27).collect(),
            Unit::Hash(n) => b64(&h).chars().take(n).collect(),
        };
        let size = format!("{:x}", body.len());
        let inner = if self.size_first { format!("{size}-{other}") } else { format!("{other}-{size}") };
        if self.weak { format!("W/\"{inner}\"") } else { format!("\"{inner}\"") }
    }
}

/// One kind of response from the app: its headers in order, its ETag format
/// and how it spells the charset.
#[derive(Clone, Debug, Default)]
pub struct Style {
    pub headers: Vec<(String, String)>,
    pub etag: Option<Etag>,
    /// e.g. `; charset=UTF-8` (Express static) or `; charset=utf-8`
    pub charset: String,
}

/// Headers whose value is written fresh for each response; only their place in
/// the order is kept.
const PLACED: &[&str] = &["content-type", "content-length", "date", "connection"];

/// Headers that differ per response or are set by the transport. Copying one
/// verbatim (a request id, a timestamp) onto every decoy would be a tell.
const SKIP: &[&str] = &[
    "keep-alive", "transfer-encoding", "content-encoding", "content-range", "content-disposition", "location", "age", "expires", "vary",
    "x-request-id", "x-correlation-id", "request-id", "x-trace-id", "traceparent", "tracestate", "server-timing",
    "x-runtime", "x-response-time", "cf-ray", "cf-cache-status", "x-cache", "x-served-by", "x-timer", "via",
    "x-amz-request-id", "x-amz-id-2", "x-vercel-id", "x-nf-request-id", "fly-request-id", "nel", "report-to",
    "alt-svc", "x-accel-buffering", "upgrade",
];

impl Style {
    /// What a plain nginx static file response adds; used until the app's own style is known.
    pub fn nginx_file() -> Style {
        Style {
            headers: vec![("Last-Modified".into(), String::new()), ("ETag".into(), String::new()), ("Accept-Ranges".into(), "bytes".into())],
            etag: Some(Etag::NGINX),
            charset: String::new(),
        }
    }

    pub fn learn(headers: &[(String, String)], body_len: usize) -> Style {
        let mut s = Style::default();
        for (k, v) in headers {
            let kl = k.to_ascii_lowercase();
            if kl == "content-type" {
                if let Some(i) = v.to_ascii_lowercase().find("charset=") {
                    // keep the app's own spacing and case: "; charset=UTF-8"
                    let start = v[..i].rfind(';').unwrap_or(i);
                    s.charset = v[start..].to_string();
                }
            }
            if PLACED.contains(&kl.as_str()) {
                if !s.has(k) {
                    s.headers.push((k.clone(), String::new()));
                }
                continue;
            }
            if kl == "etag" {
                s.etag = Etag::learn(v, body_len);
            }
            if SKIP.contains(&kl.as_str()) || v.len() > 2048 || s.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k) && kl != "set-cookie") {
                continue;
            }
            s.headers.push((k.clone(), v.clone()));
        }
        if s.etag.is_none() {
            s.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("etag"));
        }
        s
    }

    /// A file served by this app when no static file of its own was seen:
    /// the app's identifying headers (`Server`, `X-Powered-By`) plus what
    /// file servers add.
    pub fn file_from_page(page: &Style) -> Style {
        let mut s = Style::nginx_file();
        let ident: Vec<(String, String)> = page.headers.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("server") || k.eq_ignore_ascii_case("x-powered-by")).cloned().collect();
        s.headers.splice(0..0, ident);
        s.charset = page.charset.clone();
        s
    }

    pub fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    /// The content type as this app would spell it.
    pub fn ctype(&self, ctype: &str) -> String {
        let textual = ctype.starts_with("text/") || matches!(ctype, "application/json" | "application/javascript" | "application/xml");
        if textual && !ctype.contains("charset") && !self.charset.is_empty() {
            format!("{ctype}{}", self.charset)
        } else {
            ctype.to_string()
        }
    }

    /// Headers for one decoy body, in the app's order, including Content-Type,
    /// Content-Length, Date and Connection where the app sends them. `cookie`
    /// replaces the app's session cookie (a fresh value each time).
    pub fn render(&self, ctype: &str, body: &[u8], mtime: u64, cookie: Option<String>) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.headers.len() + 4);
        let mut cookie = cookie;
        for (k, v) in &self.headers {
            match k.to_ascii_lowercase().as_str() {
                "content-type" => out.push((k.clone(), self.ctype(ctype))),
                "content-length" => out.push((k.clone(), body.len().to_string())),
                "date" => out.push((k.clone(), http_date(now()))),
                "connection" => out.push((k.clone(), "close".into())),
                "etag" => {
                    if let Some(e) = self.etag {
                        out.push((k.clone(), e.make(body, mtime)));
                    }
                }
                "last-modified" => out.push((k.clone(), http_date(mtime))),
                "set-cookie" => {
                    if let Some(c) = cookie.take() {
                        out.push((k.clone(), c));
                    }
                }
                _ => out.push((k.clone(), v.clone())),
            }
        }
        out
    }
}

/// Seconds since 1970 from an HTTP date (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub fn parse_http_date(s: &str) -> Option<u64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    if p.len() != 6 || p[5] != "GMT" {
        return None;
    }
    let day: i64 = p[1].parse().ok()?;
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == p[2])? as i64 + 1;
    let year: i64 = p[3].parse().ok()?;
    let t: Vec<i64> = p[4].split(':').map(|x| x.parse().ok()).collect::<Option<Vec<_>>>()?;
    if t.len() != 3 || !(1..=31).contains(&day) {
        return None;
    }
    // days from civil (Howard Hinnant)
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2]).ok()
}

/// A single `Range: bytes=…` request against a body of `len` bytes.
#[derive(Debug, PartialEq)]
pub enum Range {
    /// serve the whole body (no range, several ranges, or one we don't understand)
    Full,
    Part(usize, usize),
    Unsatisfiable,
}

pub fn parse_range(h: &str, len: usize) -> Range {
    let Some(spec) = h.trim().strip_prefix("bytes=") else { return Range::Full };
    if spec.contains(',') {
        return Range::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else { return Range::Full };
    let (a, b) = (a.trim(), b.trim());
    let r = match (a.parse::<usize>(), b.parse::<usize>()) {
        (Ok(s), Ok(e)) if s <= e => (s, e.min(len.saturating_sub(1))),
        (Ok(s), Err(_)) if b.is_empty() => (s, len.saturating_sub(1)),
        (Err(_), Ok(n)) if a.is_empty() && n > 0 => (len.saturating_sub(n), len.saturating_sub(1)),
        _ => return Range::Full,
    };
    if len == 0 || r.0 >= len {
        Range::Unsatisfiable
    } else {
        Range::Part(r.0, r.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_formats() {
        // Express static: W/"<size>-<mtime ms>"
        let e = Etag::learn("W/\"1d-1a294f7d7e3\"", 29).unwrap();
        assert_eq!(e, Etag { weak: true, size_first: true, unit: Unit::Millis });
        assert!(e.make(b"hello", 1_700_000_000).starts_with("W/\"5-18bcfe5"));
        // Express dynamic: W/"<size>-<27 chars of base64 hash>"
        let d = Etag::learn("W/\"99-XtoPEQDxsIcMOc5UjUKv9HHZxj8\"", 153).unwrap();
        assert_eq!(d.unit, Unit::Hash(27));
        // exactly what Express sends for this body
        assert_eq!(d.make(br#"{"error":"Invalid credentials"}"#, 0), "W/\"1f-mRYQ6Yx/raK/ssDeWseqQCiH0yM\"");
        // nginx: "<mtime>-<size>"
        assert_eq!(Etag::learn("\"66d6fb04-3ef\"", 1007), Some(Etag::NGINX));
        assert_eq!(Etag::NGINX.make(&[0u8; 1007], 0x66d6fb04), "\"66d6fb04-3ef\"");
        // not tied to the size: unknown format, no ETag made up
        assert_eq!(Etag::learn("\"abc123\"", 10), None);
    }

    #[test]
    fn learned_style_keeps_order_and_skips_per_request_headers() {
        let h: Vec<(String, String)> = [("X-Powered-By", "Express"), ("Accept-Ranges", "bytes"), ("Cache-Control", "public, max-age=0"),
            ("Last-Modified", "Sun, 20 Dec 2026 19:40:00 GMT"), ("ETag", "W/\"1d-1a294f7d7e3\""), ("Content-Type", "text/css; charset=UTF-8"),
            ("X-Request-Id", "abc"), ("Date", "x")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let s = Style::learn(&h, 29);
        let names: Vec<&str> = s.headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["X-Powered-By", "Accept-Ranges", "Cache-Control", "Last-Modified", "ETag", "Content-Type", "Date"]);
        assert_eq!(s.ctype("application/json"), "application/json; charset=UTF-8");
        assert_eq!(s.ctype("application/octet-stream"), "application/octet-stream");
        let r = s.render("text/css", b"x", 1_700_000_000, None);
        assert_eq!(r[3].1, "Tue, 14 Nov 2023 22:13:20 GMT");
        assert_eq!(r[5].1, "text/css; charset=UTF-8");
    }

    #[test]
    fn dates_and_ranges() {
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 GMT"), Some(1_700_000_000));
        assert_eq!(parse_http_date(&http_date(1_234_567_890)), Some(1_234_567_890));
        assert_eq!(parse_http_date("yesterday"), None);
        assert_eq!(parse_range("bytes=0-4", 10), Range::Part(0, 4));
        assert_eq!(parse_range("bytes=5-", 10), Range::Part(5, 9));
        assert_eq!(parse_range("bytes=-3", 10), Range::Part(7, 9));
        assert_eq!(parse_range("bytes=0-100", 10), Range::Part(0, 9));
        assert_eq!(parse_range("bytes=20-30", 10), Range::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-1,4-5", 10), Range::Full);
        assert_eq!(parse_range("items=0-1", 10), Range::Full);
    }
}
