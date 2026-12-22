//! Read containment: once a client is clearly an attacker, its reads stop
//! reaching the app's data too.
//!
//! While ordinary visitors use the app, Sinkmire notes the *shape* of its JSON
//! answers: key names, and for each value its kind and length ("4 digits",
//! "e-mail address", "ISO date"). Values themselves are never kept, with one
//! exception: single words under keys such as `status` or `currency`. From the
//! shape it can make up records that look like the app's, differ per attacker
//! and stay the same however often they are read.
//!
//! Everything a contained client asks for gets one of three answers:
//!  - a JSON route the app has: made-up records in the app's own format
//!  - a page or static file ordinary visitors open: the app's answer to an
//!    anonymous visitor (no cookies, no credentials, no query)
//!  - anything else: the app's own "not found" page, without asking the app

use crate::proxy::route_key;
use crate::style::Style;
use crate::util::{hex, hmac, now, rfc3339, Rng, J};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

const MAX_ROUTES: usize = 512;
const MAX_PAGES: usize = 4096;
/// Largest JSON answer a shape is learned from.
pub const MAX_LEARN: usize = 64 * 1024;
const SAMPLES: u8 = 4;
const TRIES: u8 = 40;

// ---------- what one value looks like ----------
#[derive(Clone, Debug, PartialEq)]
pub enum Shape {
    Null,
    Bool,
    /// whole number: how many digits
    Int(u8),
    /// decimal: digits before and after the point
    Dec(u8, u8),
    Str(Text),
    /// a list: what its items look like, and how many there were
    Arr(Option<Box<Shape>>, usize),
    Obj(Vec<(String, Shape)>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Text {
    Empty,
    /// one of a few words (`pending`, `shipped`): only under keys like `status`
    Word(Vec<String>),
    Uuid,
    /// `2026-12-22` and whatever follows, digits written as 9
    Date(String),
    Email,
    Url,
    /// running text of so many words
    Prose(usize),
    /// anything else: `A` upper case, `a` lower case, `9` digit, `f` hex
    Mask(String),
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10 && b.len() <= 35 && s.is_ascii()
        && b[..10].iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
        && (b[0] == b'1' || b[0] == b'2')
        && b[10..].iter().all(|c| c.is_ascii_digit() || b"T :.Z+-".contains(c))
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36 && s.bytes().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() })
}

/// Keys whose values are a handful of fixed words, not anyone's data.
fn word_key(k: &str) -> bool {
    ["status", "state", "type", "kind", "role", "currency", "plan", "tier", "priority", "severity", "locale", "lang", "language", "unit", "method", "channel"]
        .iter().any(|w| k == *w || k.ends_with(&format!("_{w}")))
}

/// `createdAt`, `created_at` and `CreatedAt` are all `created_at`.
fn snake(key: &str) -> String {
    let mut out = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            out.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        out.push(if c == '-' { '_' } else { c.to_ascii_lowercase() });
    }
    out
}

fn text_shape(key: &str, s: &str) -> Text {
    let t = s.trim();
    if t.is_empty() {
        return Text::Empty;
    }
    if word_key(&snake(key)) && t.len() <= 20 && t.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_' || c == b'-') {
        return Text::Word(vec![t.to_string()]);
    }
    if is_uuid(t) {
        return Text::Uuid;
    }
    if is_date(t) {
        return Text::Date(t.chars().map(|c| if c.is_ascii_digit() { '9' } else { c }).collect());
    }
    if t.contains("://") || t.starts_with('/') {
        return Text::Url;
    }
    if t.contains('@') && !t.contains(' ') {
        return Text::Email;
    }
    let words = t.split_whitespace().count();
    if words > 1 || t.len() > 80 {
        return Text::Prose(words.min(60));
    }
    let hexy = t.len() >= 16 && t.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'));
    Text::Mask(t.chars().map(|c| match c {
        _ if hexy => 'f',
        '0'..='9' => '9',
        'A'..='Z' => 'A',
        c if c.is_ascii_punctuation() => c,
        _ => 'a',
    }).collect())
}

/// Key names are kept as they are, so an object whose keys are data (a map by
/// e-mail address, user name or id) must not be learned at all.
fn keys_are_names(kv: &[(String, J)]) -> bool {
    let plain = |k: &str| {
        !k.is_empty() && k.len() <= 40 && k.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-$.:".contains(&c))
            && !k.as_bytes()[0].is_ascii_digit()
            && k.bytes().filter(|c| c.is_ascii_digit()).count() <= 2
    };
    if kv.len() > 60 || !kv.iter().all(|(k, _)| plain(k)) {
        return false;
    }
    // {"alice": {...}, "bob": {...}, "carol": {...}}: same fields under every key
    let objs: Vec<Vec<&str>> = kv.iter().filter_map(|(_, v)| if let J::O(o) = v { Some(o.iter().map(|(k, _)| k.as_str()).collect()) } else { None }).collect();
    !(objs.len() >= 3 && objs.len() == kv.len() && objs.windows(2).all(|w| w[0] == w[1]))
}

/// The shape of a JSON value, or None when it can't be described without
/// keeping somebody's data (or is too big to be worth it).
pub fn shape_of(key: &str, v: &J, depth: usize, budget: &mut usize) -> Option<Shape> {
    if depth > 7 || *budget == 0 {
        return None;
    }
    *budget -= 1;
    Some(match v {
        J::Null => Shape::Null,
        J::B(_) => Shape::Bool,
        J::N(n) => Shape::Int(n.unsigned_abs().to_string().len() as u8),
        J::Raw(r) => {
            let t = r.trim_start_matches('-');
            let (a, b) = t.split_once('.').unwrap_or((t, ""));
            let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count().min(15) as u8;
            Shape::Dec(digits(a).max(1), digits(b))
        }
        J::S(s) => Shape::Str(text_shape(key, s)),
        J::A(items) => {
            let mut one: Option<Shape> = None;
            for it in items.iter().take(10) {
                let s = shape_of(key, it, depth + 1, budget)?;
                one = Some(match one { Some(o) => merge(o, s), None => s });
            }
            Shape::Arr(one.map(Box::new), items.len())
        }
        J::O(kv) => {
            if !keys_are_names(kv) {
                return None;
            }
            let mut out = Vec::with_capacity(kv.len());
            for (k, v) in kv {
                out.push((k.clone(), shape_of(k, v, depth + 1, budget)?));
            }
            Shape::Obj(out)
        }
    })
}

/// Two answers of the same route: keep what either of them showed.
fn merge(a: Shape, b: Shape) -> Shape {
    match (a, b) {
        (Shape::Null, x) | (x, Shape::Null) => x,
        (Shape::Int(x), Shape::Int(y)) => Shape::Int(x.max(y)),
        (Shape::Dec(a, b), Shape::Dec(c, d)) => Shape::Dec(a.max(c), b.max(d)),
        (Shape::Int(x), Shape::Dec(a, b)) | (Shape::Dec(a, b), Shape::Int(x)) => Shape::Dec(a.max(x), b),
        (Shape::Str(Text::Empty), x @ Shape::Str(_)) | (x @ Shape::Str(_), Shape::Str(Text::Empty)) => x,
        (Shape::Str(Text::Word(mut a)), Shape::Str(Text::Word(b))) => {
            for w in b {
                if a.len() < 6 && !a.contains(&w) {
                    a.push(w);
                }
            }
            a.sort();
            Shape::Str(Text::Word(a))
        }
        (Shape::Arr(x, n), Shape::Arr(y, m)) => {
            let one = match (x, y) {
                (Some(x), Some(y)) => Some(Box::new(merge(*x, *y))),
                (x, y) => x.or(y),
            };
            Shape::Arr(one, n.max(m))
        }
        (Shape::Obj(mut a), Shape::Obj(b)) => {
            for (k, v) in b {
                match a.iter().position(|(n, _)| *n == k) {
                    Some(i) => a[i].1 = merge(std::mem::replace(&mut a[i].1, Shape::Null), v),
                    None if a.len() < 60 => a.push((k, v)),
                    None => {}
                }
            }
            Shape::Obj(a)
        }
        (a, _) => a,
    }
}

/// A record in a list and the same record on its own come from two routes, each
/// learned from different answers. Where both have a field, describe it from
/// both, so a made-up record says the same in either place. Which fields there
/// are stays as in `mine`.
fn agree(mine: &Shape, list: &Shape, item: &Shape) -> Shape {
    let Shape::Obj(kv) = mine else {
        return match (list, item) {
            (Shape::Arr(Some(a), n), Shape::Arr(Some(b), m)) => match mine {
                Shape::Arr(Some(x), _) => Shape::Arr(Some(Box::new(agree(x, a, b))), *n.max(m)),
                other => other.clone(),
            },
            (Shape::Obj(_), _) | (_, Shape::Obj(_)) => mine.clone(),
            (a, b) => merge(a.clone(), b.clone()),
        };
    };
    let field = |s: &Shape, k: &str| if let Shape::Obj(o) = s { o.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()) } else { None };
    Shape::Obj(kv.iter().map(|(k, v)| (k.clone(), match (field(list, k), field(item, k)) {
        (Some(a), Some(b)) => agree(v, &a, &b),
        _ => v.clone(),
    })).collect())
}

/// The record inside an answer: the answer itself or its `data`.
fn record(s: &Shape) -> &Shape {
    match s {
        Shape::Obj(kv) if !kv.iter().any(|(k, _)| ID_KEYS.contains(&k.as_str())) => kv.iter()
            .find(|(k, v)| (is_wrapper(k) || k == "item" || k == "result") && matches!(v, Shape::Obj(_))).map(|(_, v)| record(v)).unwrap_or(s),
        _ => s,
    }
}

fn with_record(s: &Shape, new: &Shape) -> Shape {
    let old = record(s);
    match s {
        _ if std::ptr::eq(old, s) => new.clone(),
        Shape::Obj(kv) => Shape::Obj(kv.iter().map(|(k, v)| {
            let here = (is_wrapper(k) || k == "item" || k == "result") && std::ptr::eq(record(v), old);
            (k.clone(), if here { with_record(v, new) } else { v.clone() })
        }).collect()),
        _ => s.clone(),
    }
}

// ---------- what is remembered per route ----------
/// How the app spaces its JSON.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
enum Spacing {
    #[default]
    Tight,
    /// `{"a": 1, "b": 2}` (Python)
    Spaced,
    Pretty,
}

/// A short refusal of the app (401, 403, 404), with the id it named taken out.
#[derive(Clone, Debug)]
pub struct Refusal {
    status: u16,
    ctype: String,
    body: String,
    style: Style,
}

#[derive(Clone, Default)]
struct Route {
    shape: Option<Shape>,
    samples: u8,
    tries: u8,
    ctype: String,
    style: Style,
    spacing: Spacing,
    /// ids went down the list
    newest_first: bool,
    /// the list showed only some of the records
    partial: bool,
    /// the app answered 200 without any login
    open: bool,
    denied: Option<Refusal>,
    missing: Option<Refusal>,
    /// the answer came compressed: ask for a plain one next time
    want_plain: bool,
}

struct Page {
    first: u64,
    known: bool,
}

/// What one app's reads look like.
#[derive(Default)]
pub struct Book {
    routes: Mutex<HashMap<String, Route>>,
    pages: Mutex<HashMap<String, Page>>,
}

/// A copy of the app's answer to an ordinary visitor, for learning.
#[derive(Default)]
pub struct Tee {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub overflow: bool,
}

impl Tee {
    pub fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("")
    }
    pub fn push(&mut self, b: &[u8]) {
        if self.overflow || self.body.len() + b.len() > MAX_LEARN {
            self.overflow = true;
            self.body = Vec::new();
        } else {
            self.body.extend_from_slice(b);
        }
    }
}

/// Files every visitor's browser loads, whatever digits are in their names.
fn is_code_asset(path: &str) -> bool {
    [".css", ".js", ".mjs", ".woff", ".woff2", ".ttf", ".ico"].iter().any(|e| path.ends_with(e))
}

fn has_id(path: &str) -> bool {
    !is_code_asset(path) && route_key("GET", path).split('/').any(|s| s == ":id" || s.bytes().filter(u8::is_ascii_digit).count() >= 3)
}

/// Does this request carry anything that may log someone in? Cookies that only
/// count visitors don't; any other cookie might.
pub fn has_login(headers: &[(String, String)]) -> bool {
    const COUNTERS: &[&str] = &["_ga", "_gid", "_gat", "_gcl", "_fbp", "_fbc", "__cf", "cf_", "_hj", "ajs_", "ph_", "_clck", "_clsk", "_tt", "intercom-id"];
    headers.iter().any(|(k, v)| {
        let k = k.to_ascii_lowercase();
        if k == "cookie" {
            return v.split(';').map(str::trim).any(|c| !c.is_empty() && !COUNTERS.iter().any(|p| c.starts_with(p)));
        }
        k == "authorization" || k == "proxy-authorization" || ["token", "api-key", "apikey", "session", "x-auth", "x-user"].iter().any(|w| k.contains(w))
    })
}

fn path_of(target: &str) -> &str {
    target.split(['?', '#']).next().unwrap_or("/")
}

fn room<V>(m: &mut HashMap<String, V>, max: usize) {
    if m.len() >= max {
        if let Some(k) = m.keys().next().cloned() {
            m.remove(&k);
        }
    }
}

/// What a contained client gets for a read.
pub enum Answer {
    /// status, content type, headers, body
    Fake(u16, String, Vec<(String, String)>, String),
    /// a page anyone may see: fetch it as an anonymous visitor
    Public,
    NotFound,
}

/// Who is asking, for made-up records that are the same on every read.
pub struct Asker<'a> {
    pub seed: [u8; 32],
    pub host: &'a str,
    pub logged_in: bool,
    /// objects this client "created" in a collection
    pub own: &'a dyn Fn(&str) -> Vec<J>,
}

impl Book {
    /// Is there still something to learn from an answer to this request?
    /// (copy the answer, ask the app for an uncompressed one)
    pub fn wants(&self, target: &str, login: bool, ip: &IpAddr) -> (bool, bool) {
        let path = path_of(target);
        if path.len() > 512 {
            return (false, false);
        }
        if let Some(r) = self.routes.lock().unwrap().get(&route_key("GET", path)) {
            let more = r.samples < SAMPLES || (!r.open && !login) || (has_id(path) && r.missing.is_none());
            return (more && r.tries < TRIES, r.want_plain && r.samples == 0);
        }
        let page = match self.pages.lock().unwrap().get(path) {
            Some(p) => !p.known && (!login || !has_id(path)) && p.first != who(ip),
            None => true,
        };
        (page, false)
    }

    pub fn learn(&self, target: &str, login: bool, ip: &IpAddr, t: Tee) {
        let path = path_of(target);
        let ctype = t.header("content-type").to_ascii_lowercase();
        if !ctype.contains("json") {
            if t.status == 200 && public_type(&ctype, path) {
                self.learn_page(path, login, ip);
            }
            return;
        }
        if !matches!(t.status, 200 | 401 | 403 | 404) {
            return;
        }
        let key = route_key("GET", path);
        let mut routes = self.routes.lock().unwrap();
        // a route is only worth remembering once it has answered something
        if t.status != 200 && !routes.contains_key(&key) && !has_id(path) && t.status == 404 {
            return;
        }
        if !routes.contains_key(&key) {
            room(&mut routes, MAX_ROUTES);
        }
        let r = routes.entry(key).or_default();
        r.tries = r.tries.saturating_add(1);
        let enc = t.header("content-encoding");
        if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") {
            r.want_plain = true;
            return;
        }
        if t.overflow {
            return;
        }
        let Ok(body) = std::str::from_utf8(&t.body) else { return };
        if t.status != 200 {
            let refusal = refusal(&t, path, body);
            if t.status == 404 {
                r.missing = r.missing.take().or(refusal);
            } else if !login {
                r.denied = r.denied.take().or(refusal);
            }
            return;
        }
        r.open |= !login;
        if r.samples >= SAMPLES {
            return;
        }
        let Some(v) = J::parse(body) else { return };
        let Some(s) = shape_of("", &v, 0, &mut 600) else { return };
        // an empty list says nothing about what is in it
        if !matches!(list_in(&s), Some((None, _))) {
            r.samples += 1;
        }
        if let Some((Some(_), n)) = list_in(&s) {
            r.partial |= match counted(&v) {
                Some(total) => total > n as i64,
                None => says_more(&s) || matches!(n, 10 | 12 | 15 | 20 | 24 | 25 | 30 | 50 | 100),
            };
        }
        if let Some(ids) = list_ids(&v) {
            r.newest_first = ids.len() > 1 && ids[0] > ids[1];
        }
        r.shape = Some(match r.shape.take() { Some(old) => merge(old, s), None => s });
        r.ctype = t.header("content-type").to_string();
        r.style = private_free(Style::learn(&t.headers, t.body.len()));
        r.spacing = if body.trim_start().starts_with("{\n") || body.trim_start().starts_with("[\n") {
            Spacing::Pretty
        } else if body.contains("\": ") {
            Spacing::Spaced
        } else {
            Spacing::Tight
        };
    }

    /// A page counts as public once two addresses have opened it. One that names
    /// an id (`/invoice/1042`) must have been opened by both without a login.
    fn learn_page(&self, path: &str, login: bool, ip: &IpAddr) {
        let id = has_id(path);
        if id && login {
            return;
        }
        let mut pages = self.pages.lock().unwrap();
        if !pages.contains_key(path) {
            room(&mut pages, MAX_PAGES);
        }
        let me = who(ip);
        let p = pages.entry(path.to_string()).or_insert(Page { first: me, known: !login && !id });
        p.known |= p.first != me || (!login && !id);
    }

    pub fn answer(&self, target: &str, asker: &Asker) -> Answer {
        let path = path_of(target);
        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
        let route = self.routes.lock().unwrap().get(&route_key("GET", path)).cloned();
        let Some(r) = route else {
            let known = path == "/" || self.pages.lock().unwrap().get(path).is_some_and(|p| p.known);
            return if known { Answer::Public } else { Answer::NotFound };
        };
        if let (false, false, Some(d)) = (asker.logged_in, r.open, &r.denied) {
            return d.answer(path);
        }
        let Some(shape) = &r.shape else {
            return r.missing.as_ref().map(|m| m.answer(path)).unwrap_or(Answer::NotFound);
        };
        let clean = crate::overlay::clean(path);
        let value = match clean.rsplit_once('/').filter(|(_, last)| route_key("GET", last).ends_with(":id")) {
            Some((coll, id)) => {
                let list = self.routes.lock().unwrap().get(&route_key("GET", coll)).cloned();
                let set = Set::of(&asker.seed, coll, list.as_ref(), Some(shape));
                let agreed = list.as_ref().and_then(|l| l.shape.as_ref()).and_then(list_in).and_then(|(one, _)| one)
                    .map(|one| {
                        let mut rec = agree(record(shape), one, record(shape));
                        // a field the list shows is on the record too
                        if let (Shape::Obj(kv), Shape::Obj(more)) = (&mut rec, one) {
                            for (k, v) in more {
                                if !kv.iter().any(|(n, _)| n == k) {
                                    kv.push((k.clone(), v.clone()));
                                }
                            }
                        }
                        with_record(shape, &rec)
                    });
                let shape = agreed.as_ref().unwrap_or(shape);
                match set.find(id) {
                    Some(at) => {
                        Gen::new(asker.seed, asker.host, coll, at).item(shape, &set)
                    }
                    None => return r.missing.as_ref().map(|m| m.answer(path)).unwrap_or(Answer::NotFound),
                }
            }
            None => {
                // `/api/orders/1` stands for the route of a single record
                let item = self.routes.lock().unwrap().get(&route_key("GET", &format!("{clean}/1"))).and_then(|i| i.shape.clone());
                let set = Set::of(&asker.seed, &clean, Some(&r), item.as_ref());
                let one = match (list_in(shape), &item) {
                    (Some((Some(one), _)), Some(i)) => Some(agree(one, one, record(i))),
                    (Some((Some(one), _)), None) => Some(one.clone()),
                    _ => None,
                };
                Gen::new(asker.seed, asker.host, &clean, 0).page(shape, one.as_ref(), &set, r.newest_first, query, &(asker.own)(&clean))
            }
        };
        let body = write(&value, r.spacing);
        let headers = r.style.render(&r.ctype, body.as_bytes(), 0, None);
        Answer::Fake(200, r.ctype.clone(), headers, body)
    }
}

fn who(ip: &IpAddr) -> u64 {
    let h = hmac(b"page", &[crate::state::ip_key(ip).as_bytes()]);
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

/// Kinds of answer a contained client may get from the app: pages and the files
/// they need. Never JSON, CSV, PDF, XML or a download.
pub fn public_type(ctype: &str, path: &str) -> bool {
    let c = ctype.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    matches!(c.as_str(), "text/html" | "text/css") || c.starts_with("image/") || c.starts_with("font/") || c.contains("font-woff")
        || (c.ends_with("javascript") && is_code_asset(path)) || (c == "text/plain" && path == "/robots.txt")
}

/// The app's headers without any that could name or count someone's data.
fn private_free(mut s: Style) -> Style {
    s.headers.retain(|(k, _)| {
        let k = k.to_ascii_lowercase();
        k != "set-cookie" && !["user", "account", "customer", "tenant", "email", "session", "token", "total", "count", "link", "ratelimit", "rate-limit"].iter().any(|w| k.contains(w))
    });
    s
}

/// A refusal worth replaying: short, and nothing in it but words once the id
/// that was asked for is taken out.
fn refusal(t: &Tee, path: &str, body: &str) -> Option<Refusal> {
    if body.len() > 512 {
        return None;
    }
    let id = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let status = t.status.to_string();
    let mut text = body.to_string();
    if has_id(path) && id.len() < 80 && !id.is_empty() && id != status {
        text = text.replace(id, "\u{1}");
    }
    let rest = text.replace(&status, "").replace('\u{1}', "");
    let codes = J::parse(body).is_some() && rest.bytes().filter(u8::is_ascii_digit).count() == 0 && !rest.contains('@');
    codes.then(|| Refusal { status: t.status, ctype: t.header("content-type").to_string(), body: text, style: private_free(Style::learn(&t.headers, t.body.len())) })
}

impl Refusal {
    fn answer(&self, path: &str) -> Answer {
        let id: String = path.trim_end_matches('/').rsplit('/').next().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
        let body = self.body.replace('\u{1}', &id);
        Answer::Fake(self.status, self.ctype.clone(), self.style.render(&self.ctype, body.as_bytes(), 0, None), body)
    }
}

// ---------- lists ----------
const ID_KEYS: &[&str] = &["id", "_id", "uuid"];

fn is_wrapper(k: &str) -> bool {
    matches!(k, "data" | "items" | "results" | "records" | "rows" | "list" | "content" | "docs" | "entries")
}

/// The main list of an answer: the answer itself, or its first list of objects
/// (one level further down for `{"data":{"items":[…]}}`).
fn list_in(s: &Shape) -> Option<(Option<&Shape>, usize)> {
    match s {
        Shape::Arr(one, n) => Some((one.as_deref(), *n)),
        Shape::Obj(kv) if !kv.iter().any(|(k, _)| ID_KEYS.contains(&k.as_str())) => kv.iter()
            .find_map(|(_, v)| match v {
                Shape::Arr(Some(one), n) if matches!(**one, Shape::Obj(_)) => Some((Some(&**one), *n)),
                _ => None,
            })
            .or_else(|| kv.iter().find_map(|(k, v)| match v {
                Shape::Arr(None, n) if is_wrapper(k) => Some((None, *n)),
                Shape::Obj(_) if is_wrapper(k) => list_in(v),
                _ => None,
            })),
        _ => None,
    }
}

/// The total an answer names, at the top or in its `meta`.
fn counted(v: &J) -> Option<i64> {
    let J::O(kv) = v else { return None };
    kv.iter().find_map(|(k, v)| match v {
        J::N(n) if matches!(snake(k).as_str(), "total" | "total_count" | "total_items" | "total_results" | "total_elements" | "total_records") => Some(*n),
        J::O(_) => counted(v),
        _ => None,
    })
}

fn list_ids(v: &J) -> Option<Vec<i64>> {
    let num = |o: &J| ID_KEYS.iter().find_map(|k| if let Some(J::N(n)) = o.get(k) { Some(*n) } else { None });
    match v {
        J::A(a) => Some(a.iter().take(3).filter_map(num).collect::<Vec<_>>()).filter(|v| !v.is_empty()),
        J::O(kv) => kv.iter().find_map(|(_, v)| list_ids(v)),
        _ => None,
    }
}

fn id_shape(s: &Shape) -> Option<&Shape> {
    match s {
        Shape::Obj(kv) => ID_KEYS.iter().find_map(|k| kv.iter().find(|(n, _)| n == k).map(|(_, v)| v))
            .or_else(|| kv.iter().find_map(|(k, v)| if is_wrapper(k) || k == "item" || k == "result" { id_shape(v) } else { None })),
        _ => None,
    }
}

/// The made-up records of one collection: which ids exist, for this attacker.
struct Set {
    ids: Vec<J>,
    /// how many the app puts on a page, if it pages
    per_page: Option<usize>,
}

impl Set {
    fn of(seed: &[u8; 32], coll: &str, list: Option<&Route>, item: Option<&Shape>) -> Set {
        let mut r = Rng::seeded(&hmac(seed, &[b"set", coll.as_bytes()]), 0);
        let main = list.and_then(|l| l.shape.as_ref()).and_then(list_in);
        let per = main.map(|(_, n)| n).unwrap_or(0);
        let paged = list.is_some_and(|l| l.partial);
        let n = if paged { r.range(60, 400).max(per as u64 * 3) } else { r.range(14, 32).max(per as u64) }.min(600);
        let a = main.and_then(|(one, _)| one).and_then(id_shape);
        let b = item.and_then(id_shape);
        let shape = match (a, b) {
            (Some(Shape::Int(x)), Some(Shape::Int(y))) => Shape::Int(*x.max(y)),
            (a, b) => a.or(b).cloned().unwrap_or(Shape::Int(2)),
        };
        let ids = match shape {
            Shape::Int(d) => {
                // the newest ids of a table that has been growing for a while, with gaps
                let base = if d >= 3 { 10u64.pow((d as u32).min(15) - 1) + r.range(0, 10u64.pow((d as u32).min(15) - 1) * 5) } else { 1 };
                let mut at = base;
                (0..n).map(|_| {
                    let id = at;
                    at += if r.chance(8) { r.range(2, 4) } else { 1 };
                    J::N(id as i64)
                }).collect()
            }
            other => (0..n).map(|i| {
                let mut r = Rng::seeded(&hmac(seed, &[b"id", coll.as_bytes()]), i);
                match &other {
                    Shape::Str(Text::Uuid) => J::S(uuid(&mut r)),
                    Shape::Str(Text::Mask(m)) => J::S(fill(m, &mut r)),
                    _ => J::S(hex(&r.next().to_be_bytes())),
                }
            }).collect(),
        };
        Set { ids, per_page: paged.then_some(per.max(1)) }
    }

    fn find(&self, id: &str) -> Option<usize> {
        self.ids.iter().position(|i| i.text().is_some_and(|t| t.eq_ignore_ascii_case(id)))
    }
}

/// A counter or cursor next to the list says there is more than one page.
fn says_more(s: &Shape) -> bool {
    match s {
        Shape::Obj(kv) => kv.iter().any(|(k, v)| {
            let k = snake(k);
            ["page", "per_page", "page_size", "limit", "offset", "next", "next_page", "next_cursor", "has_more", "total_pages", "last_page", "cursor"].contains(&k.as_str())
                || (matches!(k.as_str(), "meta" | "pagination" | "paging" | "links") && matches!(v, Shape::Obj(_)))
        }),
        _ => false,
    }
}

fn param<'a>(query: &'a str, names: &[&str]) -> Option<&'a str> {
    query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| names.iter().any(|n| k.eq_ignore_ascii_case(n))).map(|(_, v)| v)
}

// ---------- making records up ----------
const FIRST: &[&str] = &["Alex", "Jamie", "Morgan", "Taylor", "Jordan", "Casey", "Riley", "Sam", "Drew", "Quinn", "Avery", "Parker", "Reese", "Rowan", "Dana", "Kai", "Noel", "Emery", "Blake", "Marta", "Ivan", "Nadia", "Oscar", "Priya", "Lena", "Hugo", "Clara", "Felix", "Irene", "Tomas"];
const LAST: &[&str] = &["Walker", "Chen", "Patel", "Novak", "Silva", "Kim", "Okafor", "Larsen", "Moreau", "Haddad", "Tanaka", "Brennan", "Costa", "Ivanova", "Mensah", "Frost", "Hale", "Vance", "Sato", "Weber", "Lindqvist", "Rossi", "Doyle", "Fischer", "Park", "Nolan"];
const THINGS: &[&str] = &["Desk Lamp", "Travel Mug", "Canvas Tote", "Notebook A5", "Wall Clock", "Bluetooth Speaker", "Ceramic Bowl", "Wool Scarf", "USB-C Hub", "Office Chair", "Water Bottle", "Phone Stand", "Floor Mat", "Pen Set", "Backpack 20L", "Table Runner", "Candle Set", "Laptop Sleeve"];
const CITIES: &[&str] = &["Lyon", "Porto", "Leeds", "Graz", "Bergen", "Austin", "Denver", "Bologna", "Utrecht", "Aarhus", "Halifax", "Geneva"];
const STREETS: &[&str] = &["Mill Road", "Station Street", "Park Avenue", "Harbour Lane", "Church Street", "Oak Drive", "King Street", "River Walk", "Garden Close"];
const COMPANIES: &[&str] = &["Northfield Supply", "Halden Group", "Brightwater Ltd", "Cobalt Works", "Fernway Trading", "Ostrava Metals", "Lakeside Foods", "Pinecrest Studio"];
const NOTES: &[&str] = &["Called back, waiting for confirmation", "Leave at the front desk", "Second attempt, no answer", "Customer asked for an invoice", "Checked and approved", "Please deliver before noon", "Replacement for the previous one", "Discount already applied", "Follow up next week", "Address updated by phone", "Requested an earlier date", "No further action needed"];

fn uuid(r: &mut Rng) -> String {
    let mut h: Vec<u8> = hex(&[r.next().to_be_bytes(), r.next().to_be_bytes()].concat()).into_bytes();
    h[12] = b'4';
    h[16] = b"89ab"[(h[16] % 4) as usize];
    let s = String::from_utf8(h).unwrap();
    format!("{}-{}-{}-{}-{}", &s[..8], &s[8..12], &s[12..16], &s[16..20], &s[20..])
}

fn fill(mask: &str, r: &mut Rng) -> String {
    mask.chars().map(|c| match c {
        '9' => char::from(b'0' + r.range(0, 10) as u8),
        'A' => char::from(b'A' + r.range(0, 26) as u8),
        'a' => char::from(b'a' + r.range(0, 26) as u8),
        'f' => char::from(b"0123456789abcdef"[r.range(0, 16) as usize]),
        c => c,
    }).collect()
}

struct Gen<'a> {
    seed: [u8; 32],
    host: &'a str,
    coll: String,
    /// which record of the collection
    at: usize,
    /// this record's own key: every field is drawn from it
    rec: [u8; 32],
    /// seconds between two records
    step: u64,
}

impl Gen<'_> {
    fn new<'a>(seed: [u8; 32], host: &'a str, coll: &str, at: usize) -> Gen<'a> {
        let step = Rng::seeded(&hmac(&seed, &[b"step", coll.as_bytes()]), 0).range(5_000, 40_000);
        let mut g = Gen { seed, host, coll: coll.to_string(), at, rec: [0; 32], step };
        g.go(at);
        g
    }

    /// Move to another record. One HMAC per record, none per field: made-up
    /// lists must stay cheap, an attacker decides how often they are asked for.
    fn go(&mut self, at: usize) {
        self.at = at;
        self.rec = hmac(&self.seed, &[b"record", self.coll.as_bytes(), &at.to_be_bytes()]);
    }

    fn rng(&self, what: &str) -> Rng {
        let salt = what.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        let mut r = Rng::seeded(&self.rec, salt);
        r.next();
        r.next();
        r
    }

    /// The key of a record inside this one.
    fn part(&self, key: &str, n: u64) -> [u8; 32] {
        let mut r = self.rng(key);
        let mut out = [0u8; 32];
        for c in out.chunks_mut(8) {
            c.copy_from_slice(&(r.next() ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
        }
        out
    }

    /// The person a record is about: the same in all its fields.
    fn person(&self) -> (&'static str, &'static str) {
        let mut r = self.rng("person");
        (r.pick(FIRST), r.pick(LAST))
    }

    /// When this record was made: later records later, all in the last months.
    fn made(&self, set: &Set) -> u64 {
        let age = (set.ids.len().max(self.at + 1) - self.at) as u64;
        // a fixed starting point, so dates don't slide while the attacker looks
        let anchor = now() / 604_800 * 604_800;
        anchor - age * self.step + self.rng("made").range(0, self.step)
    }

    fn item(&self, s: &Shape, set: &Set) -> J {
        let mut v = self.value("", s, set, 0);
        if let Some(id) = set.ids.get(self.at) {
            set_id(&mut v, id);
        }
        v
    }

    fn page(&mut self, s: &Shape, one: Option<&Shape>, set: &Set, newest_first: bool, query: &str, own: &[J]) -> J {
        let Some(one) = one else {
            if list_in(s).is_none() {
                return self.value("", s, set, 0);
            }
            // the app only ever showed this list empty
            let p = Paging { total: own.len(), per: own.len().max(1), page: 1, from: 0, shown: own.len() };
            return self.wrap(s, set, &mut Some(J::A(own.to_vec())), &p);
        };
        let mut order: Vec<usize> = (0..set.ids.len()).collect();
        if newest_first {
            order.reverse();
        }
        let mut all: Vec<J> = Vec::new();
        // `?status=pending` narrows the list when that is one of its fields
        let filters: Vec<(&str, String)> = query.split('&').filter_map(|p| p.split_once('='))
            .filter(|(k, _)| matches!(one, Shape::Obj(kv) if kv.iter().any(|(n, v)| n == k && matches!(v, Shape::Str(Text::Word(_)) | Shape::Bool))))
            .map(|(k, v)| (k, v.to_ascii_lowercase())).collect();
        let small = |names: &[&str], or: usize| param(query, names).and_then(|v| v.parse::<usize>().ok()).unwrap_or(or);
        let per = match set.per_page {
            Some(p) => small(&["limit", "per_page", "perpage", "pagesize", "page_size", "size", "take"], p).clamp(1, 100),
            None => usize::MAX,
        };
        let page = small(&["page", "p"], 1).max(1);
        let from = small(&["offset", "skip", "start"], (page - 1).saturating_mul(per.min(1000)));
        let keep = |v: &J| filters.iter().all(|(k, want)| match v.get(k) {
            Some(J::B(b)) => b.to_string() == *want,
            Some(v) => v.text().is_some_and(|t| t.to_ascii_lowercase() == *want),
            None => true,
        });
        let total = if filters.is_empty() {
            for &i in order.iter().skip(from).take(per) {
                self.go(i);
                all.push(self.item(one, set));
            }
            order.len()
        } else {
            let mut hits = Vec::new();
            for &i in &order {
                self.go(i);
                let v = self.item(one, set);
                if keep(&v) {
                    hits.push(v);
                }
            }
            let n = hits.len();
            all.extend(hits.into_iter().skip(from).take(per));
            n
        };
        // what this client "created" itself: newest, so on the page that shows the newest
        let total = total + own.len();
        let shown = if newest_first { from == 0 } else { from.saturating_add(per) >= total - own.len() };
        if shown {
            if newest_first { all.splice(0..0, own.iter().rev().cloned()); } else { all.extend(own.iter().cloned()); }
        }
        let n = all.len();
        let mut list = Some(J::A(all));
        self.go(0);
        let per = if per == usize::MAX { n.max(1) } else { per };
        self.wrap(s, set, &mut list, &Paging { total, per, page: if param(query, &["page", "p"]).is_some() { page } else { from / per + 1 }, from, shown: n })
    }

    /// The answer around the list: counters say what the list says.
    fn wrap(&self, s: &Shape, set: &Set, list: &mut Option<J>, p: &Paging) -> J {
        match s {
            Shape::Arr(..) => list.take().unwrap_or(J::A(vec![])),
            Shape::Obj(kv) => J::O(kv.iter().map(|(k, v)| {
                let sk = snake(k);
                let is_list = matches!(v, Shape::Arr(Some(one), _) if matches!(**one, Shape::Obj(_))) || (matches!(v, Shape::Arr(None, _)) && is_wrapper(k));
                let val = match v {
                    _ if is_list && list.is_some() => list.take().unwrap(),
                    Shape::Obj(_) if (is_wrapper(k) && list_in(v).is_some()) || matches!(sk.as_str(), "meta" | "pagination" | "paging") => self.wrap(v, set, list, p),
                    Shape::Int(_) => J::N(match sk.as_str() {
                        "total" | "total_count" | "total_items" | "total_results" | "total_elements" | "total_records" | "count" => p.total,
                        "page" | "current_page" | "page_number" => p.page,
                        "per_page" | "page_size" | "limit" | "size" => p.per,
                        "offset" | "skip" => p.from,
                        "pages" | "total_pages" | "last_page" | "page_count" => p.total.div_ceil(p.per),
                        "from" => p.from + 1,
                        "to" => p.from + p.shown,
                        _ => return (k.clone(), self.value(k, v, set, 1)),
                    } as i64),
                    Shape::Bool if matches!(sk.as_str(), "has_more" | "has_next" | "has_next_page") => J::B(p.from + p.shown < p.total),
                    Shape::Bool if matches!(sk.as_str(), "has_prev" | "has_previous_page") => J::B(p.from > 0),
                    _ => self.value(k, v, set, 1),
                };
                (k.clone(), val)
            }).collect()),
            other => self.value("", other, set, 0),
        }
    }

    fn value(&self, key: &str, s: &Shape, set: &Set, depth: usize) -> J {
        let k = snake(key);
        let mut r = self.rng(&k);
        match s {
            Shape::Null => J::Null,
            Shape::Bool => J::B(match k.as_str() {
                "ok" | "success" => true,
                "error" => false,
                _ => r.chance(70),
            }),
            Shape::Int(d) => {
                let made = self.made(set) as i64;
                let timey = k.ends_with("_at") || k.contains("time") || k.contains("date") || k == "ts" || k == "created" || k == "updated";
                match d {
                    10 if timey => J::N(made),
                    13 if timey => J::N(made * 1000 + r.range(0, 1000) as i64),
                    4 if k.contains("year") => J::N(2024 + r.range(0, 3) as i64),
                    1 => J::N(r.range(1, 6) as i64),
                    d => J::N(r.range(10u64.pow((*d as u32).min(18) - 1), 10u64.pow((*d as u32).min(18))) as i64),
                }
            }
            Shape::Dec(a, b) => {
                let whole = if *a <= 1 { r.range(1, 10) } else { r.range(10u64.pow((*a as u32).min(15) - 1), 10u64.pow((*a as u32).min(15))) };
                if *b == 0 {
                    return J::N(whole as i64);
                }
                let frac: String = (0..*b).map(|i| char::from(b'0' + if i + 1 == *b { r.range(1, 10) } else { r.range(0, 10) } as u8)).collect();
                J::Raw(format!("{whole}.{frac}"))
            }
            Shape::Str(t) => J::S(self.text(&k, t, &mut r, set)),
            Shape::Arr(None, _) => J::A(vec![]),
            Shape::Arr(Some(one), n) => {
                // the records inside a record: their own values, still the same each time
                let many = r.range(1, (*n as u64).clamp(1, 4) + 1) as usize;
                J::A((0..many).map(|i| {
                    let g = Gen { seed: self.seed, host: self.host, coll: k.clone(), at: i, rec: self.part(&k, i as u64), step: self.step };
                    g.value(key, one, set, depth + 1)
                }).collect())
            }
            Shape::Obj(kv) => {
                // {"data": {…}} is the record itself; {"customer": {…}} is another one
                let inner;
                let g = if depth == 0 || is_wrapper(&k) || matches!(k.as_str(), "item" | "result") { self } else {
                    inner = Gen { seed: self.seed, host: self.host, coll: k.clone(), at: self.at, rec: self.part(&k, 0), step: self.step };
                    &inner
                };
                J::O(kv.iter().map(|(n, v)| (n.clone(), g.value(n, v, set, depth + 1))).collect())
            }
        }
    }

    fn text(&self, k: &str, t: &Text, r: &mut Rng, set: &Set) -> String {
        let (first, last) = self.person();
        let has = |ws: &[&str]| ws.iter().any(|w| k.contains(w));
        match t {
            Text::Empty => String::new(),
            Text::Word(ws) => ws[r.range(0, ws.len() as u64) as usize].clone(),
            Text::Uuid => uuid(r),
            Text::Date(m) => {
                let mut at = self.made(set);
                if has(&["updat", "modif", "last", "deliver", "ship", "paid", "complete"]) {
                    at += r.range(60, 200_000);
                    at = at.min(now().saturating_sub(r.range(60, 4000)));
                } else if has(&["birth", "dob"]) {
                    at = r.range(0, 1_000_000_000);
                } else if has(&["expir", "due", "until", "end"]) {
                    at += r.range(5, 60) * 86_400;
                }
                let real = rfc3339(at);
                // same length and separators as the app's; its fraction digits made up
                m.chars().enumerate().map(|(i, c)| match c {
                    '9' if i < 19 => real.as_bytes()[i] as char,
                    '9' if i > 19 && m.as_bytes()[19] == b'.' && !m[19..i].contains(['+', '-']) => char::from(b'0' + r.range(0, 10) as u8),
                    '9' => '0',
                    c => c,
                }).collect()
            }
            Text::Email => format!("{}.{}@{}", first.to_lowercase(), last.to_lowercase(), self.host.split(':').next().unwrap_or("").trim_start_matches("www.")),
            Text::Url => format!("https://{}/{}/{}", self.host, if has(&["image", "avatar", "photo", "thumb", "logo"]) { "media" } else { "files" }, r.word(12).to_lowercase()),
            _ if has(&["first_name", "given_name", "firstname"]) => first.into(),
            _ if has(&["last_name", "surname", "family_name", "lastname"]) => last.into(),
            _ if has(&["username", "user_name", "login", "handle"]) => format!("{}{}", first.to_lowercase(), r.range(10, 99)),
            _ if has(&["company", "organi", "vendor", "supplier"]) => r.pick(COMPANIES).into(),
            _ if has(&["product", "title", "item", "sku_name"]) => r.pick(THINGS).into(),
            _ if has(&["city", "town"]) => r.pick(CITIES).into(),
            _ if has(&["address", "street", "line1"]) => format!("{} {}", r.range(1, 190), r.pick(STREETS)),
            // whose name it is: a product's when the collection is of things
            _ if k == "name" && ["product", "item", "categor", "catalog", "plan", "service", "inventory"].iter().any(|w| self.coll.contains(w)) => r.pick(THINGS).into(),
            _ if has(&["name", "customer", "author", "owner", "assignee", "contact", "recipient"]) => format!("{first} {last}"),
            // running text next to a phone number key is a number written with spaces
            Text::Prose(_) if has(&["phone", "mobile", "tel"]) => format!("555 {:04} {:03}", r.range(0, 10_000), r.range(0, 1000)),
            Text::Prose(n) => {
                let mut out = String::from(r.pick(NOTES));
                while out.split(' ').count() + 3 < *n {
                    out.push_str(". ");
                    out.push_str(r.pick(NOTES));
                }
                out
            }
            Text::Mask(m) => fill(m, r),
        }
    }
}

struct Paging {
    total: usize,
    per: usize,
    page: usize,
    from: usize,
    shown: usize,
}

/// Put the record's id where the app has it: at the top, or inside `data`.
fn set_id(v: &mut J, id: &J) -> bool {
    let J::O(kv) = v else { return false };
    for k in ID_KEYS {
        if let Some(slot) = kv.iter_mut().find(|(n, _)| n == k) {
            slot.1 = id.clone();
            return true;
        }
    }
    kv.iter_mut().any(|(k, v)| (is_wrapper(k) || k == "item" || k == "result") && set_id(v, id))
}

fn write(v: &J, s: Spacing) -> String {
    fn spaced(v: &J, out: &mut String) {
        match v {
            J::A(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 { out.push_str(", ") }
                    spaced(x, out);
                }
                out.push(']');
            }
            J::O(kv) => {
                out.push('{');
                for (i, (k, x)) in kv.iter().enumerate() {
                    if i > 0 { out.push_str(", ") }
                    crate::util::json_esc(k, out);
                    out.push_str(": ");
                    spaced(x, out);
                }
                out.push('}');
            }
            other => out.push_str(&other.dump()),
        }
    }
    match s {
        Spacing::Tight => v.dump(),
        Spacing::Pretty => v.pretty(),
        Spacing::Spaced => {
            let mut out = String::new();
            spaced(v, &mut out);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn tee(status: u16, ctype: &str, body: &str) -> Tee {
        Tee { status, headers: vec![("Content-Type".into(), ctype.into()), ("X-Account-Id".into(), "9931".into())], body: body.as_bytes().to_vec(), overflow: false }
    }
    fn none(_: &str) -> Vec<J> {
        vec![]
    }
    fn asker(n: u8, logged_in: bool) -> Asker<'static> {
        Asker { seed: [n; 32], host: "shop.example.org", logged_in, own: &none }
    }
    fn fake(b: &Book, target: &str, a: &Asker) -> (u16, String) {
        match b.answer(target, a) {
            Answer::Fake(s, _, h, b) => {
                assert!(!h.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-account-id")), "a header about someone's account");
                (s, b)
            }
            Answer::Public => (1, String::new()),
            Answer::NotFound => (0, String::new()),
        }
    }

    const LIST: &str = r#"{"data":[{"id":4821,"customer":"Zebulon Quartermain","email":"zq@private.test","status":"pending","total":129.95,"created_at":"2026-12-01T10:11:12.345Z","secretNote":"allergic to shellfish"},{"id":4822,"customer":"Wilhelmina Oxenford","email":"wo@private.test","status":"shipped","total":9.50,"created_at":"2026-12-02T10:11:12.345Z","secretNote":null}],"total":2}"#;
    const ONE: &str = r#"{"id":4821,"customer":"Zebulon Quartermain","email":"zq@private.test","phone":"+44 7700 900123","status":"pending","total":129.95,"created_at":"2026-12-01T10:11:12.345Z","lines":[{"sku":"QX-7741","qty":2}]}"#;

    fn learned() -> Book {
        let b = Book::default();
        b.learn("/api/orders", true, &ip("198.51.100.1"), tee(200, "application/json", LIST));
        b.learn("/api/orders/4821", true, &ip("198.51.100.1"), tee(200, "application/json", ONE));
        b
    }

    #[test]
    fn nothing_real_is_kept_or_shown() {
        let b = learned();
        let real = ["Zebulon", "Quartermain", "Wilhelmina", "Oxenford", "private.test", "shellfish", "129.95", "7700", "900123", "QX-7741", "2026-12-01T10:11:12"];
        let kept: String = b.routes.lock().unwrap().values().map(|r| format!("{:?} {:?}", r.shape, r.style)).collect();
        for r in real {
            assert!(!kept.contains(r), "{r} was kept");
        }
        for n in 1..60 {
            let a = asker(n, true);
            let (s, list) = fake(&b, "/api/orders", &a);
            assert_eq!(s, 200);
            for r in real {
                assert!(!list.contains(r), "{r} was shown");
            }
        }
    }

    #[test]
    fn records_hold_together() {
        let b = learned();
        let a = asker(7, true);
        let (_, text) = fake(&b, "/api/orders", &a);
        assert_eq!(text, fake(&b, "/api/orders", &a).1, "the same on every read");
        assert_ne!(text, fake(&b, "/api/orders", &asker(8, true)).1, "different for another attacker");
        let v = J::parse(&text).unwrap();
        let Some(J::A(items)) = v.get("data") else { panic!("{text}") };
        assert_eq!(v.get("total"), Some(&J::N(items.len() as i64)));
        let mut last = String::new();
        for it in items {
            let id = it.get("id").and_then(J::text).unwrap();
            let (s, one) = fake(&b, &format!("/api/orders/{id}"), &a);
            assert_eq!(s, 200);
            let one = J::parse(&one).unwrap();
            for k in ["id", "customer", "email", "status", "total", "created_at", "secretNote"] {
                assert_eq!(one.get(k), it.get(k), "{k} differs between the list and the record");
            }
            assert!(one.get("lines").is_some());
            let made = it.get("created_at").and_then(J::text).unwrap();
            assert!(made.len() == 24 && made > last && made < rfc3339(now()), "{made} after {last}");
            last = made;
            assert!(["pending", "shipped"].contains(&it.get("status").and_then(J::text).unwrap().as_str()));
        }
    }

    #[test]
    fn ids_that_do_not_exist() {
        let b = learned();
        let a = asker(3, true);
        assert_eq!(fake(&b, "/api/orders/999999999", &a).0, 0, "no 404 learned yet: the app's page");
        b.learn("/api/orders/77", true, &ip("198.51.100.1"), tee(404, "application/json", r#"{"error":"Order 77 not found"}"#));
        assert_eq!(fake(&b, "/api/orders/999999999", &a), (404, r#"{"error":"Order 999999999 not found"}"#.into()));
        // a refusal that names someone is not kept
        b.learn("/api/users/5", true, &ip("198.51.100.1"), tee(404, "application/json", r#"{"error":"moved to bob@x.test"}"#));
        assert_eq!(fake(&b, "/api/users/5", &a).0, 0);
    }

    #[test]
    fn login_needed_stays_needed() {
        let b = learned();
        b.learn("/api/orders", false, &ip("198.51.100.2"), tee(401, "application/json", r#"{"error":"Login required"}"#));
        assert_eq!(fake(&b, "/api/orders", &asker(1, false)), (401, r#"{"error":"Login required"}"#.into()));
        assert_eq!(fake(&b, "/api/orders", &asker(1, true)).0, 200);
    }

    #[test]
    fn maps_keyed_by_people_are_not_learned() {
        for body in [r#"{"users":{"zq@private.test":{"n":1}}}"#, r#"{"zebulon":{"n":1},"wilhelmina":{"n":2},"ada":{"n":3}}"#, r#"{"10442":{"n":1}}"#] {
            let b = Book::default();
            b.learn("/api/map", true, &ip("198.51.100.1"), tee(200, "application/json", body));
            assert!(matches!(b.answer("/api/map", &asker(1, true)), Answer::NotFound), "{body}");
        }
    }

    #[test]
    fn pages() {
        let b = Book::default();
        let page = || tee(200, "text/html; charset=utf-8", "<h1>hi</h1>");
        assert_eq!(fake(&b, "/login", &asker(1, false)).0, 0);
        b.learn("/login", false, &ip("198.51.100.1"), page());
        assert_eq!(fake(&b, "/login?x=1", &asker(1, false)).0, 1);
        // a page behind a login: known once two addresses opened it
        b.learn("/account", true, &ip("198.51.100.1"), page());
        b.learn("/account", true, &ip("198.51.100.1"), page());
        assert_eq!(fake(&b, "/account", &asker(1, false)).0, 0);
        b.learn("/account", true, &ip("198.51.100.9"), page());
        assert_eq!(fake(&b, "/account", &asker(1, false)).0, 1);
        // a page that names an id: never from visitors with a login, never from one address
        for i in 1..9 {
            b.learn("/invoice/1042", true, &ip(&format!("198.51.100.{i}")), page());
        }
        b.learn("/invoice/1042", false, &ip("198.51.100.1"), page());
        assert_eq!(fake(&b, "/invoice/1042", &asker(1, false)).0, 0);
        b.learn("/invoice/1042", false, &ip("198.51.100.2"), page());
        assert_eq!(fake(&b, "/invoice/1042", &asker(1, false)).0, 1);
        // downloads are never public
        b.learn("/export", false, &ip("198.51.100.1"), tee(200, "text/csv", "a,b"));
        assert_eq!(fake(&b, "/export", &asker(1, false)).0, 0);
        assert_eq!(fake(&b, "/", &asker(1, false)).0, 1);
    }

    #[test]
    fn paging_and_filters() {
        let b = Book::default();
        let rows: Vec<String> = (0..20).map(|i| format!(r#"{{"id":{},"state":"{}"}}"#, 900 - i, if i % 2 == 0 { "open" } else { "closed" })).collect();
        b.learn("/api/t", false, &ip("198.51.100.1"), tee(200, "application/json", &format!(r#"{{"items": [{}], "page": 1, "limit": 20, "total": 812, "hasMore": true}}"#, rows.join(", "))));
        let a = asker(5, false);
        let get = |t: &str| J::parse(&fake(&b, t, &a).1).unwrap();
        let ids = |v: &J| match v.get("items") { Some(J::A(a)) => a.iter().map(|x| x.get("id").cloned().unwrap()).collect::<Vec<_>>(), _ => panic!() };
        let (p1, p2) = (get("/api/t"), get("/api/t?page=2"));
        assert_eq!(ids(&p1).len(), 20);
        assert!(ids(&p1).iter().all(|i| !ids(&p2).contains(i)));
        assert_eq!((p2.get("page"), p1.get("hasMore")), (Some(&J::N(2)), Some(&J::B(true))));
        assert_eq!(ids(&get("/api/t?limit=5")).len(), 5);
        assert!(ids(&get("/api/t?page=9999")).is_empty());
        assert!(fake(&b, "/api/t", &a).1.contains("\": "), "spaced like the app's");
        let open = get("/api/t?state=open");
        let Some(J::A(items)) = open.get("items") else { panic!() };
        assert!(!items.is_empty() && items.iter().all(|i| i.get("state").and_then(J::text).as_deref() == Some("open")));
        // huge or odd paging values are harmless
        for q in ["?page=18446744073709551615&limit=99999999", "?offset=18446744073709551615", "?page=0&limit=0", "?limit=-1", "?page=%00"] {
            let _ = get(&format!("/api/t{q}"));
        }
    }

    #[test]
    fn a_list_only_seen_empty() {
        let b = Book::default();
        b.learn("/api/e", false, &ip("198.51.100.1"), tee(200, "application/json", r#"{"data":[],"total":0}"#));
        assert_eq!(fake(&b, "/api/e", &asker(1, false)).1, r#"{"data":[],"total":0}"#);
    }

    #[test]
    fn odd_ids() {
        let b = Book::default();
        b.learn("/api/f", false, &ip("198.51.100.1"), tee(200, "application/json", r#"[{"_id":"65a1b2c3d4e5f60718293a4b","ref":"0b8f5f0e-1c2d-4e3f-8a9b-0c1d2e3f4a5b"}]"#));
        b.learn("/api/f/65a1b2c3d4e5f60718293a4b", false, &ip("198.51.100.1"), tee(200, "application/json", r#"{"_id":"65a1b2c3d4e5f60718293a4b","ref":"0b8f5f0e-1c2d-4e3f-8a9b-0c1d2e3f4a5b"}"#));
        let a = asker(9, false);
        let J::A(items) = J::parse(&fake(&b, "/api/f", &a).1).unwrap() else { panic!() };
        let id = items[2].get("_id").and_then(J::text).unwrap();
        assert!(id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(is_uuid(&items[2].get("ref").and_then(J::text).unwrap()));
        assert_eq!(J::parse(&fake(&b, &format!("/api/f/{id}"), &a).1).unwrap(), items[2]);
        assert_eq!(fake(&b, "/api/f/aaaaaaaaaaaaaaaaaaaaaaaa", &a).0, 0);
    }

    #[test]
    fn logins() {
        let h = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        assert!(!has_login(&h("Cookie", "_ga=GA1.2.3; __cf_bm=x")) && !has_login(&h("Accept", "*/*")));
        assert!(has_login(&h("Cookie", "_ga=1; sid=abc")) && has_login(&h("Authorization", "Bearer x")) && has_login(&h("X-Api-Key", "x")));
    }
}
