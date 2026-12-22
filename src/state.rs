use crate::config::{Config, Mode};
use crate::util::{hex, hmac, now, J};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};

/// Key used for IP-level flags. IPv6 clients are grouped by /64 so an attacker
/// can't escape a flag by hopping addresses inside their own prefix.
/// Addresses `sinkmire audit` uses for its test clients (TEST-NET-1, never a real client).
pub fn is_audit_ip(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[..3] == [192, 0, 2])
}

pub fn ip_key(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => {
            let s = v.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub ip: String,
    pub user_agent: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub flagged: bool,
    pub flag_reason: String,
    pub hits: u32,
    pub shadow_writes: u32,
    pub canaries_served: u32,
    pub recent: VecDeque<String>,
    pub agent: crate::agent::Track,
    /// weak signals seen (a look-alike attack string, a guessed admin path)
    pub suspicion: u8,
    /// pages asked for that don't exist, in the current minute
    pub misses: Misses,
    /// what speaks for this being an attacker, for read containment
    pub proof: Proof,
}

/// Counts "not found" answers to spot someone working through a list of paths.
#[derive(Clone, Debug, Default)]
pub struct Misses {
    since: u64,
    hits_before: u64,
    missed: u32,
}

impl Misses {
    /// Note a miss at `now` (seconds); `hits` is the client's request count so
    /// far. True once 25 pages were missed within a minute and at least 8 in 10
    /// requests found nothing: people and crawlers mostly follow links that work.
    pub fn note(&mut self, now: u64, hits: u64) -> bool {
        if now.saturating_sub(self.since) > 60 {
            *self = Misses { since: now, hits_before: hits.saturating_sub(1), missed: 0 };
        }
        self.missed += 1;
        let asked = hits.saturating_sub(self.hits_before).max(1);
        self.missed >= 25 && self.missed as u64 * 10 >= asked * 8
    }
}

/// Something only an attacker does.
#[derive(Clone, Copy, Debug)]
pub enum Evidence<'a> {
    /// asked for bait (the path)
    Bait(&'a str),
    /// sent an unmistakable attack (which kind)
    Attack(&'a str),
    /// used a fake key it had been given
    Key,
}

/// The evidence against one client. Being flagged takes one hit and costs a
/// visitor little; being shown made-up data must never happen to a customer, so
/// it takes more.
#[derive(Clone, Debug, Default)]
pub struct Proof {
    baits: Vec<u64>,
    attacks: Vec<u64>,
    /// contained until then (0: not)
    pub until: u64,
}

/// How long after the last piece of evidence a client stays contained.
const CONTAIN_SECS: u64 = 86_400;

impl Proof {
    /// Returns true once it is enough:
    ///  - a fake key was used, or
    ///  - two different baits, or a bait and an attack, or
    ///  - one bait, asked for by a command-line tool or script, or
    ///  - three different kinds of attack (one form field that trips a rule over
    ///    and over is still one kind)
    pub fn add(&mut self, e: Evidence, tool: bool) -> bool {
        let id = |s: &str| u64::from_le_bytes(crate::util::sha256(s.as_bytes())[..8].try_into().unwrap());
        let note = |v: &mut Vec<u64>, s: &str| {
            let h = id(s);
            if v.len() < 3 && !v.contains(&h) {
                v.push(h);
            }
        };
        match e {
            Evidence::Key => return true,
            Evidence::Bait(p) => note(&mut self.baits, p),
            Evidence::Attack(k) => note(&mut self.attacks, k),
        }
        let (b, a) = (self.baits.len(), self.attacks.len());
        b >= 2 || (b >= 1 && (a >= 1 || tool)) || a >= 3
    }
}

/// Command-line tools and scripting libraries. Not HTTP libraries that phone
/// apps are built with (okhttp, CFNetwork, Dart): their users share addresses.
pub fn is_tool(ua: &str) -> bool {
    let u = ua.to_ascii_lowercase();
    u.trim().is_empty() || ["curl/", "wget/", "python", "httpx", "aiohttp", "go-http-client", "node-fetch", "undici", "axios/", "libwww-perl", "httpie", "ruby", "nmap", "sqlmap", "nikto", "nuclei", "ffuf", "gobuster", "feroxbuster", "dirsearch", "wfuzz", "zgrab"].iter().any(|t| u.contains(t))
}

/// Does this User-Agent claim to be a browser that sends `Sec-Fetch-Site` with
/// every request to an HTTPS site? (Chrome and Edge since 80 at the latest, Firefox since 90,
/// Safari since 16.4; a margin is left.) No: older browsers, in-app web views and
/// apps that borrow a web view's name, Chrome and Firefox on iOS, bots.
pub fn claims_modern_browser(ua: &str) -> bool {
    if !ua.starts_with("Mozilla/5.0 (") || ["compatible;", "; wv)", "Version/4.0 Chrome", "bot", "Bot", "CriOS", "FxiOS", "EdgiOS", "Headless", "Electron", "SamsungBrowser", "UCBrowser", "OPR/", "YaBrowser"].iter().any(|w| ua.contains(w)) {
        return false;
    }
    let major = |name: &str| ua.split(name).nth(1).and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse::<u32>().ok());
    if let Some(v) = major("Chrome/") {
        return v >= 80;
    }
    if let Some(v) = major("Firefox/") {
        return v >= 100;
    }
    // Safari names its version apart: "Version/17.4 Safari/605.1.15"
    ua.contains(" Safari/") && major("Version/").is_some_and(|v| v >= 17)
}

/// Whether real browsers' `Sec-Fetch-*` headers reach us on this site at all.
/// They don't on plain HTTP, or behind a proxy that drops them; there, a request
/// without them says nothing. Two addresses must have shown them.
#[derive(Default)]
pub struct FetchHeaders {
    seen: std::sync::atomic::AtomicBool,
    first: AtomicU64,
}

impl FetchHeaders {
    pub fn saw(&self, ip: &IpAddr) {
        if self.seen.load(Relaxed) || is_audit_ip(ip) {
            return;
        }
        let h = crate::util::sha256(ip_key(ip).as_bytes());
        let me = u64::from_le_bytes(h[..8].try_into().unwrap()) | 1;
        match self.first.load(Relaxed) {
            0 => self.first.store(me, Relaxed),
            f if f != me => self.seen.store(true, Relaxed),
            _ => {}
        }
    }
    pub fn expected(&self) -> bool {
        self.seen.load(Relaxed)
    }
}

impl Session {
    pub fn json(&self) -> J {
        crate::obj! {
            "id" => &self.id, "ip" => &self.ip, "user_agent" => &self.user_agent,
            "first_seen" => crate::util::rfc3339(self.first_seen), "last_seen" => crate::util::rfc3339(self.last_seen),
            "flagged" => self.flagged, "flag_reason" => &self.flag_reason, "hits" => self.hits,
            "contained" => self.proof.until > now(), "shadow_writes" => self.shadow_writes, "canaries_served" => self.canaries_served,
            "recent" => self.recent.iter().map(J::from).collect::<Vec<J>>(),
            "agent" => self.agent.verdict().json(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    pub ts: String,
    pub kind: &'static str,
    pub mode: &'static str,
    pub action: &'static str,
    pub app: String,
    pub session: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub detail: String,
    pub user_agent: String,
}

impl Event {
    pub fn json(&self) -> J {
        crate::obj! {
            "ts" => &self.ts, "kind" => self.kind, "mode" => self.mode, "action" => self.action, "app" => &self.app,
            "session" => &self.session, "ip" => &self.ip, "method" => &self.method, "path" => &self.path,
            "detail" => &self.detail, "user_agent" => &self.user_agent,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShadowWrite {
    pub ts: String,
    pub app: String,
    pub session: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub content_type: String,
    pub bytes: usize,
    pub preview: String,
}

#[derive(Default)]
pub struct Stats {
    pub requests: AtomicU64,
    pub forwarded: AtomicU64,
    pub allowlisted: AtomicU64,
    pub unidentified: AtomicU64,
    pub tripwire_hits: AtomicU64,
    pub signature_hits: AtomicU64,
    pub decoys_served: AtomicU64,
    pub canaries_served: AtomicU64,
    pub canary_reuse: AtomicU64,
    pub shadow_writes: AtomicU64,
    pub flagged: AtomicU64,
    pub contained: AtomicU64,
    pub contained_reads: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub tarpit_ms: AtomicU64,
    pub tarpit_skipped: AtomicU64,
    pub decoy_bytes: AtomicU64,
    pub events_dropped: AtomicU64,
    pub alerts_dropped: AtomicU64,
    pub conns_refused: AtomicU64,
}

pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

/// Counting gate: at most `max` holders at once, never blocks.
pub struct Gate {
    cur: AtomicUsize,
    pub max: usize,
}
pub struct Permit(Arc<Gate>);

impl Gate {
    pub fn new(max: usize) -> Arc<Gate> {
        Arc::new(Gate { cur: AtomicUsize::new(0), max: max.max(1) })
    }
    pub fn try_enter(self: &Arc<Gate>) -> Option<Permit> {
        let mut cur = self.cur.load(Relaxed);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.cur.compare_exchange_weak(cur, cur + 1, Relaxed, Relaxed) {
                Ok(_) => return Some(Permit(self.clone())),
                Err(c) => cur = c,
            }
        }
    }
    pub fn active(&self) -> usize {
        self.cur.load(Relaxed)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.cur.fetch_sub(1, Relaxed);
    }
}

pub struct State {
    pub cfg: Config,
    pub sessions: Mutex<HashMap<String, Session>>,
    /// ip_key -> flag expiry. Survives User-Agent rotation and a full session table.
    pub flagged_ips: Mutex<HashMap<String, u64>>,
    /// ip_key -> containment expiry; applies to scripts and tools from that address
    contained_ips: Mutex<HashMap<String, u64>>,
    /// first 4 bytes of a session id -> ip that was handed canaries
    canary_origin: Mutex<HashMap<[u8; 4], String>>,
    /// Keys already made for a client (making them costs a few dozen HMACs).
    pub minted: Mutex<HashMap<[u8; 4], crate::canary::Minted>>,
    /// each flagged client's private copy of the data it "wrote"
    pub worlds: crate::overlay::Worlds,
    /// newly flagged addresses for the fleet to pass on (when configured)
    pub fleet_tx: Mutex<Option<SyncSender<(String, String)>>>,
    pub stats: Stats,
    pub shadow: Mutex<VecDeque<ShadowWrite>>,
    alert_tx: SyncSender<Event>,
    last_alert: Mutex<HashMap<String, u64>>,
    alert_win: Mutex<(u64, u32)>,
    ev_win: Mutex<(u64, u32)>,
    events_file: Mutex<Option<std::fs::File>>,
    log_bytes: AtomicU64,
    log_stat_at: AtomicU64,
    last_evict: AtomicU64,
    pub started: u64,
    pub tarpit: Arc<Gate>,
    pub conns: Arc<Gate>,
}

const MAX_SESSIONS: usize = 50_000;
const MAX_FLAGGED_IPS: usize = 100_000;
const MAX_SIDE_TABLE: usize = 50_000;

impl State {
    pub fn new(cfg: Config, alert_tx: SyncSender<Event>) -> State {
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        let path = format!("{}/events.jsonl", cfg.data_dir);
        let f = std::fs::OpenOptions::new().create(true).append(true).open(&path)
            .map_err(|e| eprintln!("warn: cannot open events log in {}: {e}", cfg.data_dir)).ok();
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        State {
            tarpit: Gate::new(cfg.max_tarpit),
            conns: Gate::new(cfg.max_conns),
            cfg,
            sessions: Mutex::new(HashMap::new()),
            flagged_ips: Mutex::new(HashMap::new()),
            contained_ips: Mutex::new(HashMap::new()),
            canary_origin: Mutex::new(HashMap::new()),
            minted: Mutex::new(HashMap::new()),
            worlds: Default::default(),
            fleet_tx: Mutex::new(None),
            stats: Stats::default(),
            shadow: Mutex::new(VecDeque::new()),
            alert_tx,
            last_alert: Mutex::new(HashMap::new()),
            alert_win: Mutex::new((0, 0)),
            ev_win: Mutex::new((0, 0)),
            events_file: Mutex::new(f),
            log_bytes: AtomicU64::new(size),
            log_stat_at: AtomicU64::new(0),
            last_evict: AtomicU64::new(0),
            started: now(),
        }
    }

    pub fn mode_str(&self) -> &'static str {
        if self.cfg.mode == Mode::Shadow { "shadow" } else { "observe" }
    }

    pub fn session_id(&self, ip: &IpAddr, ua: &str) -> String {
        hex(&hmac(self.cfg.secret.as_bytes(), &[b"session", ip.to_string().as_bytes(), ua.as_bytes()])[..8])
    }

    pub fn touch(&self, sid: &str, ip: &IpAddr, ua: &str) {
        let t = now();
        let mut map = self.sessions.lock().unwrap();
        if let Some(s) = map.get_mut(sid) {
            s.last_seen = t;
            return;
        }
        if map.len() >= MAX_SESSIONS {
            // Full table (e.g. a bot rotating User-Agents). Sweep at most once every 30s —
            // never per request — and otherwise simply don't track the newcomer.
            // IP-level flags still work for untracked clients.
            if t >= self.last_evict.load(Relaxed) + 30 {
                self.last_evict.store(t, Relaxed);
                let ttl = self.cfg.session_ttl_secs;
                map.retain(|_, s| s.last_seen + if s.flagged { ttl * 7 } else { ttl / 24 } > t);
            }
            if map.len() >= MAX_SESSIONS {
                return;
            }
        }
        map.insert(sid.to_string(), Session {
            id: sid.to_string(),
            ip: ip.to_string(),
            user_agent: ua.chars().take(120).collect(),
            first_seen: t,
            last_seen: t,
            flagged: false,
            flag_reason: String::new(),
            hits: 0,
            shadow_writes: 0,
            canaries_served: 0,
            recent: VecDeque::new(),
            agent: Default::default(),
            suspicion: 0,
            misses: Default::default(),
            proof: Default::default(),
        });
    }

    pub fn with_session(&self, sid: &str, f: impl FnOnce(&mut Session)) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(sid) {
            f(s);
        }
    }

    pub fn is_flagged(&self, sid: &str, ip: &IpAddr) -> bool {
        if self.sessions.lock().unwrap().get(sid).map(|s| s.flagged).unwrap_or(false) {
            return true;
        }
        self.flagged_ips.lock().unwrap().get(&ip_key(ip)).map(|e| *e > now()).unwrap_or(false)
    }

    /// Record a hit; returns true if this hit newly flagged the client.
    pub fn record_hit(&self, sid: &str, ip: &IpAddr, note: String, flag: bool) -> bool {
        let note: String = note.chars().take(160).collect();
        let (mut newly, mut tracked) = (false, false);
        if let Some(s) = self.sessions.lock().unwrap().get_mut(sid) {
            tracked = true;
            s.hits = s.hits.saturating_add(1);
            if s.recent.len() >= 15 {
                s.recent.pop_front();
            }
            s.recent.push_back(note.clone());
            if flag && !s.flagged {
                s.flagged = true;
                s.flag_reason = note;
                newly = true;
            }
        }
        if flag && self.cfg.ip_flag_secs > 0 {
            let (key, t) = (ip_key(ip), now());
            let mut ips = self.flagged_ips.lock().unwrap();
            let fresh = ips.get(&key).map(|e| *e <= t).unwrap_or(true);
            if !fresh || ips.len() < MAX_FLAGGED_IPS {
                ips.insert(key, t + self.cfg.ip_flag_secs);
            }
            if !tracked && fresh {
                newly = true;
            }
        }
        if newly {
            inc(&self.stats.flagged);
            // tell the rest of the fleet, but never about audit test addresses
            if !is_audit_ip(ip) {
                if let Some(tx) = self.fleet_tx.lock().unwrap().as_ref() {
                    let _ = tx.try_send((ip_key(ip), self.sessions.lock().unwrap().get(sid).map(|s| s.flag_reason.clone()).unwrap_or_default()));
                }
            }
        }
        newly
    }

    /// Note evidence against a client; true when it has just become enough.
    /// `tool`: the request came from a script, whatever it calls itself.
    pub fn evidence(&self, sid: &str, ip: &IpAddr, e: Evidence, tool: bool) -> bool {
        let t = now();
        let mut fresh = false;
        let mut enough = matches!(e, Evidence::Key) || (tool && matches!(e, Evidence::Bait(_)));
        self.with_session(sid, |s| {
            enough = s.proof.add(e, tool);
            if enough {
                fresh = s.proof.until <= t;
                s.proof.until = t + CONTAIN_SECS;
            }
        });
        if enough {
            let mut ips = self.contained_ips.lock().unwrap();
            if ips.len() < MAX_FLAGGED_IPS || ips.contains_key(&ip_key(ip)) {
                ips.insert(ip_key(ip), t + self.cfg.ip_flag_secs);
            }
        }
        if fresh {
            inc(&self.stats.contained);
        }
        fresh
    }

    /// Is this client contained? By its own doing, or as a script from an
    /// address a contained client uses. A browser or phone app from such an
    /// address is not: many people can share one.
    pub fn is_contained(&self, sid: &str, ip: &IpAddr, tool: bool) -> bool {
        let t = now();
        if self.sessions.lock().unwrap().get(sid).is_some_and(|s| s.proof.until > t) {
            return true;
        }
        let from_there = tool && self.contained_ips.lock().unwrap().get(&ip_key(ip)).is_some_and(|e| *e > t);
        tool && from_there
    }

    /// Flag an address key (from a fleet peer) for the usual flag time.
    pub fn flag_ip_key(&self, key: &str) {
        let mut ips = self.flagged_ips.lock().unwrap();
        if ips.len() < MAX_FLAGGED_IPS || ips.contains_key(key) {
            ips.insert(key.to_string(), now() + self.cfg.ip_flag_secs);
        }
    }

    pub fn note_canary(&self, sid4: [u8; 4], ip: &IpAddr) {
        let mut m = self.canary_origin.lock().unwrap();
        if m.len() >= MAX_SIDE_TABLE {
            m.clear();
        }
        m.insert(sid4, ip.to_string());
    }

    pub fn canary_origin_ip(&self, sid4: &[u8; 4]) -> Option<String> {
        self.canary_origin.lock().unwrap().get(sid4).cloned()
    }

    /// Periodic cleanup (runs from a background thread every 5 minutes).
    pub fn evict(&self) {
        let (t, ttl) = (now(), self.cfg.session_ttl_secs);
        self.sessions.lock().unwrap().retain(|_, s| s.last_seen + if s.flagged { ttl * 7 } else { ttl } > t);
        self.flagged_ips.lock().unwrap().retain(|_, exp| *exp > t);
        self.contained_ips.lock().unwrap().retain(|_, exp| *exp > t);
        self.last_alert.lock().unwrap().retain(|_, at| *at + 3600 > t);
    }

    /// Disk/journal budget: at most `max_events_per_sec` lines, and the file never
    /// grows past `max_log_mb` between rotations. A flood can't fill the disk.
    fn log_allowed(&self, len: u64) -> bool {
        let t = now();
        {
            let mut w = self.ev_win.lock().unwrap();
            if w.0 != t {
                *w = (t, 0);
            }
            w.1 += 1;
            if w.1 > self.cfg.max_events_per_sec {
                return false;
            }
        }
        let cap = self.cfg.max_log_mb * 1024 * 1024;
        if self.log_bytes.load(Relaxed) + len > cap {
            // maybe logrotate truncated the file since we last looked
            if t >= self.log_stat_at.load(Relaxed) + 30 {
                self.log_stat_at.store(t, Relaxed);
                let size = std::fs::metadata(format!("{}/events.jsonl", self.cfg.data_dir)).map(|m| m.len()).unwrap_or(0);
                self.log_bytes.store(size, Relaxed);
            }
            if self.log_bytes.load(Relaxed) + len > cap {
                return false;
            }
        }
        true
    }

    pub fn emit(&self, ev: Event, alert: bool) {
        // `sinkmire audit` test clients are logged, never alerted on
        let alert = alert && !ev.ip.starts_with("192.0.2.");
        let line = ev.json().dump();
        if self.log_allowed(line.len() as u64 + 1) {
            let _ = writeln!(std::io::stdout(), "{line}"); // never panic if stdout goes away
            if let Some(f) = self.events_file.lock().unwrap().as_mut() {
                if writeln!(f, "{line}").is_ok() {
                    self.log_bytes.fetch_add(line.len() as u64 + 1, Relaxed);
                }
            }
        } else {
            inc(&self.stats.events_dropped);
        }
        if !alert {
            return;
        }
        // Per attacker (IP, not session — User-Agent rotation must not multiply alerts)
        let key = format!("{}:{}", ev.ip, ev.kind);
        let t = now();
        let interval = if ev.kind == "canary_reuse" { self.cfg.alerts.min_interval_secs.min(60) } else { self.cfg.alerts.min_interval_secs };
        {
            let mut last = self.last_alert.lock().unwrap();
            if last.get(&key).map(|l| t < *l + interval).unwrap_or(false) {
                return;
            }
            if last.len() < MAX_SIDE_TABLE {
                last.insert(key, t);
            }
        }
        // Global budget per minute so a botnet can't flood your Discord/Telegram
        let ok = {
            let mut w = self.alert_win.lock().unwrap();
            if w.0 != t / 60 {
                *w = (t / 60, 0);
            }
            w.1 += 1;
            w.1 <= self.cfg.alerts.max_per_min
        };
        if !ok || self.alert_tx.try_send(ev).is_err() {
            inc(&self.stats.alerts_dropped);
        }
    }

    pub fn push_shadow(&self, w: ShadowWrite) {
        let mut q = self.shadow.lock().unwrap();
        if q.len() >= 1000 {
            q.pop_front();
        }
        q.push_back(w);
    }
}

#[cfg(test)]
mod miss_tests {
    use super::Misses;
    #[test]
    fn how_much_proof_containment_takes() {
        use super::{is_tool, Evidence::*, Proof};
        let run = |es: &[super::Evidence], tool| { let mut p = Proof::default(); es.iter().map(|e| p.add(*e, tool)).last().unwrap() };
        assert!(run(&[Key], false));
        assert!(run(&[Bait("/.env"), Bait("/backup.sql")], false) && run(&[Bait("/.env"), Attack("sqli")], false) && run(&[Bait("/.env")], true));
        // one curious click, the same bait again, a field that trips one or two rules
        assert!(!run(&[Bait("/.env")], false) && !run(&[Bait("/.env"), Bait("/.env")], false));
        assert!(!run(&[Attack("sqli"), Attack("sqli"), Attack("sqli"), Attack("sqli"), Attack("xss")], true));
        assert!(run(&[Attack("sqli"), Attack("xss"), Attack("path_traversal")], false));
        assert!(is_tool("curl/8.5.0") && is_tool("") && is_tool("python-requests/2.32"));
        assert!(!is_tool("okhttp/4.12.0") && !is_tool("Dart/3.5 (dart:io)") && !is_tool("Mozilla/5.0 (iPhone)"));
    }
    #[test]
    fn who_claims_to_be_a_modern_browser() {
        use super::claims_modern_browser as m;
        for ua in ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"] {
            assert!(m(ua), "{ua}");
        }
        for ua in ["Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3770.100 Safari/537.36",
            "Mozilla/5.0 (Windows NT 6.1; rv:78.0) Gecko/20100101 Firefox/78.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 15_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
            "Mozilla/5.0 (Linux; Android 14; SM-A546E; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/143.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/143.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko", "okhttp/4.12.0", "Mozilla/5.0", "Chrome/", ""] {
            assert!(!m(ua), "{ua}");
        }
    }
    #[test]
    fn fetch_headers_need_two_addresses() {
        let f = super::FetchHeaders::default();
        let ip = |s: &str| s.parse().unwrap();
        f.saw(&ip("198.51.100.1"));
        f.saw(&ip("198.51.100.1"));
        f.saw(&ip("192.0.2.77")); // the audit's own
        assert!(!f.expected());
        f.saw(&ip("198.51.100.2"));
        assert!(f.expected());
    }
    #[test]
    fn path_scans_and_dead_links() {
        // a scanner: everything missing
        let mut m = Misses::default();
        assert_eq!((1..=40u64).position(|i| m.note(1000 + i / 10, i)), Some(24));
        // a visitor on a site with many broken links: every third request misses
        let mut m = Misses::default();
        assert!(!(1..=300u64).filter(|i| i % 3 == 0).any(|i| m.note(1000 + i / 10, i)));
        // a crawler revisiting dead pages, one every five seconds
        let mut m = Misses::default();
        assert!(!(1..=200u64).any(|i| m.note(1000 + i * 5, i)));
    }
}
