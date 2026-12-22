//! Config file loader. Reads a small, strict subset of TOML by hand:
//! `key = "string" | number | true/false | [list]`, one `[alerts]` table and
//! repeated `[[app]]` tables. Unknown keys are errors, so typos don't pass silently.

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Log and alert only; every request still reaches the app.
    Observe,
    /// Deception on: decoys served, flagged clients' writes swallowed.
    Shadow,
}

#[derive(Debug, Clone)]
pub struct App {
    pub name: String,
    pub listen: SocketAddr,
    /// host:port of the real app. A hostname (e.g. a Docker service name) is looked up
    /// again as the app is redeployed, so a new container IP is picked up by itself.
    pub upstream: String,
    pub public_host: String,
    pub disable_tripwires: Vec<String>,
    /// This app's technology; None = use the global setting / auto-detect
    pub stack: Option<crate::detect::Stack>,
    /// What a swallowed write answers with, to match this app's own API. `{id}` becomes a number.
    pub shadow_json: String,
    pub shadow_status: u16,
}

#[derive(Debug, Clone)]
pub struct ExtraTrip {
    pub path: String,
    pub decoy: String,
    pub prefix: bool,
}

#[derive(Debug, Clone)]
pub struct Alerts {
    pub kind: String,
    pub url: String,
    pub telegram_chat_id: String,
    pub min_interval_secs: u64,
    pub max_per_min: u32,
    pub server_label: String,
}

/// Your own Sinkmire installs telling each other about canary keys and flagged
/// addresses. Off unless `peers` or `listen` is set.
#[derive(Debug, Clone, Default)]
pub struct Fleet {
    /// how this install names itself to the others
    pub name: String,
    /// where to accept peers (a private address: VPC, WireGuard, Tailscale)
    pub listen: String,
    pub peers: Vec<String>,
    /// shared secret, the same on every install (`sinkmire gen-secret`)
    pub key: String,
    /// tell peers about addresses flagged here, and accept theirs
    pub share_flags: bool,
}

impl Fleet {
    pub fn on(&self) -> bool {
        !self.peers.is_empty() || !self.listen.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    pub secret: String,
    pub pass_secret: String,
    pub admin_listen: String,
    pub ip_header: String,
    pub behind_cloudflare: bool,
    pub site_name: String,
    pub slow_flagged_reads: bool,
    /// Clients that are clearly attackers get made-up records instead of the app's data.
    pub contain_reads: bool,
    pub signatures: bool,
    pub session_ttl_secs: u64,
    pub ip_flag_secs: u64,
    pub allow_nets: Vec<(IpAddr, u8)>,
    /// Reverse proxies (besides localhost) whose client-IP headers are believed,
    /// e.g. the Docker network Traefik connects from.
    pub trusted_proxies: Vec<(IpAddr, u8)>,
    /// Optional REAL canary AWS key pair (from canarytokens.org, Tracebit, or a no-permission
    /// user in your own AWS account). Served in decoys in place of the made-up AWS key, so
    /// the provider alerts you when a thief tries it against AWS itself.
    pub canary_aws_key_id: String,
    pub canary_aws_secret: String,
    /// The protected apps' technology: None = detect it from each app's own responses.
    pub stack: Option<crate::detect::Stack>,
    /// Who shares a set of fake secrets: "client" (unique per visitor, best tracing),
    /// "ip" (same for one address) or "site" (everyone sees the same, most consistent).
    pub canary_scope: String,
    /// The fake internal API and MCP server answer 401 until the planted token is presented.
    pub lure_auth: bool,
    /// If set, this exact path answers "ok" on the app port, for a proxy's health check.
    pub health_path: String,
    pub disable_tripwires: Vec<String>,
    pub extra_tripwires: Vec<ExtraTrip>,
    pub alerts: Alerts,
    pub fleet: Fleet,
    pub data_dir: String,
    pub max_scan_bytes: usize,
    pub max_shadow_body: usize,
    pub lure_prefix: String,
    pub token_prefix: String,
    pub mimic_headers: bool,
    pub max_events_per_sec: u32,
    pub max_log_mb: u64,
    pub upstream_timeout_secs: u64,
    /// idle connections to each app kept for the next request (0: a new one every time)
    pub upstream_keepalive: usize,
    // intensity — set as a group by `profile`, each overridable
    pub profile: String,
    pub maze_page_size: u64,
    pub drip_secs: u64,
    pub max_tarpit: usize,
    pub maze_delay_ms: [u64; 2],
    pub max_conns: usize,
    pub apps: Vec<App>,
    /// Settings this version doesn't know. Not an error, so a config written for
    /// a newer Sinkmire still loads after a rollback; `sinkmire check` lists them.
    pub warnings: Vec<String>,
}

/// (maze_page_size, drip_secs, max_tarpit) — how hard to lean on attackers.
/// Bigger pages cost them more tokens and you more bandwidth; more tarpit
/// slots hold more bots at once and cost you one idle thread each.
pub fn profile(name: &str) -> Option<(u64, u64, usize)> {
    Some(match name {
        "light" => (25, 10, 50),        // 1 vCPU / 512 MB – 1 GB
        "standard" => (60, 20, 200),    // 1–2 vCPU / 2 GB
        "heavy" => (200, 30, 1000),     // 4 vCPU / 8 GB, good bandwidth
        "max" => (500, 40, 4000),       // big box, unmetered bandwidth
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Val {
    S(String),
    I(u64),
    B(bool),
    A(Vec<Val>),
}

fn strip_comment(line: &str) -> &str {
    let (mut in_q, mut esc) = (false, false);
    for (i, c) in line.char_indices() {
        match c {
            _ if esc => esc = false,
            '\\' if in_q => esc = true,
            '"' => in_q = !in_q,
            '#' if !in_q => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_val(s: &str) -> Result<Val, String> {
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or("list must close with ] on the same line")?;
        let mut items = Vec::new();
        let (mut cur, mut in_q, mut esc) = (String::new(), false, false);
        for c in inner.chars() {
            match c {
                _ if esc => { esc = false; cur.push(c) }
                '\\' if in_q => { esc = true; cur.push(c) }
                '"' => { in_q = !in_q; cur.push(c) }
                ',' if !in_q => { if !cur.trim().is_empty() { items.push(parse_val(&cur)?) } cur.clear() }
                _ => cur.push(c),
            }
        }
        if !cur.trim().is_empty() {
            items.push(parse_val(&cur)?);
        }
        return Ok(Val::A(items));
    }
    if let Some(inner) = s.strip_prefix('"') {
        let inner = inner.strip_suffix('"').ok_or("unterminated string")?;
        let (mut out, mut esc) = (String::new(), false);
        for c in inner.chars() {
            if esc {
                out.push(match c { 'n' => '\n', 't' => '\t', c => c });
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                return Err("unescaped quote inside string".into());
            } else {
                out.push(c);
            }
        }
        return Ok(Val::S(out));
    }
    match s {
        "true" => Ok(Val::B(true)),
        "false" => Ok(Val::B(false)),
        _ => s.replace('_', "").parse().map(Val::I).map_err(|_| format!("can't read value `{s}` (strings need \"quotes\")")),
    }
}

impl Val {
    fn s(self) -> Result<String, String> { if let Val::S(v) = self { Ok(v) } else { Err("expected a \"string\"".into()) } }
    fn i(self) -> Result<u64, String> { if let Val::I(v) = self { Ok(v) } else { Err("expected a number".into()) } }
    fn b(self) -> Result<bool, String> { if let Val::B(v) = self { Ok(v) } else { Err("expected true or false".into()) } }
    fn strs(self) -> Result<Vec<String>, String> {
        if let Val::A(v) = self { v.into_iter().map(Val::s).collect() } else { Err("expected a [\"list\"]".into()) }
    }
}

pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: IpAddr = ip.trim().parse().map_err(|_| format!("bad IP `{s}`"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= max).ok_or(format!("bad prefix length in `{s}`"))?,
        None => max,
    };
    Ok((ip, bits))
}

pub fn cidr_contains(net: &(IpAddr, u8), ip: &IpAddr) -> bool {
    match (net.0, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let m = if net.1 == 0 { 0 } else { u32::MAX << (32 - net.1) };
            u32::from(n) & m == u32::from(*i) & m
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let m = if net.1 == 0 { 0 } else { u128::MAX << (128 - net.1) };
            u128::from(n) & m == u128::from(*i) & m
        }
        _ => false,
    }
}

impl Config {
    /// Loads the config from the `SINKMIRE_CONFIG_TOML` environment variable when it is
    /// set (handy in containers), otherwise from the file.
    pub fn load(path: &str) -> Result<Config, String> {
        if let Ok(raw) = std::env::var("SINKMIRE_CONFIG_TOML") {
            if !raw.trim().is_empty() {
                return Config::parse(&raw).map_err(|e| format!("SINKMIRE_CONFIG_TOML: {e}"));
            }
        }
        let raw = std::fs::read_to_string(path).map_err(|e| format!("can't read {path}: {e}"))?;
        Config::parse(&raw).map_err(|e| format!("{path}: {e}"))
    }

    pub fn parse(raw: &str) -> Result<Config, String> {
        let mut c = Config {
            mode: Mode::Observe,
            secret: String::new(),
            pass_secret: String::new(),
            admin_listen: "127.0.0.1:9099".into(),
            ip_header: "x-real-ip".into(),
            behind_cloudflare: false,
            site_name: "Acme".into(),
            slow_flagged_reads: false,
            contain_reads: false,
            signatures: true,
            session_ttl_secs: 86_400,
            ip_flag_secs: 3600,
            allow_nets: vec![],
            trusted_proxies: vec![],
            stack: None,
            canary_scope: "client".into(),
            lure_auth: true,
            health_path: String::new(),
            canary_aws_key_id: String::new(),
            canary_aws_secret: String::new(),
            disable_tripwires: vec![],
            extra_tripwires: vec![],
            alerts: Alerts { kind: "none".into(), url: String::new(), telegram_chat_id: String::new(), min_interval_secs: 600, max_per_min: 20, server_label: String::new() },
            fleet: Fleet { share_flags: true, ..Fleet::default() },
            data_dir: "/var/lib/sinkmire".into(),
            max_scan_bytes: 64 * 1024,
            max_shadow_body: 1024 * 1024,
            lure_prefix: "/_internal".into(),
            token_prefix: "sk-int-".into(),
            mimic_headers: true,
            max_events_per_sec: 50,
            max_log_mb: 200,
            upstream_timeout_secs: 120,
            upstream_keepalive: 16,
            profile: "standard".into(),
            maze_page_size: 0,
            drip_secs: u64::MAX,
            max_tarpit: 0,
            maze_delay_ms: [800, 2500],
            max_conns: 0,
            apps: vec![],
            warnings: vec![],
        };
        #[derive(PartialEq)]
        enum Sec { Root, Alerts, Fleet, App, Unknown }
        let mut sec = Sec::Root;
        // (name, listen, upstream, public_host, disabled)
        let mut apps: Vec<(String, String, String, String, Vec<String>)> = vec![];
        // per-app extras, same order as `apps`: (stack, shadow_json, shadow_status)
        let mut extras: Vec<(Option<crate::detect::Stack>, String, u16)> = vec![];
        let stack_of = |s: String| -> Result<Option<crate::detect::Stack>, String> {
            if s == "auto" { return Ok(None) }
            crate::detect::Stack::parse(&s).map(Some).ok_or(format!("stack must be auto, generic, node, php, wordpress, laravel, java, python, ruby or dotnet, not `{s}`"))
        };

        for (n, line) in raw.lines().enumerate() {
            let line = strip_comment(line).trim();
            if line.is_empty() {
                continue;
            }
            let at = |e: String| format!("line {}: {e}", n + 1);
            match line {
                "[alerts]" => { sec = Sec::Alerts; continue }
                "[fleet]" => { sec = Sec::Fleet; continue }
                "[[app]]" => { sec = Sec::App; apps.push(Default::default()); extras.push((None, String::new(), 0)); continue }
                l if l.starts_with('[') => {
                    c.warnings.push(at(format!("unknown section {l} ignored (a typo, or written for a newer Sinkmire?)")));
                    sec = Sec::Unknown;
                    continue;
                }
                _ => {}
            }
            let (key, val) = line.split_once('=').ok_or_else(|| at("expected key = value".into()))?;
            let key = key.trim();
            if sec == Sec::Unknown {
                continue;
            }
            let v = parse_val(val).map_err(|e| at(format!("{key}: {e}")))?;
            let r: Result<(), String> = (|| {
                match sec {
                    Sec::Root => match key {
                        "mode" => c.mode = match v.s()?.as_str() { "observe" => Mode::Observe, "shadow" => Mode::Shadow, m => return Err(format!("mode must be observe or shadow, not `{m}`")) },
                        "secret" => c.secret = v.s()?,
                        "pass_secret" => c.pass_secret = v.s()?,
                        "admin_listen" => c.admin_listen = v.s()?,
                        "ip_header" => c.ip_header = v.s()?.to_ascii_lowercase(),
                        "behind_cloudflare" => c.behind_cloudflare = v.b()?,
                        "site_name" => c.site_name = v.s()?,
                        "flagged_reads" => c.slow_flagged_reads = match v.s()?.as_str() { "pass" => false, "slow" => true, _ => return Err("must be \"pass\" or \"slow\"".into()) },
                        "contain_reads" => c.contain_reads = v.b()?,
                        "signatures" => c.signatures = v.b()?,
                        "session_ttl_secs" => c.session_ttl_secs = v.i()?,
                        "ip_flag_secs" => c.ip_flag_secs = v.i()?,
                        "allow_ips" => c.allow_nets = v.strs()?.iter().map(|s| parse_cidr(s)).collect::<Result<_, _>>()?,
                        "trusted_proxies" => c.trusted_proxies = v.strs()?.iter().map(|s| parse_cidr(s)).collect::<Result<_, _>>()?,
                        "health_path" => c.health_path = v.s()?,
                        "stack" => c.stack = stack_of(v.s()?)?,
                        "canary_scope" => c.canary_scope = match v.s()?.as_str() { s @ ("client" | "ip" | "site") => s.to_string(), _ => return Err("must be \"client\", \"ip\" or \"site\"".into()) },
                        "lure_auth" => c.lure_auth = v.b()?,
                        "canary_aws_key_id" => c.canary_aws_key_id = v.s()?,
                        "canary_aws_secret" => c.canary_aws_secret = v.s()?,
                        "disable_tripwires" => c.disable_tripwires = v.strs()?,
                        "extra_tripwires" => {
                            for item in v.strs()? {
                                let (p, d) = item.split_once("->").ok_or("each entry looks like \"/admin* -> admin\"")?;
                                let p = p.trim();
                                c.extra_tripwires.push(ExtraTrip { path: p.trim_end_matches('*').to_string(), decoy: d.trim().to_string(), prefix: p.ends_with('*') });
                            }
                        }
                        "data_dir" => c.data_dir = v.s()?,
                        "max_scan_bytes" => c.max_scan_bytes = v.i()? as usize,
                        "max_shadow_body" => c.max_shadow_body = v.i()? as usize,
                        "lure_prefix" => c.lure_prefix = v.s()?,
                        "token_prefix" => c.token_prefix = v.s()?,
                        "mimic_headers" => c.mimic_headers = v.b()?,
                        "max_events_per_sec" => c.max_events_per_sec = v.i()? as u32,
                        "max_log_mb" => c.max_log_mb = v.i()?,
                        "upstream_keepalive" => c.upstream_keepalive = v.i()?.min(256) as usize,
                        "upstream_timeout_secs" => c.upstream_timeout_secs = v.i()?.max(5),
                        "profile" => c.profile = v.s()?,
                        "maze_page_size" => c.maze_page_size = v.i()?,
                        "drip_secs" => c.drip_secs = v.i()?,
                        "max_tarpit" => c.max_tarpit = v.i()? as usize,
                        "max_conns" => c.max_conns = v.i()? as usize,
                        "maze_delay_ms" => match v {
                            Val::A(a) if a.len() == 2 => c.maze_delay_ms = [a[0].clone().i()?, a[1].clone().i()?],
                            _ => return Err("expected [min, max]".into()),
                        },
                        _ => return Err("unknown setting".into()),
                    },
                    Sec::Alerts => match key {
                        "kind" => c.alerts.kind = v.s()?.to_ascii_lowercase(),
                        "url" => c.alerts.url = v.s()?,
                        "telegram_chat_id" => c.alerts.telegram_chat_id = v.s()?,
                        "min_interval_secs" => c.alerts.min_interval_secs = v.i()?,
                        "max_per_min" => c.alerts.max_per_min = v.i()? as u32,
                        "server_label" => c.alerts.server_label = v.s()?,
                        _ => return Err("unknown [alerts] setting".into()),
                    },
                    Sec::Fleet => match key {
                        "name" => c.fleet.name = v.s()?,
                        "listen" => c.fleet.listen = v.s()?,
                        "peers" => c.fleet.peers = v.strs()?,
                        "key" => c.fleet.key = v.s()?,
                        "share_flags" => c.fleet.share_flags = v.b()?,
                        _ => return Err("unknown [fleet] setting".into()),
                    },
                    Sec::Unknown => {}
                    Sec::App => {
                        let a = apps.last_mut().unwrap();
                        match key {
                            "name" => a.0 = v.s()?,
                            "listen" => a.1 = v.s()?,
                            "upstream" => a.2 = v.s()?,
                            "public_host" => a.3 = v.s()?,
                            "disable_tripwires" => a.4 = v.strs()?,
                            "stack" => extras.last_mut().unwrap().0 = stack_of(v.s()?)?,
                            "shadow_json" => extras.last_mut().unwrap().1 = v.s()?,
                            "shadow_status" => extras.last_mut().unwrap().2 = v.i()? as u16,
                            _ => return Err("unknown [[app]] setting".into()),
                        }
                    }
                }
                Ok(())
            })();
            match r {
                Err(e) if e.starts_with("unknown ") => c.warnings.push(at(format!("{key}: {e} ignored (a typo, or written for a newer Sinkmire?)"))),
                other => other.map_err(|e| at(format!("{key}: {e}")))?,
            }
        }

        if c.secret.len() < 32 {
            return Err("`secret` must be at least 32 characters (run `sinkmire gen-secret`)".into());
        }
        let (page, drip, tarpit) = profile(&c.profile).ok_or(format!("profile must be light, standard, heavy or max, not `{}`", c.profile))?;
        if c.maze_page_size == 0 { c.maze_page_size = page }
        if c.drip_secs == u64::MAX { c.drip_secs = drip }
        if c.max_tarpit == 0 { c.max_tarpit = tarpit }
        c.maze_page_size = c.maze_page_size.clamp(5, 2000);
        c.drip_secs = c.drip_secs.min(55);
        if c.max_conns == 0 { c.max_conns = (c.max_tarpit * 2).max(4096) }
        if c.maze_delay_ms[1] < c.maze_delay_ms[0] { c.maze_delay_ms[1] = c.maze_delay_ms[0] }

        c.lure_prefix = format!("/{}", c.lure_prefix.trim_matches('/').to_ascii_lowercase());
        if c.lure_prefix.len() < 3 || !c.lure_prefix[1..].chars().all(|ch| ch.is_ascii_alphanumeric() || "-_/".contains(ch)) {
            return Err("lure_prefix must look like /_internal (letters, digits, - _ /)".into());
        }
        if c.token_prefix.is_empty() || c.token_prefix.len() > 12 || !c.token_prefix.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-') {
            return Err("token_prefix must be 1-12 letters, digits, _ or -".into());
        }
        if !c.health_path.is_empty() && (!c.health_path.starts_with('/') || c.health_path.len() < 12 || !c.health_path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))) {
            return Err("health_path must start with / and be at least 12 characters of letters, digits, - _ . (make it hard to guess)".into());
        }
        if c.fleet.on() {
            if c.fleet.key.len() < 32 {
                return Err("[fleet] key must be at least 32 characters, the same on every install (run `sinkmire gen-secret`)".into());
            }
            if c.fleet.key == c.secret {
                return Err("[fleet] key must differ from `secret` (peers must not be able to read this install's canary keys)".into());
            }
            if !c.fleet.listen.is_empty() && c.fleet.listen.parse::<std::net::SocketAddr>().is_err() {
                return Err("[fleet] listen must be an address:port, e.g. 10.0.0.5:9300".into());
            }
            if let Some(p) = c.fleet.peers.iter().find(|p| !p.contains(':') || p.len() > 255) {
                return Err(format!("[fleet] peer `{p}` must be host:port"));
            }
            if c.fleet.name.is_empty() {
                c.fleet.name = c.site_name.clone();
            }
        }
        if c.canary_aws_key_id.is_empty() != c.canary_aws_secret.is_empty() {
            return Err("set both canary_aws_key_id and canary_aws_secret, or neither".into());
        }
        if !c.canary_aws_key_id.is_empty() {
            let id = &c.canary_aws_key_id;
            if !(id.len() >= 16 && id.len() <= 32 && (id.starts_with("AKIA") || id.starts_with("ASIA")) && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())) {
                return Err("canary_aws_key_id doesn't look like an AWS access key id (AKIA…)".into());
            }
            let sec = &c.canary_aws_secret;
            if sec.len() < 30 || sec.len() > 64 || !sec.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=') {
                return Err("canary_aws_secret doesn't look like an AWS secret access key".into());
            }
        }
        if apps.is_empty() {
            return Err("no [[app]] entries configured".into());
        }
        for ((name, listen, upstream, public_host, disabled), (stack, shadow_json, shadow_status)) in apps.into_iter().zip(extras) {
            let e = |m: &str| format!("app `{name}`: {m}");
            if name.is_empty() || !name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                return Err(e("name must be letters, digits or _"));
            }
            let listen: SocketAddr = listen.parse().map_err(|_| e("listen must look like 127.0.0.1:8101"))?;
            let hostport = upstream.strip_prefix("http://").ok_or_else(|| e("upstream must be a plain http:// address on this server"))?.trim_end_matches('/');
            if hostport.contains('/') {
                return Err(e("upstream can't include a path"));
            }
            let hp = if hostport.contains(':') { hostport.to_string() } else { format!("{hostport}:80") };
            let (h, p) = hp.rsplit_once(':').unwrap();
            if h.is_empty() || p.parse::<u16>().is_err() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b)) {
                return Err(e("upstream must look like http://127.0.0.1:3000 or http://my-app:3000"));
            }
            if shadow_status != 0 && !(200..400).contains(&shadow_status) {
                return Err(e("shadow_status must be a 2xx or 3xx code"));
            }
            c.apps.push(App { name, listen, upstream: hp, public_host, disable_tripwires: disabled, stack, shadow_json, shadow_status });
        }
        Ok(c)
    }

    /// True for localhost and the configured `trusted_proxies`.
    pub fn is_proxy(&self, ip: &IpAddr) -> bool {
        ip.is_loopback() || self.trusted_proxies.iter().any(|n| cidr_contains(n, ip))
    }

    pub fn is_allowed_ip(&self, ip: &IpAddr) -> bool {
        self.allow_nets.iter().any(|n| cidr_contains(n, ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "secret = \"0123456789abcdef0123456789abcdef\"\n";
    #[test]
    fn parses() {
        let c = Config::parse(&format!("{BASE}mode = \"shadow\" # go live\nprofile = \"heavy\"\ndrip_secs = 5\nallow_ips = [\"10.0.0.0/8\", \"2001:db8::1\"]\nextra_tripwires = [\"/admin* -> admin\", \"/debug -> env\"]\nmaze_delay_ms = [100, 200]\n[alerts]\nkind = \"discord\"\nurl = \"https://x/y#frag\"\n[[app]]\nname = \"web\"\nlisten = \"127.0.0.1:8101\"\nupstream = \"http://127.0.0.1:3000\"\n")).unwrap();
        assert_eq!(c.mode, Mode::Shadow);
        assert_eq!((c.maze_page_size, c.drip_secs, c.max_tarpit), (200, 5, 1000));
        assert!(c.is_allowed_ip(&"10.200.3.4".parse().unwrap()) && !c.is_allowed_ip(&"11.0.0.1".parse().unwrap()));
        assert!(c.is_allowed_ip(&"2001:db8::1".parse().unwrap()) && !c.is_allowed_ip(&"2001:db8::2".parse().unwrap()));
        assert!(c.extra_tripwires[0].prefix && !c.extra_tripwires[1].prefix);
        assert_eq!(c.alerts.url, "https://x/y#frag");
        assert_eq!(c.apps[0].upstream, "127.0.0.1:3000");
        let d = Config::parse(&format!("{BASE}trusted_proxies = [\"172.16.0.0/12\"]\nhealth_path = \"/_hc-9f2c7a1b44\"\n[[app]]\nname = \"web\"\nlisten = \"0.0.0.0:8101\"\nupstream = \"http://my-app:3000\"\n")).unwrap();
        assert_eq!(d.apps[0].upstream, "my-app:3000");
        assert!(d.is_proxy(&"172.18.0.5".parse().unwrap()) && d.is_proxy(&"127.0.0.1".parse().unwrap()) && !d.is_proxy(&"8.8.8.8".parse().unwrap()));
        assert!(Config::parse(&format!("{BASE}health_path = \"/hc\"\n")).unwrap_err().contains("health_path"));
        let app = "[[app]]\nname = \"web\"\nlisten = \"127.0.0.1:8101\"\nupstream = \"http://127.0.0.1:3000\"\n";
        let k = Config::parse(&format!("{BASE}canary_aws_key_id = \"AKIAIOSFODNN7EXAMPLE\"\ncanary_aws_secret = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n{app}")).unwrap();
        assert_eq!(k.canary_aws_key_id, "AKIAIOSFODNN7EXAMPLE");
        assert!(Config::parse(&format!("{BASE}canary_aws_key_id = \"AKIAIOSFODNN7EXAMPLE\"\n{app}")).unwrap_err().contains("both"));
        assert!(Config::parse(&format!("{BASE}canary_aws_key_id = \"not-a-key\"\ncanary_aws_secret = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n{app}")).unwrap_err().contains("AKIA"));
    }
    #[test]
    fn rejects() {
        // unknown settings and sections load with a warning, so rolling back to an older binary still works
        let app = "[[app]]\nname = \"w\"\nlisten = \"127.0.0.1:1\"\nupstream = \"http://127.0.0.1:2\"\nfuture_app_key = 3\n";
        let w = Config::parse(&format!("{BASE}typo_key = 1\n[future]\nx = 1\n[alerts]\nnew_alert_key = true\n{app}")).unwrap();
        assert_eq!(w.warnings.len(), 4, "{:?}", w.warnings);
        assert!(w.warnings[0].contains("typo_key"));
        // a known setting with a bad value is still an error
        assert!(Config::parse(&format!("{BASE}mode = \"loud\"\n{app}")).is_err());
        assert!(Config::parse(BASE).unwrap_err().contains("no [[app]]"));
        assert!(Config::parse("secret = \"short\"\n").unwrap_err().contains("32 characters"));
    }
}
