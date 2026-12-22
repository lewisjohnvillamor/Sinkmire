//! Sinkmire — a deception reverse proxy with no third-party code in it.

mod agent;
mod alerts;
mod audit;
mod canary;
mod config;
mod contain;
mod decoys;
mod detect;
mod fleet;
mod intel;
mod proxy;
mod overlay;
mod pool;
mod sigs;
mod state;
mod style;
mod util;

use config::Config;
use proxy::AppCtx;
use state::State;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;
use util::J;

/// println! that doesn't panic when the reader goes away (e.g. `sinkmire check | head`)
macro_rules! say {
    ($($a:tt)*) => {{ let _ = writeln!(std::io::stdout(), $($a)*); }};
}

const DEFAULT_CONFIG: &str = "/etc/sinkmire/config.toml";
const HELP: &str = "sinkmire — deception reverse proxy: decoys, canary keys and shadow writes

USAGE: sinkmire <command> [-c /etc/sinkmire/config.toml]

  run          run the proxy
  check        validate the config and list the tripwires of each app
  nginx        print nginx upstream blocks (with fail-open backup) for each app
  sign         print an X-Sinkmire-Pass header (valid 5 min) so your own bots/CI skip checks
  gen-secret   print a random secret for `secret` / `pass_secret`
  health       exit 0 if a running sinkmire answers (for container health checks)
  audit        try to tell the decoys from the real app, as a careful attacker would,
               and list every difference found (needs Sinkmire running)
               [--app name] [--write /api/items] [--json] [--strict]

In a container, the whole config can be passed in the SINKMIRE_CONFIG_TOML variable.
  --version";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let cfg_path = args.iter().position(|a| a == "-c" || a == "--config").and_then(|i| args.get(i + 1)).map(String::as_str).unwrap_or(DEFAULT_CONFIG);
    let load = || Config::load(cfg_path).unwrap_or_else(|e| die(&e));
    match cmd {
        "--version" | "-V" | "version" => say!("sinkmire {}", env!("CARGO_PKG_VERSION")),
        "gen-secret" => say!("{}", util::hex(&util::urandom(32))),
        "sign" => {
            let c = load();
            if c.pass_secret.len() < 16 {
                die("set pass_secret in the config first");
            }
            say!("X-Sinkmire-Pass: {}", proxy::sign_pass(&c.pass_secret));
        }
        "check" => {
            let c = load();
            for w in &c.warnings {
                say!("warning: {w}");
            }
            let alerts_on = !c.alerts.url.is_empty() && c.alerts.kind != "none";
            say!("config OK — mode={}, profile={} (page {} records, drip {}s, {} tarpit slots), {} app(s), alerts={}",
                if c.mode == config::Mode::Shadow { "shadow" } else { "observe" }, c.profile, c.maze_page_size, c.drip_secs, c.max_tarpit,
                c.apps.len(), if alerts_on { c.alerts.kind.as_str() } else { "off" });
            if c.mode == config::Mode::Shadow && !c.contain_reads {
                say!("note: contain_reads is off, so confirmed attackers can still read what the app shows them (contain_reads = true stops that)");
            }
            if !c.canary_aws_key_id.is_empty() {
                say!("real AWS canary key configured ({}…): it is handed to attackers, so it must be a canary with NO permissions", &c.canary_aws_key_id[..8]);
            }
            if alerts_on && !alerts::curl_available() {
                say!("warning: alerts are configured but `curl` was not found — install curl or alerts won't be sent");
            }
            for a in &c.apps {
                let t = detect::Tripwires::build(&c, &a.disable_tripwires).unwrap_or_else(|e| die(&e));
                let stack = a.stack.or(c.stack);
                say!("\n[{}] {} -> {}   stack: {}", a.name, a.listen, a.upstream,
                    stack.map(|s| s.name().to_string()).unwrap_or_else(|| "auto (detected from the app when Sinkmire runs; shown below as generic)".into()));
                for line in t.describe(stack.unwrap_or(detect::Stack::Generic)) {
                    say!("  {line}");
                }
            }
        }
        "nginx" => {
            for a in &load().apps {
                say!("# {n}: point your location at  proxy_pass http://sinkmire_{n};", n = a.name);
                say!("upstream sinkmire_{} {{\n    server {} max_fails=1 fail_timeout=5s;\n    server {} backup;  # fail-open: straight to the app if Sinkmire is down\n}}\n", a.name, a.listen, a.upstream);
            }
        }
        "health" => {
            let c = load();
            let ok = c.admin_listen.parse().ok().and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(2)).ok()).map(|mut s| {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut out = String::new();
                s.write_all(b"GET /healthz HTTP/1.0\r\n\r\n").is_ok() && s.read_to_string(&mut out).is_ok() && out.ends_with("ok")
            }).unwrap_or(false);
            std::process::exit(if ok { 0 } else { 1 });
        }
        "audit" => {
            let c = load();
            let opt = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).map(String::as_str);
            let ok = audit::run(&c, opt("--app"), opt("--write"), args.iter().any(|a| a == "--json"));
            if !ok && args.iter().any(|a| a == "--strict") {
                std::process::exit(1);
            }
        }
        "run" => run(load()),
        _ => {
            say!("{HELP}");
            if !matches!(cmd, "" | "help" | "--help" | "-h") {
                std::process::exit(2);
            }
        }
    }
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().name(name.into()).stack_size(256 * 1024).spawn(f).unwrap_or_else(|e| die(&format!("can't start thread: {e}")));
}

fn run(cfg: Config) {
    let (tx, rx) = std::sync::mpsc::sync_channel(500);
    let alert_cfg = cfg.alerts.clone();
    spawn("alerts", move || alerts::worker(alert_cfg, rx));

    let mut apps = Vec::new();
    for a in &cfg.apps {
        let trips = detect::Tripwires::build(&cfg, &a.disable_tripwires).unwrap_or_else(|e| die(&e));
        apps.push(Arc::new(AppCtx { trips, app: a.clone(), mimic: Default::default(), addrs: Default::default(), lat_us: Default::default(), routes: Default::default(), idle: Default::default(), book: Default::default(), fetch_headers: Default::default() }));
    }
    for w in &cfg.warnings {
        eprintln!("warning: config {w}");
    }
    eprintln!("sinkmire {} starting in {} mode, profile {}", env!("CARGO_PKG_VERSION"), if cfg.mode == config::Mode::Shadow { "shadow" } else { "observe" }, cfg.profile);
    let admin_addr = cfg.admin_listen.clone();
    let st = Arc::new(State::new(cfg, tx));

    {
        let st = st.clone();
        spawn("cleanup", move || loop {
            std::thread::sleep(Duration::from_secs(300));
            st.evict();
        });
    }
    if st.cfg.mimic_headers {
        let (st, apps) = (st.clone(), apps.clone());
        spawn("mimic", move || loop {
            // every 10 minutes; every 30 seconds while an app can't be reached
            // (e.g. Sinkmire started before the app did)
            let mut all_ok = true;
            for a in &apps {
                all_ok &= proxy::learn_mimic(&st, a);
            }
            std::thread::sleep(Duration::from_secs(if all_ok { 600 } else { 30 }));
        });
    }

    fleet::start(st.clone());
    let all_apps = apps.clone();
    for app in apps {
        let listener = TcpListener::bind(app.app.listen).unwrap_or_else(|e| die(&format!("can't listen on {}: {e}", app.app.listen)));
        eprintln!("  app `{}`: {} -> {}", app.app.name, app.app.listen, app.app.upstream);
        let st = st.clone();
        let workers = Arc::new(pool::Pool::default());
        spawn("accept", move || {
            loop {
                let Ok((stream, peer)) = listener.accept() else { continue };
                // Over the connection cap we hang up at once; nginx then uses its backup
                // route straight to the app, so overload fails open, not closed.
                let Some(permit) = st.conns.try_enter() else {
                    state::inc(&st.stats.conns_refused);
                    continue;
                };
                let (st2, app2) = (st.clone(), app.clone());
                let r = workers.run(Box::new(move || {
                    let _permit = permit;
                    proxy::handle(&st2, &app2, stream, peer);
                }));
                if r.is_err() {
                    state::inc(&st.stats.conns_refused);
                }
            }
        });
    }

    let listener = TcpListener::bind(&admin_addr).unwrap_or_else(|e| die(&format!("can't listen on admin {admin_addr}: {e}")));
    eprintln!("  admin: http://{admin_addr}/stats");
    for mut s in listener.incoming().flatten() {
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        admin(&st, &all_apps, &mut s);
    }
}

fn admin(st: &State, apps: &[Arc<AppCtx>], s: &mut TcpStream) {
    let mut buf = [0u8; 2048];
    let n = s.read(&mut buf).unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]);
    let target = req.split(' ').nth(1).unwrap_or("/");
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let v = |c: &std::sync::atomic::AtomicU64| c.load(Relaxed);
    let (ctype, body) = match path {
        "/healthz" => ("text/plain", "ok".to_string()),
        "/stats" => {
            let x = &st.stats;
            ("application/json", obj! {
                "version" => env!("CARGO_PKG_VERSION"), "mode" => st.mode_str(), "profile" => &st.cfg.profile,
                "apps" => apps.iter().map(|a| {
                    let m = a.mimic.read().unwrap();
                    obj! { "name" => &a.app.name,
                           "stack" => a.app.stack.or(st.cfg.stack).or(m.stack).unwrap_or(detect::Stack::Generic).name(),
                           "stack_source" => if a.app.stack.or(st.cfg.stack).is_some() { "config" } else if m.stack.is_some() { "detected" } else { "unknown" },
                           "learned_not_found_page" => m.not_found.is_some() }
                }).collect::<Vec<J>>(),
                "uptime_secs" => util::now() - st.started,
                "requests" => v(&x.requests), "forwarded" => v(&x.forwarded), "allowlisted" => v(&x.allowlisted),
                "unidentified_client_ip" => v(&x.unidentified),
                "tripwire_hits" => v(&x.tripwire_hits), "signature_hits" => v(&x.signature_hits),
                "decoys_served" => v(&x.decoys_served), "canaries_served" => v(&x.canaries_served), "canary_reuse" => v(&x.canary_reuse),
                "shadow_writes" => v(&x.shadow_writes), "clients_contained" => v(&x.contained), "reads_contained" => v(&x.contained_reads), "clients_flagged" => v(&x.flagged),
                "sessions_tracked" => st.sessions.lock().unwrap().len(), "ips_flagged_now" => st.flagged_ips.lock().unwrap().len(),
                "bot_seconds_wasted" => v(&x.tarpit_ms) / 1000, "decoy_bytes_served" => v(&x.decoy_bytes),
                "attacker_tokens_wasted_est" => v(&x.decoy_bytes) / 4,
                "tarpit_active" => st.tarpit.active(), "tarpit_slots" => st.tarpit.max, "tarpit_busy_skips" => v(&x.tarpit_skipped),
                "connections_active" => st.conns.active(), "connections_refused" => v(&x.conns_refused),
                "upstream_errors" => v(&x.upstream_errors),
                "events_dropped_by_budget" => v(&x.events_dropped), "alerts_dropped_by_budget" => v(&x.alerts_dropped),
            }.pretty())
        }
        "/sessions" => {
            let mut list: Vec<_> = st.sessions.lock().unwrap().values().filter(|s| s.flagged || q.contains("all")).cloned().collect();
            list.sort_by_key(|s| std::cmp::Reverse(s.last_seen));
            list.truncate(500);
            ("application/json", J::A(list.iter().map(|s| s.json()).collect()).pretty())
        }
        "/shadow-writes" => {
            let list: Vec<J> = st.shadow.lock().unwrap().iter().rev().take(200).map(|w| obj! {
                "ts" => &w.ts, "app" => &w.app, "session" => &w.session, "ip" => &w.ip, "method" => &w.method, "path" => &w.path,
                "content_type" => &w.content_type, "bytes" => w.bytes, "preview" => &w.preview,
            }).collect();
            ("application/json", J::A(list).pretty())
        }
        "/intel" => {
            let t = util::now();
            let mut ips: Vec<String> = st.flagged_ips.lock().unwrap().iter().filter(|(_, exp)| **exp > t).map(|(k, _)| k.clone()).collect();
            ips.extend(st.sessions.lock().unwrap().values().filter(|s| s.flagged).filter_map(|s| s.ip.parse().ok()).map(|ip| state::ip_key(&ip)));
            ips.sort();
            ips.dedup();
            ips.truncate(20_000);
            if q.contains("format=nginx") {
                ("text/plain", ips.iter().map(|i| format!("deny {i};\n")).collect())
            } else if q.contains("format=json") {
                ("application/json", J::A(ips.iter().map(J::from).collect()).dump())
            } else {
                ("text/plain", ips.iter().map(|i| format!("{i}\n")).collect())
            }
        }
        "/export/stix" => ("application/json", intel::stix(st)),
        "/export/misp" => ("application/json", intel::misp(st)),
        _ => ("text/plain", "endpoints: /healthz /stats /sessions[?all] /shadow-writes /intel[?format=nginx|json] /export/stix /export/misp\n".to_string()),
    };
    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
}
