//! Your own installs comparing notes (opt-in, off by default).
//!
//! Every Sinkmire watermarks the fake keys it hands out with its own secret, so
//! only the install that made a key can recognise it. With a fleet configured,
//! a server that sees an unknown key-shaped value asks its peers "is this one
//! of yours?". The peer that made it answers who it was handed to and when, so
//! a key stolen from one of your servers and tried on another links the two
//! attacks. Installs can also tell each other about flagged addresses.
//!
//! Only your own installs talk, directly, over a private network: no service in
//! the middle, nothing sent anywhere else. Each message is encrypted and
//! authenticated with a key every install shares (HMAC-SHA256 in counter mode,
//! then HMAC-SHA256 over the ciphertext), carries a timestamp, and is accepted
//! once. A peer learns nothing it could use against another install: canary
//! secrets never leave the install that made them.

use crate::state::{inc, Event, State};
use crate::util::{ct_eq, hex, hmac, now, ts, urandom};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const MAX_MSG: usize = 64 * 1024;
const SKEW_SECS: u64 = 300;

fn keys(shared: &[u8]) -> ([u8; 32], [u8; 32]) {
    (hmac(shared, &[b"sinkmire-fleet-enc"]), hmac(shared, &[b"sinkmire-fleet-mac"]))
}

/// nonce (16) | ciphertext | tag (32)
pub fn seal(shared: &[u8], msg: &[u8]) -> Vec<u8> {
    let (ke, km) = keys(shared);
    let nonce = urandom(16);
    let mut out = nonce.clone();
    for (i, chunk) in msg.chunks(32).enumerate() {
        let ks = hmac(&ke, &[&nonce, &(i as u64).to_be_bytes()]);
        out.extend(chunk.iter().zip(ks).map(|(a, b)| a ^ b));
    }
    let tag = hmac(&km, &[&out]);
    out.extend_from_slice(&tag);
    out
}

pub fn open(shared: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 48 {
        return None;
    }
    let (ke, km) = keys(shared);
    let (body, tag) = data.split_at(data.len() - 32);
    if !ct_eq(&hmac(&km, &[body]), tag) {
        return None;
    }
    let (nonce, ct) = body.split_at(16);
    let mut out = Vec::with_capacity(ct.len());
    for (i, chunk) in ct.chunks(32).enumerate() {
        let ks = hmac(&ke, &[nonce, &(i as u64).to_be_bytes()]);
        out.extend(chunk.iter().zip(ks).map(|(a, b)| a ^ b));
    }
    Some(out)
}

/// Fields are joined by tabs; keep them free of tabs and newlines.
fn field(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(400).collect()
}

fn send(stream: &mut TcpStream, shared: &[u8], text: &str) -> Option<()> {
    let sealed = seal(shared, text.as_bytes());
    let mut msg = (sealed.len() as u32).to_be_bytes().to_vec();
    msg.extend_from_slice(&sealed);
    stream.write_all(&msg).ok()
}

fn recv(stream: &mut TcpStream, shared: &[u8]) -> Option<String> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).ok()?;
    let n = u32::from_be_bytes(len) as usize;
    if !(48..=MAX_MSG).contains(&n) {
        return None;
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).ok()?;
    String::from_utf8(open(shared, &buf)?).ok()
}

/// Ask one peer, get its answer (None if unreachable or not a fleet member).
fn ask(peer: &str, shared: &[u8], text: &str) -> Option<String> {
    let addr = peer.to_socket_addrs().ok()?.next()?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    send(&mut s, shared, text)?;
    let reply = recv(&mut s, shared)?;
    let ok = reply.starts_with("v1\treply\t");
    ok.then_some(reply)
}

/// Accept each message once (by its first bytes), and only if it is recent.
fn fresh(ts_field: &str, nonce_key: String) -> bool {
    static SEEN: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    let Ok(t) = ts_field.parse::<u64>() else { return false };
    let n = now();
    if t + SKEW_SECS < n || t > n + SKEW_SECS {
        return false;
    }
    let mut seen = SEEN.get_or_init(Default::default).lock().unwrap();
    if seen.len() > 20_000 {
        seen.retain(|_, at| *at + SKEW_SECS * 2 > n);
    }
    seen.insert(nonce_key, n).is_none()
}

/// Values that look like a fake key some install may have made: AWS key ids,
/// Stripe secret keys, GitHub tokens, and (only for clients already flagged, so
/// real users' tokens are never sent to a peer) bearer tokens.
pub fn candidates(text: &str, bearer: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let token = |s: &str| -> String { s.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect() };
    for (prefix, min) in [("AKIA", 20), ("sk_live_", 30), ("ghp_", 40)] {
        for (i, _) in text.match_indices(prefix) {
            let t = token(&text[i..]);
            if t.len() >= min && t.len() <= 200 {
                out.push(t);
            }
        }
    }
    for (i, _) in text.match_indices("Bearer ").filter(|_| bearer) {
        let t = token(&text[i + 7..]);
        if (20..=200).contains(&t.len()) {
            out.push(t);
        }
    }
    out.sort();
    out.dedup();
    out.truncate(10);
    out
}

/// Look up key-shaped values this install didn't recognise, at every peer, in
/// the background. Rate-limited, and each value is asked about once an hour.
pub fn lookup(st: Arc<State>, found: Vec<String>, sid: String, ip: std::net::IpAddr, path: String, emit_template: Event) {
    let fl = &st.cfg.fleet;
    if fl.peers.is_empty() || found.is_empty() {
        return;
    }
    /// values asked about (and when), the current minute, lookups in it
    type Asked = (HashMap<String, u64>, u64, u32);
    static ASKED: OnceLock<Mutex<Asked>> = OnceLock::new();
    let fresh: Vec<String> = {
        let mut g = ASKED.get_or_init(Default::default).lock().unwrap();
        let n = now();
        if n / 60 != g.1 {
            g.1 = n / 60;
            g.2 = 0;
        }
        if g.2 >= 30 {
            return; // at most 30 lookups a minute
        }
        if g.0.len() > 10_000 {
            g.0.retain(|_, at| *at + 3600 > n);
        }
        let list: Vec<String> = found.into_iter().filter(|c| g.0.get(c).is_none_or(|at| *at + 3600 <= n)).collect();
        for c in &list {
            g.0.insert(c.clone(), n);
        }
        g.2 += 1;
        list
    };
    if fresh.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new().name("fleet-lookup".into()).stack_size(256 * 1024).spawn(move || {
        let fl = &st.cfg.fleet;
        let msg = format!("v1\tlookup\t{}\t{}\t{}\t{}\t{}", now(), field(&fl.name), field(&ip.to_string()), field(&path), fresh.iter().map(|c| field(c)).collect::<Vec<_>>().join("\u{1f}"));
        for peer in &fl.peers {
            let Some(reply) = ask(peer, fl.key.as_bytes(), &msg) else { continue };
            let p: Vec<&str> = reply.split('\t').collect();
            // v1 reply <ts> <peer name> found <kind> <owner> <origin ip>
            if p.len() >= 8 && p[4] == "found" {
                inc(&st.stats.canary_reuse);
                let newly = st.record_hit(&sid, &ip, format!("canary_reuse from {}", p[3]), true);
                let detail = format!("a fake {} handed out by install `{}` (to ip {}, id {}) was used here", p[5], p[3], p[7], p[6]);
                let _ = newly;
                st.emit(Event { kind: "canary_reuse", action: "fleet_match", detail, ts: ts(), ..emit_template.clone() }, true);
            }
        }
    });
}

/// Start the fleet: accept peers (if `listen` is set) and pass flags on.
pub fn start(st: Arc<State>) {
    let fl = st.cfg.fleet.clone();
    if !fl.on() {
        return;
    }
    if fl.share_flags && !fl.peers.is_empty() {
        let (tx, rx) = sync_channel::<(String, String)>(200);
        *st.fleet_tx.lock().unwrap() = Some(tx);
        let st2 = st.clone();
        let _ = std::thread::Builder::new().name("fleet-flags".into()).stack_size(256 * 1024).spawn(move || flag_sender(st2, rx));
    }
    if fl.listen.is_empty() {
        return;
    }
    let listener = match TcpListener::bind(&fl.listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("warn: fleet can't listen on {}: {e}", fl.listen);
            return;
        }
    };
    eprintln!("  fleet: listening on {} as `{}`, {} peer(s)", fl.listen, fl.name, fl.peers.len());
    let gate = crate::state::Gate::new(32);
    let _ = std::thread::Builder::new().name("fleet".into()).stack_size(256 * 1024).spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            let Some(permit) = gate.try_enter() else { continue };
            let st = st.clone();
            let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
                let _permit = permit;
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                serve(&st, &mut s);
            });
        }
    });
}

fn flag_sender(st: Arc<State>, rx: Receiver<(String, String)>) {
    let mut sent: HashMap<String, u64> = HashMap::new();
    for (ipk, reason) in rx {
        let n = now();
        if sent.get(&ipk).is_some_and(|at| *at + 3600 > n) {
            continue;
        }
        if sent.len() > 10_000 {
            sent.retain(|_, at| *at + 3600 > n);
        }
        sent.insert(ipk.clone(), n);
        let fl = &st.cfg.fleet;
        let msg = format!("v1\tflag\t{n}\t{}\t{}\t{}", field(&fl.name), field(&ipk), field(&reason));
        for peer in &fl.peers {
            let _ = ask(peer, fl.key.as_bytes(), &msg);
        }
    }
}

fn serve(st: &State, s: &mut TcpStream) {
    let fl = &st.cfg.fleet;
    let shared = fl.key.as_bytes();
    let Some(text) = recv(s, shared) else { return };
    let p: Vec<&str> = text.split('\t').collect();
    if p.len() < 4 || p[0] != "v1" || !fresh(p[2], hex(&hmac(shared, &[text.as_bytes()])[..12])) {
        return;
    }
    let peer = field(p[3]);
    let reply = |rest: &str| format!("v1\treply\t{}\t{}\t{rest}", now(), field(&fl.name));
    let ev = |kind: &'static str, action: &'static str, ip: &str, path: &str, detail: String| Event {
        ts: ts(), kind, mode: st.mode_str(), action, app: format!("fleet:{peer}"), session: String::new(),
        ip: ip.to_string(), method: String::new(), path: path.to_string(), detail, user_agent: String::new(),
    };
    match p[1] {
        // lookup <ts> <from> <ip that used it> <path> <candidates…>
        "lookup" if p.len() >= 7 => {
            let secret = st.cfg.secret.as_bytes();
            let hit = p[6].split('\u{1f}').take(10).find_map(|c| crate::canary::find(secret, c, &st.cfg.token_prefix));
            let answer = match hit {
                Some(r) => {
                    let origin = st.canary_origin_ip(&r.owner).unwrap_or_else(|| "unknown/expired".into());
                    let kind = crate::canary::kind_name(r.kind);
                    let detail = format!("a fake {kind} this server handed to ip {origin} was used on install `{peer}` by ip {} ({})", field(p[4]), field(p[5]));
                    st.emit(ev("canary_reuse", "seen_on_peer", &origin, p[5], detail), true);
                    reply(&format!("found\t{kind}\t{}\t{}", hex(&r.owner), field(&origin)))
                }
                None => reply("none"),
            };
            let _ = send(s, shared, &answer);
        }
        // flag <ts> <from> <ip key> <reason>
        "flag" if p.len() >= 6 => {
            if fl.share_flags && st.cfg.ip_flag_secs > 0 && p[4].len() <= 64 && p[4].bytes().all(|c| c.is_ascii_hexdigit() || b".:/".contains(&c)) {
                st.flag_ip_key(p[4]);
                st.emit(ev("fleet", "flagged_by_peer", p[4], "", format!("flagged on install `{peer}`: {}", field(p[5]))), false);
            }
            let _ = send(s, shared, &reply("ok"));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_messages_open_only_with_the_key_and_intact() {
        let k = b"fleet-key-fleet-key-fleet-key-fleet-key";
        let msg = format!("v1\tlookup\t123\tweb-1\t{}", "k".repeat(20)).repeat(3);
        let s = seal(k, msg.as_bytes());
        assert_eq!(open(k, &s).as_deref(), Some(msg.as_bytes()));
        assert!(open(b"another-key-another-key-another-key!!", &s).is_none());
        let mut bad = s.clone();
        bad[20] ^= 1;
        assert!(open(k, &bad).is_none());
        assert_ne!(seal(k, msg.as_bytes()), s, "fresh nonce each time");
    }

    #[test]
    fn finds_key_shaped_values() {
        // made up at run time, so secret scanners don't take test data for a leak
        let tok = format!("ops_tok_{}", "x".repeat(20));
        let aws = format!("AKIA{}", "Z".repeat(16));
        let text = format!("Authorization: {} {tok}\nAWS_ACCESS_KEY_ID={aws} and ghp_short", "Bearer");
        assert_eq!(candidates(&text, true), vec![aws.clone(), tok]);
        assert_eq!(candidates(&text, false), vec![aws]);
    }

    #[test]
    fn replays_and_stale_messages_are_refused() {
        let t = now().to_string();
        assert!(fresh(&t, "n1".into()));
        assert!(!fresh(&t, "n1".into()));
        assert!(!fresh(&(now() - 3600).to_string(), "n2".into()));
    }
}
