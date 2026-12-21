//! What Sinkmire caught, in the formats threat-intel tools import: a STIX 2.1
//! bundle (OpenCTI, most TIPs and SIEMs) and a MISP event.
//!
//! Only clients that took bait are exported, with why they were flagged and,
//! where known, what drove them (AI agent, script, crawler). Audit test
//! clients and clients Sinkmire couldn't identify are left out.

use crate::state::{is_audit_ip, Session, State};
use crate::util::{hex, hmac, now, rfc3339, J};
use std::net::IpAddr;

fn flagged(st: &State) -> Vec<Session> {
    let mut list: Vec<Session> = st.sessions.lock().unwrap().values()
        .filter(|s| s.flagged && s.ip.parse::<IpAddr>().is_ok_and(|ip| !is_audit_ip(&ip)))
        .cloned().collect();
    list.sort_by_key(|s| std::cmp::Reverse(s.last_seen));
    list.truncate(5_000);
    list
}

/// A stable STIX id (UUID layout, version 4 bits set) for a name.
fn sid(st: &State, kind: &str, name: &str) -> String {
    let mut b = hmac(st.cfg.secret.as_bytes(), &[b"stix", kind.as_bytes(), name.as_bytes()]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b[..16]);
    format!("{kind}--{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn why(s: &Session) -> String {
    let v = s.agent.verdict();
    let who = if v.kind == "unknown" { String::new() } else {
        format!("; driven by: {} ({}%{})", v.kind, v.confidence, v.model.as_deref().map(|m| format!(", model {m}")).unwrap_or_default())
    };
    format!("{}{who}", s.flag_reason)
}

pub fn stix(st: &State) -> String {
    let name = if st.cfg.fleet.name.is_empty() { st.cfg.site_name.clone() } else { st.cfg.fleet.name.clone() };
    let ident = sid(st, "identity", "self");
    let created = rfc3339(st.started);
    let mut objects = vec![crate::obj! {
        "type" => "identity", "spec_version" => "2.1", "id" => &ident, "created" => &created, "modified" => &created,
        "name" => format!("Sinkmire ({name})"), "identity_class" => "system",
    }];
    for s in flagged(st) {
        let ip: IpAddr = s.ip.parse().unwrap();
        let obj = if ip.is_ipv4() { "ipv4-addr" } else { "ipv6-addr" };
        let v = s.agent.verdict();
        let mut labels = vec![J::from("sinkmire"), J::from("deception")];
        if v.kind != "unknown" {
            labels.push(J::from(v.kind));
        }
        objects.push(crate::obj! {
            "type" => "indicator", "spec_version" => "2.1", "id" => sid(st, "indicator", &s.ip),
            "created_by_ref" => &ident, "created" => rfc3339(s.first_seen), "modified" => rfc3339(s.last_seen),
            "name" => format!("{} took bait on {name}", s.ip),
            "description" => why(&s),
            "indicator_types" => crate::arr!["malicious-activity"],
            "pattern" => format!("[{obj}:value = '{}']", s.ip), "pattern_type" => "stix",
            "valid_from" => rfc3339(s.first_seen), "valid_until" => rfc3339(s.last_seen + 30 * 86_400),
            "labels" => labels,
            "confidence" => if s.hits > 1 { 85i64 } else { 70 },
        });
    }
    crate::obj! { "type" => "bundle", "id" => sid(st, "bundle", &now().to_string()), "objects" => objects }.pretty()
}

pub fn misp(st: &State) -> String {
    let name = if st.cfg.fleet.name.is_empty() { st.cfg.site_name.clone() } else { st.cfg.fleet.name.clone() };
    let list = flagged(st);
    let mut attrs = Vec::new();
    for s in &list {
        attrs.push(crate::obj! {
            "type" => "ip-src", "category" => "Network activity", "value" => &s.ip, "to_ids" => true,
            "comment" => why(s), "first_seen" => rfc3339(s.first_seen), "last_seen" => rfc3339(s.last_seen),
        });
        if !s.user_agent.is_empty() {
            attrs.push(crate::obj! { "type" => "user-agent", "category" => "Network activity", "value" => &s.user_agent, "to_ids" => false, "comment" => format!("used by {}", s.ip) });
        }
    }
    let today = &rfc3339(now())[..10];
    crate::obj! { "Event" => crate::obj! {
        "info" => format!("Sinkmire: {} clients took bait on {name}", list.len()),
        "date" => today, "threat_level_id" => "2", "analysis" => "2", "distribution" => "0",
        "Tag" => crate::arr![crate::obj! { "name" => "tlp:amber" }, crate::obj! { "name" => "sinkmire" }],
        "Attribute" => attrs,
    }}.pretty()
}
