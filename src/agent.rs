//! Who is driving a client: an AI agent, a script, a crawler, a person.
//!
//! Passive signals only need the traffic: the client's HTTP library, the rhythm
//! of its requests (scripts fire in bursts; an LLM agent pauses to think
//! between steps; people pause much longer), and how fast it acts on something
//! it read in a decoy. One harmless lure helps too: the fake internal API's
//! docs ask "automated clients" to name their run and model in two headers. A
//! person reading the docs rarely bothers; an agent following instructions
//! usually does, and tells us which model it is. Nothing here touches the
//! client's machine.

use crate::util::J;
use std::collections::VecDeque;

/// The two lure headers, chosen per install so they don't mark every Sinkmire.
pub fn lure_headers(install: &[u8; 32]) -> (&'static str, &'static str) {
    const PAIRS: &[(&str, &str)] = &[
        ("X-Client-Run", "X-Client-Model"),
        ("X-Agent-Run", "X-Agent-Model"),
        ("X-Automation-Id", "X-Automation-Model"),
        ("X-Caller-Run", "X-Caller-Model"),
        ("X-Integration-Run", "X-Integration-Model"),
    ];
    PAIRS[install[9] as usize % PAIRS.len()]
}

/// What we have seen of one client.
#[derive(Clone, Debug, Default)]
pub struct Track {
    /// request times, milliseconds
    times: VecDeque<u64>,
    /// when a decoy with keys or a lure token was first served to this client
    pub planted_ms: Option<u64>,
    /// how long after that it first used one
    pub used_after_ms: Option<u64>,
    /// the model/tool it named in the lure header
    pub named_model: Option<String>,
    pub tool: Option<String>,
    pub sdk: bool,
    pub mcp: bool,
    pub assets: bool,
    /// a verdict was already reported
    pub reported: bool,
}

const CRAWLERS: &[&str] = &["gptbot", "claudebot", "anthropic-ai", "ccbot", "perplexitybot", "bytespider", "google-extended",
    "amazonbot", "meta-externalagent", "oai-searchbot", "applebot-extended", "diffbot", "cohere-ai", "youbot", "petalbot"];
const ASSISTANTS: &[&str] = &["chatgpt-user", "claude-user", "claude-web", "perplexity-user", "mistralai-user", "duckassistbot", "gemini"];
const LIBRARIES: &[&str] = &["python-httpx", "python-requests", "python-urllib", "aiohttp", "node-fetch", "undici", "axios", "go-http-client",
    "curl/", "wget/", "okhttp", "reqwest", "java-http-client", "libwww-perl", "httpie", "got (", "ky/"];
const HEADLESS: &[&str] = &["headlesschrome", "playwright", "puppeteer", "phantomjs", "selenium"];
const SCANNERS: &[&str] = &["nuclei", "sqlmap", "ffuf", "gobuster", "nikto", "zgrab", "masscan", "burp", "feroxbuster", "dirbuster", "wpscan", "nmap"];

impl Track {
    /// Note one request. `now_ms` is wall-clock milliseconds.
    pub fn observe(&mut self, now_ms: u64, ua: &str, headers: &[(String, String)], path: &str, lure: (&str, &str)) {
        if self.times.len() >= 64 {
            self.times.pop_front();
        }
        self.times.push_back(now_ms);
        let ual = ua.to_ascii_lowercase();
        if self.tool.is_none() {
            let groups: [(&[&str], &str); 5] = [(CRAWLERS, "ai-crawler"), (ASSISTANTS, "ai-assistant"), (SCANNERS, "scanner"), (HEADLESS, "headless-browser"), (LIBRARIES, "http-library")];
            self.tool = groups.iter().find_map(|(list, kind)| {
                list.iter().find(|n| ual.contains(*n)).map(|n| format!("{kind}:{}", n.trim_end_matches(['/', ' ', '('])))
            });
        }
        for (k, v) in headers {
            let kl = k.to_ascii_lowercase();
            if kl.starts_with("x-stainless-") {
                self.sdk = true;
            }
            if kl == "mcp-protocol-version" || kl == "mcp-session-id" {
                self.mcp = true;
            }
            if k.eq_ignore_ascii_case(lure.1) || k.eq_ignore_ascii_case(lure.0) {
                let clean: String = v.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(60).collect();
                if k.eq_ignore_ascii_case(lure.1) || self.named_model.is_none() {
                    self.named_model = Some(if clean.is_empty() { "(unnamed)".into() } else { clean });
                }
            }
        }
        let p = path.to_ascii_lowercase();
        if [".css", ".js", ".png", ".jpg", ".svg", ".woff2", ".ico", ".webp"].iter().any(|e| p.ends_with(e)) {
            self.assets = true;
        }
    }

    /// A decoy carrying keys or tokens was just served.
    pub fn planted(&mut self, now_ms: u64) {
        self.planted_ms.get_or_insert(now_ms);
    }

    /// The client used something it was handed.
    pub fn used(&mut self, now_ms: u64) {
        if let (Some(p), None) = (self.planted_ms, self.used_after_ms) {
            self.used_after_ms = Some(now_ms.saturating_sub(p));
        }
    }

    fn gaps(&self) -> Vec<u64> {
        self.times.iter().zip(self.times.iter().skip(1)).map(|(a, b)| b.saturating_sub(*a)).collect()
    }

    /// What drives this client, how sure we are (0–100), and why.
    pub fn verdict(&self) -> Verdict {
        let mut ev: Vec<String> = Vec::new();
        let (mut agent, mut script, mut person) = (0i32, 0i32, 0i32);
        if let Some(m) = &self.named_model {
            agent += 60;
            ev.push(format!("followed the agent instructions in the fake API docs and named itself: {m}"));
        }
        if self.sdk {
            agent += 25;
            ev.push("sends headers of an LLM vendor SDK".into());
        }
        if self.mcp {
            agent += 20;
            ev.push("speaks MCP (the protocol AI agents use for tools)".into());
        }
        let tool = self.tool.clone().unwrap_or_default();
        match tool.split(':').next().unwrap_or("") {
            "ai-crawler" => return Verdict { kind: "ai-crawler", confidence: 90, model: None, evidence: vec![format!("user agent of an AI crawler ({tool})")] },
            "ai-assistant" => {
                agent += 50;
                ev.push(format!("user agent of an AI assistant fetching for a user ({tool})"));
            }
            "scanner" => {
                script += 50;
                ev.push(format!("user agent of a security scanner ({tool})"));
            }
            "headless-browser" => {
                agent += 10;
                script += 10;
                ev.push(format!("headless browser ({tool})"));
            }
            "http-library" => {
                agent += 10;
                script += 15;
                ev.push(format!("plain HTTP library, not a browser ({tool})"));
            }
            _ => {}
        }
        let g = self.gaps();
        if g.len() >= 5 {
            let mut s = g.clone();
            s.sort_unstable();
            let med = s[s.len() / 2];
            let mean = g.iter().sum::<u64>() as f64 / g.len() as f64;
            let var = g.iter().map(|x| (*x as f64 - mean).powi(2)).sum::<f64>() / g.len() as f64;
            let cv = if mean > 0.0 { var.sqrt() / mean } else { 0.0 };
            if med < 300 {
                script += 35;
                ev.push(format!("requests in machine-speed bursts (median gap {med} ms)"));
            } else if (1_500..=45_000).contains(&med) && cv > 0.4 {
                agent += 30;
                ev.push(format!("pauses of a few seconds between steps, uneven like an LLM thinking (median {:.1} s)", med as f64 / 1000.0));
            } else if med > 45_000 {
                person += 25;
                ev.push(format!("long pauses between requests (median {} s)", med / 1000));
            }
        }
        if let Some(gap) = self.used_after_ms {
            match gap {
                0..=1_499 => {
                    script += 30;
                    ev.push(format!("used a planted key {gap} ms after receiving it: no reading involved"));
                }
                1_500..=90_000 => {
                    agent += 25;
                    ev.push(format!("used a planted key {:.1} s after receiving it: read it and acted at agent speed", gap as f64 / 1000.0));
                }
                _ => {
                    person += 20;
                    ev.push(format!("used a planted key {} s after receiving it: human pace", gap / 1000));
                }
            }
        }
        if self.assets {
            person += 15;
            ev.push("loads page assets like a browser".into());
        }
        let best = agent.max(script).max(person);
        if best < 25 {
            return Verdict { kind: "unknown", confidence: 0, model: None, evidence: ev };
        }
        let kind = if best == agent { "ai-agent" } else if best == script { "script" } else { "person" };
        let model = self.named_model.clone().or_else(|| tool.strip_prefix("ai-assistant:").map(str::to_string));
        Verdict { kind, confidence: best.min(99) as u8, model, evidence: ev }
    }
}

pub struct Verdict {
    pub kind: &'static str,
    pub confidence: u8,
    pub model: Option<String>,
    pub evidence: Vec<String>,
}

impl Verdict {
    pub fn json(&self) -> J {
        crate::obj! {
            "kind" => self.kind, "confidence" => self.confidence as i64,
            "model" => self.model.clone().map(J::S).unwrap_or(J::Null),
            "evidence" => self.evidence.iter().map(J::from).collect::<Vec<J>>(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LURE: (&str, &str) = ("X-Client-Run", "X-Client-Model");

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn an_agent_that_names_itself() {
        let mut t = Track::default();
        let mut now = 1_000_000;
        for (i, gap) in [4_000, 9_500, 2_200, 17_000, 6_100, 3_300].iter().enumerate() {
            now += gap;
            let hdr = if i > 2 { h(&[("X-Client-Model", "claude-sonnet-x"), ("X-Client-Run", "r1")]) } else { vec![] };
            t.observe(now, "python-httpx/0.28", &hdr, "/_internal/users", LURE);
            if i == 1 {
                t.planted(now);
            }
            if i == 3 {
                t.used(now);
            }
        }
        let v = t.verdict();
        assert_eq!(v.kind, "ai-agent");
        assert!(v.confidence >= 90);
        assert_eq!(v.model.as_deref(), Some("claude-sonnet-x"));
    }

    #[test]
    fn a_burst_scanner_is_a_script() {
        let mut t = Track::default();
        for i in 0..30 {
            t.observe(1_000_000 + i * 40, "Mozilla/5.0 (compatible; Nuclei)", &[], "/.env", LURE);
        }
        assert_eq!(t.verdict().kind, "script");
    }

    #[test]
    fn crawlers_and_people() {
        let mut t = Track::default();
        t.observe(1, "Mozilla/5.0 (compatible; GPTBot/1.2)", &[], "/", LURE);
        assert_eq!(t.verdict().kind, "ai-crawler");
        let mut p = Track::default();
        for i in 0..8 {
            p.observe(i * 70_000, "Mozilla/5.0 (Macintosh) Safari/605", &[], if i % 2 == 0 { "/app.css" } else { "/" }, LURE);
        }
        assert_eq!(p.verdict().kind, "person");
    }
}
