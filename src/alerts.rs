//! Webhook alerts. HTTPS is delegated to the system `curl` (present on every
//! Droplet and patched by your OS updates) so this binary carries no TLS code.
//! The URL and body go to curl over stdin, so they never show up in `ps`.

use crate::config::Alerts;
use crate::state::Event;
use crate::util::J;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc::Receiver;

fn headline(e: &Event) -> &'static str {
    match e.kind {
        "canary_reuse" => "🔑 Canary key reused",
        "tripwire" => "🕳️ Tripwire hit",
        "signature" => "⚠️ Attack signature",
        "shadow_write" => "✍️ Write swallowed",
        _ => "Sinkmire event",
    }
}

fn text(cfg: &Alerts, e: &Event) -> String {
    let server = if cfg.server_label.is_empty() { String::new() } else { format!(" [{}]", cfg.server_label) };
    format!(
        "{}{}\napp: {}  mode: {} ({})\n{} {}\nip: {}  session: {}\n{}\nua: {}",
        headline(e), server, e.app, e.mode, e.action, e.method, e.path, e.ip, e.session, e.detail,
        e.user_agent.chars().take(120).collect::<String>()
    )
}

pub fn curl_available() -> bool {
    Command::new("curl").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

/// curl config-file quoting: inside "..." only backslash and quote need escaping.
fn q(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "")
}

fn post(url: &str, body: &str) -> Result<(), String> {
    let conf = format!(
        "url = \"{}\"\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\ndata-binary = \"{}\"\nmax-time = 10\nsilent\nshow-error\nfail\noutput = \"/dev/null\"\n",
        q(url), q(body)
    );
    let mut child = Command::new("curl").args(["-q", "-K", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("can't run curl: {e}"))?;
    child.stdin.take().unwrap().write_all(conf.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

pub fn worker(cfg: Alerts, rx: Receiver<Event>) {
    let enabled = !(cfg.kind.is_empty() || cfg.kind == "none" || cfg.url.is_empty());
    let mut warned = false;
    for e in rx {
        if !enabled {
            continue;
        }
        let body = match cfg.kind.as_str() {
            "discord" => crate::obj! { "content" => text(&cfg, &e) },
            "slack" => crate::obj! { "text" => text(&cfg, &e) },
            "telegram" => crate::obj! { "chat_id" => &cfg.telegram_chat_id, "text" => text(&cfg, &e) },
            _ => e.json(),
        };
        let body: J = body;
        if let Err(err) = post(&cfg.url, &body.dump()) {
            if !warned {
                eprintln!("alert webhook failed: {err}");
                warned = true;
            }
        } else {
            warned = false;
        }
    }
}
