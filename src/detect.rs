//! Deterministic detection: tripwire paths (bait nobody legitimate requests)
//! and attack signatures. No ML, and no regex engine — the matchers below are
//! plain linear scans, so they can't be made to backtrack.

use crate::config::Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoy {
    Env, Git, Aws, AppConfig, WpConfig, PhpInfo, Admin, OpenApi, McpManifest, Mcp, Actuator, Sql, Internal, Htpasswd,
}

impl Decoy {
    pub fn name(&self) -> &'static str {
        match self {
            Decoy::Env => "env", Decoy::Git => "git", Decoy::Aws => "aws", Decoy::AppConfig => "config",
            Decoy::WpConfig => "wpconfig", Decoy::PhpInfo => "phpinfo", Decoy::Admin => "admin",
            Decoy::OpenApi => "openapi", Decoy::McpManifest => "mcp_manifest", Decoy::Mcp => "mcp",
            Decoy::Actuator => "actuator", Decoy::Sql => "sql", Decoy::Internal => "internal", Decoy::Htpasswd => "htpasswd",
        }
    }
    fn parse(s: &str) -> Option<Decoy> {
        Some(match s {
            "env" => Decoy::Env, "git" => Decoy::Git, "aws" => Decoy::Aws, "config" => Decoy::AppConfig,
            "wpconfig" => Decoy::WpConfig, "phpinfo" => Decoy::PhpInfo, "admin" => Decoy::Admin,
            "openapi" => Decoy::OpenApi, "mcp" => Decoy::Mcp, "mcp_manifest" => Decoy::McpManifest,
            "actuator" => Decoy::Actuator, "sql" => Decoy::Sql, "internal" => Decoy::Internal, "htpasswd" => Decoy::Htpasswd,
            _ => return None,
        })
    }
}

/// The technology the protected app is built with. Bait that belongs to a
/// different technology is never served (a Node app answering /wp-login.php
/// is an instant giveaway); it still flags whoever asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    Generic, Node, Php, WordPress, Laravel, Java, Python, Ruby, DotNet,
}

impl Stack {
    pub fn parse(s: &str) -> Option<Stack> {
        Some(match s {
            "generic" => Stack::Generic, "node" => Stack::Node, "php" => Stack::Php, "wordpress" => Stack::WordPress,
            "laravel" => Stack::Laravel, "java" => Stack::Java, "python" => Stack::Python, "ruby" => Stack::Ruby,
            "dotnet" => Stack::DotNet,
            _ => return None,
        })
    }
    pub fn name(&self) -> &'static str {
        match self {
            Stack::Generic => "generic", Stack::Node => "node", Stack::Php => "php", Stack::WordPress => "wordpress",
            Stack::Laravel => "laravel", Stack::Java => "java", Stack::Python => "python", Stack::Ruby => "ruby",
            Stack::DotNet => "dotnet",
        }
    }

    /// Guess the stack from the app's own response headers and home page.
    pub fn detect(headers: &[(String, String)], body: &str) -> Stack {
        let h = |name: &str| headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_ascii_lowercase()).collect::<Vec<_>>().join("; ");
        let (powered, server, cookies, body) = (h("x-powered-by"), h("server"), h("set-cookie"), body.to_ascii_lowercase());
        let has = |hay: &str, needles: &[&str]| needles.iter().any(|n| hay.contains(n));
        if has(&body, &["/wp-content/", "/wp-includes/"]) || has(&cookies, &["wordpress_", "wp-settings"]) || has(&h("link"), &["wp-json"]) {
            Stack::WordPress
        } else if has(&cookies, &["laravel_session", "xsrf-token"]) {
            Stack::Laravel
        } else if has(&powered, &["express", "next.js", "nuxt", "nestjs"]) || has(&cookies, &["connect.sid"]) || has(&body, &["/_next/static", "__next_data__", "/_nuxt/"]) {
            Stack::Node
        } else if has(&powered, &["asp.net"]) || has(&server, &["kestrel", "microsoft-iis"]) || has(&cookies, &[".aspnetcore", "asp.net_sessionid"]) {
            Stack::DotNet
        } else if has(&cookies, &["jsessionid"]) || has(&powered, &["servlet", "jsp"]) || has(&server, &["jetty", "tomcat", "undertow"]) {
            Stack::Java
        } else if has(&server, &["gunicorn", "uvicorn", "werkzeug", "waitress", "python", "daphne", "hypercorn"]) || has(&cookies, &["csrftoken", "sessionid="]) {
            Stack::Python
        } else if has(&powered, &["phusion", "passenger"]) || has(&server, &["puma", "unicorn", "webrick"]) || has(&cookies, &["_session="]) || has(&h("x-runtime"), &["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]) {
            Stack::Ruby
        } else if has(&powered, &["php"]) || has(&cookies, &["phpsessid"]) {
            Stack::Php
        } else {
            Stack::Generic
        }
    }
}

#[derive(Debug, Clone)]
enum Rule {
    Exact(String),
    Prefix(String),
    Suffix(String),
}

/// Where a piece of bait may be served.
#[derive(Debug, Clone, Copy)]
enum Fit {
    /// plausible on any stack
    Any,
    /// served only on these stacks; elsewhere it flags the client and the app answers
    Only(&'static [Stack]),
    /// never served (flag only) — and on these stacks the path is real, so not bait at all
    FlagOnlyUnlessReal(&'static [Stack]),
}

#[derive(Debug, Clone)]
pub struct Tripwires {
    rules: Vec<(Rule, Decoy, Fit)>,
}

const PHP_FAMILY: &[Stack] = &[Stack::Php, Stack::WordPress, Stack::Laravel];

const ENV_PATHS: &[&str] = &[
    "/.env", "/.env.local", "/.env.production", "/.env.prod", "/.env.dev", "/.env.development",
    "/.env.staging", "/.env.bak", "/.env.backup", "/.env.old", "/.env.save", "/.env.orig", "/.env~",
];
const WP_PATHS: &[&str] = &[
    "/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.old", "/wp-config.bak", "/wp-config.txt",
];
const PHPINFO_PATHS: &[&str] = &["/phpinfo.php", "/info.php", "/php_info.php", "/phpinfo", "/_profiler/phpinfo"];
const SQL_PATHS: &[&str] = &["/backup.sql", "/db.sql", "/dump.sql", "/database.sql", "/data.sql", "/backup/db.sql"];

/// The default built-in set. `/admin` is deliberately NOT included because
/// real apps often use it — add it via `extra_tripwires` if yours doesn't.
fn builtin(lure: &str) -> Vec<(Rule, Decoy, Fit)> {
    let mut v: Vec<(Rule, Decoy, Fit)> = Vec::new();
    let mut exact = |paths: &[&str], d: Decoy, f: Fit| v.extend(paths.iter().map(|p| (Rule::Exact(p.to_string()), d, f)));
    exact(ENV_PATHS, Decoy::Env, Fit::Any);
    exact(&["/config.json", "/config/config.json", "/secrets.json", "/credentials.json", "/.docker/config.json"], Decoy::AppConfig, Fit::Any);
    exact(&["/appsettings.json", "/appsettings.production.json"], Decoy::AppConfig, Fit::Only(&[Stack::DotNet]));
    exact(&["/application.yml", "/application.properties"], Decoy::AppConfig, Fit::Only(&[Stack::Java]));
    exact(&["/config.yml", "/config.yaml"], Decoy::AppConfig, Fit::Only(&[Stack::Ruby, Stack::Python, Stack::Node]));
    exact(&["/.npmrc"], Decoy::AppConfig, Fit::Only(&[Stack::Node]));
    exact(&["/.pypirc"], Decoy::AppConfig, Fit::Only(&[Stack::Python]));
    exact(WP_PATHS, Decoy::WpConfig, Fit::Only(&[Stack::WordPress]));
    exact(&["/config.php.bak", "/configuration.php.bak"], Decoy::WpConfig, Fit::Only(PHP_FAMILY));
    exact(PHPINFO_PATHS, Decoy::PhpInfo, Fit::Only(PHP_FAMILY));
    // On a real WordPress site these are the real login; anywhere else nobody should ask for them.
    exact(&["/wp-login.php", "/xmlrpc.php"], Decoy::Admin, Fit::FlagOnlyUnlessReal(&[Stack::WordPress]));
    exact(&["/pma", "/adminer.php"], Decoy::Admin, Fit::Only(PHP_FAMILY));
    exact(&["/swagger.json", "/api/swagger.json", "/swagger/v1/swagger.json", "/api-docs.json", "/api/v1/swagger.json"], Decoy::OpenApi, Fit::Any);
    exact(&["/v2/api-docs", "/v3/api-docs"], Decoy::OpenApi, Fit::Only(&[Stack::Java]));
    exact(&["/.well-known/mcp.json", "/.well-known/mcp"], Decoy::McpManifest, Fit::Any);
    exact(SQL_PATHS, Decoy::Sql, Fit::Any);
    exact(&["/.htpasswd"], Decoy::Htpasswd, Fit::Any);
    v.push((Rule::Suffix("/.env".into()), Decoy::Env, Fit::Any));
    v.push((Rule::Prefix("/.git".into()), Decoy::Git, Fit::Any));
    v.push((Rule::Prefix("/.aws".into()), Decoy::Aws, Fit::Any));
    v.push((Rule::Prefix("/wp-admin".into()), Decoy::Admin, Fit::FlagOnlyUnlessReal(&[Stack::WordPress])));
    v.push((Rule::Prefix("/phpmyadmin".into()), Decoy::Admin, Fit::Only(PHP_FAMILY)));
    v.push((Rule::Prefix("/adminer".into()), Decoy::Admin, Fit::Only(PHP_FAMILY)));
    v.push((Rule::Prefix(format!("{lure}/mcp")), Decoy::Mcp, Fit::Any));
    v.push((Rule::Prefix("/actuator".into()), Decoy::Actuator, Fit::Only(&[Stack::Java])));
    v.push((Rule::Suffix(".sql".into()), Decoy::Sql, Fit::Any));
    v.push((Rule::Prefix(lure.to_string()), Decoy::Internal, Fit::Any));
    if lure != "/_internal" {
        v.push((Rule::Prefix("/_internal".into()), Decoy::Internal, Fit::Any)); // the classic path stays bait too
    }
    v
}

impl Tripwires {
    pub fn build(cfg: &Config, app_disabled: &[String]) -> Result<Tripwires, String> {
        let mut rules = builtin(&cfg.lure_prefix);
        for t in &cfg.extra_tripwires {
            let d = Decoy::parse(&t.decoy).ok_or_else(|| format!("extra_tripwires: unknown decoy type `{}`", t.decoy))?;
            let p = normalize(&t.path);
            rules.insert(0, (if t.prefix { Rule::Prefix(p) } else { Rule::Exact(p) }, d, Fit::Any)); // user rules win
        }
        let disabled: Vec<String> = cfg.disable_tripwires.iter().chain(app_disabled).map(|s| normalize(s.trim_end_matches('*'))).collect();
        rules.retain(|(r, _, _)| {
            let key = match r { Rule::Exact(s) | Rule::Prefix(s) | Rule::Suffix(s) => s };
            !disabled.iter().any(|d| d == key)
        });
        Ok(Tripwires { rules })
    }

    /// Is this path bait on an app built with `stack`? Returns the decoy and
    /// whether to serve it (`true`) or only flag the client (`false`).
    pub fn matches(&self, path: &str, stack: Stack) -> Option<(Decoy, bool)> {
        for (r, d, fit) in &self.rules {
            let hit = match r {
                Rule::Exact(s) => path == s,
                Rule::Prefix(s) => path == s || (path.starts_with(s.as_str()) && path.as_bytes().get(s.len()) == Some(&b'/')),
                Rule::Suffix(s) => path.ends_with(s.as_str()),
            };
            if hit {
                return match fit {
                    Fit::Any => Some((*d, true)),
                    Fit::Only(list) => Some((*d, list.contains(&stack))),
                    Fit::FlagOnlyUnlessReal(real) => if real.contains(&stack) { None } else { Some((*d, false)) },
                };
            }
        }
        None
    }

    pub fn describe(&self, stack: Stack) -> Vec<String> {
        self.rules.iter().filter_map(|(r, d, fit)| {
            let p = match r {
                Rule::Exact(s) => s.clone(),
                Rule::Prefix(s) => format!("{s}*"),
                Rule::Suffix(s) => format!("*{s}"),
            };
            let what = match fit {
                Fit::Any => d.name().to_string(),
                Fit::Only(l) if l.contains(&stack) => d.name().to_string(),
                Fit::FlagOnlyUnlessReal(real) if real.contains(&stack) => return None,
                _ => "flag only (the app answers)".to_string(),
            };
            Some(format!("{p:<40} -> {what}"))
        }).collect()
    }
}

/// Lowercase, percent-decode, collapse `//`, drop trailing `/`.
pub fn normalize(path: &str) -> String {
    let decoded = percent_decode(path);
    let mut out = String::with_capacity(decoded.len());
    let mut prev_slash = false;
    for ch in decoded.chars() {
        if ch == '/' || ch == '\\' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            out.extend(ch.to_lowercase());
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if out.is_empty() { "/".into() } else { out }
}

/// Percent-decode twice, to catch double-encoding like %252e.
pub fn percent_decode(s: &str) -> String {
    fn once(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                let hx = |c: u8| (c as char).to_digit(16);
                if let (Some(a), Some(c)) = (hx(b[i + 1]), hx(b[i + 2])) {
                    out.push((a * 16 + c) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    once(&once(s))
}

/// Paths only someone hunting for weaknesses asks for. Asking is only
/// suspicious when the app doesn't have the thing (it answers 403/404): then the
/// client is guessing. Strong: server internals and leftovers no visitor or
/// crawler wants. Weak: admin areas and project files a curious person might try.
pub fn probe(path: &str) -> Option<crate::sigs::Tier> {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    const STRONG: &[&str] = &["/etc/", "/proc/", "/server-status", "/server-info", "/.ds_store", "/web.config", "/.htaccess", "/.svn/", "/.hg/", "/.bzr/", "/cvs/",
        "/docker-compose.yml", "/docker-compose.yaml", "/dockerfile", "/.dockerenv", "/.vscode/", "/.idea/", "/config/database.yml",
        "/config/secrets.yml", "/config/master.key", "/storage/logs/", "/debug/default/view", "/_profiler", "/telescope/", "/vendor/phpunit/",
        "/cgi-bin/", "/hnap1", "/boaform/", "/owa/", "/ecp/", "/remote/fgt_lang", "/id_rsa", "/id_dsa", "/id_ecdsa", "/id_ed25519", "/.ssh/",
        "/.bash_history", "/.mysql_history", "/.kube/", "/.docker/config.json", "/solr/admin", "/jenkins/script", "/script", "/manager/html",
        "/jmx-console", "/web-console", "/invoker/", "/axis2/", "/.circleci/", "/.travis.yml", "/.gitlab-ci.yml", "/.ftpconfig", "/sftp-config.json",
        "/.well-known/security.txt.bak", "/wp-content/debug.log", "/elmah.axd", "/trace.axd", "/console/login", "/druid/index.html", "/nacos/",
        "/geoserver/", "/developmentserver/", "/autodiscover/autodiscover.xml", "/sslvpn", "/dana-na/", "/global-protect/", "/+cscoe+/", "/vpn/"];
    if STRONG.iter().any(|s| p == s.trim_end_matches('/') || p.starts_with(s)) {
        return Some(crate::sigs::Tier::Strong);
    }
    let file = p.rsplit('/').next().unwrap_or("");
    let archive = [".zip", ".tar", ".tar.gz", ".tgz", ".rar", ".7z", ".gz", ".bz2", ".war", ".jar"].iter().any(|e| file.ends_with(e));
    if archive && ["backup", "dump", "db", "site", "www", "web", "old", "src", "source", "html", "public", "data", "database", "files"].iter().any(|w| file.contains(w)) {
        return Some(crate::sigs::Tier::Strong);
    }
    // a hidden file or directory: /.codex/config.toml, /app/.npmrc
    if p.split('/').any(|s| s.len() > 2 && s.starts_with('.') && s != ".well-known" && !s.starts_with("..")) {
        return Some(crate::sigs::Tier::Strong);
    }
    if [".log", ".ini", ".conf", ".cfg", ".cnf", ".sql", ".sqlite", ".sqlite3", ".mdb", ".inc", ".passwd", ".htpasswd", ".ovpn", ".rdp", ".ppk", ".pfx", ".jks", ".tfstate", ".tfvars", ".properties"].iter().any(|e| file.ends_with(e)) {
        return Some(crate::sigs::Tier::Strong);
    }
    // scripts the app doesn't have, project files: one can be an old link, two are a list being tried
    if [".php", ".asp", ".aspx", ".jsp", ".jspa", ".action", ".cgi", ".cfm", ".pl", ".yml", ".yaml", ".toml", ".csproj", ".sh", ".rb", ".py"].iter().any(|e| file.ends_with(e)) {
        return Some(crate::sigs::Tier::Weak);
    }
    if [".bak", ".old", ".orig", ".swp", ".save", ".backup", ".tmp", "~"].iter().any(|e| file.ends_with(e)) || file.ends_with(".kdbx") || file.ends_with(".pem") || file.ends_with(".key") {
        return Some(crate::sigs::Tier::Strong);
    }
    const WEAK: &[&str] = &["/admin", "/administrator", "/console", "/actuator", "/jolokia", "/heapdump", "/metrics", "/debug", "/trace", "/env", "/backup", "/backups", "/old", "/phpmyadmin", "/pma", "/myadmin", "/mysql", "/adminer", "/manager", "/panel",
        "/cpanel", "/webadmin", "/graphiql", "/mcp", "/package.json", "/composer.json", "/composer.lock", "/yarn.lock", "/package-lock.json", "/.well-known/mcp"];
    if WEAK.iter().any(|s| p == *s || p.starts_with(&format!("{s}/")) || p.starts_with(&format!("{s}.")) || p.starts_with(&format!("{s}?"))) {
        return Some(crate::sigs::Tier::Weak);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stacks() {
        let h = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        assert_eq!(Stack::detect(&h("X-Powered-By", "Express"), ""), Stack::Node);
        assert_eq!(Stack::detect(&h("Set-Cookie", "PHPSESSID=abc; path=/"), ""), Stack::Php);
        assert_eq!(Stack::detect(&h("X-Powered-By", "PHP/8.2"), "<link href='/wp-content/themes/x.css'>"), Stack::WordPress);
        assert_eq!(Stack::detect(&h("Set-Cookie", "laravel_session=x"), ""), Stack::Laravel);
        assert_eq!(Stack::detect(&h("Set-Cookie", "JSESSIONID=x"), ""), Stack::Java);
        assert_eq!(Stack::detect(&h("Server", "gunicorn"), ""), Stack::Python);
        assert_eq!(Stack::detect(&h("Server", "Kestrel"), ""), Stack::DotNet);
        assert_eq!(Stack::detect(&[], "<script src=\"/_next/static/x.js\">"), Stack::Node);
        assert_eq!(Stack::detect(&h("Server", "nginx"), "<h1>hi</h1>"), Stack::Generic);
    }
    #[test]
    fn bait_fits_the_stack() {
        let cfg = Config::parse("secret = \"0123456789abcdef0123456789abcdef\"\nlure_prefix = \"/_ops\"\n[[app]]\nname = \"w\"\nlisten = \"127.0.0.1:1\"\nupstream = \"http://127.0.0.1:2\"\n").unwrap();
        let t = Tripwires::build(&cfg, &[]).unwrap();
        // universal bait is served everywhere
        assert_eq!(t.matches("/.env", Stack::Node), Some((Decoy::Env, true)));
        assert_eq!(t.matches("/_ops/api/v1/users", Stack::Java), Some((Decoy::Internal, true)));
        // stack-specific bait is served only where it belongs, and flags elsewhere
        assert_eq!(t.matches("/actuator/env", Stack::Java), Some((Decoy::Actuator, true)));
        assert_eq!(t.matches("/actuator/env", Stack::Node), Some((Decoy::Actuator, false)));
        assert_eq!(t.matches("/phpinfo.php", Stack::Laravel), Some((Decoy::PhpInfo, true)));
        assert_eq!(t.matches("/phpinfo.php", Stack::Generic), Some((Decoy::PhpInfo, false)));
        // WordPress's real login is never bait on WordPress, and never *served* anywhere else
        assert_eq!(t.matches("/wp-login.php", Stack::WordPress), None);
        assert_eq!(t.matches("/wp-admin/admin-ajax.php", Stack::WordPress), None);
        assert_eq!(t.matches("/wp-login.php", Stack::Node), Some((Decoy::Admin, false)));
        assert_eq!(t.matches("/wp-config.php.bak", Stack::WordPress), Some((Decoy::WpConfig, true)));
        assert_eq!(t.matches("/index.html", Stack::Generic), None);
    }
    #[test]
    fn norm() {
        assert_eq!(normalize("/%2eEnv"), "/.env");
        assert_eq!(normalize("//.git//config/"), "/.git/config");
        assert_eq!(normalize("/%252eenv"), "/.env");
        assert_eq!(normalize("/a%"), "/a%");
        assert_eq!(normalize("/a%2"), "/a%2");
        assert_eq!(normalize("/%41"), "/a");
    }
}
