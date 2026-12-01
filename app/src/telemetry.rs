//! Отправка критичных ошибок и паник в Sentry (v0.13.0, ADR 0021) — протокол Sentry Envelope v7 поверх
//! `crate::net::agent_no_redirect` (`ureq` + системный `PlatformVerifier`, без тяжёлых зависимостей).
//!
//! - DSN берётся из `option_env!("SENTRY_DSN")` (прокидывается из GitHub Secret при релизной сборке),
//!   либо из переменной окружения `SENTRY_DSN` при локальном запуске; в публичном репозитории не хранится.
//! - Секреты (Basic/Bearer, пароли, токены, userinfo в URL) вырезаются скраббером перед отправкой.
//! - Привязка к пользователю — только логин AD (без паролей и IP).
//! - Ограничение частоты (не более 20 событий в час, дедупликация одинаковых ошибок за 10 минут; паники — всегда).

use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const COMPILE_DSN: Option<&str> = option_env!("SENTRY_DSN");
const MAX_PER_HOUR: usize = 20;
const DEDUP_WINDOW: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, PartialEq, Eq)]
pub struct Dsn {
    pub endpoint: String,
    pub public_key: String,
    pub host: String,
    pub project_id: String,
}

impl std::fmt::Debug for Dsn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dsn")
            .field("host", &self.host)
            .field("project_id", &self.project_id)
            .field("public_key", &"***")
            .finish()
    }
}

impl Dsn {
    /// Разбор стандартного Sentry DSN: `https://<key>@<host>[:port]/<project_id>`.
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() || s.starts_with("paste_") {
            return None;
        }
        let (scheme, rest) = s.split_once("://")?;
        if scheme != "https" && scheme != "http" {
            return None;
        }
        let (public_key, host_and_path) = rest.split_once('@')?;
        let public_key = public_key.split(':').next()?.trim();
        if public_key.is_empty() || !public_key.chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        let (host, path) = host_and_path.split_once('/')?;
        let host = host.trim();
        let project_id = path.trim_matches('/');
        if host.is_empty()
            || project_id.is_empty()
            || !project_id.chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        Some(Self {
            endpoint: format!("{scheme}://{host}/api/{project_id}/envelope/"),
            public_key: public_key.to_string(),
            host: host.to_string(),
            project_id: project_id.to_string(),
        })
    }

    pub fn auth_header(&self) -> String {
        format!(
            "Sentry sentry_version=7, sentry_key={}, sentry_client=domini-vpn-monitor/{}",
            self.public_key,
            crate::VERSION
        )
    }
}

fn active_dsn() -> Option<&'static Dsn> {
    static DSN: OnceLock<Option<Dsn>> = OnceLock::new();
    DSN.get_or_init(|| {
        let raw = COMPILE_DSN
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| std::env::var("SENTRY_DSN").ok())?;
        Dsn::parse(&raw)
    })
    .as_ref()
}

/// Включён ли Sentry в этой сборке / запуске.
pub fn enabled() -> bool {
    active_dsn().is_some()
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Рабочая ссылка Sentry Discover (ошибки конкретного пользователя по `user.display` за 14 дней).
pub fn user_discover_url(host: &str, project_id: &str, ad_login: &str) -> Option<String> {
    let u = ad_login.trim();
    let h = host.trim();
    let p = project_id.trim();
    if u.is_empty() || h.is_empty() || p.is_empty() {
        return None;
    }
    let query = percent_encode_query(&format!("user.display:{u}"));
    Some(format!(
        "https://{h}/organizations/sentry/explore/discover/homepage/?dataset=errors&field=title&field=project&field=user.display&field=timestamp&name=All%20Errors&project={p}&query={query}&queryDataset=error-events&sort=-timestamp&statsPeriod=14d&yAxis=count%28%29"
    ))
}

/// Ссылка на события этого пользователя в Sentry (без секретного ключа DSN — только хост, проект и фильтр по юзеру).
pub fn user_issues_url_from_dsn(dsn: &Dsn, ad_login: &str) -> Option<String> {
    user_discover_url(&dsn.host, &dsn.project_id, ad_login)
}

/// Конвертирует старую ссылку из пакетов v0.13–v0.14 (`/issues/?project=N&query=user.username%3A...`)
/// в рабочий URL Discover (`/organizations/sentry/explore/discover/homepage/...`).
pub fn upgrade_sentry_url(raw: &str) -> String {
    let s = raw.trim();
    let Some(rest) = s.strip_prefix("https://") else {
        return s.to_string();
    };
    let Some((host, tail)) = rest.split_once("/issues/?") else {
        return s.to_string();
    };
    let mut project = "";
    let mut user = "";
    for pair in tail.split('&') {
        if let Some(v) = pair.strip_prefix("project=") {
            project = v;
        } else if let Some(v) = pair.strip_prefix("query=") {
            user = v
                .strip_prefix("user.username%3A")
                .or_else(|| v.strip_prefix("user.username:"))
                .or_else(|| v.strip_prefix("user.display%3A"))
                .or_else(|| v.strip_prefix("user.display:"))
                .unwrap_or("");
        }
    }
    user_discover_url(host, project, user).unwrap_or_else(|| s.to_string())
}

/// Ссылка на события пользователя в текущем Sentry (для сводки поддержки и `diagnostics.json`).
pub fn user_issues_url(ad_login: &str) -> Option<String> {
    let dsn = active_dsn()?;
    user_issues_url_from_dsn(dsn, ad_login)
}

/// Вырезает потенциальные секреты (Basic/Bearer заголовки, `password=`, `token=`, `user:pass@`) до отправки.
pub fn scrub(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        if !out.is_empty() {
            out.push('\n');
        }
        let mut clean = line.to_string();
        for prefix in ["Basic ", "Bearer ", "basic ", "bearer "] {
            while let Some(i) = clean.find(prefix) {
                let start = i + prefix.len();
                let end = clean[start..]
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                    .map_or(clean.len(), |k| start + k);
                if &clean[start..end] == "[REDACTED]" {
                    break;
                }
                clean.replace_range(start..end, "[REDACTED]");
            }
        }
        for key in ["password=", "passwd=", "token=", "secret=", "api_key="] {
            let low = clean.to_lowercase();
            if let Some(i) = low.find(key) {
                let start = i + key.len();
                let end = clean[start..]
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';'))
                    .map_or(clean.len(), |k| start + k);
                clean.replace_range(start..end, "[REDACTED]");
            }
        }
        // user:pass@host в URL
        if let Some(scheme_pos) = clean.find("://") {
            let after = scheme_pos + 3;
            let host_end = clean[after..]
                .find(|c: char| c.is_whitespace() || c == '/')
                .map_or(clean.len(), |k| after + k);
            if let Some(at) = clean[after..host_end].rfind('@') {
                clean.replace_range(after..after + at, "[REDACTED]");
            }
        }
        out.push_str(&clean);
    }
    out
}

fn new_event_id() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    h.update(
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_le_bytes(),
    );
    let dig = h.finalize();
    let mut id = String::with_capacity(32);
    for b in &dig[..16] {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

/// Собирает тело Sentry Envelope (заголовок конверта + заголовок элемента + JSON события).
pub fn build_envelope(
    dsn: &Dsn,
    surface: &str,
    tag: &str,
    level: &str,
    message: &str,
    backtrace: Option<&str>,
    ad_login: Option<&str>,
) -> Vec<u8> {
    let event_id = new_event_id();
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let env = if crate::VERSION.contains('-') {
        "beta"
    } else {
        "production"
    };
    let platform = if surface == "rust" {
        "rust"
    } else {
        "javascript"
    };
    let clean_msg: String = scrub(message).chars().take(1200).collect();
    let clean_bt = backtrace.map(|b| scrub(b).chars().take(12_000).collect::<String>());

    let mut payload = json!({
        "event_id": event_id,
        "timestamp": now_s,
        "platform": platform,
        "level": level,
        "release": format!("domini-vpn-monitor@{}", crate::VERSION),
        "environment": env,
        "logger": format!("vpn_monitor.{tag}"),
        "message": { "formatted": clean_msg },
        "tags": {
            "surface": surface,
            "component": tag,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "contexts": {
            "app": {
                "app_name": "Domini VPN Monitor",
                "app_version": crate::VERSION,
            },
            "os": {
                "name": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
            }
        },
        "fingerprint": ["{{ default }}", surface, tag],
    });
    if let Some(u) = ad_login.map(str::trim).filter(|s| !s.is_empty()) {
        payload["user"] = json!({ "username": u });
    }
    if let Some(bt) = clean_bt {
        payload["extra"] = json!({ "backtrace": bt });
    }
    let body = payload.to_string();
    let env_head = json!({
        "event_id": event_id,
        "dsn": format!("https://{}@{}/{}", dsn.public_key, dsn.host, dsn.project_id),
    })
    .to_string();
    let item_head = json!({
        "type": "event",
        "content_type": "application/json",
        "length": body.len(),
    })
    .to_string();
    format!("{env_head}\n{item_head}\n{body}\n").into_bytes()
}

struct Limiter {
    sent: VecDeque<Instant>,
    seen: HashMap<String, Instant>,
}

fn allow_send(fingerprint: &str) -> bool {
    static LIM: OnceLock<Mutex<Limiter>> = OnceLock::new();
    let m = LIM.get_or_init(|| {
        Mutex::new(Limiter {
            sent: VecDeque::new(),
            seen: HashMap::new(),
        })
    });
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let hour = Duration::from_secs(3600);
    while g
        .sent
        .front()
        .is_some_and(|t| now.duration_since(*t) > hour)
    {
        g.sent.pop_front();
    }
    if g.sent.len() >= MAX_PER_HOUR {
        return false;
    }
    g.seen.retain(|_, t| now.duration_since(*t) < DEDUP_WINDOW);
    if g.seen.contains_key(fingerprint) {
        return false;
    }
    g.seen.insert(fingerprint.to_string(), now);
    g.sent.push_back(now);
    true
}

fn send_envelope(dsn: &Dsn, payload: Vec<u8>, timeout: Duration) -> Result<u16, String> {
    let agent = crate::net::agent_no_redirect(timeout);
    let req = ureq::http::Request::builder()
        .method("POST")
        .uri(&dsn.endpoint)
        .header("Content-Type", "application/x-sentry-envelope")
        .header("X-Sentry-Auth", dsn.auth_header())
        .body(payload)
        .map_err(|e| e.to_string())?;
    let resp = agent.run(req).map_err(|e| e.to_string())?;
    Ok(resp.status().as_u16())
}

/// Синхронная отправка паники Rust до выхода процесса (таймаут 3 с).
pub fn capture_panic(message: &str, backtrace: &str) {
    let Some(dsn) = active_dsn() else {
        return;
    };
    let ad = crate::creds::load_ad_login();
    let payload = build_envelope(
        dsn,
        "rust",
        "panic",
        "fatal",
        message,
        Some(backtrace),
        ad.as_deref(),
    );
    let _ = send_envelope(dsn, payload, Duration::from_secs(3));
}

/// Асинхронная отправка ошибки (Rust или JS из `window` / `flyout`) с защитой от спама.
pub fn capture_error(surface: &str, tag: &str, level: &str, message: &str) {
    let Some(dsn) = active_dsn() else {
        return;
    };
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return;
    }
    let fp = format!(
        "{surface}:{tag}:{}",
        trimmed.chars().take(120).collect::<String>()
    );
    if !allow_send(&fp) {
        return;
    }
    let surface = surface.to_string();
    let tag = tag.to_string();
    let level = level.to_string();
    let msg = trimmed.to_string();
    std::thread::spawn(move || {
        let ad = crate::creds::load_ad_login();
        let payload = build_envelope(dsn, &surface, &tag, &level, &msg, None, ad.as_deref());
        let _ = send_envelope(dsn, payload, Duration::from_secs(6));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sentry_dsn_and_hides_key_in_debug() {
        let d = Dsn::parse("https://abcdef1234567890@sentry.example.com/18").unwrap();
        assert_eq!(d.endpoint, "https://sentry.example.com/api/18/envelope/");
        assert_eq!(d.project_id, "18");
        assert!(d.auth_header().contains("sentry_key=abcdef1234567890"));
        assert!(!format!("{d:?}").contains("abcdef1234567890"));
        assert!(Dsn::parse("").is_none());
        assert!(Dsn::parse("paste_dsn_here").is_none());
        assert!(Dsn::parse("https://bad/not-a-dsn").is_none());
    }

    #[test]
    fn scrubs_secrets_before_sending() {
        let raw = "Authorization: Basic dXNlcjpwYXNz, Bearer eyJhbGciOiJIUzI1NiJ9 password=MySecret123 https://alice:s3cr3t@jira.corp.dominigames.com/rest";
        let s = scrub(raw);
        assert!(!s.contains("dXNlcjpwYXNz"));
        assert!(!s.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!s.contains("MySecret123"));
        assert!(!s.contains("s3cr3t"));
        assert!(s.contains("[REDACTED]"));
        assert!(s.contains("jira.corp.dominigames.com"));
    }

    #[test]
    fn builds_valid_three_line_envelope() {
        let d = Dsn::parse("https://abc123@sentry.example.com/18").unwrap();
        let env = build_envelope(
            &d,
            "window",
            "js",
            "error",
            "TypeError: x is undefined",
            None,
            Some("i.ivanov"),
        );
        let text = String::from_utf8(env).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let h1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let h2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        let ev: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(h2["type"], "event");
        assert_eq!(h1["event_id"], ev["event_id"]);
        assert_eq!(ev["user"]["username"], "i.ivanov");
        assert_eq!(ev["tags"]["surface"], "window");
        assert_eq!(ev["platform"], "javascript");
        let url = user_issues_url_from_dsn(&d, "Prasolov_Viktor").unwrap();
        assert_eq!(
            url,
            "https://sentry.example.com/organizations/sentry/explore/discover/homepage/?dataset=errors&field=title&field=project&field=user.display&field=timestamp&name=All%20Errors&project=18&query=user.display%3APrasolov_Viktor&queryDataset=error-events&sort=-timestamp&statsPeriod=14d&yAxis=count%28%29"
        );
        assert_eq!(
            upgrade_sentry_url(
                "https://sentry.example.com/issues/?project=18&query=user.username%3APrasolov_Viktor"
            ),
            url
        );
        assert!(!url.contains("abc123"));
    }
}
