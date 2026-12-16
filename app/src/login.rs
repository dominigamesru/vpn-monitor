//! Вход логином AD (v0.3, ADR 0006): проверить логин и пароль на Jira, Confluence и SVN, при успехе — сохранить в
//! Диспетчер учётных данных и, где поддерживается, обменять пароль AD на узкоскоупные токены (Confluence PAT, Jira PAT,
//! GitLab OAuth). HTTP к SVN разрешён ТОЛЬКО при подтверждённом маршруте через VPN. Пароль не пишется ни в лог, ни в API.

use crate::creds::{self, AdCreds};
use crate::probe::base64;
use crate::settings::{AuthKind, Settings};
use crate::{info, warn};
use serde::Serialize;
use std::time::Duration;
use zeroize::Zeroize;

#[derive(Debug, Serialize)]
pub struct ServiceCheck {
    pub service: String,
    /// `ok` — вход принят; `denied` — логин или пароль не подошли; `unreachable` — сервис не ответил.
    pub result: &'static str,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResult {
    pub saved: bool,
    pub login: String,
    pub checks: Vec<ServiceCheck>,
    pub message: String,
}

fn origin(url: &str) -> Option<String> {
    let u: ureq::http::Uri = url.parse().ok()?;
    Some(format!("{}://{}", u.scheme_str()?, u.authority()?))
}

fn check(
    settings: &Settings,
    service: &str,
    url: &str,
    user: &str,
    pass: &str,
    user_field: Option<&str>,
) -> ServiceCheck {
    if let Err(why) = crate::net::check_credential_transport(url, settings) {
        return ServiceCheck {
            service: service.into(),
            result: "unreachable",
            detail: why,
        };
    }
    let agent = crate::net::agent_no_redirect(Duration::from_secs(15));
    let mut raw_creds = format!("{user}:{pass}");
    let mut auth = format!("Basic {}", base64(raw_creds.as_bytes()));
    raw_creds.zeroize();
    let r = agent.get(url).header("Authorization", auth.as_str()).call();
    auth.zeroize();
    let (result, detail) = match r {
        Err(e) => ("unreachable", format!("не ответил: {e}")),
        Ok(mut resp) => {
            let st = resp.status().as_u16();
            let final_uri = ureq::ResponseExt::get_uri(&resp).to_string();
            let who = resp
                .headers()
                .get("X-AUSERNAME")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = if user_field.is_some() {
                resp.body_mut().read_to_string().unwrap_or_default()
            } else {
                String::new()
            };
            let from_json = user_field.and_then(|f| {
                serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v[f].as_str().map(str::to_string))
            });
            let name = who.or(from_json).filter(|n| n != "anonymous");
            match st {
                200..=299 if final_uri.contains("login") => {
                    ("denied", "перенаправил на страницу входа".into())
                }
                200..=299 if user_field.is_some() && name.is_none() => {
                    ("denied", "вход не принят (анонимно)".into())
                }
                200..=299 => (
                    "ok",
                    name.map(|n| format!("вошли как «{n}»"))
                        .unwrap_or_else(|| "вход принят".into()),
                ),
                301 | 302 | 303 | 307 | 308 => ("denied", "перенаправил на страницу входа".into()),
                401 | 403 => ("denied", format!("логин или пароль не подошли (HTTP {st})")),
                _ => ("unreachable", format!("HTTP {st}")),
            }
        }
    };
    ServiceCheck {
        service: service.into(),
        result,
        detail,
    }
}

/// Одноразовый обмен пароля AD на Personal Access Token Atlassian Data Center (`POST /rest/pat/latest/tokens`).
/// Срок жизни токена — 90 дней; при успехе приложение ходит в Confluence/Jira по Bearer-токену, не передавая пароль AD.
fn exchange_atlassian_pat(
    settings: &Settings,
    service: &str,
    base_origin: &str,
    user: &str,
    pass: &str,
) -> Result<String, String> {
    let url = format!(
        "{}/rest/pat/latest/tokens",
        base_origin.trim_end_matches('/')
    );
    if !url.starts_with("https://") {
        return Err("PAT возможен только по HTTPS".into());
    }
    crate::net::check_credential_transport(&url, settings)?;
    let host = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "PC".into());
    let stamp = crate::metrics::now_ms() / 1000 % 100_000;
    let payload = serde_json::json!({
        "name": format!("Domini VPN Monitor ({host}-{stamp})"),
        "expirationDuration": 90
    })
    .to_string();
    let agent = crate::net::agent_no_redirect(Duration::from_secs(15));
    let mut raw_creds = format!("{user}:{pass}");
    let mut auth = format!("Basic {}", base64(raw_creds.as_bytes()));
    raw_creds.zeroize();
    let r = agent
        .post(&url)
        .header("Authorization", auth.as_str())
        .header("Content-Type", "application/json")
        .header("X-Atlassian-Token", "no-check")
        .send(payload.as_bytes());
    auth.zeroize();
    let mut resp = r.map_err(|e| format!("{service} PAT: {e}"))?;
    let st = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if st != 200 && st != 201 {
        return Err(format!("HTTP {st}"));
    }
    let v: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("ответ не JSON: {e}"))?;
    v["rawToken"]
        .as_str()
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "в ответе нет rawToken".into())
}

/// Проверяет логин и пароль на всех сервисах; хоть один принял — сохраняет и пробует обменять на PAT/OAuth токены.
pub fn login(settings: &Settings, user: &str, password: &str) -> LoginResult {
    let user = user.trim();
    let url_of = |kind: AuthKind| {
        settings
            .targets
            .iter()
            .find(|t| t.kind() == kind)
            .map(|t| t.url.clone())
    };
    let jira_origin = url_of(AuthKind::Jira).as_deref().and_then(origin);
    let conf_origin = url_of(AuthKind::Confluence).as_deref().and_then(origin);
    let mut jobs: Vec<(String, String, Option<&str>)> = vec![];
    if let Some(o) = &jira_origin {
        jobs.push((
            "Jira".into(),
            format!("{o}/rest/api/2/myself"),
            Some("name"),
        ));
    }
    if let Some(o) = &conf_origin {
        jobs.push((
            "Confluence".into(),
            format!("{o}/rest/api/user/current"),
            Some("username"),
        ));
    }
    if let Some(u) = url_of(AuthKind::Svn) {
        jobs.push(("SVN".into(), u, None));
    }
    let checks: Vec<ServiceCheck> = std::thread::scope(|sc| {
        let hs: Vec<_> = jobs
            .iter()
            .map(|(s, u, f)| sc.spawn(move || check(settings, s, u, user, password, *f)))
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for c in &checks {
        info!(
            "login",
            "проверка логина AD «{user}» в {}: {} — {}", c.service, c.result, c.detail
        );
    }
    let any_ok = checks.iter().any(|c| c.result == "ok");
    let all_unreachable = checks.iter().all(|c| c.result == "unreachable");
    if !any_ok {
        let message = if all_unreachable {
            "Сервисы не ответили — включите VPN и попробуйте снова. Ничего не сохранено.".into()
        } else {
            "Логин или пароль не подошли. Ничего не сохранено.".into()
        };
        return LoginResult {
            saved: false,
            login: user.into(),
            checks,
            message,
        };
    }
    if let Err(e) = creds::save_ad(&AdCreds {
        login: user.into(),
        password: password.into(),
    }) {
        return LoginResult {
            saved: false,
            login: user.into(),
            checks,
            message: e,
        };
    }
    info!(
        "login",
        "логин AD «{user}» сохранён в Диспетчере учётных данных"
    );
    crate::domini::reset_cache();
    let _ = crate::domini::register_consumer();
    let mut message =
        "Вход сохранён в Диспетчере учётных данных Windows. Проверки идут с ним.".to_string();
    let mut pats = vec![];
    if let Some(o) = &conf_origin
        && checks
            .iter()
            .any(|c| c.service == "Confluence" && c.result == "ok")
        && creds::load_confluence_pat().is_none()
    {
        match exchange_atlassian_pat(settings, "Confluence", o, user, password) {
            Ok(mut tok) => {
                if creds::save_confluence_pat(&tok).is_ok() {
                    let _ = crate::domini::set_corp_secret(
                        "CONFLUENCE_TOKEN",
                        &tok,
                        "token",
                        "confluence",
                    );
                    info!("login", "Confluence: получен PAT-токен на 90 дней");
                    pats.push("Confluence");
                }
                tok.zeroize();
            }
            Err(e) => info!(
                "login",
                "Confluence PAT недоступен ({e}) — работаем через AD по HTTPS"
            ),
        }
    }
    if let Some(o) = &jira_origin
        && checks
            .iter()
            .any(|c| c.service == "Jira" && c.result == "ok")
        && creds::load_jira_pat().is_none()
    {
        match exchange_atlassian_pat(settings, "Jira", o, user, password) {
            Ok(mut tok) => {
                if creds::save_jira_pat(&tok).is_ok() {
                    let _ = crate::domini::set_corp_secret("JIRA_TOKEN", &tok, "token", "jira");
                    info!("login", "Jira: получен PAT-токен на 90 дней");
                    pats.push("Jira");
                }
                tok.zeroize();
            }
            Err(e) => info!(
                "login",
                "Jira PAT недоступен ({e}) — работаем через AD по HTTPS"
            ),
        }
    }
    if !pats.is_empty() {
        message += &format!(" Получены PAT-токены: {}.", pats.join(", "));
    }
    if let Some(cfg) = &settings.gitlab_oauth {
        match crate::gitlab::login(cfg, user, password) {
            Ok(()) => message += " GitLab: получен токен только на чтение.",
            Err(e) => {
                warn!("login", "GitLab по паролю AD: {e}");
                message += &format!(" GitLab по паролю AD не вышел ({e}) — нужен GITLAB_TOKEN.");
            }
        }
    }
    LoginResult {
        saved: true,
        login: user.into(),
        checks,
        message,
    }
}

/// Результат входа AD в режиме тихой CLI-настройки (`--setup`).
#[derive(Debug, Serialize)]
pub struct SetupLoginResult {
    pub saved: bool,
    pub verified: bool,
    pub login: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub checks: Vec<ServiceCheck>,
    pub message: String,
}

/// Вход AD для тихого установщика/настройщика `--setup`:
/// - если офисные сервисы доступны и приняли пароль → сохраняет + меняет на PAT/OAuth (`verified: true`);
/// - если сервисы недоступны (например, VPN ещё не включён) → сохраняет логин/пароль в Диспетчер учётных данных
///   Windows и возвращает предупреждение (`saved: true, verified: false, warning: Some(...)`);
/// - если сервер явно отклонил пароль (401/403) → не сохраняет, чтобы не заблокировать учётку AD, и возвращает предупреждение.
pub fn login_for_setup(
    settings: &Settings,
    user: &str,
    password: &str,
    skip_verify: bool,
) -> SetupLoginResult {
    let user = user.trim();
    if user.is_empty() || password.is_empty() {
        return SetupLoginResult {
            saved: false,
            verified: false,
            login: user.into(),
            warning: Some("Пустой логин или пароль AD — вход пропущен.".into()),
            checks: vec![],
            message: "Нужны непустые login и password.".into(),
        };
    }
    if skip_verify {
        return match creds::save_ad(&AdCreds {
            login: user.into(),
            password: password.into(),
        }) {
            Ok(()) => {
                info!(
                    "login",
                    "логин AD «{user}» сохранён без проверки (--skip-login-check)"
                );
                let w = "Проверка AD пропущена (--skip-login-check) — логин и пароль сохранены в Диспетчер учётных данных Windows.".to_string();
                SetupLoginResult {
                    saved: true,
                    verified: false,
                    login: user.into(),
                    warning: Some(w.clone()),
                    checks: vec![],
                    message: w,
                }
            }
            Err(e) => SetupLoginResult {
                saved: false,
                verified: false,
                login: user.into(),
                warning: Some(format!("Не удалось сохранить логин AD: {e}")),
                checks: vec![],
                message: e,
            },
        };
    }

    let r = login(settings, user, password);
    if r.saved {
        return SetupLoginResult {
            saved: true,
            verified: true,
            login: r.login,
            warning: None,
            checks: r.checks,
            message: r.message,
        };
    }

    let all_unreachable =
        !r.checks.is_empty() && r.checks.iter().all(|c| c.result == "unreachable");
    if all_unreachable {
        return match creds::save_ad(&AdCreds {
            login: user.into(),
            password: password.into(),
        }) {
            Ok(()) => {
                let w = "Сервисы офиса сейчас недоступны (VPN выключен?) — логин и пароль AD сохранены в Диспетчер учётных данных без проверки.".to_string();
                warn!("login", "{w}");
                SetupLoginResult {
                    saved: true,
                    verified: false,
                    login: r.login,
                    warning: Some(w.clone()),
                    checks: r.checks,
                    message: w,
                }
            }
            Err(e) => SetupLoginResult {
                saved: false,
                verified: false,
                login: r.login,
                warning: Some(format!("Не удалось сохранить логин AD: {e}")),
                checks: r.checks,
                message: e,
            },
        };
    }

    let w = "Сервер отклонил логин/пароль AD — пароль не сохранён, чтобы не заблокировать учётную запись.".to_string();
    warn!("login", "{w}");
    SetupLoginResult {
        saved: false,
        verified: false,
        login: r.login,
        warning: Some(w),
        checks: r.checks,
        message: r.message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_of_urls() {
        assert_eq!(
            origin("https://jira.corp.x.com/rest/api/2/myself").as_deref(),
            Some("https://jira.corp.x.com")
        );
        assert_eq!(
            origin("http://svn.corp.x.com:8080/svn/a").as_deref(),
            Some("http://svn.corp.x.com:8080")
        );
    }

    #[test]
    fn nothing_saved_when_unreachable() {
        let mut s = Settings::embedded();
        for t in &mut s.targets {
            t.url = "http://127.0.0.1:9/x".into(); // порт discard: соединение отклонено
        }
        let r = login(&s, "u", "p");
        assert!(!r.saved);
        assert!(r.message.contains("VPN"));
    }
}
