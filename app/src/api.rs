//! Локальный HTTP API и окно в браузере (R7, ADR 0005, ADR 0026). Только `127.0.0.1`, порт 5151; занят — следующий,
//! до 10 попыток. Все маршруты `/api/*` (кроме публичной справки `GET /api/help` и публичного read-only статуса
//! `GET/OPTIONS /api/public/status` с белым списком CORS) и `POST /mcp` защищены постоянным пользовательским
//! Bearer-токеном из `%LOCALAPPDATA%\DominiVPNMonitor\api.token` (`Authorization: Bearer <token>` или
//! `X-Domini-Token: <token>`). Заголовок `Host` проверяется строго на локальный порт.

use crate::app::{Cmd, SharedRef, lock};
use crate::win;
use serde_json::{Value, json};
use std::io::Read;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::UNIX_EPOCH;
use tiny_http::{Header, Method, Request, Response, Server};
use vpn_monitor::metrics::local_day_start;
use vpn_monitor::probe::ProbeResult;
use vpn_monitor::secrets::Secrets;
use vpn_monitor::{VERSION, diag, error, info, log, warn};

const PAGE: &str = include_str!("../web/index.html");
const HELP: &str = include_str!("../web/api-help.md");
const FLYOUT: &str = include_str!("../web/flyout.html");
const ADMIN_HEURISTICS: &str = include_str!("../web/admin-heuristics.html");
const ADMIN_ARCHITECTURE: &str = include_str!("../../docs/architecture.html");
const POPPER: &str = include_str!("../web/vendor/popper.min.js");
const TIPPY: &str = include_str!("../web/vendor/tippy.min.js");
const TIPPY_CSS: &str = include_str!("../web/vendor/tippy.css");
const CHANGELOG: &str = include_str!("../CHANGELOG.md");
pub const BASE_PORT: u16 = 5151;

/// Поднимает сервер в фоне; возвращает красивый локальный адрес окна (`domini-vpn.localhost`, RFC 6761).
pub fn start(
    shared: SharedRef,
    cmd: Sender<Cmd>,
    update_now: Sender<()>,
) -> Result<String, String> {
    let dir = lock(&shared).dir.clone();
    init_api_token(&dir);
    let mut last_err = String::new();
    for port in BASE_PORT..BASE_PORT + 10 {
        match Server::http(("127.0.0.1", port)) {
            Ok(server) => {
                let url = format!("http://domini-vpn.localhost:{port}/");
                std::thread::spawn(move || serve(server, port, shared, cmd, update_now));
                return Ok(url);
            }
            Err(e) => last_err = format!("порт {port}: {e}"),
        }
    }
    Err(format!(
        "порты {BASE_PORT}–{} заняты ({last_err})",
        BASE_PORT + 9
    ))
}

fn serve(server: Server, port: u16, shared: SharedRef, cmd: Sender<Cmd>, update_now: Sender<()>) {
    serve_each(server, move |req| {
        if let Err(e) = handle(req, port, &shared, &cmd, &update_now) {
            error!("api", "{e}");
        }
    });
}

/// Постоянный пользовательский Bearer-токен из `%LOCALAPPDATA%\DominiVPNMonitor\api.token` (ADR 0026).
static API_TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn init_api_token(dir: &Path) -> &'static str {
    API_TOKEN.get_or_init(|| vpn_monitor::creds::load_or_create_api_token(dir))
}

fn api_token() -> &'static str {
    API_TOKEN.get_or_init(vpn_monitor::creds::generate_api_token)
}

fn has_valid_bearer(req: &Request) -> bool {
    header(req, "Authorization")
        .as_deref()
        .and_then(vpn_monitor::creds::extract_bearer)
        .is_some_and(|t| vpn_monitor::creds::ct_eq(t.as_bytes(), api_token().as_bytes()))
}

fn has_valid_domini_token(req: &Request) -> bool {
    header(req, "X-Domini-Token")
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| vpn_monitor::creds::ct_eq(t.as_bytes(), api_token().as_bytes()))
}

fn unauthorized_resp(port: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    json_resp(
        &json!({
            "error": "требуется Bearer-токен (Authorization: Bearer <token>)",
            "token_file": "%LOCALAPPDATA%\\DominiVPNMonitor\\api.token",
            "docs": format!("http://127.0.0.1:{port}/api/help"),
            "llms": format!("http://127.0.0.1:{port}/llms.txt"),
        }),
        401,
    )
    .with_header(hdr(
        b"WWW-Authenticate",
        b"Bearer realm=\"domini-vpn-monitor\"",
    ))
}

fn inject_token(html: &str) -> String {
    let tag = format!("<meta name=\"vpnmon-token\" content=\"{}\">", api_token());
    if let Some(pos) = html.find("<head>") {
        let mut out = String::with_capacity(html.len() + tag.len() + 1);
        out.push_str(&html[..pos + 6]);
        out.push_str(&tag);
        out.push_str(&html[pos + 6..]);
        out
    } else {
        format!("{tag}{html}")
    }
}

/// Ограничиваем число одновременных потоков локального сервера (защита от DoS).
const MAX_INFLIGHT: usize = 32;

/// Каждый запрос — в своём потоке: долгий (проверка обновлений, сводка с клиентами VPN) не держит остальные —
/// иначе окно и меню во время проверки ждали /api/state и стояли пустыми (до 0.7.1). Тест `slow_request_does_not_block`.
fn serve_each<F: Fn(Request) + Send + Sync + 'static>(server: Server, f: F) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let f = std::sync::Arc::new(f);
    let inflight = std::sync::Arc::new(AtomicUsize::new(0));
    for req in server.incoming_requests() {
        if inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
            let _ = req.respond(json_resp(&json!({"error": "слишком много запросов"}), 503));
            continue;
        }
        inflight.fetch_add(1, Ordering::Relaxed);
        let f = f.clone();
        let inf = inflight.clone();
        std::thread::spawn(move || {
            f(req);
            inf.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

fn header(req: &Request, name: &'static str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_string())
}

fn hdr(name: &'static [u8], val: &'static [u8]) -> Header {
    Header::from_bytes(name, val).expect("валидный заголовок")
}

fn ctype(v: &str) -> Header {
    Header::from_bytes(&b"Content-Type"[..], v.as_bytes()).expect("валидный заголовок")
}

/// Страницы и библиотеки встроены в exe: кеш WebView2 и браузера не должен показывать прошлую версию после
/// обновления (папка данных WebView2 одна на все версии).
fn no_store() -> Header {
    hdr(b"Cache-Control", b"no-store")
}

fn html_resp(html: String) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(html)
        .with_header(ctype("text/html; charset=utf-8"))
        .with_header(no_store())
        .with_header(hdr(b"X-Frame-Options", b"DENY"))
        .with_header(hdr(b"X-Content-Type-Options", b"nosniff"))
        .with_header(hdr(b"Referrer-Policy", b"no-referrer"))
        .with_header(hdr(
            b"Content-Security-Policy",
            b"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ))
}

fn json_resp(v: &Value, code: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(v.to_string())
        .with_status_code(code)
        .with_header(ctype("application/json; charset=utf-8"))
        .with_header(no_store())
        .with_header(hdr(b"X-Content-Type-Options", b"nosniff"))
        .with_header(hdr(b"Referrer-Policy", b"no-referrer"))
}

fn handle(
    mut req: Request,
    port: u16,
    shared: &SharedRef,
    cmd: &Sender<Cmd>,
    update_now: &Sender<()>,
) -> Result<(), String> {
    let host = header(&req, "Host").unwrap_or_default();
    if host != format!("127.0.0.1:{port}")
        && host != format!("localhost:{port}")
        && host != format!("domini-vpn.localhost:{port}")
    {
        return req
            .respond(json_resp(&json!({"error": "bad host"}), 403))
            .map_err(|e| e.to_string());
    }
    let method = req.method().clone();
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
    if method == Method::Post && path == "/mcp" {
        // MCP-клиенты (Claude Code, Desktop, Antigravity, Codex): Origin только локальный, JSON и Bearer-токен (ADR 0026)
        let origin = header(&req, "Origin");
        let ct = header(&req, "Content-Type").unwrap_or_default();
        if !vpn_monitor::mcp::origin_allowed(origin.as_deref()) || !ct.contains("application/json")
        {
            return req
                .respond(json_resp(&json!({"error": "MCP: только локальные клиенты, Content-Type: application/json"}), 403))
                .map_err(|e| e.to_string());
        }
        if !has_valid_bearer(&req) && !has_valid_domini_token(&req) {
            return req
                .respond(unauthorized_resp(port))
                .map_err(|e| e.to_string());
        }
        let mut body = String::new();
        let _ = req.as_reader().take(256 * 1024).read_to_string(&mut body);
        // vpn_check ждёт проверку до минуты — отвечаем из своего потока, чтобы окно и API не замирали
        let data = McpData {
            shared: shared.clone(),
            cmd: cmd.clone(),
            port,
        };
        std::thread::spawn(move || {
            let resp = match vpn_monitor::mcp::handle_body(&body, &data) {
                Ok(Some(v)) => json_resp(&v, 200),
                Ok(None) => Response::from_string(String::new()).with_status_code(202),
                Err(e) => json_resp(&e, 400),
            };
            let _ = req.respond(resp);
        });
        return Ok(());
    }
    // Публичный read-only статус VPN для доверенных внутренних веб-приложений (без Bearer-токена, #62).
    if path == "/api/public/status" {
        return handle_public_status(req, shared);
    }
    // Все эндпоинты `/api/*`, кроме публичной статической справки `GET /api/help` и `GET /api/public/status`, требуют Bearer-токен (ADR 0026).
    let is_protected_api =
        path.starts_with("/api/") && !(method == Method::Get && path == "/api/help");
    let is_bearer = has_valid_bearer(&req);
    let is_ui_tok = has_valid_domini_token(&req);
    if is_protected_api && !is_bearer && !is_ui_tok {
        return req
            .respond(unauthorized_resp(port))
            .map_err(|e| e.to_string());
    }
    // Для запросов без Bearer-заголовка (например, через X-Domini-Token из UI) на мутирующих методах сохраняем проверку CSRF-заголовка
    if method != Method::Get
        && !is_bearer
        && header(&req, "X-Domini-VPN-Monitor").as_deref() != Some("1")
        && header(&req, "X-VPN-Monitor").as_deref() != Some("1")
    {
        return req
            .respond(json_resp(
                &json!({"error": "нужен заголовок X-Domini-VPN-Monitor: 1 или Authorization: Bearer <token>"}),
                403,
            ))
            .map_err(|e| e.to_string());
    }
    if method == Method::Post && path == "/api/admin/bundles/upload" {
        if !lock(shared).admin.is_admin {
            return req
                .respond(json_resp(
                    &json!({"error": "требуются права администратора"}),
                    403,
                ))
                .map_err(|e| e.to_string());
        }
        let fname = header(&req, "X-Bundle-Name")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| vpn_monitor::bundle::BUNDLE_FILENAME.to_string());
        let mut raw = Vec::new();
        let _ = req
            .as_reader()
            .take(20 * 1024 * 1024 + 1)
            .read_to_end(&mut raw);
        let resp = if raw.len() > 20 * 1024 * 1024 {
            json_resp(&json!({"error": "файл больше 20 МБ"}), 413)
        } else {
            let id = format!("b{:x}", vpn_monitor::metrics::now_ms());
            match vpn_monitor::bundle::parse_zip(&raw, id, "upload", &fname, None, None, None) {
                Ok(parsed) => {
                    let out = serde_json::to_value(&parsed).unwrap_or(Value::Null);
                    crate::app::store_admin_bundle(shared, parsed);
                    json_resp(&out, 200)
                }
                Err(e) => json_resp(&json!({"error": e}), 400),
            }
        };
        return req.respond(resp).map_err(|e| e.to_string());
    }
    if method == Method::Post && path == "/api/admin/check" {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let st = crate::app::run_admin_ldap_check(&shared);
            let group_dn = lock(&shared).settings.admin_group_dn.clone();
            let _ = req.respond(json_resp(
                &json!({
                    "is_admin": st.is_admin,
                    "checked_at_ms": st.checked_at_ms,
                    "login": st.login,
                    "error": st.error,
                    "group_dn": group_dn,
                }),
                200,
            ));
        });
        return Ok(());
    }
    if method == Method::Get && path == "/api/admin/tickets" {
        if !lock(shared).admin.is_admin {
            return req
                .respond(json_resp(
                    &json!({"ok": false, "no_permission": true, "error": "требуются права администратора"}),
                    403,
                ))
                .map_err(|e| e.to_string());
        }
        let include_closed = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("include_closed="))
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let limit = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("limit="))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(30)
            .clamp(1, 100);
        let shared = shared.clone();
        std::thread::spawn(move || {
            let out = admin_jira_tickets(&shared, include_closed, limit);
            let _ = req.respond(json_resp(&out, 200));
        });
        return Ok(());
    }
    let mut body = String::new();
    if method == Method::Post {
        let _ = req.as_reader().take(64 * 1024).read_to_string(&mut body);
    }
    if method == Method::Post && path == "/api/admin/tickets/inspect" {
        if !lock(shared).admin.is_admin {
            return req
                .respond(json_resp(
                    &json!({"ok": false, "no_permission": true, "error": "требуются права администратора"}),
                    403,
                ))
                .map_err(|e| e.to_string());
        }
        let shared = shared.clone();
        std::thread::spawn(move || {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let key = v["key"]
                .as_str()
                .or_else(|| v["ticket_key"].as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let open = v["open_browser"].as_bool().unwrap_or(false);
            let out = admin_inspect_jira_ticket(&shared, port, &key, open, true);
            let _ = req.respond(json_resp(&out, 200));
        });
        return Ok(());
    }
    if method == Method::Post && path == "/api/admin/uac-snapshot" {
        if !lock(shared).admin.is_admin {
            return req
                .respond(json_resp(
                    &json!({"ok": false, "no_permission": true, "error": "требуются права администратора"}),
                    403,
                ))
                .map_err(|e| e.to_string());
        }
        let shared = shared.clone();
        std::thread::spawn(move || {
            let dir = lock(&shared).dir.clone();
            let resp = match vpn_monitor::deep_diag::run_uac_snapshot(&dir) {
                Ok(v) => json!({"ok": true, "snapshot": v}),
                Err(e) => json!({"ok": false, "error": e}),
            };
            let _ = req.respond(json_resp(&resp, 200));
        });
        return Ok(());
    }
    if method == Method::Get && path == "/api/deep-diag" {
        let st = deep_diag_state(shared);
        return req.respond(json_resp(&st, 200)).map_err(|e| e.to_string());
    }
    if method == Method::Post && path == "/api/deep-diag/start" {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let st = start_deep_diag(&shared, &v);
            let _ = req.respond(json_resp(&st, 200));
        });
        return Ok(());
    }
    if method == Method::Post && path == "/api/deep-diag/stop" {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let send_now = v["send_now"].as_bool().unwrap_or(false);
            let st = stop_deep_diag(&shared, send_now);
            let _ = req.respond(json_resp(&st, 200));
        });
        return Ok(());
    }
    if method == Method::Post && path == "/api/tickets" {
        // обновить статусы заявок сейчас (сеть, до 20 с на заявку) — из своего потока
        let shared = shared.clone();
        std::thread::spawn(move || {
            let (dir, url) = {
                let sh = lock(&shared);
                (sh.dir.clone(), sh.settings.support_url.clone())
            };
            let err = match (
                vpn_monitor::jsm::parse_portal(&url),
                vpn_monitor::creds::load_ad(),
            ) {
                (Some(p), Some(ad)) => {
                    vpn_monitor::jsm::refresh_statuses(&dir, &p, &ad.login, &ad.password).1
                }
                (None, _) => Some("адрес поддержки — не портал Jira Service Desk".into()),
                (_, None) => Some("войдите с учётной записью AD".into()),
            };
            let _ = req.respond(json_resp(
                &json!({"tickets": vpn_monitor::jsm::load_tickets(&dir), "error": err}),
                200,
            ));
        });
        return Ok(());
    }
    if method == Method::Post && path == "/api/support" {
        // заявка в Jira Service Desk (ADR 0013): сеть до 30 с на запрос — отвечаем из своего потока
        let shared = shared.clone();
        std::thread::spawn(move || {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let resp = match support_create(&shared, &v) {
                Ok(c) => json_resp(&json!({"created": c}), 200),
                Err(e) => json_resp(&json!({"error": e}), 200),
            };
            let _ = req.respond(resp);
        });
        return Ok(());
    }
    if method == Method::Post && path == "/api/credentials/prompt" {
        // Вызов нативного системного окна ОС через `domini ad login --prompt --json` (#65)
        let shared = shared.clone();
        let cmd = cmd.clone();
        std::thread::spawn(move || {
            let resp = match vpn_monitor::domini::prompt_ad_login() {
                Ok(r) => {
                    if r.saved {
                        os_facts_reset();
                        lock(&shared).store.set_login(&r.login);
                        let _ = cmd.send(Cmd::CheckNow);
                        let sh_adm = shared.clone();
                        std::thread::spawn(move || {
                            crate::app::run_admin_ldap_check(&sh_adm);
                        });
                    }
                    json_resp(&serde_json::to_value(&r).unwrap_or(Value::Null), 200)
                }
                Err(e) => json_resp(
                    &json!({"saved": false, "cancelled": false, "error_code": "prompt_unavailable", "login": "", "message": e}),
                    200,
                ),
            };
            let _ = req.respond(resp);
        });
        return Ok(());
    }
    if method == Method::Post && path == "/api/credentials" {
        // проверка логина на сервисах — до ~15 с; отвечаем из своего потока, чтобы окно не замирало
        let shared = shared.clone();
        let cmd = cmd.clone();
        std::thread::spawn(move || {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let (login, password) = (
                v["login"].as_str().unwrap_or("").trim().to_string(),
                v["password"].as_str().unwrap_or("").to_string(),
            );
            let resp = if login.is_empty() || password.is_empty() {
                json_resp(
                    &json!({"saved": false, "message": "Введите логин и пароль AD."}),
                    400,
                )
            } else {
                let settings = lock(&shared).settings.clone();
                let r = vpn_monitor::login::login(&settings, &login, &password);
                if r.saved {
                    os_facts_reset();
                    lock(&shared).store.set_login(&r.login);
                    let _ = cmd.send(Cmd::CheckNow);
                    let sh_adm = shared.clone();
                    std::thread::spawn(move || {
                        crate::app::run_admin_ldap_check(&sh_adm);
                    });
                }
                json_resp(&serde_json::to_value(&r).unwrap_or(Value::Null), 200)
            };
            let _ = req.respond(resp);
        });
        return Ok(());
    }

    if path == "/flyout" || path.starts_with("/vendor/") {
        info!("api", "{method} {path}");
    }
    let resp = match (&method, path) {
        (Method::Get, "/") | (Method::Get, "/index.html") => html_resp(inject_token(PAGE)),
        (Method::Get, "/flyout") => html_resp(inject_token(FLYOUT)),
        (Method::Get, "/admin/heuristics") => {
            if lock(shared).admin.is_admin {
                html_resp(inject_token(ADMIN_HEURISTICS))
            } else {
                admin_denied_html()
            }
        }
        (Method::Get, "/admin/architecture") => {
            if lock(shared).admin.is_admin {
                html_resp(inject_token(ADMIN_ARCHITECTURE))
            } else {
                admin_denied_html()
            }
        }
        (Method::Get, "/api/admin/status") => {
            let sh = lock(shared);
            json_resp(
                &json!({
                    "is_admin": sh.admin.is_admin,
                    "checked_at_ms": sh.admin.checked_at_ms,
                    "login": sh.admin.login,
                    "error": sh.admin.error,
                    "group_dn": sh.settings.admin_group_dn,
                }),
                200,
            )
        }
        (Method::Get, "/api/admin/bundles") => {
            let sh = lock(shared);
            if !sh.admin.is_admin {
                json_resp(&json!({"error": "требуются права администратора"}), 403)
            } else {
                let items: Vec<Value> = sh
                    .admin_bundles
                    .iter()
                    .map(vpn_monitor::bundle::summary_item)
                    .collect();
                json_resp(&json!({"bundles": items}), 200)
            }
        }
        (Method::Get, p) if p.starts_with("/api/admin/bundles/") => {
            let sh = lock(shared);
            if !sh.admin.is_admin {
                json_resp(&json!({"error": "требуются права администратора"}), 403)
            } else {
                let id = p.trim_start_matches("/api/admin/bundles/");
                match sh.admin_bundles.iter().find(|b| b.id == id) {
                    Some(b) => json_resp(&serde_json::to_value(b).unwrap_or(Value::Null), 200),
                    None => json_resp(&json!({"error": "пакет не найден"}), 404),
                }
            }
        }
        (Method::Post, "/api/admin/bundles/self") => {
            if !lock(shared).admin.is_admin {
                json_resp(&json!({"error": "требуются права администратора"}), 403)
            } else {
                let zip =
                    support_bundle_zip(shared, None, None, &["diagnostics", "log", "metrics"]);
                let id = format!("self{:x}", vpn_monitor::metrics::now_ms());
                let fname = current_bundle_filename();
                match vpn_monitor::bundle::parse_zip(
                    &zip,
                    id,
                    "self",
                    &fname,
                    None,
                    None,
                    Some("Снимок этого компьютера".into()),
                ) {
                    Ok(parsed) => {
                        let out = serde_json::to_value(&parsed).unwrap_or(Value::Null);
                        crate::app::store_admin_bundle(shared, parsed);
                        json_resp(&out, 200)
                    }
                    Err(e) => json_resp(&json!({"error": e}), 500),
                }
            }
        }
        (Method::Post, "/api/admin/inspect") => {
            if !lock(shared).admin.is_admin {
                json_resp(&json!({"error": "требуются права администратора"}), 403)
            } else {
                let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let p = v["path"].as_str().unwrap_or("").trim();
                let tk = v["ticket_key"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let tu = v["ticket_url"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let ti = v["title"].as_str().map(str::trim).filter(|s| !s.is_empty());
                let open = v["open_browser"].as_bool().unwrap_or(true);
                match inspect_bundle_local(shared, port, p, tk, tu, ti, open) {
                    Ok(res) => json_resp(&res, 200),
                    Err(e) => json_resp(&json!({"error": e}), 400),
                }
            }
        }
        (Method::Get, "/llms.txt") => Response::from_string(vpn_monitor::mcp::llms_txt(
            &format!("http://127.0.0.1:{port}"),
            VERSION,
        ))
        .with_header(ctype("text/markdown; charset=utf-8"))
        .with_header(no_store()),
        (Method::Get, "/vendor/popper.min.js") => Response::from_string(POPPER)
            .with_header(ctype("text/javascript; charset=utf-8"))
            .with_header(no_store()),
        (Method::Get, "/vendor/tippy.min.js") => Response::from_string(TIPPY)
            .with_header(ctype("text/javascript; charset=utf-8"))
            .with_header(no_store()),
        (Method::Get, "/vendor/tippy.css") => Response::from_string(TIPPY_CSS)
            .with_header(ctype("text/css; charset=utf-8"))
            .with_header(no_store()),
        (Method::Get, "/domini-logo.ico") => Response::from_data(vpn_monitor::icon::logo_ico())
            .with_header(ctype("image/x-icon"))
            .with_header(no_store()),
        (Method::Get, "/favicon.ico") => {
            // тот же значок, что в трее, с текущим статусом
            let sh = lock(shared);
            let (badge, color) = sh
                .snapshot
                .as_ref()
                .map(|s| (s.verdict.badge, s.verdict.color))
                .unwrap_or((
                    vpn_monitor::score::Badge::Unknown,
                    vpn_monitor::score::Color::Gray,
                ));
            let world_warn = sh
                .snapshot
                .as_ref()
                .is_some_and(|s| s.world_warning.is_some());
            let ico = vpn_monitor::icon::to_ico(&vpn_monitor::icon::render_full(
                badge,
                color,
                sh.checking,
                world_warn,
            ));
            Response::from_data(ico)
                .with_header(ctype("image/x-icon"))
                .with_header(
                    Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).expect("заголовок"),
                )
        }
        (Method::Get, "/mcp") => json_resp(
            &json!({
                "error": "MCP: только POST (Streamable HTTP без SSE) с заголовком Authorization: Bearer <token>",
                "token_file": "%LOCALAPPDATA%\\DominiVPNMonitor\\api.token",
                "llms": format!("http://127.0.0.1:{port}/llms.txt"),
            }),
            405,
        ),
        (Method::Get, "/api/help") => {
            Response::from_string(HELP.replace("{port}", &port.to_string()))
                .with_header(ctype("text/markdown; charset=utf-8"))
        }
        (Method::Get, "/api/state") => {
            let t0 = std::time::Instant::now();
            let v = state(shared);
            let took = t0.elapsed().as_millis();
            if took > 1000 {
                warn!("api", "/api/state ответил за {took} мс — окно и меню ждали");
            }
            json_resp(&v, 200)
        }
        // 0.9.11: ошибка отрисовки окна — одной строкой в лог (без данных страницы, только текст ошибки) + Sentry
        (Method::Post, "/api/client-log") => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let msg: String = v["msg"].as_str().unwrap_or("").chars().take(600).collect();
            if !msg.is_empty() {
                warn!("window", "{msg}");
                vpn_monitor::telemetry::capture_error("window", "js", "error", &msg);
            }
            json_resp(&json!({"ok": true}), 200)
        }
        (Method::Get, "/api/history") => {
            let range = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("range="))
                .unwrap_or("day");
            json_resp(&history(shared, range), 200)
        }
        (Method::Get, "/api/issues") => {
            let range = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("range="))
                .unwrap_or("month");
            let include_local = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("include_local="))
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true);
            let rep = build_issues_report(shared, Some(port), range, include_local);
            json_resp(&serde_json::to_value(&rep).unwrap_or(Value::Null), 200)
        }
        (Method::Get, "/api/vpn-clients") => json_resp(&vpn_clients_api(shared), 200),
        (Method::Get, "/api/security") => {
            let fresh = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("fresh="))
                .is_some_and(|v| v == "true" || v == "1");
            let rep = ensure_security(shared, fresh);
            json_resp(&serde_json::to_value(&rep).unwrap_or(Value::Null), 200)
        }
        (Method::Get, "/api/antiviruses") => {
            let fresh = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("fresh="))
                .is_some_and(|v| v == "true" || v == "1");
            json_resp(&antiviruses_api(shared, fresh), 200)
        }
        (Method::Post, "/api/check") => {
            let busy = lock(shared).checking;
            // 0.9.9: {"watch": true} — «Обновить» в «Подключении по сервисам»: не ответившим — джоба «сообщу, когда
            // ответит»
            if serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["watch"].as_bool())
                == Some(true)
            {
                lock(shared).watch_next = true;
            }
            if !busy {
                info!("api", "проверка по запросу из окна/API");
                let _ = cmd.send(Cmd::CheckNow);
            }
            json_resp(&json!({"started": !busy, "checking": true}), 202)
        }
        (Method::Post, "/api/update") => {
            // {"install": true} — поставить сейчас; без него — только узнать, есть ли обновление (ответ на месте)
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let (base, channel) = {
                let sh = lock(shared);
                (
                    sh.settings.release_base_url.clone(),
                    sh.prefs.channel.clone(),
                )
            };
            if v["install"].as_bool() == Some(true) {
                info!("api", "установка обновления по запросу");
                lock(shared).install_now = true;
                let _ = update_now.send(());
                json_resp(&json!({"installing": true}), 202)
            } else {
                match vpn_monitor::update::fetch_channel_version(&base, &channel) {
                    Ok(latest) => {
                        info!(
                            "api",
                            "проверка обновления: канал {channel}, последняя {latest}"
                        );
                        lock(shared).latest = Some(latest.clone());
                        json_resp(
                            &json!({"current": VERSION, "latest": latest, "channel": channel,
                            "available": vpn_monitor::update::needs_update(VERSION, &latest)}),
                            200,
                        )
                    }
                    Err(e) => json_resp(
                        &json!({"current": VERSION, "channel": channel, "error": e}),
                        200,
                    ),
                }
            }
        }
        (Method::Get, "/api/summary") => {
            Response::from_string(summary(shared)).with_header(ctype("text/plain; charset=utf-8"))
        }
        (Method::Post, "/api/quit") => {
            info!(
                "api",
                "скрытие иконки в трее по запросу из окна (фоновый сервис продолжает работать)"
            );
            win::signal_hide_tray();
            json_resp(&json!({"ok": true, "service_running": true}), 200)
        }
        (Method::Post, "/api/uninstall") => {
            // убрать автозапуск сервиса и трея, запись Add/Remove Programs, вход AD, ярлык и exe; историю и тикеты сохранить,
            // но пометить uninstalled=true, чтобы при повторной установке запустился мастер настройки
            let dir = lock(shared).dir.clone();
            info!(
                "api",
                "удаление VPN Monitor с этого компьютера (история и тикеты сохранены)"
            );
            let _ = win::service_autostart_remove();
            let _ = win::autostart_remove();
            let _ = vpn_monitor::domini::unregister_consumer();
            let _ = win::desktop_shortcut_remove();
            let _ = win::start_menu_shortcut_remove();
            let _ = vpn_monitor::creds::delete_ad();
            let _ = win::unregister_uninstall();
            let _ = win::unregister_notifications();
            win::remove_install_owner();
            win::mark_uninstalled(&dir);
            win::schedule_exe_delete(&dir);
            win::signal_quit();
            json_resp(&json!({"ok": true}), 200)
        }
        (Method::Get, "/api/changes") => {
            Response::from_string(CHANGELOG).with_header(ctype("text/markdown; charset=utf-8"))
        }
        (Method::Get, "/api/credentials") => json_resp(&credentials(), 200),
        (Method::Get, "/api/prefs") => json_resp(
            &serde_json::to_value(&lock(shared).prefs).unwrap_or(Value::Null),
            200,
        ),
        (Method::Post, "/api/prefs") => {
            // меняем только известные поля и только допустимыми значениями
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let mut sh = lock(shared);
            if let Some(view) = v["view"]
                .as_str()
                .filter(|x| vpn_monitor::prefs::VIEWS.contains(x))
            {
                sh.prefs.view = view.into();
            }
            if let Some(t) = v["theme"]
                .as_str()
                .filter(|x| vpn_monitor::prefs::THEMES.contains(x))
            {
                sh.prefs.theme = t.into();
            }
            if let Some(t) = v["window_theme"]
                .as_str()
                .filter(|x| vpn_monitor::prefs::WINDOW_THEMES.contains(x))
            {
                sh.prefs.window_theme = Some(t.into());
            }
            if let Some(ch) = v["channel"]
                .as_str()
                .filter(|x| vpn_monitor::prefs::CHANNELS.contains(x))
            {
                sh.prefs.channel = ch.into();
                info!("api", "канал обновлений: {ch}");
            }
            if let Some(tone) = v["tone"]
                .as_str()
                .filter(|x| vpn_monitor::prefs::TONES.contains(x))
            {
                sh.prefs.tone = tone.into();
            }
            if let Some(ta) = v["taskbar_anim"].as_bool() {
                sh.prefs.taskbar_anim = ta;
            }
            if let Some(b) = v["security_tray_shield"].as_bool() {
                sh.prefs.security_tray_shield = b;
            }
            if let Some(b) = v["security_tray_block"].as_bool() {
                sh.prefs.security_tray_block = b;
            }
            for (k, slot) in [
                ("vpn", 0),
                ("auth", 1),
                ("update", 2),
                ("slow", 3),
                ("tickets", 4),
            ] {
                if let Some(b) = v["notify"][k].as_bool() {
                    match slot {
                        0 => sh.prefs.notify.vpn = b,
                        1 => sh.prefs.notify.auth = b,
                        2 => sh.prefs.notify.update = b,
                        4 => sh.prefs.notify.tickets = b,
                        _ => sh.prefs.notify.slow = b,
                    }
                }
            }
            if let Some(b) = v["onboarded"].as_bool() {
                sh.prefs.onboarded = b;
                if b {
                    sh.prefs.uninstalled = false;
                }
            }
            if let Some(seen) = v["last_seen_version"].as_str() {
                sh.prefs.last_seen_version = Some(seen.chars().take(20).collect());
            }
            if let Some(wrh) = v.get("world_requires_happ") {
                if wrh.is_null() {
                    sh.prefs.world_requires_happ = None;
                } else if let Some(b) = wrh.as_bool() {
                    sh.prefs.world_requires_happ = Some(b);
                }
            }
            if let Some(wv) = v.get("world_visible") {
                if wv.is_null() {
                    sh.prefs.world_visible = None;
                } else if let Some(arr) = wv.as_array() {
                    let mut picked = Vec::new();
                    for item in arr.iter().take(30) {
                        if let Some(id) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                            && !picked.iter().any(|x| x == id)
                        {
                            picked.push(id.chars().take(40).collect::<String>());
                        }
                    }
                    sh.prefs.world_visible = Some(picked);
                }
            }
            let dir = sh.dir.clone();
            match sh.prefs.save(&dir) {
                Ok(()) => json_resp(&serde_json::to_value(&sh.prefs).unwrap_or(Value::Null), 200),
                Err(e) => json_resp(&json!({"error": e}), 500),
            }
        }
        (Method::Post, "/api/pause") => {
            // {"minutes": 30 | 60 | 0 (до конца дня)} или {"resume": true}
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let mut sh = lock(shared);
            let now = vpn_monitor::metrics::now_ms();
            if v["resume"].as_bool() == Some(true) {
                sh.prefs.pause_until_ms = None;
                info!("api", "пауза снята");
            } else {
                let min = v["minutes"].as_i64().unwrap_or(30).clamp(0, 24 * 60);
                let until = vpn_monitor::prefs::pause_until(now, min);
                sh.prefs.pause_until_ms = Some(until);
                info!(
                    "api",
                    "пауза до {}",
                    log::hhmm(
                        std::time::UNIX_EPOCH + std::time::Duration::from_millis(until as u64)
                    )
                );
            }
            let dir = sh.dir.clone();
            let _ = sh.prefs.save(&dir);
            json_resp(&json!({"pause_until_ms": sh.prefs.pause_until_ms}), 200)
        }
        (Method::Delete, "/api/credentials") => match vpn_monitor::creds::delete_ad() {
            Ok(()) => {
                os_facts_reset();
                vpn_monitor::domini::reset_cache();
                info!("login", "вход AD удалён из Диспетчера учётных данных");
                {
                    let mut sh = lock(shared);
                    sh.store.set_login("");
                    sh.admin = Default::default();
                    sh.admin_bundles.clear();
                }
                // сразу перепроверить без входа — иконка, подсказка и окно покажут «Требуется вход»
                let _ = cmd.send(Cmd::CheckNow);
                json_resp(&credentials(), 200)
            }
            Err(e) => json_resp(&json!({"error": e}), 500),
        },
        (Method::Get, "/api/support") => json_resp(&support_draft(shared), 200),
        (Method::Get, "/api/support/bundle.zip") => {
            let data = support_bundle_zip(shared, None, None, &["diagnostics", "log", "metrics"]);
            zip_download_resp(data, &current_bundle_filename())
        }
        (Method::Post, "/api/support/bundle.zip") => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let title = v["summary"].as_str();
            let desc = v["description"].as_str();
            let inc: Vec<&str> = v["attach"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .filter(|v: &Vec<&str>| !v.is_empty())
                .unwrap_or_else(|| vec!["diagnostics", "log", "metrics"]);
            let data = support_bundle_zip(shared, title, desc, &inc);
            zip_download_resp(data, &current_bundle_filename())
        }
        (Method::Post, "/api/taskbar-anim/test") => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let kind = vpn_monitor::taskbar_anim::AnimKind::from_str_opt(v["kind"].as_str());
            info!("anim", "тест сценки над таскбаром: {kind:?}");
            vpn_monitor::taskbar_anim::play(kind, true);
            json_resp(&json!({"ok": true}), 200)
        }
        (Method::Post, "/api/security/check") => {
            let mut sh = lock(shared);
            if sh.security_checking {
                json_resp(&json!({"started": false, "checking": true}), 200)
            } else {
                sh.security_checking = true;
                drop(sh);
                let sh2 = shared.clone();
                std::thread::spawn(move || {
                    let rep = vpn_monitor::security::collect();
                    info!("security", "по запросу: {}", rep.jira_line);
                    let mut sh = lock(&sh2);
                    sh.security = Some(rep);
                    sh.security_checking = false;
                });
                json_resp(&json!({"started": true, "checking": true}), 200)
            }
        }
        (Method::Post, "/api/security/open") => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let target = v["target"].as_str().unwrap_or("");
            match vpn_monitor::security::open_action(target) {
                Ok(()) => {
                    info!("security", "открываю системный раздел: {target}");
                    json_resp(&json!({"ok": true}), 200)
                }
                Err(e) => json_resp(&json!({"error": e}), 400),
            }
        }
        (Method::Post, "/api/notify/test") => {
            // «Показать тестовое уведомление» в «Настройках» (v0.9) — проверить, что Windows их не прячет
            let r = win::toast_link(
                "Domini VPN Monitor — тестовое уведомление",
                "Так выглядят уведомления: о VPN, запросах в Jira и сообщениях админов.",
                None,
            );
            info!(
                "api",
                "тестовое уведомление: {}",
                if r.is_ok() {
                    "показано"
                } else {
                    "не показано"
                }
            );
            json_resp(&json!({"ok": r.is_ok(), "error": r.err()}), 200)
        }
        (Method::Get, "/api/networks") => {
            // «Ваши сети» (v0.9): статистика за неделю, свежие первыми; забытые — с отметкой
            let sh = lock(shared);
            let week = sh
                .store
                .since(vpn_monitor::metrics::now_ms() - 7 * 86_400_000);
            json_resp(
                &json!({"networks": vpn_monitor::metrics::networks(&week), "forgot": sh.prefs.forgot_nets}),
                200,
            )
        }
        (Method::Post, "/api/networks/forget") => {
            let name = serde_json::from_str::<Value>(&body).ok().and_then(|v| {
                v["name"]
                    .as_str()
                    .map(|n| n.chars().take(64).collect::<String>())
            });
            let mut sh = lock(shared);
            if let Some(n) = name.filter(|n| !n.is_empty()) {
                info!("net", "забыть сеть: норма начнётся заново");
                sh.prefs
                    .forgot_nets
                    .insert(n, vpn_monitor::metrics::now_ms());
                let d = sh.dir.clone();
                let _ = sh.prefs.save(&d);
            }
            json_resp(&json!({"forgot": sh.prefs.forgot_nets}), 200)
        }
        (Method::Post, "/api/announce/dismiss") => {
            // крестик на плашке сообщения админов: ключ `id` или `id:resolved`
            let key = serde_json::from_str::<Value>(&body).ok().and_then(|v| {
                v["key"]
                    .as_str()
                    .map(|k| k.chars().take(200).collect::<String>())
            });
            let mut sh = lock(shared);
            if let Some(k) = key
                && !sh.prefs.announce.dismissed.contains(&k)
            {
                sh.prefs.announce.dismissed.push(k);
                let file = sh.announce_file.clone();
                let (shown, _) = vpn_monitor::announce::select(
                    &file,
                    &mut sh.prefs.announce,
                    vpn_monitor::metrics::now_ms(),
                );
                sh.announce = shown;
                let d = sh.dir.clone();
                let _ = sh.prefs.save(&d);
            }
            json_resp(&json!({"announce": sh.announce}), 200)
        }
        (Method::Post, "/api/custom-targets") => {
            let v = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
            let name = v["name"].as_str().unwrap_or("");
            let url = v["url"].as_str().unwrap_or("");
            let role = v["role"].as_str().unwrap_or("world");
            let pending_id = v["pending_id"].as_str().map(String::from);
            match vpn_monitor::prefs::validate_custom_target(name, url, role) {
                Ok((id, clean_name, norm_url, norm_role)) => {
                    let mut sh = lock(shared);
                    let already = sh.prefs.custom_targets.iter().any(|c| c.id == id);
                    if !already
                        && sh.prefs.custom_targets.len() >= vpn_monitor::prefs::MAX_CUSTOM_TARGETS
                    {
                        json_resp(
                            &json!({"error": format!("Можно добавить не больше {} сервисов.", vpn_monitor::prefs::MAX_CUSTOM_TARGETS)}),
                            400,
                        )
                    } else {
                        let added_by = if pending_id.is_some() {
                            "agent"
                        } else {
                            "user"
                        };
                        let ct = vpn_monitor::prefs::CustomTarget {
                            id: id.clone(),
                            name: clean_name.clone(),
                            url: norm_url.clone(),
                            role: norm_role,
                            added_by: added_by.into(),
                        };
                        sh.prefs.custom_targets.retain(|c| c.id != id);
                        sh.prefs.custom_targets.push(ct.clone());
                        if let Some(pid) = &pending_id {
                            sh.prefs.pending_targets.retain(|p| &p.id != pid);
                        }
                        sh.prefs.pending_targets.retain(|p| p.url != norm_url);
                        let d = sh.dir.clone();
                        let _ = sh.prefs.save(&d);
                        crate::app::sync_custom_targets(&mut sh);
                        info!(
                            "api",
                            "добавлен пользовательский сервис «{clean_name}» ({norm_url})"
                        );
                        let _ = cmd.send(Cmd::CheckTargets(vec![id]));
                        json_resp(
                            &json!({"ok": true, "target": ct, "custom_targets": sh.prefs.custom_targets, "pending_targets": sh.prefs.pending_targets}),
                            200,
                        )
                    }
                }
                Err(e) => json_resp(&json!({"error": e}), 400),
            }
        }
        (Method::Delete, "/api/custom-targets") => {
            let id = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["id"].as_str().map(String::from))
                .unwrap_or_default();
            let mut sh = lock(shared);
            let before = sh.prefs.custom_targets.len();
            sh.prefs.custom_targets.retain(|c| c.id != id);
            if sh.prefs.custom_targets.len() != before {
                let d = sh.dir.clone();
                let _ = sh.prefs.save(&d);
                crate::app::sync_custom_targets(&mut sh);
                info!("api", "удалён пользовательский сервис {id}");
            }
            json_resp(
                &json!({"ok": true, "custom_targets": sh.prefs.custom_targets}),
                200,
            )
        }
        (Method::Post, "/api/pending-targets/dismiss") => {
            let id = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["id"].as_str().map(String::from))
                .unwrap_or_default();
            let mut sh = lock(shared);
            sh.prefs.pending_targets.retain(|p| p.id != id);
            let d = sh.dir.clone();
            let _ = sh.prefs.save(&d);
            json_resp(
                &json!({"ok": true, "pending_targets": sh.prefs.pending_targets}),
                200,
            )
        }
        (Method::Get, "/api/tickets") => {
            let dir = lock(shared).dir.clone();
            json_resp(
                &json!({"tickets": vpn_monitor::jsm::load_tickets(&dir)}),
                200,
            )
        }
        (Method::Get, "/api/diagnostics") => {
            let sh = lock(shared);
            json_resp(&json!({"running": sh.diag_running, "report": sh.diag}), 200)
        }
        (Method::Post, "/api/diagnostics") => {
            let started = start_diag(shared);
            json_resp(&json!({"started": started, "running": true}), 202)
        }
        (Method::Get, "/api/log") => {
            let n: usize = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("lines="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(300)
                .min(5000);
            Response::from_string(tail_log(n)).with_header(ctype("text/plain; charset=utf-8"))
        }
        (Method::Post, "/api/autostart") => {
            os_facts_reset();
            let on = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["on"].as_bool())
                .unwrap_or(true);
            let res = if on {
                std::env::current_exe()
                    .map_err(|e| e.to_string())
                    .and_then(|p| win::autostart_set(&p))
            } else {
                win::autostart_remove()
            };
            match res {
                Ok(()) => {
                    info!(
                        "api",
                        "автозапуск {}",
                        if on {
                            "включён"
                        } else {
                            "выключен"
                        }
                    );
                    json_resp(&json!({"autostart": win::autostart_get().is_some()}), 200)
                }
                Err(e) => json_resp(&json!({"error": e}), 500),
            }
        }
        (Method::Post, "/api/open") => {
            let what = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["what"].as_str().map(String::from));
            let dir = lock(shared).dir.clone();
            match what.as_deref() {
                Some("log") => {
                    if let Some(p) = log::path() {
                        win::open_in_notepad(&p);
                    }
                }
                Some("secrets") => win::open_in_notepad(&crate::secrets_path(&dir)),
                Some("notifications") => win::open_notification_settings(),
                _ => win::open(&dir),
            }
            json_resp(&json!({"ok": true}), 200)
        }
        _ => json_resp(
            &json!({"error": "нет такого адреса", "help": "/api/help"}),
            404,
        ),
    };
    req.respond(resp).map_err(|e| e.to_string())
}

fn start_diag(shared: &SharedRef) -> bool {
    let (settings, dir) = {
        let mut sh = lock(shared);
        if sh.diag_running {
            return false;
        }
        sh.diag_running = true;
        (sh.settings.clone(), sh.dir.clone())
    };
    let shared = shared.clone();
    std::thread::spawn(move || {
        info!("diag", "диагностика подключения: старт");
        let secrets = Secrets::load(&crate::secrets_path(&dir));
        let report = diag::run(&settings, &secrets);
        for t in &report.targets {
            info!("diag", "{}: {} — {}", t.name, t.verdict, t.hint);
        }
        info!("diag", "диагностика: готово за {} мс", report.took_ms);
        let mut sh = lock(&shared);
        sh.diag = serde_json::to_value(&report).ok();
        sh.diag_running = false;
        // 0.9.9: не ответил по сети и после повтора — сторожить раз в минуту и сообщить, когда ответит
        let now = vpn_monitor::metrics::now_ms() as u64 / 1000;
        let sec = sh.prefs.slot.map_or(0, |s| s.sec);
        for t in report
            .targets
            .iter()
            .filter(|t| t.verdict == "fail" && t.network_fail)
        {
            let mut j = vpn_monitor::jobs::watch(&t.id, &t.name, &t.url, now, sec);
            if t.id == "internet" {
                j.probe = vpn_monitor::jobs::Probe::Internet {
                    hosts: settings.internet.check_hosts.clone(),
                };
                j.then = vpn_monitor::jobs::Then::Full;
            }
            info!(
                "jobs",
                "сторожу «{}» раз в минуту — сообщу, когда ответит", t.name
            );
            sh.jobs.upsert(j);
        }
    });
    true
}

/// Структурированное окружение машины для диагностики (в `diagnostics.json` и текстовую сводку) — без секретов.
fn environment_json(shared: &SharedRef) -> Value {
    let os = os_facts();
    let creds = credentials();
    let tz_min = log::local_offset_secs() / 60;
    let tz_str = format!(
        "UTC{}{:02}:{:02}",
        if tz_min >= 0 { "+" } else { "-" },
        tz_min.abs() / 60,
        tz_min.abs() % 60
    );
    let adapters: Vec<Value> = diag::adapters()
        .into_iter()
        .filter(|a| a.up)
        .map(|a| {
            json!({
                "name": a.name,
                "kind": a.kind,
                "ipv4": a.ipv4,
                "vpn_like": a.vpn_like,
            })
        })
        .collect();
    let phys_gw = diag::physical_gateway().map(|(_, gw, a)| {
        json!({
            "adapter": a.name,
            "kind": a.kind,
            "gateway": gw,
        })
    });
    let lite = diag::lite_reason();
    let sys_proxy = diag::system_proxy();
    let env_proxy = diag::env_proxy();

    let (
        dir,
        channel,
        office_keys,
        city,
        country_code,
        vpn_city,
        vpn_country_code,
        asn,
        world_pref,
        world_eff,
        net_cur,
        active_vpn,
        world_vpn,
        fake_ip_detected,
        installed,
    ) = {
        let sh = lock(shared);
        let net_cur = sh
            .snapshot
            .as_ref()
            .and_then(|s| s.net.clone())
            .unwrap_or_else(vpn_monitor::netctx::current);
        let asn = sh
            .prefs
            .geo_cache
            .get(&net_cur.fingerprint)
            .map(|g| g.asn.clone())
            .filter(|a| !a.is_empty());
        let world_eff = sh
            .prefs
            .world_requires_happ
            .unwrap_or_else(|| sh.country_code.as_deref() == Some("RU"));
        let active_vpn = sh.snapshot.as_ref().and_then(|s| s.client.clone());
        let world_vpn = sh.snapshot.as_ref().and_then(|s| s.world_client.clone());
        let fake_ip = sh
            .snapshot
            .as_ref()
            .is_some_and(|s| s.targets.iter().any(|t| t.fake_ip));
        let inst = vpn_monitor::vpn::installed(&sh.settings.vpn_clients);
        (
            sh.dir.display().to_string(),
            sh.prefs.channel.clone(),
            sh.office_keys.clone(),
            sh.city.clone(),
            sh.country_code.clone(),
            sh.vpn_city.clone(),
            sh.vpn_country_code.clone(),
            asn,
            sh.prefs.world_requires_happ,
            world_eff,
            net_cur,
            active_vpn,
            world_vpn,
            fake_ip,
            inst,
        )
    };

    let sentry_url = os
        .login
        .as_deref()
        .and_then(vpn_monitor::telemetry::user_issues_url);
    json!({
        "os": {
            "version": win::os_version(),
            "arch": std::env::consts::ARCH,
            "timezone": tz_str,
            "computer": std::env::var("COMPUTERNAME").unwrap_or_default(),
            "windows_user": std::env::var("USERNAME").unwrap_or_default(),
            "ad_login": os.login,
        },
        "app": {
            "version": VERSION,
            "channel": channel,
            "dir": dir,
            "autostart": os.autostart,
        "service_enabled": win::service_autostart_get().is_some(),
            "tray_visible": lock(shared).tray_visible,
            "notify_blocked": os.notify_blocked,
            "office_overrides": office_keys,
            "sentry_enabled": vpn_monitor::telemetry::enabled(),
            "sentry_url": sentry_url,
            "tokens": {
                "ad": os.login.is_some(),
                "confluence_pat": creds["confluence_pat"],
                "jira_pat": creds["jira_pat"],
                "gitlab_oauth": creds["gitlab_oauth"],
            },
        },
        "location": {
            "city": city,
            "country_code": country_code,
            "vpn_city": vpn_city,
            "vpn_country_code": vpn_country_code,
            "asn": asn,
            "world_requires_happ_pref": world_pref,
            "world_requires_happ_effective": world_eff,
        },
        "network": {
            "current": net_cur,
            "physical_gateway": phys_gw,
            "lite_reason": lite,
            "system_proxy": sys_proxy,
            "env_proxy": env_proxy,
            "active_adapters": adapters,
        },
        "vpn": {
            "active": active_vpn,
            "world_client": world_vpn,
            "fake_ip_detected": fake_ip_detected,
            "installed": installed,
        },
    })
}

/// Один абзац для чата с поддержкой: состояние, клиент и профиль, канал, туннель, окружение, клиенты за неделю.
fn summary(shared: &SharedRef) -> String {
    let env = environment_json(shared);
    let sh = lock(shared);
    let mut out = vec![format!(
        "Domini VPN Monitor {VERSION} — сводка для поддержки"
    )];
    let login = vpn_monitor::creds::load_ad_login();
    out.push(format!(
        "Пользователь: {} (AD); Windows: {}@{}; {} ({}, {})",
        login.as_deref().unwrap_or("вход AD не выполнен"),
        std::env::var("USERNAME").unwrap_or_default(),
        std::env::var("COMPUTERNAME").unwrap_or_default(),
        win::os_version(),
        std::env::consts::ARCH,
        env["os"]["timezone"].as_str().unwrap_or("UTC")
    ));
    let Some(sn) = &sh.snapshot else {
        out.push("Проверок ещё не было.".into());
        return out.join("\n");
    };
    let v = &sn.verdict;
    let client = sn.client.as_ref().map(|c| c.name.as_str()).unwrap_or("VPN");
    let state = match (&v.badge, &sn.route) {
        (vpn_monitor::score::Badge::NoInternet, _) => "нет интернета".to_string(),
        (vpn_monitor::score::Badge::Captive, _) => "Wi‑Fi требует входа".to_string(),
        (_, Some(r)) => vpn_monitor::route::headline(r, client),
        _ => v.explain.clone(),
    };
    let since = sh
        .store
        .records
        .iter()
        .rev()
        .take_while(|r| {
            r.c == sh
                .store
                .records
                .last()
                .map(|l| l.c.clone())
                .unwrap_or_default()
        })
        .last()
        .map(|r| log::hhmm(UNIX_EPOCH + std::time::Duration::from_millis(r.t as u64)))
        .unwrap_or_default();
    out.push(format!(
        "Состояние: {state}; оценка {} ({}){}; проверено в {}{}",
        v.score.map(|x| x.to_string()).unwrap_or("—".into()),
        v.color.ru(),
        if since.is_empty() {
            String::new()
        } else {
            format!(", так с {since}")
        },
        log::hhmm(sn.at),
        if sh.prefs.paused(vpn_monitor::metrics::now_ms()) {
            "; проверки на паузе"
        } else {
            ""
        }
    ));
    if let Some(r) = &sn.route {
        let mut ch = vpn_monitor::route::numbers(r);
        if let Some(ul) = sn.internet.as_ref().and_then(|i| i.upload_mbps) {
            ch.push_str(&format!("; отдача интернета {ul:.1} Мбит/с"));
        }
        if sn.internet.as_ref().is_some_and(|i| i.physical_bound) {
            ch.push_str(" (физ. интерфейс)");
        }
        out.push(format!("Каналы: {ch}"));
        if let Some(ms) = r.inet_ms.value {
            out.push(format!("Задержка до интернета: {ms:.0} мс"));
        }
    }
    out.push("Сервисы офиса:".into());
    for t in sn
        .targets
        .iter()
        .filter(|t| !matches!(t.role, Some(vpn_monitor::settings::Role::World)))
    {
        let state = if t.ok {
            "подключён".to_string()
        } else if t.fail == Some(vpn_monitor::probe::Fail::Auth)
            && t.http_status == Some(403)
            && t.target_id == "svn"
            && sn.targets.iter().any(|x| x.target_id != "svn" && x.ok)
        {
            "нет прав доступа (HTTP 403)".to_string()
        } else if t.fail == Some(vpn_monitor::probe::Fail::Auth) {
            "вход не принят".to_string()
        } else {
            format!(
                "не подключён ({})",
                t.error.as_deref().unwrap_or("не отвечает")
            )
        };
        let mut parts = vec![state];
        if let Some(l) = t.latency_ms.filter(|_| t.reachable) {
            parts.push(if t.fake_ip {
                format!("tcp {l:.0} мс (fake-ip)")
            } else {
                format!("{l:.0} мс")
            });
        }
        if let Some(sm) = t.server_ms.filter(|_| t.reachable) {
            parts.push(format!("сервер {sm:.0} мс"));
        }
        if let Some(m) = t.mbps.filter(|_| t.ok) {
            parts.push(format!("{m:.1} Мбит/с"));
        }
        if let Some(ok) = t.svn_info_ok {
            parts.push(format!(
                "svn info: {}{}{}",
                if ok {
                    "отвечает"
                } else {
                    "не отвечает как SVN"
                },
                t.svn_info_ms
                    .map(|m| format!(" за {m:.0} мс"))
                    .unwrap_or_default(),
                t.svn_files_per_sec
                    .map(|f| format!(" ({f:.1} оп/с)"))
                    .unwrap_or_default()
            ));
        }
        parts.push(format!("вход: {}", t.auth_used));
        if let Some(a) = &t.adapter {
            parts.push(format!(
                "через {a}{}",
                if t.via_vpn == Some(false) {
                    " (без VPN)"
                } else {
                    ""
                }
            ));
        }
        if let Some(ct) = sh.prefs.custom_targets.iter().find(|c| c.id == t.target_id) {
            let who = if ct.added_by == "agent" {
                "добавлен с агентом"
            } else {
                "добавлен вручную"
            };
            parts.push(format!("{who}: {}", ct.url));
        }
        out.push(format!("  {} — {}", t.name, parts.join(", ")));
    }
    let world: Vec<String> = sn
        .targets
        .iter()
        .filter(|t| matches!(t.role, Some(vpn_monitor::settings::Role::World)))
        .map(|t| {
            let custom_note = sh
                .prefs
                .custom_targets
                .iter()
                .find(|c| c.id == t.target_id)
                .map(|ct| format!(" [{}]", ct.url))
                .unwrap_or_default();
            format!(
                "{}{} — {}{}",
                t.name,
                custom_note,
                if t.ok {
                    "открывается"
                } else {
                    "не открывается"
                },
                match t.via_vpn {
                    Some(true) => " через VPN",
                    Some(false) => " напрямую",
                    None => "",
                }
            )
        })
        .collect();
    if !world.is_empty() {
        out.push(format!("Мир: {}", world.join("; ")));
    }
    if let Some(w) = &sn.world_warning {
        out.push(format!("Предупреждение «мира»: {w}"));
    }
    out.push(format!(
        "VPN рабочий: {}",
        sn.client
            .as_ref()
            .map(|c| format!(
                "{}, адаптер {}{}",
                c.full_label(true),
                c.adapter,
                if env["vpn"]["fake_ip_detected"].as_bool() == Some(true) {
                    ", fake-ip"
                } else {
                    ""
                }
            ))
            .unwrap_or_else(|| "туннель не найден".into())
    ));
    let inst = vpn_monitor::vpn::installed(&sh.settings.vpn_clients);
    out.push(format!(
        "Установлены: {}",
        if inst.is_empty() {
            "известных клиентов VPN не найдено".to_string()
        } else {
            inst.iter()
                .map(|c| {
                    format!(
                        "{}{} ({}{})",
                        c.name,
                        c.version
                            .as_deref()
                            .map(|v| format!(" v{v}"))
                            .unwrap_or_default(),
                        if c.running {
                            "запущен"
                        } else {
                            "не запущен"
                        },
                        c.profile
                            .as_ref()
                            .map(|p| format!(", профиль {p}"))
                            .unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        }
    ));
    let vis_world_ids: Vec<String> = {
        let cat: Vec<String> = sh
            .settings
            .targets
            .iter()
            .filter(|t| {
                t.enabled
                    && t.role == vpn_monitor::settings::Role::World
                    && !t.id.starts_with("custom_")
            })
            .map(|t| t.id.clone())
            .collect();
        let run_ai = vpn_monitor::prefs::detect_local_ai_apps_with_targets(
            &vpn_monitor::vpn::processes(),
            &sh.settings.targets,
        );
        vpn_monitor::prefs::effective_world_visible(
            sh.prefs.world_visible.as_deref(),
            &run_ai,
            &cat,
        )
    };
    let mut adv = vpn_monitor::advice::advice_with_context(
        sn.route.as_ref(),
        &sn.targets,
        client,
        matches!(v.badge, vpn_monitor::score::Badge::Captive),
        sn.net.as_ref().map(|n| n.kind.as_str()),
        Some(&vis_world_ids),
        sh.degraded_for_min,
    );
    let running_vpns: Vec<&str> = inst
        .iter()
        .filter(|x| x.running)
        .map(|x| x.name.as_str())
        .collect();
    if let Some(tip) = vpn_monitor::advice::multi_vpn_advice(
        sn.route.as_ref(),
        sn.world_warning.as_deref(),
        &running_vpns,
    ) {
        adv.push(tip);
    }
    if !adv.is_empty() {
        out.push(format!("Советы приложения: {}", adv.join(" ")));
    }
    if let Some(c) = &sn.call {
        let raw = if c.samples_ms.is_empty() {
            String::new()
        } else {
            let s: Vec<String> = c
                .samples_ms
                .iter()
                .map(|x| x.map_or_else(|| "×".into(), |v| format!("{v:.0}")))
                .collect();
            format!(" [{} мс]", s.join(", "))
        };
        out.push(format!(
            "Звонок (8 TCP до интернета): {} (медианный разброс {:.0} мс, потери {:.1}%){raw}",
            c.st, c.jitter_ms, c.loss_pct
        ));
    }
    let week = sh
        .store
        .since(vpn_monitor::metrics::now_ms() - 7 * 86_400_000);
    let geo_vpn_hist = vpn_monitor::metrics::geo_and_vpn_text(&week);
    if !geo_vpn_hist.is_empty() {
        out.push(geo_vpn_hist);
    }
    // Блок «Окружение» — всё необходимое для диагностики без секретов
    out.push("Окружение:".into());
    let loc_parts: Vec<String> = [
        sh.city.clone(),
        sh.country_code.clone(),
        env["location"]["asn"].as_str().map(String::from),
    ]
    .into_iter()
    .flatten()
    .collect();
    let vpn_loc_parts: Vec<String> = [sh.vpn_city.clone(), sh.vpn_country_code.clone()]
        .into_iter()
        .flatten()
        .collect();
    let ru_mode = match sh.prefs.world_requires_happ {
        Some(true) => "да (вручную)",
        Some(false) => "нет (вручную)",
        None => {
            if env["location"]["world_requires_happ_effective"].as_bool() == Some(true) {
                "авто → да (РФ)"
            } else {
                "авто → нет"
            }
        }
    };
    out.push(format!(
        "  Локация без VPN: {}; с VPN: {}; режим «из РФ» для мира: {ru_mode}",
        if loc_parts.is_empty() {
            "не определена".into()
        } else {
            loc_parts.join(", ")
        },
        if vpn_loc_parts.is_empty() {
            "выключен / не определена".into()
        } else {
            vpn_loc_parts.join(", ")
        }
    ));
    if let Some(sec) = &sh.security {
        out.push(format!("  {}", sec.jira_line));
    }
    let net_n = &env["network"]["current"];
    let mut net_parts = vec![format!(
        "{}{}",
        net_n["kind"].as_str().unwrap_or("unknown"),
        net_n["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| format!(" «{s}»"))
            .unwrap_or_default()
    )];
    if let Some(b) = net_n["bssid"].as_str().filter(|s| !s.is_empty()) {
        net_parts.push(format!("BSSID {b}"));
    }
    if let Some(sig) = net_n["signal"].as_u64() {
        net_parts.push(format!("сигнал {sig}%"));
    }
    if let Some(band) = net_n["band"].as_str().filter(|s| !s.is_empty()) {
        net_parts.push(band.into());
    }
    if let Some(link) = net_n["link_mbps"].as_f64() {
        net_parts.push(format!("линк {link:.0} Мбит/с"));
    }
    if net_n["metered"].as_bool() == Some(true) {
        net_parts.push("лимитная сеть".into());
    }
    if let Some(lite) = env["network"]["lite_reason"].as_str() {
        net_parts.push(format!("облегчённый режим: {lite}"));
    }
    if let Some(gw) = env["network"]["physical_gateway"]["gateway"].as_str() {
        net_parts.push(format!("физ. шлюз {gw}"));
    }
    out.push(format!("  Сеть: {}", net_parts.join(", ")));
    out.push(format!(
        "  Прокси: системный = {}; окружение = {}",
        env["network"]["system_proxy"].as_str().unwrap_or("—"),
        env["network"]["env_proxy"].as_str().unwrap_or("—")
    ));
    if let Some(arr) = env["network"]["active_adapters"].as_array()
        && !arr.is_empty()
    {
        let ad: Vec<String> = arr
            .iter()
            .map(|a| {
                let ips = a["ipv4"]
                    .as_array()
                    .map(|x| {
                        x.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .unwrap_or_default();
                format!(
                    "{} ({}{}{})",
                    a["name"].as_str().unwrap_or("?"),
                    a["kind"].as_str().unwrap_or("?"),
                    if a["vpn_like"].as_bool() == Some(true) {
                        ", VPN"
                    } else {
                        ""
                    },
                    if ips.is_empty() {
                        String::new()
                    } else {
                        format!(", {ips}")
                    }
                )
            })
            .collect();
        out.push(format!("  Адаптеры: {}", ad.join("; ")));
    }
    let tok = &env["app"]["tokens"];
    out.push(format!(
        "  Приложение: канал {}, автозапуск {}, уведомления {}, токены: AD={} ConfluencePAT={} JiraPAT={} GitLabOAuth={}",
        if sh.prefs.channel == "beta" {
            "бета"
        } else {
            "стабильный"
        },
        if env["app"]["autostart"].as_bool() == Some(true) {
            "вкл"
        } else {
            "выкл"
        },
        env["app"]["notify_blocked"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("ок"),
        if tok["ad"].as_bool() == Some(true) {
            "да"
        } else {
            "нет"
        },
        if tok["confluence_pat"].as_bool() == Some(true) {
            "да"
        } else {
            "нет"
        },
        if tok["jira_pat"].as_bool() == Some(true) {
            "да"
        } else {
            "нет"
        },
        if tok["gitlab_oauth"].as_bool() == Some(true) {
            "да"
        } else {
            "нет"
        },
    ));
    if let Some(wc) = &sh.what_changed {
        out.push(format!("  Что изменилось: {} {}", wc.summary, wc.action));
    }
    if let Some(surl) = env["app"]["sentry_url"].as_str() {
        out.push(format!("  Sentry (ошибки пользователя): {surl}"));
    }
    out.join("\n")
}

/// Кто вошёл — без пароля и токенов.
fn credentials() -> Value {
    let login = vpn_monitor::creds::load_ad_login();
    let gl = vpn_monitor::creds::load_gitlab();
    let conf_pat = vpn_monitor::creds::load_confluence_pat().is_some();
    let jira_pat = vpn_monitor::creds::load_jira_pat().is_some();
    json!({
        "login": login,
        "store": "Диспетчер учётных данных Windows",
        "gitlab_oauth": gl.is_some(),
        "confluence_pat": conf_pat,
        "jira_pat": jira_pat,
    })
}

fn ms(t: std::time::SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn probe_json(r: &ProbeResult) -> Value {
    json!({
        "id": r.target_id, "name": r.name,
        "role": r.role.map(|x| format!("{x:?}").to_lowercase()),
        "at": ms(r.at), "full": r.full, "reachable": r.reachable, "ok": r.ok,
        "ip": r.resolved, "latency": r.latency_ms, "mbps": r.mbps, "upload_mbps": r.upload_mbps,
        "http": r.http_status,
        "fail": r.fail.map(|f| format!("{f:?}")), "error": r.error, "note": r.note, "auth": r.auth_used,
        "adapter": r.adapter, "via_vpn": r.via_vpn,
        "svn_info_ok": r.svn_info_ok, "svn_info_ms": r.svn_info_ms,
        "svn_files_per_sec": r.svn_files_per_sec,
        "ttfb_ms": r.ttfb_ms, "server_ms": r.server_ms, "fake_ip": r.fake_ip,
        "physical_bound": r.physical_bound,
        "local_process": r.local_process,
    })
}

/// Что читаем из Windows для `/api/state` (0.9.11): автозапуск (реестр), логин AD (Диспетчер учётных данных),
/// уведомления (WinRT), запущенные локальные AI-клиенты. Читаем вне общей блокировки и не чаще раза в 15 с:
/// эти вызовы могут задуматься, и под блокировкой из-за них ждали окно, меню и проверки.
#[derive(Clone)]
struct OsFacts {
    autostart: bool,
    login: Option<String>,
    notify_blocked: &'static str,
    updated_ms: Option<i64>,
    running_ai: std::collections::BTreeMap<String, String>,
    installed_vpn: Vec<vpn_monitor::vpn::Installed>,
    vpn_loaded: bool,
}

static OS_FACTS: std::sync::Mutex<Option<(std::time::Instant, OsFacts)>> =
    std::sync::Mutex::new(None);

fn os_facts_for(
    targets: &[vpn_monitor::settings::Target],
    vpn_rules: &[vpn_monitor::settings::VpnClientRule],
) -> OsFacts {
    if let Some((t, f)) = OS_FACTS.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && t.elapsed() < std::time::Duration::from_secs(15)
        && (vpn_rules.is_empty() || f.vpn_loaded)
    {
        return f.clone();
    }
    let t0 = std::time::Instant::now();
    let procs = vpn_monitor::vpn::processes();
    let vpn_loaded = !vpn_rules.is_empty();
    let installed_vpn = if vpn_loaded {
        vpn_monitor::vpn::installed(vpn_rules)
    } else {
        vec![]
    };
    let f = OsFacts {
        autostart: win::autostart_get().is_some(),
        login: vpn_monitor::creds::load_ad_login(),
        notify_blocked: win::notifications_blocked(),
        // когда поставлена эта версия: время файла exe (скачан при обновлении)
        updated_ms: std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok())
            .map(ms),
        running_ai: vpn_monitor::prefs::detect_local_ai_apps_with_targets(&procs, targets),
        installed_vpn,
        vpn_loaded,
    };
    let took = t0.elapsed().as_millis();
    if took > 500 {
        warn!(
            "api",
            "чтение Windows (автозапуск, вход AD, уведомления, VPN-клиенты) заняло {took} мс"
        );
    }
    *OS_FACTS.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((std::time::Instant::now(), f.clone()));
    f
}

fn os_facts() -> OsFacts {
    os_facts_for(&[], &[])
}

fn format_vpn_clients_list(
    installed: &[vpn_monitor::vpn::Installed],
    active_name: Option<&str>,
    world_name: Option<&str>,
) -> Vec<Value> {
    installed
        .iter()
        .map(|c| {
            let is_active = active_name.is_some_and(|a| a.eq_ignore_ascii_case(&c.name))
                || world_name.is_some_and(|w| w.eq_ignore_ascii_case(&c.name));
            json!({
                "name": c.name,
                "running": c.running,
                "active": is_active,
                "version": c.version,
                "version_source": c.version_source,
                "install_path": c.install_path,
                "profile": c.profile,
                "detected_by": c.detected_by,
            })
        })
        .collect()
}

fn vpn_clients_api(shared: &SharedRef) -> Value {
    let (rules, active, world) = {
        let sh = lock(shared);
        (
            sh.settings.vpn_clients.clone(),
            sh.snapshot.as_ref().and_then(|s| s.client.clone()),
            sh.snapshot.as_ref().and_then(|s| s.world_client.clone()),
        )
    };
    let inst = vpn_monitor::vpn::installed(&rules);
    let list = format_vpn_clients_list(
        &inst,
        active.as_ref().map(|c| c.name.as_str()),
        world.as_ref().map(|c| c.name.as_str()),
    );
    json!({
        "active": active,
        "world_client": world,
        "installed": list,
    })
}

fn antiviruses_api(shared: &SharedRef, fresh: bool) -> Value {
    let rep = ensure_security(shared, fresh);
    let installed = vpn_monitor::security::installed_antiviruses(rep.as_ref());
    json!({
        "security_status": rep.as_ref().map(|r| r.status),
        "security_code": rep.as_ref().map(|r| r.code.as_str()),
        "security_title": rep.as_ref().map(|r| r.title.as_str()),
        "checked_at_ms": rep.as_ref().map(|r| r.checked_at_ms),
        "installed": installed,
    })
}

/// Сбросить кэш (вошли, вышли, переключили автозапуск) — следующий `/api/state` прочитает заново.
fn os_facts_reset() {
    *OS_FACTS.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn state(shared: &SharedRef) -> Value {
    let (targets_for_os, vpn_rules_for_os) = {
        let sh = lock(shared);
        (sh.settings.targets.clone(), sh.settings.vpn_clients.clone())
    };
    let os = os_facts_for(&targets_for_os, &vpn_rules_for_os);
    let issues_7d = build_issues_report(shared, None, "week", true);
    let top_typical_issue = issues_7d.typical_issues.first().map(|t| t.one_line.clone());
    let sh = lock(shared);
    let vpn_clients_list = format_vpn_clients_list(
        &os.installed_vpn,
        sh.snapshot
            .as_ref()
            .and_then(|s| s.client.as_ref())
            .map(|c| c.name.as_str()),
        sh.snapshot
            .as_ref()
            .and_then(|s| s.world_client.as_ref())
            .map(|c| c.name.as_str()),
    );
    let s = &sh.settings;
    let world_catalog_ids: Vec<String> = s
        .targets
        .iter()
        .filter(|t| {
            t.enabled
                && t.role == vpn_monitor::settings::Role::World
                && !t.id.starts_with("custom_")
        })
        .map(|t| t.id.clone())
        .collect();
    let world_catalog: Vec<Value> = s
        .targets
        .iter()
        .filter(|t| {
            t.enabled
                && t.role == vpn_monitor::settings::Role::World
                && !t.id.starts_with("custom_")
        })
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "url": t.url,
                "processes": t.processes,
                "running_process": os.running_ai.get(&t.id),
                "is_default": vpn_monitor::prefs::DEFAULT_WORLD_VISIBLE.contains(&t.id.as_str()),
            })
        })
        .collect();
    let world_visible_effective = vpn_monitor::prefs::effective_world_visible(
        sh.prefs.world_visible.as_deref(),
        &os.running_ai,
        &world_catalog_ids,
    );
    let snap = sh.snapshot.as_ref().map(|sn| {
        let v = &sn.verdict;
        let mut adv = vpn_monitor::advice::advice_with_context(
            sn.route.as_ref(),
            &sn.targets,
            sn.client.as_ref().map(|c| c.name.as_str()).unwrap_or("клиент VPN"),
            matches!(v.badge, vpn_monitor::score::Badge::Captive),
            sn.net.as_ref().map(|n| n.kind.as_str()),
            Some(&world_visible_effective),
            sh.degraded_for_min,
        );
        let running_vpns: Vec<&str> = os
            .installed_vpn
            .iter()
            .filter(|x| x.running)
            .map(|x| x.name.as_str())
            .collect();
        if let Some(tip) = vpn_monitor::advice::multi_vpn_advice(
            sn.route.as_ref(),
            sn.world_warning.as_deref(),
            &running_vpns,
        ) {
            adv.push(tip);
        }
        let is_svn_slow = sn
            .route
            .as_ref()
            .is_some_and(|r| r.cause == Some("office") && r.why == Some("svn_slow"));
        if let Some(d) = &sh.what_changed
            && d.kind != "same_env_drop"
            && !is_svn_slow
        {
            let tip = format!("{} {}", d.summary, d.action);
            if !adv.iter().any(|x| x == &tip) {
                adv.insert(0, tip);
            }
        }
        json!({
            "at": ms(sn.at),
            "color": format!("{:?}", v.color).to_lowercase(),
            "badge": match v.badge {
                vpn_monitor::score::Badge::Score(_) => "score",
                vpn_monitor::score::Badge::NoVpn => "novpn",
                vpn_monitor::score::Badge::WeakInternet(_) => "weak",
                vpn_monitor::score::Badge::Unknown => "unknown",
                vpn_monitor::score::Badge::NoInternet => "offline",
                vpn_monitor::score::Badge::Captive => "captive",
                vpn_monitor::score::Badge::Paused => "paused",
            },
            "score": v.score, "latency": v.latency, "speed": v.speed, "stability": v.stability,
            "explain": v.explain,
            "parts": v.parts, "baseline": v.baseline,
            "client": sn.client,
            "world_client": sn.world_client,
            "world_warning": sn.world_warning,
            "drops_hour": sn.drops_hour,
            "in_office": sn.in_office,
            "waking": sn.waking, "lite": sn.lite,
            "internet_latency": sn.internet_latency_ms, "overhead": sn.overhead_ms, "share": sn.share,
            "route": sn.route, "full": sn.full, "took_ms": sn.took_ms,
            "net": sn.net, "call": sn.call,
            "advice": adv,
            "targets": sn.targets.iter().map(probe_json).collect::<Vec<_>>(),
            "internet": sn.internet.as_ref().map(probe_json),
        })
    });
    // для «Настроек»: по каждому сервису офиса — каким входом проверяем и когда он последний раз ответил
    let services: Vec<Value> = {
        let recs = sh
            .store
            .since(vpn_monitor::metrics::now_ms() - 7 * 86_400_000);
        s.targets.iter()
                .filter(|t| t.enabled && matches!(t.role, vpn_monitor::settings::Role::Light | vpn_monitor::settings::Role::Speed))
                .map(|t| {
                    let last_ok = recs.iter().rev().find(|r| r.tg.get(&t.id).is_some_and(|x| x.ok)).map(|r| r.t);
                    let p = sh.snapshot.as_ref().and_then(|sn| sn.targets.iter().find(|r| r.target_id == t.id));
                    json!({"id": t.id, "name": t.name, "auth": p.map(|r| r.auth_used.clone()),
                           "note": p.and_then(|r| r.note.clone()), "ok": p.map(|r| r.ok), "last_ok_ms": last_ok,
                           // 0.9.6: что именно сейчас — вид отказа (Auth — вход, остальное — связь) и коротко почему
                           "fail": p.and_then(|r| r.fail).map(|f| format!("{f:?}").to_lowercase()),
                           "error": p.and_then(|r| r.error.clone()),
                           "at_ms": sh.snapshot.as_ref().map(|sn| sn.at)})
                })
                .collect::<Vec<_>>()
    };
    let mut out = json!({
        "version": VERSION,
        "latest": sh.latest,
        "update_error": sh.update_error,
        "checking": sh.checking,
        // 0.9.5: ход проверки — узлы, где идёт проба, и шаги (только пока идёт проверка)
        "progress": vpn_monitor::progress::snapshot(),
        "autostart": os.autostart,
        "dir": sh.dir.display().to_string(),
        "computer": std::env::var("COMPUTERNAME").unwrap_or_default(),
        "user": std::env::var("USERNAME").unwrap_or_default(),
        "thresholds": s.thresholds,
        "intervals": {
            "green_sec": s.check_interval_green_sec, "alert_sec": s.check_interval_alert_sec,
            "full_min": s.full_probe_interval_min, "internet_min": s.internet_interval_min,
            "update_min": s.update_interval_min,
        },
        // 0.9.8: следующая проверка по расписанию и свой сдвиг (минута часа, секунда)
        "next_check_ms": sh.next_check_ms,
        "installing": sh.install_now,
        // 0.9.9: что сейчас сторожится микроджобами (для окна и админа)
        "jobs": sh.jobs.list(),
        "slot": sh.prefs.slot,
        "targets": s.targets.iter().filter(|t| t.enabled).map(|t| json!({"id": t.id, "name": t.name, "role": format!("{:?}", t.role).to_lowercase()})).collect::<Vec<_>>(),
        "snapshot": snap,
        "login": os.login,
        "prefs": sh.prefs,
        "wizard": !sh.prefs.onboarded,
        "paused": sh.prefs.paused(vpn_monitor::metrics::now_ms()),
        "gitlab_oauth_configured": s.gitlab_oauth.is_some(),
        "city": sh.city,
        "country_code": sh.country_code,
        "vpn_city": sh.vpn_city,
        "vpn_country_code": sh.vpn_country_code,
        "world_requires_happ_effective": sh
            .prefs
            .world_requires_happ
            .unwrap_or_else(|| sh.country_code.as_deref() == Some("RU")),
        "world_catalog": world_catalog,
        "world_visible_effective": world_visible_effective,
        "support_url": s.support_url,
        "passport_url": s.passport_url,
        "announce": sh.announce,
        "notify_blocked": os.notify_blocked,
        "office": {"keys": sh.office_keys, "at_ms": sh.office_at},
        "services": services,
        "security": sh.security,
        "security_checking": sh.security_checking,
        "what_changed": sh.what_changed,
        "degraded_for_min": sh.degraded_for_min,
        "is_admin": sh.admin.is_admin,
        "updated_ms": os.updated_ms,
    });
    let security_status = sh.security.as_ref().map(|r| {
        json!({
            "status": r.status,
            "code": r.code,
            "title": r.title,
            "subtitle": r.subtitle,
            "issues_count": r.issues.len(),
            "jira_line": r.jira_line,
            "checked_at_ms": r.checked_at_ms,
        })
    });
    let antiviruses_list = sh
        .security
        .as_ref()
        .map(|r| r.antiviruses.clone())
        .unwrap_or_default();
    let open_ticket_val = latest_open_ticket(&sh.dir);
    let deep_diag_val = deep_diag_json(&sh.dir, &sh.prefs.deep_diag);
    if let Some(m) = out.as_object_mut() {
        m.insert(
            "service_enabled".into(),
            json!(win::service_autostart_get().is_some()),
        );
        m.insert("tray_visible".into(), json!(sh.tray_visible));
        m.insert(
            "domini_installed".into(),
            json!(vpn_monitor::domini::is_installed()),
        );
        m.insert(
            "domini_mcp_installed".into(),
            json!(vpn_monitor::domini::is_mcp_installed()),
        );
        m.insert("release_page_url".into(), json!(s.release_page_url));
        m.insert("vpn_clients".into(), json!(vpn_clients_list));
        m.insert("open_ticket".into(), open_ticket_val);
        m.insert("deep_diag".into(), deep_diag_val);
        m.insert("security_status".into(), json!(security_status));
        m.insert("antiviruses".into(), json!(antiviruses_list));
        m.insert("active_issue".into(), json!(issues_7d.active_issue));
        m.insert(
            "ticket_recommendation".into(),
            json!(issues_7d.ticket_recommendation),
        );
        m.insert("issues_7d_count".into(), json!(issues_7d.total_episodes));
        m.insert("top_typical_issue".into(), json!(top_typical_issue));
    }
    out
}

fn history(shared: &SharedRef, range: &str) -> Value {
    let sh = lock(shared);
    let now = vpn_monitor::metrics::now_ms();
    let from = if range == "hour" {
        now - 3_600_000
    } else if range == "month" || range == "30d" {
        local_day_start(now) - 30 * 86_400_000
    } else if range == "week" {
        local_day_start(now) - 7 * 86_400_000
    } else {
        now - 86_400_000
    };
    json!({"range": range, "from": from, "to": now, "records": sh.store.since(from)})
}

fn build_issues_report(
    shared: &SharedRef,
    port: Option<u16>,
    range: &str,
    include_local: bool,
) -> vpn_monitor::issues::IssuesReport {
    let now = vpn_monitor::metrics::now_ms();
    let dir = lock(shared).dir.clone();
    let tickets = vpn_monitor::jsm::load_tickets(&dir);
    let support_ui_url = port.map(|p| format!("http://domini-vpn.localhost:{p}/#support"));
    let sh = lock(shared);
    sh.issues.report(
        range,
        include_local,
        now,
        &sh.announce,
        &tickets,
        support_ui_url.as_deref(),
    )
}

fn tail_log(n: usize) -> String {
    let Some(p) = log::path() else {
        return String::new();
    };
    let text = std::fs::read_to_string(&p).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn filtered_log(n: usize, tag: Option<&str>, level: Option<&str>, query: Option<&str>) -> String {
    let Some(p) = log::path() else {
        return String::new();
    };
    let text = std::fs::read_to_string(&p).unwrap_or_default();
    let tag_needle = tag.map(|t| format!("[{}]", t.to_lowercase()));
    let q_needle = query.map(|q| q.to_lowercase());
    let matched: Vec<&str> = text
        .lines()
        .filter(|line| {
            let lower = line.to_lowercase();
            if let Some(lv) = level {
                match lv {
                    "error" if !line.contains(" ERROR ") => return false,
                    "warn" if !line.contains(" WARN ") && !line.contains(" ERROR ") => {
                        return false;
                    }
                    _ => {}
                }
            }
            if let Some(tn) = &tag_needle
                && !lower.contains(tn)
            {
                return false;
            }
            if let Some(qn) = &q_needle
                && !lower.contains(qn)
            {
                return false;
            }
            true
        })
        .collect();
    matched[matched.len().saturating_sub(n)..].join("\n")
}

/// Возвращает кэшированный отчёт защиты ПК или собирает его сразу (для MCP — всегда есть актуальный статус,
/// даже в первые 5 минут после старта и независимо от настроек показа в трее).
fn ensure_security(
    shared: &SharedRef,
    fresh: bool,
) -> Option<vpn_monitor::security::SecurityReport> {
    if !fresh && let Some(rep) = lock(shared).security.clone() {
        return Some(rep);
    }
    let already_running = {
        let mut sh = lock(shared);
        if sh.security_checking {
            true
        } else {
            sh.security_checking = true;
            false
        }
    };
    if already_running {
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let sh = lock(shared);
            if !sh.security_checking {
                return sh.security.clone();
            }
        }
        return lock(shared).security.clone();
    }
    let rep = vpn_monitor::security::collect();
    info!("security", "по запросу MCP: {}", rep.jira_line);
    let mut sh = lock(shared);
    sh.security = Some(rep.clone());
    sh.security_checking = false;
    Some(rep)
}

/// Данные для MCP из общего состояния трея.
struct McpData {
    shared: SharedRef,
    cmd: Sender<Cmd>,
    port: u16,
}

impl vpn_monitor::mcp::Data for McpData {
    fn summary(&self) -> String {
        summary(&self.shared)
    }
    fn environment(&self) -> Value {
        environment_json(&self.shared)
    }
    fn status(&self) -> Value {
        let sec = ensure_security(&self.shared, false);
        let st = state(&self.shared);
        let env = environment_json(&self.shared);
        let dir = lock(&self.shared).dir.clone();
        let tickets = vpn_monitor::jsm::load_tickets(&dir);
        let issues_7d = build_issues_report(&self.shared, Some(self.port), "week", true);
        let top_typical_issue = issues_7d.typical_issues.first().map(|t| t.one_line.clone());
        json!({
            "version": st["version"],
            "city": st["city"],
            "country_code": st["country_code"],
            "vpn_city": st["vpn_city"],
            "vpn_country_code": st["vpn_country_code"],
            "security": sec,
            "security_checking": st["security_checking"],
            "world_requires_happ_effective": st["world_requires_happ_effective"],
            "login": st["login"],
            "paused": st["paused"],
            "checking": st["checking"],
            "announce": st["announce"],
            "jobs": st["jobs"],
            "custom_targets": st["prefs"]["custom_targets"],
            "pending_targets": st["prefs"]["pending_targets"],
            "world_catalog": st["world_catalog"],
            "world_visible_effective": st["world_visible_effective"],
            "what_changed": st["what_changed"],
            "degraded_for_min": st["degraded_for_min"],
            "active_issue": issues_7d.active_issue,
            "ticket_recommendation": issues_7d.ticket_recommendation,
            "issues_7d_count": issues_7d.total_episodes,
            "top_typical_issue": top_typical_issue,
            "is_admin": st["is_admin"],
            "tickets": tickets,
            "snapshot": {
                "at": st["snapshot"]["at"],
                "color": st["snapshot"]["color"],
                "badge": st["snapshot"]["badge"],
                "score": st["snapshot"]["score"],
                "client": st["snapshot"]["client"],
                "world_client": st["snapshot"]["world_client"],
                "world_warning": st["snapshot"]["world_warning"],
                "route": st["snapshot"]["route"],
                "internet": st["snapshot"]["internet"],
                "net": st["snapshot"]["net"],
                "call": st["snapshot"]["call"],
                "advice": st["snapshot"]["advice"],
                "baseline": st["snapshot"]["baseline"],
                "targets": st["snapshot"]["targets"],
            },
            "environment": env,
            "thresholds": st["thresholds"],
        })
    }
    fn history(&self, range: &str) -> Value {
        let h = history(&self.shared, range);
        let recs_json = h["records"].as_array().cloned().unwrap_or_default();
        let (typed_recs, custom_defs) = {
            let sh = lock(&self.shared);
            let from = h["from"].as_i64().unwrap_or(0);
            (sh.store.since(from), sh.prefs.custom_targets.clone())
        };
        let med = |key: &str| {
            let mut v: Vec<f64> = recs_json.iter().filter_map(|r| r[key].as_f64()).collect();
            v.sort_by(|a, b| a.total_cmp(b));
            (!v.is_empty()).then(|| v[v.len() / 2])
        };
        // отрезки «плохо» с указанием клиента VPN (название, версия, профиль), сети и худших значений
        let mut bad: Vec<Value> = vec![];
        struct BadCur {
            from: i64,
            to: i64,
            kind: String,
            clients: Vec<String>,
            nets: Vec<String>,
            worst_lat: Option<f64>,
            worst_spd: Option<f64>,
        }
        let mut cur: Option<BadCur> = None;
        let flush = |b: BadCur, out: &mut Vec<Value>| {
            out.push(json!({
                "from": b.from,
                "to": b.to,
                "minutes": (b.to - b.from) / 60000 + 1,
                "kind": b.kind,
                "clients": b.clients,
                "networks": b.nets,
                "worst_vpn_ms": b.worst_lat,
                "worst_svn_mbps": b.worst_spd,
            }));
        };
        for r in &typed_recs {
            let is_bad = r.c == "red" || r.b == "novpn";
            let client_lbl = r.vc.as_ref().map(|vc| {
                let mut parts = vec![vc.clone()];
                if let Some(vv) = &r.vv {
                    parts.push(format!("v{vv}"));
                }
                if let Some(vp) = &r.vp {
                    parts.push(vp.clone());
                }
                parts.join(" · ")
            });
            match (&mut cur, is_bad) {
                (Some(c), true) => {
                    c.to = r.t;
                    if let Some(cl) = client_lbl
                        && !c.clients.contains(&cl)
                    {
                        c.clients.push(cl);
                    }
                    if let Some(n) = &r.net
                        && !c.nets.contains(n)
                    {
                        c.nets.push(n.clone());
                    }
                    if let Some(l) = r.lat {
                        c.worst_lat = Some(c.worst_lat.map_or(l, |p| p.max(l)));
                    }
                    if let Some(s) = r.spd {
                        c.worst_spd = Some(c.worst_spd.map_or(s, |p| p.min(s)));
                    }
                }
                (None, true) => {
                    cur = Some(BadCur {
                        from: r.t,
                        to: r.t,
                        kind: r.b.clone(),
                        clients: client_lbl.into_iter().collect(),
                        nets: r.net.clone().into_iter().collect(),
                        worst_lat: r.lat,
                        worst_spd: r.spd,
                    });
                }
                (Some(_), false) => {
                    if let Some(done) = cur.take() {
                        flush(done, &mut bad);
                    }
                }
                (None, false) => {}
            }
        }
        if let Some(done) = cur {
            flush(done, &mut bad);
        }
        // Сводка по пользовательским сервисам за период
        let by_custom: Vec<Value> = custom_defs
            .iter()
            .map(|ct| {
                let mut total = 0usize;
                let mut ok_n = 0usize;
                let mut lats = vec![];
                for r in &typed_recs {
                    if let Some(tr) = r.tg.get(&ct.id) {
                        total += 1;
                        if tr.ok {
                            ok_n += 1;
                        }
                        if let Some(l) = tr.lat {
                            lats.push(l);
                        }
                    }
                }
                json!({
                    "id": ct.id,
                    "name": ct.name,
                    "url": ct.url,
                    "role": ct.role,
                    "checks": total,
                    "ok_pct": if total > 0 { Some((ok_n as f64 / total as f64 * 1000.0).round() / 10.0) } else { None },
                    "median_ms": vpn_monitor::route::median(&lats),
                })
            })
            .collect();
        let by_client = vpn_monitor::metrics::vpn_clients_summary(&typed_recs);
        let by_network = vpn_monitor::metrics::networks(&typed_recs);
        json!({
            "range": range,
            "checks": typed_recs.len(),
            "from": h["from"],
            "to": h["to"],
            "bad_periods": bad,
            "by_client": by_client,
            "by_network": by_network,
            "by_custom_target": by_custom,
            "median": {
                "vpn_ms": med("lat"),
                "svn_mbps": med("spd"),
                "inet_mbps": med("inet"),
                "inet_upload_mbps": med("ul"),
                "score": med("s"),
            },
        })
    }
    fn issues(&self, range: &str, include_local: bool) -> (String, Value) {
        let rep = build_issues_report(&self.shared, Some(self.port), range, include_local);
        let txt = vpn_monitor::issues::format_report_text(&rep);
        let val = serde_json::to_value(&rep).unwrap_or(Value::Null);
        (txt, val)
    }
    fn check(&self, target: Option<&str>) -> String {
        let before = lock(&self.shared).snapshot.as_ref().map(|s| s.at);
        if let Some(t) = target {
            let ids: Vec<String> = {
                let sh = lock(&self.shared);
                if t.eq_ignore_ascii_case("world") {
                    sh.settings
                        .targets
                        .iter()
                        .filter(|x| x.enabled && x.role == vpn_monitor::settings::Role::World)
                        .map(|x| x.id.clone())
                        .collect()
                } else {
                    sh.settings
                        .targets
                        .iter()
                        .filter(|x| {
                            x.enabled
                                && (x.id.eq_ignore_ascii_case(t) || x.name.eq_ignore_ascii_case(t))
                        })
                        .map(|x| x.id.clone())
                        .collect()
                }
            };
            if ids.is_empty() {
                return format!(
                    "Цель «{t}» не найдена. Доступны: confluence, jira, svn, gitlab, world или id добавленного сервиса."
                );
            }
            let _ = self.cmd.send(Cmd::CheckTargets(ids));
        } else {
            let _ = self.cmd.send(Cmd::CheckNow);
        }
        for _ in 0..90 {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let sh = lock(&self.shared);
            if !sh.checking && sh.snapshot.as_ref().map(|s| s.at) != before {
                break;
            }
        }
        summary(&self.shared)
    }
    fn diagnostics(&self, fresh: bool) -> Value {
        let now = vpn_monitor::metrics::now_ms();
        let (running, stale) = {
            let sh = lock(&self.shared);
            let age_ok = sh
                .diag
                .as_ref()
                .and_then(|d| d["at_ms"].as_i64())
                .is_some_and(|at| now.saturating_sub(at) < 5 * 60_000);
            (sh.diag_running, fresh || !age_ok)
        };
        if stale && !running {
            start_diag(&self.shared);
        }
        if stale || running {
            for _ in 0..60 {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if !lock(&self.shared).diag_running {
                    break;
                }
            }
        }
        let report = lock(&self.shared)
            .diag
            .clone()
            .unwrap_or(json!({"note": "диагностика ещё идёт"}));
        let env = environment_json(&self.shared);
        json!({"report": report, "environment": env})
    }
    fn security(&self, fresh: bool) -> Value {
        serde_json::to_value(ensure_security(&self.shared, fresh)).unwrap_or(Value::Null)
    }
    fn probe_host(&self, host: &str, port: Option<u16>, scheme: Option<&str>) -> Value {
        let settings = lock(&self.shared).settings.clone();
        diag::probe_host(host, port, scheme, &settings)
    }
    fn suggest_target(
        &self,
        name: &str,
        url: &str,
        role: &str,
        reason: &str,
    ) -> Result<Value, String> {
        let (id, clean_name, norm_url, norm_role) =
            vpn_monitor::prefs::validate_custom_target(name, url, role)?;
        let reason_clean: String = reason
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(160)
            .collect();
        let (already_added, api_url) = {
            let mut sh = lock(&self.shared);
            if sh
                .prefs
                .custom_targets
                .iter()
                .any(|c| c.id == id || c.url == norm_url)
            {
                (true, sh.api_url.clone())
            } else {
                sh.prefs
                    .pending_targets
                    .retain(|p| p.id != id && p.url != norm_url);
                if sh.prefs.pending_targets.len() >= 10 {
                    sh.prefs.pending_targets.remove(0);
                }
                sh.prefs
                    .pending_targets
                    .push(vpn_monitor::prefs::PendingTarget {
                        id: id.clone(),
                        name: clean_name.clone(),
                        url: norm_url.clone(),
                        role: norm_role.clone(),
                        reason: reason_clean.clone(),
                        created_ms: vpn_monitor::metrics::now_ms(),
                    });
                let d = sh.dir.clone();
                let _ = sh.prefs.save(&d);
                info!(
                    "mcp",
                    "агент предложил добавить сервис «{clean_name}» ({norm_url}, {norm_role})"
                );
                (false, sh.api_url.clone())
            }
        };
        if already_added {
            return Ok(json!({
                "status": "already_monitored",
                "id": id,
                "name": clean_name,
                "url": norm_url,
                "message": "Этот сервис уже отслеживается в VPN Monitor.",
            }));
        }
        let open_hint = api_url.unwrap_or_else(|| format!("http://127.0.0.1:{}/", self.port));
        let _ = win::toast_link(
            &format!("Добавить «{clean_name}» в мониторинг?"),
            &format!(
                "AI-агент предлагает отслеживать {norm_url}. Откройте окно VPN Monitor, чтобы утвердить короткое имя."
            ),
            None,
        );
        Ok(json!({
            "status": "pending_approval",
            "id": id,
            "name": clean_name,
            "url": norm_url,
            "role": norm_role,
            "reason": reason_clean,
            "ui_url": format!("{open_hint}#settings"),
            "message": "Предложение отправлено в окно VPN Monitor: сотрудник сможет поправить короткое имя и нажать «Добавить».",
        }))
    }
    fn log_tail(
        &self,
        lines: usize,
        tag: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
    ) -> String {
        filtered_log(lines, tag, level, query)
    }
    fn report_html(&self) -> String {
        let esc = |t: &str| {
            t.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        };
        format!(
            "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>Отчёт Domini VPN Monitor</title><style>\
             :root{{--bg:#fff;--fg:#15202e;--mut:#5a6b80;--line:#e2e7ee}}\
             @media (prefers-color-scheme:dark){{:root{{--bg:#161f2a;--fg:#e6edf5;--mut:#8d9db2;--line:#263342}}}}\
             body{{background:var(--bg);color:var(--fg);font:14px/1.5 'Segoe UI',system-ui,sans-serif;max-width:760px;margin:24px auto;padding:0 16px}}\
             pre{{white-space:pre-wrap;border:1px solid var(--line);border-radius:10px;padding:12px}}h1{{font-size:18px}}p{{color:var(--mut)}}\
             </style></head><body><h1>Отчёт Domini VPN Monitor</h1><p>Сводка для поддержки — без паролей и токенов.</p><pre>{}</pre></body></html>",
            esc(&summary(&self.shared))
        )
    }
    fn llms_txt(&self) -> String {
        vpn_monitor::mcp::llms_txt(&format!("http://127.0.0.1:{}", self.port), VERSION)
    }
    fn version(&self) -> String {
        VERSION.to_string()
    }
    fn notify(&self, title: &str, text: &str, link: Option<&str>) -> String {
        info!("mcp", "агент показал уведомление: {title}");
        match win::toast_link(title, text, link) {
            Ok(()) => format!(
                "Уведомление показано: «{title}»{}",
                if link.is_some() {
                    " (со ссылкой)"
                } else {
                    ""
                }
            ),
            Err(e) => format!("Не удалось показать уведомление: {e}"),
        }
    }
    fn diagnostics_bundle_doc(&self) -> Value {
        diagnostics_document(&self.shared, &summary(&self.shared))
    }
    fn admin_check(&self) -> Value {
        let st = crate::app::run_admin_ldap_check(&self.shared);
        let group_dn = lock(&self.shared).settings.admin_group_dn.clone();
        let admin_url = st
            .is_admin
            .then(|| format!("http://domini-vpn.localhost:{}/#admin", self.port));
        json!({
            "is_admin": st.is_admin,
            "checked_at_ms": st.checked_at_ms,
            "login": st.login,
            "group_dn": group_dn,
            "error": st.error,
            "admin_url": admin_url,
            "heuristics_url": st.is_admin.then(|| format!("http://domini-vpn.localhost:{}/admin/heuristics", self.port)),
            "architecture_url": st.is_admin.then(|| format!("http://domini-vpn.localhost:{}/admin/architecture", self.port)),
        })
    }
    fn inspect_bundle(
        &self,
        path: &str,
        ticket_key: Option<&str>,
        ticket_url: Option<&str>,
        title: Option<&str>,
        open_browser: bool,
    ) -> Result<Value, String> {
        if !lock(&self.shared).admin.is_admin {
            return Err(
                "Нет прав администратора для диагностики пакетов — сначала подтвердите членство в группе AD через vpn_admin_check."
                    .into(),
            );
        }
        inspect_bundle_local(
            &self.shared,
            self.port,
            path,
            ticket_key,
            ticket_url,
            title,
            open_browser,
        )
    }
    fn admin_tickets(&self, include_closed: bool, limit: usize) -> Value {
        if !lock(&self.shared).admin.is_admin {
            return json!({
                "ok": false,
                "no_permission": true,
                "error": "Нет прав администратора для просмотра тикетов — сначала подтвердите членство в группе AD через vpn_admin_check."
            });
        }
        admin_jira_tickets(&self.shared, include_closed, limit)
    }
    fn admin_inspect_ticket(&self, ticket_key: &str, open_browser: bool) -> Value {
        if !lock(&self.shared).admin.is_admin {
            return json!({
                "ok": false,
                "no_permission": true,
                "error": "Нет прав администратора для разбора тикета — сначала подтвердите членство в группе AD через vpn_admin_check."
            });
        }
        admin_inspect_jira_ticket(&self.shared, self.port, ticket_key, open_browser, false)
    }
}

fn current_bundle_filename() -> String {
    let login = vpn_monitor::creds::load_ad_login()
        .or_else(|| std::env::var("USERNAME").ok())
        .unwrap_or_default();
    vpn_monitor::bundle::make_bundle_filename(&login, vpn_monitor::metrics::now_ms())
}

fn jira_base_and_creds(
    shared: &SharedRef,
) -> Result<(String, String, Option<vpn_monitor::creds::AdCreds>), Value> {
    let (support_url, jql) = {
        let sh = lock(shared);
        (
            sh.settings.support_url.clone(),
            sh.settings.admin_jira_jql.clone(),
        )
    };
    let base = if let Some(p) = vpn_monitor::jsm::parse_portal(&support_url) {
        p.base
    } else if let Some(rest) = support_url.strip_prefix("https://") {
        let host = rest.split('/').next().unwrap_or("");
        if host.is_empty() {
            return Err(json!({
                "ok": false,
                "no_permission": false,
                "error": "В настройках не задан адрес корпоративной Jira."
            }));
        }
        format!("https://{host}")
    } else {
        return Err(json!({
            "ok": false,
            "no_permission": false,
            "error": "В настройках не задан HTTPS-адрес корпоративной Jira."
        }));
    };
    let ad = vpn_monitor::creds::load_ad();
    if ad.is_none() && vpn_monitor::creds::load_jira_pat().is_none() {
        return Err(json!({
            "ok": false,
            "no_permission": true,
            "error": "Нет сохранённого входа AD (или Jira PAT) — войдите в «Настройках», чтобы читать тикеты Jira."
        }));
    }
    Ok((base, jql, ad))
}

fn admin_jira_tickets(shared: &SharedRef, include_closed: bool, limit: usize) -> Value {
    let (base, base_jql, ad) = match jira_base_and_creds(shared) {
        Ok(x) => x,
        Err(v) => return v,
    };
    let (login, password) = ad
        .as_ref()
        .map(|a| (a.login.as_str(), a.password.as_str()))
        .unwrap_or(("", ""));
    match vpn_monitor::jsm::search_vpn_tickets(
        &base,
        login,
        password,
        &base_jql,
        include_closed,
        limit,
    ) {
        Ok(list) => json!({
            "ok": true,
            "total": list.total,
            "include_closed": list.include_closed,
            "jql": list.jql,
            "tickets": list.tickets,
        }),
        Err(e) => {
            warn!("admin", "чтение тикетов Jira: {}", e.message);
            json!({
                "ok": false,
                "no_permission": e.no_permission,
                "status": e.status,
                "error": e.message,
            })
        }
    }
}

fn admin_inspect_jira_ticket(
    shared: &SharedRef,
    port: u16,
    raw_key: &str,
    open_browser: bool,
    include_parsed: bool,
) -> Value {
    let (base, _jql, ad) = match jira_base_and_creds(shared) {
        Ok(x) => x,
        Err(v) => return v,
    };
    let (login, password) = ad
        .as_ref()
        .map(|a| (a.login.as_str(), a.password.as_str()))
        .unwrap_or(("", ""));
    let id = format!("jira{:x}", vpn_monitor::metrics::now_ms());
    match vpn_monitor::jsm::fetch_ticket_bundle(&base, login, password, raw_key, id.clone()) {
        Ok(parsed) => {
            let summary_val = vpn_monitor::bundle::summary_item(&parsed);
            let ticket_key = parsed.ticket_key.clone();
            let ticket_url = parsed.ticket_url.clone();
            let sentry_url = parsed.sentry_url.clone();
            let red_flags = parsed.red_flags.clone();
            let summary_excerpt: String = parsed.summary_text.chars().take(4000).collect();
            let parsed_val =
                include_parsed.then(|| serde_json::to_value(&parsed).unwrap_or(Value::Null));
            let url = format!("http://domini-vpn.localhost:{port}/#admin?bundle={id}");
            crate::app::store_admin_bundle(shared, parsed);
            if open_browser {
                win::open_url(&url);
            }
            info!(
                "admin",
                "загружен тикет Jira {} в диагностику пакетов ({id})",
                ticket_key.as_deref().unwrap_or(raw_key)
            );
            let mut out = json!({
                "ok": true,
                "id": id,
                "ticket_key": ticket_key,
                "ticket_url": ticket_url,
                "sentry_url": sentry_url,
                "url": url,
                "opened": open_browser,
                "bundle": summary_val,
                "red_flags": red_flags,
                "summary_text": summary_excerpt,
            });
            if let Some(p) = parsed_val {
                out["parsed"] = p;
            }
            out
        }
        Err(e) => {
            warn!("admin", "загрузка тикета Jira {raw_key}: {}", e.message);
            json!({
                "ok": false,
                "no_permission": e.no_permission,
                "status": e.status,
                "error": e.message,
            })
        }
    }
}

fn zip_download_resp(data: Vec<u8>, filename: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_data(data)
        .with_header(ctype("application/zip"))
        .with_header(no_store());
    if let Ok(cd) = Header::from_bytes(
        &b"Content-Disposition"[..],
        format!("attachment; filename=\"{filename}\"").as_bytes(),
    ) {
        r = r.with_header(cd);
    }
    r
}

fn admin_denied_html() -> Response<std::io::Cursor<Vec<u8>>> {
    let html = r#"<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Доступ закрыт — Domini VPN Monitor</title><style>:root{--bg:#eef1f5;--sf:#fff;--ink:#15202e;--mut:#5a6b80;--ln:#e2e7ee;--ac:#2f5bea}@media(prefers-color-scheme:dark){:root{--bg:#0d131b;--sf:#161f2a;--ink:#e6edf5;--mut:#8d9db2;--ln:#263342;--ac:#6f93ff}}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;padding:16px}.box{max-width:440px;background:var(--sf);border:1px solid var(--ln);border-radius:14px;padding:22px}h1{font-size:18px;margin:0 0 8px}p{color:var(--mut);margin:0 0 14px}a{color:var(--ac);font-weight:600;text-decoration:none}</style></head><body><div class="box"><h1>Раздел доступен только администраторам</h1><p>Нужно подтверждённое членство в группе AD (проверяется через корпоративный LDAP). Если вы в группе, перейдите на страницу проверки прав.</p><a href="/#admin">Перейти в #admin →</a></div></body></html>"#;
    html_resp(html.to_string()).with_status_code(403)
}

fn inspect_bundle_local(
    shared: &SharedRef,
    port: u16,
    raw_path: &str,
    ticket_key: Option<&str>,
    ticket_url: Option<&str>,
    title: Option<&str>,
    open_browser: bool,
) -> Result<Value, String> {
    let path = std::path::Path::new(raw_path);
    if !path.exists() {
        return Err(format!("путь не найден: {raw_path}"));
    }
    let id = format!("b{:x}", vpn_monitor::metrics::now_ms());
    let parsed = if path.is_dir() {
        vpn_monitor::bundle::parse_dir(
            path,
            id.clone(),
            "mcp",
            ticket_key.map(String::from),
            ticket_url.map(String::from),
            title.map(String::from),
        )?
    } else {
        let meta = std::fs::metadata(path).map_err(|e| format!("файл {raw_path}: {e}"))?;
        if meta.len() > 25 * 1024 * 1024 {
            return Err("файл больше 25 МБ".into());
        }
        let bytes = std::fs::read(path).map_err(|e| format!("чтение {raw_path}: {e}"))?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(vpn_monitor::bundle::BUNDLE_FILENAME);
        vpn_monitor::bundle::parse_zip(
            &bytes,
            id.clone(),
            "mcp",
            fname,
            ticket_key.map(String::from),
            ticket_url.map(String::from),
            title.map(String::from),
        )?
    };
    let summary_val = vpn_monitor::bundle::summary_item(&parsed);
    let url = format!("http://domini-vpn.localhost:{port}/#admin?bundle={id}");
    crate::app::store_admin_bundle(shared, parsed);
    if open_browser {
        win::open_url(&url);
    }
    info!("admin", "подгружен пакет диагностики {id} из {raw_path}");
    Ok(json!({
        "ok": true,
        "id": id,
        "url": url,
        "opened": open_browser,
        "bundle": summary_val,
    }))
}

/// Полный структурированный документ `diagnostics.json` — общий источник правды для пакета Jira и MCP `vpn_report`.
fn diagnostics_document(shared: &SharedRef, summary: &str) -> Value {
    let st = state(shared);
    let env = environment_json(shared);
    let (diag, nets, vpn_clients, geo_week, custom_targets, jobs, security, what_changed) = {
        let sh = lock(shared);
        let week = sh
            .store
            .since(vpn_monitor::metrics::now_ms() - 7 * 86_400_000);
        (
            sh.diag.clone(),
            serde_json::to_value(vpn_monitor::metrics::networks(&week)).unwrap_or(Value::Null),
            serde_json::to_value(vpn_monitor::metrics::vpn_clients_summary(&week))
                .unwrap_or(Value::Null),
            serde_json::to_value(vpn_monitor::metrics::geo_summary(&week)).unwrap_or(Value::Null),
            serde_json::to_value(&sh.prefs.custom_targets).unwrap_or(Value::Null),
            serde_json::to_value(sh.jobs.list()).unwrap_or(Value::Null),
            serde_json::to_value(&sh.security).unwrap_or(Value::Null),
            sh.what_changed.clone(),
        )
    };
    let issues_30d = serde_json::to_value(build_issues_report(shared, None, "month", true))
        .unwrap_or(Value::Null);
    json!({
        "app": {"version": VERSION, "computer": st["computer"], "user": st["user"], "login": st["login"],
                "channel": st["prefs"]["channel"], "latest": st["latest"], "dir": st["dir"]},
        "environment": env,
        "summary": summary.lines().filter(|l| !l.trim().is_empty()).collect::<Vec<_>>(),
        "state": {"snapshot": st["snapshot"], "services": st["services"], "checking": st["checking"],
                  "next_check_ms": st["next_check_ms"], "thresholds": st["thresholds"], "intervals": st["intervals"],
                  "world_catalog": st["world_catalog"], "world_visible_effective": st["world_visible_effective"]},
        "diagnostics": diag,
        "what_changed": what_changed,
        "issues_30d": issues_30d,
        "security": security,
        "custom_targets": custom_targets,
        "geo_week": geo_week,
        "vpn_clients_week": vpn_clients,
        "networks_week": nets,
        "jobs": jobs,
    })
}

/// Файлы для предпросмотра в окне заявки (галочки «что включить в пакет»).
fn support_files(shared: &SharedRef, summary: &str) -> Vec<(String, Vec<u8>)> {
    let doc = diagnostics_document(shared, summary);
    let mut files = vec![(
        "diagnostics.json".to_string(),
        serde_json::to_string_pretty(&doc)
            .unwrap_or_default()
            .into_bytes(),
    )];
    let log = tail_log(2000);
    if !log.is_empty() {
        files.push(("vpn-monitor.log".into(), log.into_bytes()));
    }
    let dir = lock(shared).dir.clone();
    let parts: Vec<(&str, Vec<u8>)> = ["metrics_1d.json", "metrics_7d.json", "metrics_30d.json"]
        .into_iter()
        .filter_map(|n| std::fs::read(dir.join(n)).ok().map(|d| (n, d)))
        .collect();
    if !parts.is_empty() {
        let refs: Vec<(&str, &[u8])> = parts.iter().map(|(n, d)| (*n, d.as_slice())).collect();
        files.push(("metrics.zip".into(), vpn_monitor::zipfile::many(&refs)));
    }
    files
}

/// Единый ZIP-пакет диагностики `vpn-monitor-bundle.zip` (v2, ADR 0022):
/// в корне — `manifest.json` и `summary.txt` (тема + текст из поля тикета, без ссылки на тикет),
/// в подпапках — `diagnostics/diagnostics.json`, `logs/vpn-monitor.log`, `metrics/metrics_*.json`.
/// Идёт и в тикет Jira одним вложением, и на скачивание при ошибке/недоступности Jira.
fn support_bundle_zip(
    shared: &SharedRef,
    title_opt: Option<&str>,
    description_opt: Option<&str>,
    include: &[&str],
) -> Vec<u8> {
    let text = summary(shared);
    let title = title_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            let st = text
                .lines()
                .find_map(|l| l.strip_prefix("Состояние: "))
                .and_then(|l| l.split(';').next())
                .unwrap_or("нужна помощь с VPN");
            format!("VPN Monitor: {st}")
        });
    let description = description_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| text.clone());

    let want = |key: &str, legacy_name: &str| {
        include.is_empty()
            || include
                .iter()
                .any(|x| *x == key || *x == legacy_name || x.contains(key))
    };

    let diag_bytes = if want("diagnostics", "diagnostics.json") {
        let doc = diagnostics_document(shared, &text);
        Some(
            serde_json::to_string_pretty(&doc)
                .unwrap_or_default()
                .into_bytes(),
        )
    } else {
        None
    };
    let log_bytes = if want("log", "vpn-monitor.log") {
        let l = tail_log(2000);
        (!l.is_empty()).then(|| l.into_bytes())
    } else {
        None
    };
    let (dir, computer, user, login) = {
        let sh = lock(shared);
        (
            sh.dir.clone(),
            std::env::var("COMPUTERNAME").unwrap_or_default(),
            std::env::var("USERNAME").unwrap_or_default(),
            vpn_monitor::creds::load_ad_login().unwrap_or_default(),
        )
    };
    let mut metrics = Vec::new();
    if want("metrics", "metrics.zip") {
        for m in ["metrics_1d.json", "metrics_7d.json", "metrics_30d.json"] {
            if let Ok(d) = std::fs::read(dir.join(m)) {
                metrics.push((m, d));
            }
        }
    }
    let mask_ext = lock(shared).prefs.deep_diag.mask_external_domains;
    let extra_files = if want("diag", "diagnostics.json") || want("log", "vpn-monitor.log") {
        vpn_monitor::deep_diag::collect_bundle_extra_files(&dir, mask_ext)
    } else {
        vec![]
    };
    vpn_monitor::bundle::build_zip(vpn_monitor::bundle::BuildInput {
        title: &title,
        description: &description,
        app_version: VERSION,
        login: &login,
        user: &user,
        computer: &computer,
        diagnostics_json: diag_bytes.as_deref(),
        log_bytes: log_bytes.as_deref(),
        metrics,
        extra_files,
    })
}

fn latest_open_ticket(dir: &Path) -> Value {
    let all = vpn_monitor::jsm::load_tickets(dir);
    let open = all
        .into_iter()
        .filter(|t| !vpn_monitor::jsm::is_ticket_closed(t))
        .max_by_key(|t| t.created_ms);
    match open {
        Some(t) => json!({
            "key": t.key,
            "url": t.url,
            "summary": t.summary,
            "status": t.status,
            "created_ms": t.created_ms,
        }),
        None => Value::Null,
    }
}

fn deep_diag_json(dir: &Path, dd: &vpn_monitor::deep_diag::DeepDiagPrefs) -> Value {
    let now = vpn_monitor::metrics::now_ms();
    let remaining_ms = dd.until_ms.map(|u| (u - now).max(0));
    let (trace_events, trace_bytes) = vpn_monitor::deep_diag::trace_stats(dir);
    let incidents_count = vpn_monitor::deep_diag::load_incidents_ring(dir).len();
    json!({
        "enabled": dd.enabled,
        "started_at_ms": dd.started_at_ms,
        "until_ms": dd.until_ms,
        "remaining_ms": remaining_ms,
        "duration_hours": dd.duration_hours,
        "auto_send_ticket": dd.auto_send_ticket,
        "ovpn_gui_verbose": dd.ovpn_gui_verbose,
        "happ_debug": dd.happ_debug,
        "mask_external_domains": dd.mask_external_domains,
        "trace_events": trace_events,
        "trace_bytes": trace_bytes,
        "incidents_count": incidents_count,
        "last_auto_ticket": dd.last_auto_ticket_key,
        "last_auto_ticket_url": dd.last_auto_ticket_url,
        "last_rollback_note": dd.last_rollback_note,
    })
}

fn deep_diag_state(shared: &SharedRef) -> Value {
    let sh = lock(shared);
    deep_diag_json(&sh.dir, &sh.prefs.deep_diag)
}

fn start_deep_diag(shared: &SharedRef, v: &Value) -> Value {
    let now = vpn_monitor::metrics::now_ms();
    let dur_h = v["duration_hours"]
        .as_u64()
        .map(|h| match h {
            0 => 0u32,
            1..=6 => 3u32,
            _ => 24u32,
        })
        .unwrap_or(3);
    let auto_send = v["auto_send_ticket"].as_bool().unwrap_or(true);
    let ovpn_gui = v["ovpn_gui_verbose"].as_bool().unwrap_or(true);
    let happ_dbg = v["happ_debug"].as_bool().unwrap_or(false);
    let mask_ext = v["mask_external_domains"].as_bool().unwrap_or(true);
    let until_ms = if dur_h == 0 {
        None
    } else {
        Some(now + (dur_h as i64) * 3_600_000)
    };
    let (dir, next_cfg) = {
        let mut sh = lock(shared);
        sh.prefs.deep_diag.enabled = true;
        sh.prefs.deep_diag.started_at_ms = now;
        sh.prefs.deep_diag.until_ms = until_ms;
        sh.prefs.deep_diag.duration_hours = dur_h;
        sh.prefs.deep_diag.auto_send_ticket = auto_send;
        sh.prefs.deep_diag.ovpn_gui_verbose = ovpn_gui;
        sh.prefs.deep_diag.happ_debug = happ_dbg;
        sh.prefs.deep_diag.mask_external_domains = mask_ext;
        (sh.dir.clone(), sh.prefs.deep_diag.clone())
    };
    let notes = vpn_monitor::deep_diag::apply_client_overrides(&dir, &next_cfg);
    let apply_note = if notes.is_empty() {
        "Чёрный ящик Windows запущен (настройки VPN-клиентов не менялись)".into()
    } else {
        notes.join("; ")
    };
    info!(
        "deep-diag",
        "режим включён ({dur_h} ч, auto_send={auto_send}): {apply_note}"
    );
    vpn_monitor::deep_diag::append_trace_deltas(
        &dir,
        &[vpn_monitor::deep_diag::TraceDelta {
            at_ms: now,
            kind: "mode".into(),
            severity: "info".into(),
            source: "Режим".into(),
            summary: format!("Расширенная диагностика включена ({dur_h} ч): {apply_note}"),
        }],
    );
    let mut sh = lock(shared);
    sh.prefs.deep_diag.last_rollback_note = Some(apply_note);
    let _ = sh.prefs.save(&dir);
    deep_diag_json(&dir, &sh.prefs.deep_diag)
}

pub fn stop_deep_diag(shared: &SharedRef, send_now: bool) -> Value {
    let now = vpn_monitor::metrics::now_ms();
    let (dir, dur_h) = {
        let sh = lock(shared);
        (sh.dir.clone(), sh.prefs.deep_diag.duration_hours)
    };
    let rb_note = vpn_monitor::deep_diag::rollback_client_overrides(&dir);
    info!("deep-diag", "режим остановлен: {rb_note}");
    vpn_monitor::deep_diag::append_trace_deltas(
        &dir,
        &[vpn_monitor::deep_diag::TraceDelta {
            at_ms: now,
            kind: "mode".into(),
            severity: "info".into(),
            source: "Режим".into(),
            summary: format!("Расширенная диагностика остановлена: {rb_note}"),
        }],
    );
    {
        let mut sh = lock(shared);
        sh.prefs.deep_diag.enabled = false;
        sh.prefs.deep_diag.until_ms = None;
        sh.prefs.deep_diag.last_rollback_note = Some(rb_note);
        let _ = sh.prefs.save(&dir);
    }
    if send_now && let Ok(c) = auto_send_deep_diag_ticket(shared, dur_h) {
        let mut sh = lock(shared);
        sh.prefs.deep_diag.last_auto_ticket_key = Some(c.key);
        sh.prefs.deep_diag.last_auto_ticket_url = Some(c.url);
        let _ = sh.prefs.save(&dir);
    }
    deep_diag_state(shared)
}

/// Автоматическая отправка пакета расширенной диагностики в Jira Service Desk по истечении таймера (без открытия браузера).
pub fn auto_send_deep_diag_ticket(
    shared: &SharedRef,
    hours: u32,
) -> Result<vpn_monitor::jsm::Created, String> {
    let url = lock(shared).settings.support_url.clone();
    let portal = vpn_monitor::jsm::parse_portal(&url)
        .ok_or("адрес поддержки — не портал Jira Service Desk")?;
    let ad = vpn_monitor::creds::load_ad().ok_or("нет входа AD")?;
    let dur_lbl = if hours == 0 {
        "ручная сессия".to_string()
    } else {
        format!("{hours} ч")
    };
    let title = format!("VPN Monitor: Расширенная диагностика ({dur_lbl})");
    let text = summary(shared);
    let description = format!(
        "Автоматическая отправка по завершении расширенной диагностики ({dur_lbl}).\n\n{text}"
    );
    let bundle_name =
        vpn_monitor::bundle::make_bundle_filename(&ad.login, vpn_monitor::metrics::now_ms());
    let want = ["diagnostics", "log", "metrics"];
    let zip = support_bundle_zip(shared, Some(&title), Some(&description), &want);
    let files = vec![(bundle_name, zip)];
    let created = vpn_monitor::jsm::create(
        &portal,
        &ad.login,
        &ad.password,
        &title,
        &description,
        Some("Low"),
        &files,
    )?;
    info!(
        "deep-diag",
        "автоматически создана заявка {} (вложений {} из {})",
        created.key,
        files.len() - created.attach_failed.len(),
        files.len()
    );
    let dir = lock(shared).dir.clone();
    let t = vpn_monitor::jsm::Ticket {
        key: created.key.clone(),
        url: created.url.clone(),
        summary: title,
        created_ms: vpn_monitor::metrics::now_ms(),
        ..Default::default()
    };
    let _ = vpn_monitor::jsm::save_ticket(&dir, t);
    Ok(created)
}

/// Первая строка описания заявки — сотрудник пишет под ней суть своими словами.
const SUPPORT_ASK: &str = "В чем суть запроса или проблемы:";

/// Черновик заявки для окна: можно ли отправить из приложения, тема, описание, какие файлы приложатся.
fn support_draft(shared: &SharedRef) -> Value {
    let url = lock(shared).settings.support_url.clone();
    let portal = vpn_monitor::jsm::parse_portal(&url);
    let login = vpn_monitor::creds::load_ad_login();
    let text = summary(shared);
    let state = text
        .lines()
        .find_map(|l| l.strip_prefix("Состояние: "))
        .and_then(|l| l.split(';').next())
        .unwrap_or("нужна помощь с VPN");
    let files = support_files(shared, &text);
    // описание = сводка + сети за неделю (v0.9)
    let week = lock(shared)
        .store
        .since(vpn_monitor::metrics::now_ms() - 7 * 86_400_000);
    let nets = vpn_monitor::metrics::networks(&week);
    // 0.9.9: в начале — что случилось, своими словами (окно ставит туда курсор)
    let body = if nets.is_empty() {
        text.clone()
    } else {
        format!("{text}\n\n{}", vpn_monitor::metrics::networks_text(&nets))
    };
    let description = format!("{SUPPORT_ASK}\n\n\n{body}");
    json!({
        "available": portal.is_some() && login.is_some(),
        "reason": if portal.is_none() { "адрес поддержки — не портал Jira Service Desk" } else if login.is_none() { "войдите с учётной записью AD" } else { "" },
        "portal_url": url,
        "login": login,
        "summary": format!("VPN Monitor: {state}"),
        "description": description,
        "priority": "Low",
        "bundle_filename": current_bundle_filename(),
        "files": files.iter().map(|(n, c)| json!({"name": n, "bytes": c.len(), "preview": preview(n, c)})).collect::<Vec<_>>(),
    })
}

fn support_create(shared: &SharedRef, v: &Value) -> Result<vpn_monitor::jsm::Created, String> {
    let url = lock(shared).settings.support_url.clone();
    let portal = vpn_monitor::jsm::parse_portal(&url)
        .ok_or("адрес поддержки — не портал Jira Service Desk")?;
    let ad = vpn_monitor::creds::load_ad().ok_or("войдите с учётной записью AD")?;
    let title: String = v["summary"]
        .as_str()
        .unwrap_or("")
        .trim()
        .chars()
        .take(250)
        .collect();
    if title.is_empty() {
        return Err("Напишите тему заявки.".into());
    }
    let description: String = v["description"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(30_000)
        .collect();
    let priority = v["priority"]
        .as_str()
        .filter(|p| ["Low", "Medium", "High"].contains(p));
    let want: Vec<&str> = v["attach"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    // 0.14.0 (ADR 0022), 0.17.0: в тикет Jira всегда уходит один единый пакет `domini_vpn_<login>_<YYYYMMDD>_<HHMM>.zip`
    // с выбранными секциями в подпапках и корневыми `summary.txt` (тема + описание из формы) + `manifest.json`.
    let bundle_name =
        vpn_monitor::bundle::make_bundle_filename(&ad.login, vpn_monitor::metrics::now_ms());
    let files: Vec<(String, Vec<u8>)> = if want.is_empty() {
        vec![]
    } else {
        vec![(
            bundle_name,
            support_bundle_zip(shared, Some(&title), Some(&description), &want),
        )]
    };
    let r = vpn_monitor::jsm::create(
        &portal,
        &ad.login,
        &ad.password,
        &title,
        &description,
        priority,
        &files,
    );
    match &r {
        Ok(c) => {
            info!(
                "support",
                "заявка {} создана, вложений {} из {}",
                c.key,
                files.len() - c.attach_failed.len(),
                files.len()
            );
            let dir = lock(shared).dir.clone();
            let t = vpn_monitor::jsm::Ticket {
                key: c.key.clone(),
                url: c.url.clone(),
                summary: title.clone(),
                created_ms: vpn_monitor::metrics::now_ms(),
                ..Default::default()
            };
            if let Err(e) = vpn_monitor::jsm::save_ticket(&dir, t) {
                warn!(
                    "support",
                    "не записать {}: {e}",
                    vpn_monitor::jsm::TICKETS_FILE
                );
            }
            // заявка открывается в браузере — сотрудник видит её в портале и может дописать
            if c.url.starts_with("https://") {
                win::open_url(&c.url);
            }
        }
        Err(e) => {
            warn!("support", "заявка не создана: {e}");
            vpn_monitor::telemetry::capture_error("rust", "support", "warning", e);
        }
    }
    r
}

/// Кусок файла для просмотра в окне заявки: у лога — последние строки (там свежее), у остальных — начало.
fn preview(name: &str, content: &[u8]) -> String {
    if name.ends_with(".zip") {
        return format!(
            "архив: metrics_7d.json, {} КБ — история проверок за неделю",
            content.len() / 1024
        );
    }
    let text = String::from_utf8_lossy(content);
    let lines: Vec<&str> = text.lines().collect();
    let pick: Vec<&str> = if name.ends_with(".log") {
        lines[lines.len().saturating_sub(40)..].to_vec()
    } else {
        lines.iter().take(40).copied().collect()
    };
    pick.join("\n").chars().take(6000).collect()
}

/// Разбирает `Origin` строго как `http(s)://<host>[:<port>]` без пути, query, userinfo и спецсимволов.
fn parse_origin(raw: &str) -> Option<(&str, String, Option<u16>)> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, authority) = raw.split_once("://")?;
    let scheme = if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let num: u16 = p.parse().ok()?;
            if num == 0 {
                return None;
            }
            (h, Some(num))
        }
        None => (authority, None),
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some((scheme, host, port))
}

/// Проверяет `Origin` по белому списку шаблонов из `settings.public_status_origins`.
/// Поддерживаются:
/// - точный origin: `https://playground.corp.dominigames.com`
/// - шаблон поддомена: `https://*.corp.dominigames.com` (только реальный поддомен, не корень и не суффикс чужого домена)
/// - произвольный порт (или его отсутствие): `http://localhost:*`, `http://127.0.0.1:*`, `http://*.localhost:*`
fn public_status_origin_allowed(origin: &str, patterns: &[String]) -> bool {
    let Some((scheme, host, port)) = parse_origin(origin) else {
        return false;
    };
    for pat in patterns {
        let pat = pat.trim();
        let Some((pat_scheme, pat_auth)) = pat.split_once("://") else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case(pat_scheme) {
            continue;
        }
        enum PortRule {
            None,
            Any,
            Exact(u16),
        }
        let (pat_host_raw, port_rule) = if let Some(h) = pat_auth.strip_suffix(":*") {
            (h, PortRule::Any)
        } else if let Some((h, p)) = pat_auth.rsplit_once(':') {
            let Ok(num) = p.parse::<u16>() else {
                continue;
            };
            (h, PortRule::Exact(num))
        } else {
            (pat_auth, PortRule::None)
        };
        let port_ok = match port_rule {
            PortRule::Any => true,
            PortRule::None => port.is_none(),
            PortRule::Exact(p) => port == Some(p),
        };
        if !port_ok {
            continue;
        }
        let pat_host = pat_host_raw.to_ascii_lowercase();
        let host_ok = if let Some(rest) = pat_host.strip_prefix("*.") {
            let suffix = format!(".{rest}");
            host.ends_with(&suffix) && host.len() > suffix.len()
        } else {
            host == pat_host
        };
        if host_ok {
            return true;
        }
    }
    false
}

/// Обезличенная короткая сводка состояния VPN для `/api/public/status` (без имён клиентов, сетей, хостов и сервисов).
fn public_status_summary(sn: &vpn_monitor::monitor::Snapshot) -> &'static str {
    use vpn_monitor::score::{Badge, Color};
    match sn.verdict.badge {
        Badge::NoInternet => "Нет интернета",
        Badge::Captive => "Wi-Fi требует входа",
        Badge::Paused => "Проверки на паузе",
        Badge::NoVpn => match sn.route.as_ref().and_then(|r| r.why) {
            Some("stall") => "VPN включён, но не пропускает трафик",
            _ => "VPN выключен",
        },
        Badge::WeakInternet(_) => "Слабый интернет",
        Badge::Unknown => "Нет данных о VPN",
        Badge::Score(_) => {
            if let Some(r) = &sn.route {
                match (r.cause, r.why) {
                    (Some("inet"), Some("lat")) => "Высокая задержка интернета",
                    (Some("inet"), _) => "Медленный интернет",
                    (Some("vpn"), Some("off")) => "VPN выключен",
                    (Some("vpn"), Some("stall")) => "VPN не пропускает трафик",
                    (Some("vpn"), Some("lat")) => "Высокая задержка VPN",
                    (Some("vpn"), _) => "Низкая скорость VPN",
                    (Some("office"), Some("auth")) => "Требуется вход в учётную запись",
                    (Some("office"), _) => "Часть корпоративных сервисов недоступна",
                    _ => match sn.verdict.color {
                        Color::Green if sn.in_office => "Из офиса — можно работать",
                        Color::Green => "VPN в норме",
                        Color::Yellow => "VPN работает с замедлением",
                        Color::Red => "Проблема с VPN",
                        Color::Gray => "Нет данных о VPN",
                    },
                }
            } else {
                match sn.verdict.color {
                    Color::Green if sn.in_office => "Из офиса — можно работать",
                    Color::Green => "VPN в норме",
                    Color::Yellow => "VPN работает с замедлением",
                    Color::Red => "Проблема с VPN",
                    Color::Gray => "Нет данных о VPN",
                }
            }
        }
    }
}

/// Минимальная безопасная сводка состояния VPN для `GET /api/public/status` (без ПДн, секретов, имён сетей/хостов и логов).
fn public_status_json(shared: &SharedRef) -> Value {
    let sh = lock(shared);
    let checking = sh.checking;
    match sh.snapshot.as_ref() {
        Some(sn) => {
            let v = &sn.verdict;
            let color = format!("{:?}", v.color).to_lowercase();
            let badge = match v.badge {
                vpn_monitor::score::Badge::Score(_) => "score",
                vpn_monitor::score::Badge::NoVpn => "novpn",
                vpn_monitor::score::Badge::WeakInternet(_) => "weak",
                vpn_monitor::score::Badge::Unknown => "unknown",
                vpn_monitor::score::Badge::NoInternet => "offline",
                vpn_monitor::score::Badge::Captive => "captive",
                vpn_monitor::score::Badge::Paused => "paused",
            };
            let latency_ms = v.latency.map(|x| x.max(0.0).round() as u64);
            let speed_mbps = v.speed.map(|x| (x.max(0.0) * 10.0).round() / 10.0);
            json!({
                "ok": true,
                "color": color,
                "badge": badge,
                "score": v.score,
                "latency_ms": latency_ms,
                "speed_mbps": speed_mbps,
                "summary": public_status_summary(sn),
                "in_office": sn.in_office,
                "checking": checking,
                "updated_at_ms": ms(sn.at),
            })
        }
        None => {
            let summary = if checking {
                "Идёт проверка VPN"
            } else {
                "Нет данных о VPN"
            };
            json!({
                "ok": true,
                "color": "gray",
                "badge": "unknown",
                "score": Value::Null,
                "latency_ms": Value::Null,
                "speed_mbps": Value::Null,
                "summary": summary,
                "in_office": false,
                "checking": checking,
                "updated_at_ms": Value::Null,
            })
        }
    }
}

fn handle_public_status(req: Request, shared: &SharedRef) -> Result<(), String> {
    let method = req.method().clone();
    let origin = header(&req, "Origin");
    let wants_pna = header(&req, "Access-Control-Request-Private-Network")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let allowed_origin = origin.as_deref().and_then(|o| {
        let patterns = &lock(shared).settings.public_status_origins;
        public_status_origin_allowed(o, patterns).then(|| o.to_string())
    });

    match method {
        Method::Options => {
            if let Some(orig) = allowed_origin {
                let mut resp = Response::from_string(String::new())
                    .with_status_code(204)
                    .with_header(no_store())
                    .with_header(hdr(b"Vary", b"Origin"))
                    .with_header(
                        Header::from_bytes(&b"Access-Control-Allow-Origin"[..], orig.as_bytes())
                            .expect("валидный Origin"),
                    )
                    .with_header(hdr(b"Access-Control-Allow-Methods", b"GET, OPTIONS"))
                    .with_header(hdr(b"Access-Control-Max-Age", b"600"));
                if wants_pna {
                    resp = resp.with_header(hdr(b"Access-Control-Allow-Private-Network", b"true"));
                }
                req.respond(resp).map_err(|e| e.to_string())
            } else {
                // Недоверенный Origin или preflight без Origin: без CORS/PNA-заголовков.
                let resp = Response::from_string(String::new())
                    .with_status_code(403)
                    .with_header(no_store())
                    .with_header(hdr(b"Vary", b"Origin"));
                req.respond(resp).map_err(|e| e.to_string())
            }
        }
        Method::Get => {
            let body = public_status_json(shared);
            let mut resp = json_resp(&body, 200).with_header(hdr(b"Vary", b"Origin"));
            if let Some(orig) = allowed_origin {
                resp = resp.with_header(
                    Header::from_bytes(&b"Access-Control-Allow-Origin"[..], orig.as_bytes())
                        .expect("валидный Origin"),
                );
                if wants_pna {
                    resp = resp.with_header(hdr(b"Access-Control-Allow-Private-Network", b"true"));
                }
            }
            req.respond(resp).map_err(|e| e.to_string())
        }
        _ => req
            .respond(
                json_resp(&json!({"error": "только GET и OPTIONS"}), 405)
                    .with_header(hdr(b"Allow", b"GET, OPTIONS"))
                    .with_header(hdr(b"Vary", b"Origin")),
            )
            .map_err(|e| e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    fn test_shared(snapshot: Option<vpn_monitor::monitor::Snapshot>) -> SharedRef {
        let dir = std::env::temp_dir().join("vpn-monitor-api-test");
        let _ = std::fs::create_dir_all(&dir);
        let settings = vpn_monitor::settings::Settings::embedded();
        let meta = vpn_monitor::metrics::Meta {
            computer: "TEST".into(),
            user: "test".into(),
            version: VERSION.into(),
            login: String::new(),
            period: String::new(),
        };
        let store = vpn_monitor::metrics::Store::open(&dir, meta);
        let issues = vpn_monitor::issues::IssueStore::open(
            &dir,
            &store.records,
            &settings.thresholds,
            vpn_monitor::metrics::now_ms(),
        );
        Arc::new(Mutex::new(crate::app::Shared {
            settings,
            dir,
            snapshot,
            checking: false,
            latest: None,
            update_error: None,
            store,
            issues,
            api_url: None,
            api_error: None,
            diag: None,
            diag_running: false,
            prefs: vpn_monitor::prefs::Prefs::default(),
            city: None,
            country_code: None,
            geo_net_fp: String::new(),
            vpn_city: None,
            vpn_country_code: None,
            vpn_geo_key: String::new(),
            vpn_geo_at: None,
            settings_rev: 0,
            office_keys: None,
            office_at: None,
            city_at: None,
            announce: vec![],
            announce_file: Default::default(),
            next_check_ms: None,
            install_now: false,
            jobs: Default::default(),
            watch_next: false,
            security: None,
            security_checking: false,
            what_changed: None,
            degraded_for_min: 0,
            admin: crate::app::AdminStatus::default(),
            admin_bundles: vec![],
            tray_visible: false,
        }))
    }

    fn spawn_test_api(shared: SharedRef) -> u16 {
        let server = Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let (cmd_tx, _cmd_rx) = mpsc::channel::<Cmd>();
        let (upd_tx, _upd_rx) = mpsc::channel::<()>();
        std::thread::spawn(move || serve(server, port, shared, cmd_tx, upd_tx));
        port
    }

    #[test]
    fn public_status_origin_whitelist() {
        let patterns = vpn_monitor::settings::Settings::embedded().public_status_origins;
        // Доверенные корпоративные и локальные origin
        assert!(public_status_origin_allowed(
            "https://playground.corp.dominigames.com",
            &patterns
        ));
        assert!(public_status_origin_allowed(
            "https://sub.playground.corp.dominigames.com",
            &patterns
        ));
        assert!(public_status_origin_allowed(
            "https://gitlab.dominigames.com",
            &patterns
        ));
        assert!(public_status_origin_allowed("http://localhost", &patterns));
        assert!(public_status_origin_allowed(
            "http://localhost:3000",
            &patterns
        ));
        assert!(public_status_origin_allowed(
            "http://127.0.0.1:5173",
            &patterns
        ));
        assert!(public_status_origin_allowed(
            "http://second.localhost",
            &patterns
        ));
        assert!(public_status_origin_allowed(
            "http://domini-vpn.localhost:5151",
            &patterns
        ));

        // Запрещённые сторонние и искажённые origin
        assert!(!public_status_origin_allowed(
            "https://evil.example",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "http://playground.corp.dominigames.com",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "https://corp.dominigames.com.evil.com",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "https://evil-dominigames.com",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "https://evil.com?.corp.dominigames.com",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "https://playground.corp.dominigames.com/path",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "https://playground.corp.dominigames.com:8443",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "https://playground.corp.dominigames.com\r\nX-Injected: 1",
            &patterns
        ));
        assert!(!public_status_origin_allowed(
            "http://localhost.evil.com:3000",
            &patterns
        ));
        assert!(!public_status_origin_allowed("null", &patterns));
        assert!(!public_status_origin_allowed("", &patterns));
    }

    #[test]
    fn public_status_endpoint_cors_pna_and_auth_regression() {
        let snap = vpn_monitor::monitor::Snapshot {
            at: UNIX_EPOCH + Duration::from_millis(1_765_840_000_000),
            targets: vec![],
            internet: None,
            internet_fresh: false,
            client: Some(vpn_monitor::vpn::Client {
                name: "Happ".into(),
                adapter: "happ-xray".into(),
                profile: Some("secret-profile".into()),
                server: Some("10.0.0.1".into()),
                version: Some("4.8.3".into()),
            }),
            world_client: None,
            world_warning: None,
            waking: false,
            lite: None,
            internet_latency_ms: Some(15.0),
            overhead_ms: Some(27.0),
            share: Some(0.9),
            verdict: vpn_monitor::score::Verdict {
                color: vpn_monitor::score::Color::Green,
                badge: vpn_monitor::score::Badge::Score(88),
                score: Some(88),
                latency: Some(42.4),
                speed: Some(120.54),
                stability: Some(1.0),
                explain: "VPN в норме".into(),
                parts: vec![],
                baseline: None,
            },
            route: None,
            full: true,
            took_ms: 100,
            net: None,
            call: None,
            drops_hour: 0,
            in_office: false,
        };
        let port = spawn_test_api(test_shared(Some(snap)));
        let url = format!("http://127.0.0.1:{port}/api/public/status");

        // 1. GET с доверенным Origin без Bearer-токена → 200 + CORS + безопасный JSON
        let mut resp = ureq::get(&url)
            .header("Origin", "https://playground.corp.dominigames.com")
            .call()
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://playground.corp.dominigames.com")
        );
        assert_eq!(
            resp.headers().get("Vary").and_then(|v| v.to_str().ok()),
            Some("Origin")
        );
        assert_eq!(
            resp.headers()
                .get("Cache-Control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let text = resp.body_mut().read_to_string().unwrap();
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["color"], "green");
        assert_eq!(body["badge"], "score");
        assert_eq!(body["score"], 88);
        assert_eq!(body["latency_ms"], 42);
        assert_eq!(body["speed_mbps"], 120.5);
        assert_eq!(body["summary"], "VPN в норме");
        assert_eq!(body["checking"], false);
        assert_eq!(body["updated_at_ms"], 1_765_840_000_000_i64);
        // Нет утечки имён клиентов/профилей/адаптеров
        assert!(!text.contains("Happ"));
        assert!(!text.contains("secret-profile"));
        assert!(!text.contains("happ-xray"));

        // 2. OPTIONS PNA preflight с доверенным Origin → 204 + CORS + PNA
        let resp = ureq::options(&url)
            .header("Origin", "https://playground.corp.dominigames.com")
            .header("Access-Control-Request-Private-Network", "true")
            .call()
            .unwrap();
        assert_eq!(resp.status(), 204);
        assert_eq!(
            resp.headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://playground.corp.dominigames.com")
        );
        assert_eq!(
            resp.headers()
                .get("Access-Control-Allow-Methods")
                .and_then(|v| v.to_str().ok()),
            Some("GET, OPTIONS")
        );
        assert_eq!(
            resp.headers()
                .get("Access-Control-Allow-Private-Network")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );

        // 3. GET с чужим Origin → без CORS-заголовков
        let resp = ureq::get(&url)
            .header("Origin", "https://evil.example")
            .call()
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("Access-Control-Allow-Origin").is_none());
        assert!(
            resp.headers()
                .get("Access-Control-Allow-Private-Network")
                .is_none()
        );

        // 4. OPTIONS с чужим Origin → 403 без CORS/PNA
        let cfg = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::new_with_config(cfg);
        let resp = agent
            .options(&url)
            .header("Origin", "https://evil.example")
            .header("Access-Control-Request-Private-Network", "true")
            .call()
            .unwrap();
        assert_eq!(resp.status(), 403);
        assert!(resp.headers().get("Access-Control-Allow-Origin").is_none());
        assert!(
            resp.headers()
                .get("Access-Control-Allow-Private-Network")
                .is_none()
        );

        // 5. POST /api/public/status → 405 (read-only)
        let resp = agent.post(&url).send_empty().unwrap();
        assert_eq!(resp.status(), 405);

        // 6. Регрессия безопасности: защищённые /api/state и POST /mcp по-прежнему требуют Bearer-токен
        let state_resp = agent
            .get(&format!("http://127.0.0.1:{port}/api/state"))
            .call()
            .unwrap();
        assert_eq!(state_resp.status(), 401);

        let mcp_resp = agent
            .post(&format!("http://127.0.0.1:{port}/mcp"))
            .header("Content-Type", "application/json")
            .send(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        assert_eq!(mcp_resp.status(), 401);
    }

    #[test]
    fn slow_request_does_not_block() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            serve_each(server, |req| {
                if req.url() == "/slow" {
                    std::thread::sleep(Duration::from_secs(3));
                }
                let _ = req.respond(Response::from_string("ok"));
            })
        });
        let slow = std::thread::spawn(move || {
            ureq::get(format!("http://127.0.0.1:{port}/slow"))
                .call()
                .is_ok()
        });
        std::thread::sleep(Duration::from_millis(200));
        let t = Instant::now();
        assert!(
            ureq::get(format!("http://127.0.0.1:{port}/state"))
                .call()
                .is_ok()
        );
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "быстрый запрос ждал медленный: {:?}",
            t.elapsed()
        );
        assert!(slow.join().unwrap());
    }

    #[test]
    fn state_endpoint_exposes_tray_visible_toggle() {
        let shared = test_shared(None);
        let port = spawn_test_api(shared.clone());
        let tok = api_token().to_string();
        let url = format!("http://127.0.0.1:{port}/api/state");

        let fetch = || -> Value {
            let mut resp = ureq::get(&url)
                .header("Authorization", &format!("Bearer {tok}"))
                .call()
                .unwrap();
            assert_eq!(resp.status(), 200);
            serde_json::from_str(&resp.body_mut().read_to_string().unwrap()).unwrap()
        };

        assert_eq!(fetch()["tray_visible"], Value::Bool(false));
        lock(&shared).tray_visible = true;
        assert_eq!(fetch()["tray_visible"], Value::Bool(true));
        lock(&shared).tray_visible = false;
        assert_eq!(fetch()["tray_visible"], Value::Bool(false));
    }
}
