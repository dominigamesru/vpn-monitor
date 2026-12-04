//! Заявка в Jira Service Desk из окна (v0.7.2, ADR 0013): тема, описание, приоритет и вложения (сводка, диагностика,
//! лог) — REST API Service Desk под учётной записью AD сотрудника; заявка создаётся от его имени. Портал и тип
//! запроса берутся из `support_url` (`…/servicedesk/customer/portal/<id>/create/<type>`): в Service Desk номер
//! портала — это id service desk. Отправляет только сотрудник кнопкой после просмотра; пароль не пишется в лог.

use serde_json::{Value, json};
use std::time::Duration;

/// Куда создавать заявку: адрес Jira, service desk и тип запроса.
#[derive(Debug, Clone, PartialEq)]
pub struct Portal {
    pub base: String,
    pub desk: String,
    pub request_type: String,
}

/// `https://jira…/servicedesk/customer/portal/1/create/23` → base, desk 1, type 23. Другой адрес — `None`
/// (тогда окно только открывает ссылку, как раньше).
pub fn parse_portal(url: &str) -> Option<Portal> {
    let url = url.trim();
    if !url.starts_with("https://") {
        return None;
    }
    let (base, rest) = url.split_once("/servicedesk/customer/portal/")?;
    let mut parts = rest.split(['/', '?', '#']);
    let desk = parts.next()?;
    if parts.next()? != "create" {
        return None;
    }
    let request_type = parts.next()?;
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    (digits(desk) && digits(request_type)).then(|| Portal {
        base: base.trim_end_matches('/').to_string(),
        desk: desk.into(),
        request_type: request_type.into(),
    })
}

/// Тело `POST /rest/servicedeskapi/request`.
pub fn request_body(p: &Portal, summary: &str, description: &str, priority: Option<&str>) -> Value {
    let mut fields = json!({"summary": summary, "description": description});
    if let Some(pr) = priority.filter(|x| !x.is_empty()) {
        fields["priority"] = json!({"name": pr});
    }
    json!({"serviceDeskId": p.desk, "requestTypeId": p.request_type, "requestFieldValues": fields})
}

/// Одно поле `file` в multipart/form-data.
pub fn multipart(boundary: &str, filename: &str, content: &[u8]) -> Vec<u8> {
    let safe: String = filename
        .chars()
        .filter(|c| !matches!(c, '"' | '\r' | '\n'))
        .collect();
    let mut out = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe}\"\r\nContent-Type: {}\r\n\r\n",
        if safe.ends_with(".zip") { "application/zip" } else if safe.ends_with(".json") { "application/json; charset=utf-8" } else { "text/plain; charset=utf-8" }
    )
    .into_bytes();
    out.extend_from_slice(content);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

/// Итог: ключ заявки, ссылка на неё в портале и что не удалось приложить.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Created {
    pub key: String,
    pub url: String,
    pub attach_failed: Vec<String>,
}

fn auth(login: &str, password: &str) -> String {
    format!(
        "Basic {}",
        crate::probe::base64(format!("{login}:{password}").as_bytes())
    )
}

/// Понятное объяснение сетевой/транспортной ошибки при обращении к Jira (вместо сырого `io: unexpected end of file`).
pub fn explain_transport(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => {
            "Jira не ответила вовремя (таймаут) — проверьте, что VPN включён и пропускает трафик."
                .into()
        }
        ureq::Error::HostNotFound => {
            "Не удалось найти сервер Jira (DNS) — проверьте интернет и VPN.".into()
        }
        ureq::Error::ConnectionFailed => {
            "Не удалось подключиться к Jira — проверьте, что VPN включён и пропускает трафик."
                .into()
        }
        ureq::Error::Tls(_) => {
            "Ошибка защищённого соединения (TLS) с Jira — возможно, трафик перехватывает VPN или прокси."
                .into()
        }
        ureq::Error::Io(io) => explain_io_kind(io.kind(), &io.to_string()),
        other => format!("Ошибка связи с Jira: {other}"),
    }
}

/// Понятное сообщение для `std::io::ErrorKind` при обрыве соединения с Jira.
pub fn explain_io_kind(kind: std::io::ErrorKind, raw: &str) -> String {
    use std::io::ErrorKind::*;
    match kind {
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe => {
            "Соединение с Jira оборвалось — скорее всего, VPN сейчас не пропускает трафик или мешает другой VPN-клиент."
                .into()
        }
        ConnectionRefused => {
            "Не удалось подключиться к Jira — проверьте, что VPN включён и пропускает трафик."
                .into()
        }
        TimedOut => {
            "Jira не ответила вовремя (таймаут) — проверьте, что VPN включён и пропускает трафик."
                .into()
        }
        _ => format!("Ошибка сети при связи с Jira ({raw}) — проверьте интернет и VPN."),
    }
}

fn post(
    agent: &ureq::Agent,
    url: &str,
    auth: &str,
    ctype: &str,
    body: Vec<u8>,
) -> Result<(u16, String), String> {
    let req = ureq::http::Request::builder()
        .method("POST")
        .uri(url)
        .header("Authorization", auth)
        .header("Accept", "application/json")
        .header("Content-Type", ctype)
        .header("X-Atlassian-Token", "no-check")
        .header("X-ExperimentalApi", "opt-in")
        .body(body)
        .map_err(|e| e.to_string())?;
    let mut resp = agent.run(req).map_err(|e| explain_transport(&e))?;
    let st = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    Ok((st, text))
}

/// Понятная причина отказа Jira (без пароля): 401 — вход, 403 — нет права на портал, остальное — текст ошибки.
pub fn explain(status: u16, body: &str) -> String {
    match status {
        401 => "Jira не приняла вход AD — войдите заново в «Настройках».".into(),
        403 => "У вашей учётной записи нет доступа к этому порталу поддержки.".into(),
        404 => "Портал или тип запроса не найден — проверьте адрес поддержки в настройках.".into(),
        _ => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let msg = v["errorMessage"]
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    v["errors"].as_object().map(|m| {
                        m.values()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| body.chars().take(200).collect());
            format!("Jira ответила {status}: {msg}")
        }
    }
}

/// Лейбл, которым VPN Monitor помечает созданные тикеты в Jira (best-effort через REST API v2).
pub const TICKET_LABEL: &str = "vpn-monitor";

/// Проверка формата ключа заявки Jira (`IT-1234`, защита от path traversal).
pub fn valid_issue_key(key: &str) -> bool {
    let Some((proj, num)) = key.split_once('-') else {
        return false;
    };
    !proj.is_empty()
        && proj.len() <= 20
        && proj
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !num.is_empty()
        && num.len() <= 12
        && num.chars().all(|c| c.is_ascii_digit())
}

/// Извлекает ключ заявки (`ITS-423`) из строки ключа или полной ссылки Jira / Service Desk.
pub fn parse_issue_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean = trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let cand = clean
        .rsplit('/')
        .next()
        .unwrap_or(clean)
        .trim()
        .to_ascii_uppercase();
    valid_issue_key(&cand).then_some(cand)
}

/// Попытка добавить label в тикет Jira (best-effort: если у сотрудника нет прав Edit Issue, тихо пропускаем).
fn try_add_label(agent: &ureq::Agent, base: &str, auth: &str, key: &str, label: &str) {
    let url = format!("{}/rest/api/2/issue/{key}", base.trim_end_matches('/'));
    let body = json!({"update": {"labels": [{"add": label}]}})
        .to_string()
        .into_bytes();
    let Ok(req) = ureq::http::Request::builder()
        .method("PUT")
        .uri(&url)
        .header("Authorization", auth)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .body(body)
    else {
        return;
    };
    match agent.run(req) {
        Ok(resp) => {
            let st = resp.status().as_u16();
            if st == 200 || st == 204 {
                crate::info!("support", "добавлен label {label} к заявке {key}");
            } else {
                crate::info!(
                    "support",
                    "label {label} не добавлен к заявке {key} (HTTP {st} — возможно, нет прав на редактирование)"
                );
            }
        }
        Err(e) => {
            crate::info!("support", "не удалось добавить label {label} к {key}: {e}");
        }
    }
}

fn jsm_auth(login: &str, password: &str) -> String {
    if let Some(pat) = crate::creds::load_jira_pat() {
        format!("Bearer {pat}")
    } else {
        auth(login, password)
    }
}

/// Создать заявку и приложить файлы. Вложение, которое не легло, не отменяет заявку — попадает в `attach_failed`.
pub fn create(
    p: &Portal,
    login: &str,
    password: &str,
    summary: &str,
    description: &str,
    priority: Option<&str>,
    files: &[(String, Vec<u8>)],
) -> Result<Created, String> {
    let agent = crate::net::agent_no_redirect(Duration::from_secs(30));
    let auth = jsm_auth(login, password);
    let url = format!("{}/rest/servicedeskapi/request", p.base);
    let send = |pr: Option<&str>| {
        post(
            &agent,
            &url,
            &auth,
            "application/json",
            request_body(p, summary, description, pr)
                .to_string()
                .into_bytes(),
        )
    };
    let (mut st, mut text) = send(priority)?;
    // у типа запроса может не быть поля «Приоритет» — тогда без него
    if st == 400 && priority.is_some() && text.to_lowercase().contains("priority") {
        (st, text) = send(None)?;
    }
    if st != 201 && st != 200 {
        return Err(explain(st, &text));
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("ответ Jira не JSON: {e}"))?;
    let key = v["issueKey"].as_str().unwrap_or_default().to_string();
    if !valid_issue_key(&key) {
        return Err("Jira вернула некорректный номер заявки".into());
    }
    let web = v["_links"]["web"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}/servicedesk/customer/portal/{}/{key}", p.base, p.desk));
    let mut failed = vec![];
    let mut ids = vec![];
    let upload_url = format!(
        "{}/rest/servicedeskapi/servicedesk/{}/attachTemporaryFile",
        p.base, p.desk
    );
    for (name, content) in files {
        let boundary = format!("vpnmon{:x}", crate::metrics::now_ms());
        let ctype = format!("multipart/form-data; boundary={boundary}");
        let payload = multipart(&boundary, name, content);
        let mut r = post(&agent, &upload_url, &auth, &ctype, payload.clone());
        // На keep-alive прокси/Jira иногда рвут сокет между запросами — один повтор на свежем агенте
        if r.is_err() || r.as_ref().is_ok_and(|(s, _)| *s >= 500) {
            let fresh = crate::net::agent_no_redirect(Duration::from_secs(30));
            r = post(&fresh, &upload_url, &auth, &ctype, payload);
        }
        let id = r.ok().filter(|(s, _)| *s == 201 || *s == 200).and_then(|(_, t)| {
            serde_json::from_str::<Value>(&t).ok()?["temporaryAttachments"][0]["temporaryAttachmentId"]
                .as_str()
                .map(str::to_string)
        });
        match id {
            Some(i) => ids.push(i),
            None => failed.push(name.clone()),
        }
    }
    if !ids.is_empty() {
        let body = json!({"temporaryAttachmentIds": ids, "public": true}).to_string();
        let ok = post(
            &agent,
            &format!("{}/rest/servicedeskapi/request/{key}/attachment", p.base),
            &auth,
            "application/json",
            body.into_bytes(),
        )
        .is_ok_and(|(s, _)| s == 201 || s == 200);
        if !ok {
            let rest: Vec<String> = files
                .iter()
                .map(|(n, _)| n.clone())
                .filter(|n| !failed.contains(n))
                .collect();
            failed.extend(rest);
        }
    }
    try_add_label(&agent, &p.base, &auth, &key, TICKET_LABEL);
    Ok(Created {
        key,
        url: web,
        attach_failed: failed,
    })
}

/// Файл созданных заявок в папке установки: список «что и когда я отправил в поддержку» для «Настроек».
pub const TICKETS_FILE: &str = "jira-tickets.json";
const TICKETS_KEEP: usize = 50;

/// Созданная заявка. JSON обратно совместим: поля только добавляются.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Ticket {
    pub key: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub summary: String,
    /// Когда создана, мс UNIX.
    #[serde(default)]
    pub created_ms: i64,
    /// Статус в Service Desk, как его видит сотрудник («Ожидает поддержку», «Решено»), v0.8.
    #[serde(default)]
    pub status: String,
    /// Категория статуса Jira: `NEW`, `INDETERMINATE`, `DONE` (пусто — ещё не узнавали).
    #[serde(default)]
    pub status_category: String,
    /// Когда статус сменился, мс UNIX.
    #[serde(default)]
    pub status_ms: i64,
}

/// Статус заявки из ответа `GET /rest/servicedeskapi/request/{key}`: (статус, категория, когда сменился).
pub fn parse_status(body: &str) -> Option<(String, String, i64)> {
    let v: Value = serde_json::from_str(body).ok()?;
    let cs = &v["currentStatus"];
    let status = cs["status"].as_str()?.to_string();
    let cat = cs["statusCategory"].as_str().unwrap_or("").to_string();
    let at = cs["statusDate"]["epochMillis"].as_i64().unwrap_or(0);
    Some((status, cat, at))
}

/// Узнать статус заявки (под входом AD сотрудника).
pub fn fetch_status(
    p: &Portal,
    login: &str,
    password: &str,
    key: &str,
) -> Result<(String, String, i64), String> {
    if !valid_issue_key(key) {
        return Err("некорректный ключ заявки".into());
    }
    let req = ureq::http::Request::builder()
        .method("GET")
        .uri(format!("{}/rest/servicedeskapi/request/{key}", p.base))
        .header("Authorization", jsm_auth(login, password))
        .header("Accept", "application/json")
        .body(())
        .map_err(|e| e.to_string())?;
    let mut resp = crate::net::agent_no_redirect(Duration::from_secs(20))
        .run(req)
        .map_err(|e| explain_transport(&e))?;
    let st = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if st != 200 {
        return Err(explain(st, &text));
    }
    parse_status(&text).ok_or_else(|| "в ответе Jira нет статуса".into())
}

/// Возвращает `true`, если заявка в Jira уже закрыта / решена (единая логика для jsm и issues).
pub fn is_ticket_closed(t: &Ticket) -> bool {
    let cat = t.status_category.trim().to_ascii_lowercase();
    if matches!(cat.as_str(), "done" | "complete" | "completed" | "closed") {
        return true;
    }
    let st = t.status.trim().to_lowercase();
    matches!(
        st.as_str(),
        "done"
            | "closed"
            | "resolved"
            | "completed"
            | "canceled"
            | "cancelled"
            | "declined"
            | "готово"
            | "закрыто"
            | "закрыта"
            | "решено"
            | "решена"
            | "выполнено"
            | "отменено"
            | "отклонено"
    )
}

/// Заявки, статус которых стоит спросить: не решённые (и ещё не узнанные).
pub fn open_tickets(list: &[Ticket]) -> Vec<String> {
    list.iter()
        .filter(|t| !is_ticket_closed(t))
        .map(|t| t.key.clone())
        .collect()
}

/// Записать новый статус; `Some(старый статус)` — если сменился (для уведомления), `None` — тот же.
pub fn with_status(
    list: &mut [Ticket],
    key: &str,
    status: &str,
    cat: &str,
    at: i64,
) -> Option<String> {
    let t = list.iter_mut().find(|t| t.key == key)?;
    if t.status == status && t.status_category == cat {
        return None;
    }
    let old = std::mem::replace(&mut t.status, status.to_string());
    t.status_category = cat.to_string();
    t.status_ms = at;
    Some(old)
}

/// Текст уведомления о смене статуса; первое узнавание (старого статуса нет) — без уведомления.
pub fn status_toast(t: &Ticket, old: &str) -> Option<(String, String)> {
    if old.is_empty() {
        return None;
    }
    let title = if is_ticket_closed(t) {
        format!("Заявка {} решена", t.key)
    } else {
        format!("Заявка {}: {}", t.key, t.status)
    };
    Some((title, t.summary.clone()))
}

/// Спросить статусы нерешённых заявок и записать; вернуть уведомления о сменах (заголовок, текст).
/// Ошибка сети или входа — пустой список и текст ошибки (файл не трогаем).
pub fn refresh_statuses(
    dir: &std::path::Path,
    p: &Portal,
    login: &str,
    password: &str,
) -> (Vec<(String, String)>, Option<String>) {
    let mut list = load_tickets(dir);
    let mut toasts = vec![];
    let mut err = None;
    let mut changed = false;
    for key in open_tickets(&list) {
        match fetch_status(p, login, password, &key) {
            Ok((st, cat, at)) => {
                if let Some(old) = with_status(&mut list, &key, &st, &cat, at) {
                    changed = true;
                    if let Some(t) = list.iter().find(|t| t.key == key)
                        && let Some(n) = status_toast(t, &old)
                    {
                        toasts.push(n);
                    }
                }
            }
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    if changed && let Err(e) = save_tickets(dir, &list) {
        err = Some(e);
    }
    (toasts, err)
}

/// Как часто спрашивать статусы заявок в фоне.
pub const STATUS_PERIOD: Duration = Duration::from_secs(15 * 60);

pub fn save_tickets(dir: &std::path::Path, list: &[Ticket]) -> Result<(), String> {
    let text = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(TICKETS_FILE), text).map_err(|e| e.to_string())
}

/// Заявки из файла, новые первыми; файла нет или он битый — пусто (файл не главный, приложение без него работает).
pub fn load_tickets(dir: &std::path::Path) -> Vec<Ticket> {
    std::fs::read_to_string(dir.join(TICKETS_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<Ticket>>(&t).ok())
        .unwrap_or_default()
}

/// Новый список: заявка первой, тот же ключ — не дублируется, не больше 50.
pub fn with_ticket(mut list: Vec<Ticket>, t: Ticket) -> Vec<Ticket> {
    list.retain(|x| x.key != t.key);
    list.insert(0, t);
    list.truncate(TICKETS_KEEP);
    list
}

pub fn save_ticket(dir: &std::path::Path, t: Ticket) -> Result<(), String> {
    save_tickets(dir, &with_ticket(load_tickets(dir), t))
}

/// Структурированная ошибка доступа к Jira для админских запросов (`no_permission: true` — нет прав/доступа).
#[derive(Debug, Clone, serde::Serialize)]
pub struct JiraError {
    pub no_permission: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub message: String,
}

impl JiraError {
    pub fn transport(msg: String) -> Self {
        Self {
            no_permission: false,
            status: None,
            message: msg,
        }
    }
    pub fn permission(status: Option<u16>, msg: impl Into<String>) -> Self {
        Self {
            no_permission: true,
            status,
            message: msg.into(),
        }
    }
}

/// Классифицирует HTTP-ответ Jira (401/403/404 и 400 при скрытом проекте в Jira Data Center) как ошибку прав или прочее.
pub fn classify_jira_error(status: u16, body: &str) -> JiraError {
    let low = body.to_lowercase();
    match status {
        401 => JiraError::permission(
            Some(401),
            "Jira не приняла учётные данные — проверьте вход AD (или Jira PAT) в «Настройках».",
        ),
        403 => JiraError::permission(
            Some(403),
            "Нет прав на чтение тикетов в Jira. Обратитесь к администраторам Jira за доступом «Browse Projects» в проекте поддержки.",
        ),
        404 => JiraError::permission(
            Some(404),
            "Тикет не найден или у вашей учётной записи нет прав на его просмотр в Jira.",
        ),
        400 if low.contains("does not exist")
            || low.contains("permission")
            || low.contains("not authorized")
            || low.contains("нет прав")
            || low.contains("не существует") =>
        {
            JiraError::permission(
                Some(400),
                "Нет прав на просмотр тикетов проекта поддержки в Jira (проект скрыт или недоступен для вашей учётной записи). Попросите права «Browse Projects».",
            )
        }
        _ => JiraError {
            no_permission: false,
            status: Some(status),
            message: explain(status, body),
        },
    }
}

/// Тикет Jira VPN Monitor для списка в админке (`#admin` → «Тикеты») и MCP `vpn_admin_tickets`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct JiraTicketItem {
    pub key: String,
    pub url: String,
    pub summary: String,
    pub status: String,
    pub status_category: String,
    pub closed: bool,
    pub priority: String,
    pub reporter: String,
    pub reporter_login: String,
    pub assignee: String,
    pub created: String,
    pub updated: String,
    pub labels: Vec<String>,
    pub has_bundle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_filename: Option<String>,
    pub attachments_count: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct JiraTicketList {
    pub total: usize,
    pub include_closed: bool,
    pub jql: String,
    pub tickets: Vec<JiraTicketItem>,
}

/// Собирает итоговый JQL-запрос из базового фильтра (`settings.admin_jira_jql`), добавляя фильтр открытых и сортировку.
pub fn build_tickets_jql(base_jql: &str, include_closed: bool) -> String {
    let trimmed = base_jql.trim();
    // Срезаем хвостовой `ORDER BY ...` из базового фильтра, если он там был
    let low = trimmed.to_ascii_lowercase();
    let core = match low.rfind(" order by ") {
        Some(idx) => trimmed[..idx].trim(),
        None => trimmed,
    };
    if include_closed {
        format!("({core}) ORDER BY updated DESC")
    } else {
        format!("({core}) AND statusCategory != Done ORDER BY updated DESC")
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_loose_diag_attachment(name: &str) -> bool {
    let low = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    low == "diagnostics.json"
        || low.ends_with(".log")
        || low == "metrics.zip"
        || low == "svodka.txt"
        || low == "summary.txt"
        || low == "manifest.json"
}

/// Разбирает JSON-ответ `GET /rest/api/2/search` в список `JiraTicketItem`.
pub fn parse_search_response(
    base: &str,
    body: &str,
) -> Result<(usize, Vec<JiraTicketItem>), String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("ответ Jira не JSON: {e}"))?;
    let total = v["total"].as_u64().unwrap_or(0) as usize;
    let base_clean = base.trim_end_matches('/');
    let mut out = Vec::new();
    for iss in v["issues"].as_array().into_iter().flatten() {
        let key = iss["key"].as_str().unwrap_or_default().to_string();
        if !valid_issue_key(&key) {
            continue;
        }
        let f = &iss["fields"];
        let summary = f["summary"].as_str().unwrap_or("").to_string();
        let status = f["status"]["name"].as_str().unwrap_or("").to_string();
        let status_category = f["status"]["statusCategory"]["key"]
            .as_str()
            .or_else(|| f["status"]["statusCategory"]["name"].as_str())
            .unwrap_or("")
            .to_string();
        let closed = is_ticket_closed(&Ticket {
            key: key.clone(),
            status: status.clone(),
            status_category: status_category.clone(),
            ..Default::default()
        });
        let priority = f["priority"]["name"].as_str().unwrap_or("").to_string();
        let reporter = f["reporter"]["displayName"]
            .as_str()
            .or_else(|| f["reporter"]["name"].as_str())
            .unwrap_or("")
            .to_string();
        let reporter_login = f["reporter"]["name"].as_str().unwrap_or("").to_string();
        let assignee = f["assignee"]["displayName"]
            .as_str()
            .or_else(|| f["assignee"]["name"].as_str())
            .unwrap_or("")
            .to_string();
        let created = f["created"].as_str().unwrap_or("").to_string();
        let updated = f["updated"].as_str().unwrap_or("").to_string();
        let labels: Vec<String> = f["labels"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let atts = f["attachment"].as_array();
        let attachments_count = atts.map(|a| a.len()).unwrap_or(0);
        let mut bundle_zip: Option<String> = None;
        let mut loose_diag: Option<String> = None;
        for a in atts.into_iter().flatten() {
            let fname = a["filename"].as_str().unwrap_or("");
            if crate::bundle::is_bundle_zip_name(fname) {
                bundle_zip = Some(fname.to_string());
            } else if loose_diag.is_none() && is_loose_diag_attachment(fname) {
                loose_diag = Some(fname.to_string());
            }
        }
        let bundle_filename = bundle_zip.or(loose_diag);
        let has_bundle = bundle_filename.is_some();
        out.push(JiraTicketItem {
            url: format!("{base_clean}/browse/{key}"),
            key,
            summary,
            status,
            status_category,
            closed,
            priority,
            reporter,
            reporter_login,
            assignee,
            created,
            updated,
            labels,
            has_bundle,
            bundle_filename,
            attachments_count,
        });
    }
    Ok((total, out))
}

fn jira_get(agent: &ureq::Agent, url: &str, auth: &str) -> Result<(u16, Vec<u8>), JiraError> {
    let req = ureq::http::Request::builder()
        .method("GET")
        .uri(url)
        .header("Authorization", auth)
        .header("Accept", "application/json")
        .body(())
        .map_err(|e| JiraError::transport(e.to_string()))?;
    let mut resp = agent
        .run(req)
        .map_err(|e| JiraError::transport(explain_transport(&e)))?;
    let st = resp.status().as_u16();
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(25 * 1024 * 1024)
        .read_to_vec()
        .unwrap_or_default();
    Ok((st, bytes))
}

/// Загружает список тикетов VPN Monitor из Jira (для вкладки «Тикеты» в `#admin` и MCP `vpn_admin_tickets`).
pub fn search_vpn_tickets(
    base: &str,
    login: &str,
    password: &str,
    base_jql: &str,
    include_closed: bool,
    limit: usize,
) -> Result<JiraTicketList, JiraError> {
    let jql = build_tickets_jql(base_jql, include_closed);
    let max_res = limit.clamp(1, 100);
    let url = format!(
        "{}/rest/api/2/search?jql={}&maxResults={max_res}&fields=summary,status,priority,created,updated,reporter,assignee,labels,attachment",
        base.trim_end_matches('/'),
        percent_encode(&jql)
    );
    let agent = crate::net::agent_no_redirect(Duration::from_secs(25));
    let auth = jsm_auth(login, password);
    let (st, raw) = jira_get(&agent, &url, &auth)?;
    let text = String::from_utf8_lossy(&raw).to_string();
    if st != 200 {
        return Err(classify_jira_error(st, &text));
    }
    let (total, tickets) = parse_search_response(base, &text).map_err(JiraError::transport)?;
    Ok(JiraTicketList {
        total,
        include_closed,
        jql,
        tickets,
    })
}

const MAX_ATTACH_BYTES: u64 = 25 * 1024 * 1024;

/// Скачивает тикет Jira и его пакет диагностики (единый ZIP или россыпь файлов v0.13) и разбирает в `ParsedBundle`.
pub fn fetch_ticket_bundle(
    base: &str,
    login: &str,
    password: &str,
    raw_key: &str,
    id: String,
) -> Result<crate::bundle::ParsedBundle, JiraError> {
    let Some(key) = parse_issue_key(raw_key) else {
        return Err(JiraError::transport(format!(
            "Некорректный ключ тикета Jira: «{raw_key}» (ожидается например ITS-423)."
        )));
    };
    let base_clean = base.trim_end_matches('/');
    let issue_url = format!(
        "{base_clean}/rest/api/2/issue/{key}?fields=summary,description,status,priority,created,updated,reporter,assignee,comment,attachment,issuetype,labels"
    );
    let agent = crate::net::agent_no_redirect(Duration::from_secs(60));
    let auth = jsm_auth(login, password);
    let (st, issue_raw) = jira_get(&agent, &issue_url, &auth)?;
    let issue_text = String::from_utf8_lossy(&issue_raw).to_string();
    if st != 200 {
        return Err(classify_jira_error(st, &issue_text));
    }
    let issue: Value = serde_json::from_str(&issue_text)
        .map_err(|e| JiraError::transport(format!("ответ Jira не JSON: {e}")))?;
    let summary = issue["fields"]["summary"].as_str().unwrap_or("").trim();
    let title = if summary.is_empty() {
        key.clone()
    } else {
        format!("{key}: {summary}")
    };
    let browse_url = format!("{base_clean}/browse/{key}");

    let atts = issue["fields"]["attachment"].as_array();
    // Сначала ищем единый ZIP-пакет (берём последний по порядку, если их несколько)
    let mut bundle_att: Option<(String, String)> = None;
    let mut loose_atts: Vec<(String, String)> = Vec::new();
    for a in atts.into_iter().flatten() {
        let fname = a["filename"].as_str().unwrap_or("").trim();
        let content = a["content"].as_str().unwrap_or("").trim();
        let size = a["size"].as_u64().unwrap_or(0);
        if fname.is_empty() || content.is_empty() || size > MAX_ATTACH_BYTES {
            continue;
        }
        // Защита от SSRF/утечки Authorization: качаем вложения строго с того же Jira-сервера
        if !content.starts_with(base_clean) {
            continue;
        }
        if crate::bundle::is_bundle_zip_name(fname) {
            bundle_att = Some((fname.to_string(), content.to_string()));
        } else if is_loose_diag_attachment(fname) {
            loose_atts.push((fname.to_string(), content.to_string()));
        }
    }

    let mut entries: Vec<(String, Vec<u8>)> = vec![("issue.json".into(), issue_raw)];
    let mut primary_filename = key.clone();

    if let Some((fname, content_url)) = bundle_att {
        let (ast, bytes) = jira_get(&agent, &content_url, &auth)?;
        if ast == 200 && !bytes.is_empty() {
            primary_filename = fname.clone();
            entries.push((fname, bytes));
        } else if ast != 200 {
            return Err(classify_jira_error(ast, &String::from_utf8_lossy(&bytes)));
        }
    } else {
        for (fname, content_url) in loose_atts {
            if let Ok((200, bytes)) = jira_get(&agent, &content_url, &auth)
                && !bytes.is_empty()
            {
                entries.push((fname, bytes));
            }
        }
    }

    crate::bundle::parse_files(
        entries,
        id,
        "jira",
        &primary_filename,
        Some(key),
        Some(browse_url),
        Some(title),
    )
    .map_err(JiraError::transport)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_from_real_support_url() {
        let p = parse_portal(
            "https://jira.corp.dominigames.com/servicedesk/customer/portal/1/create/23",
        )
        .unwrap();
        assert_eq!(p.base, "https://jira.corp.dominigames.com");
        assert_eq!((p.desk.as_str(), p.request_type.as_str()), ("1", "23"));
        assert!(
            parse_portal("https://jira.corp.dominigames.com/servicedesk/customer/portal/1")
                .is_none()
        );
        assert!(parse_portal("http://jira/servicedesk/customer/portal/1/create/23").is_none());
        assert!(parse_portal("https://t.me/support").is_none());
    }

    #[test]
    fn body_and_multipart() {
        let p = parse_portal("https://j/servicedesk/customer/portal/1/create/23").unwrap();
        let b = request_body(&p, "VPN: SVN медленно", "текст", Some("Low"));
        assert_eq!(b["serviceDeskId"], "1");
        assert_eq!(b["requestTypeId"], "23");
        assert_eq!(b["requestFieldValues"]["priority"]["name"], "Low");
        assert!(
            request_body(&p, "a", "b", None)["requestFieldValues"]
                .get("priority")
                .is_none()
        );
        let m = String::from_utf8(multipart("XX", "vpn\"-monitor.log", b"lines")).unwrap();
        assert!(m.starts_with("--XX\r\n") && m.ends_with("\r\n--XX--\r\n"));
        assert!(m.contains("filename=\"vpn-monitor.log\"") && m.contains("\r\n\r\nlines\r\n"));
    }

    #[test]
    fn status_parsed_and_changes_notified() {
        // ответ Jira Service Desk Data Center (сокращён)
        let body = r#"{"issueKey":"DEVOPS-1287","currentStatus":{"status":"Ожидает поддержку","statusCategory":"NEW","statusDate":{"epochMillis":1793568000000}}}"#;
        let (st, cat, at) = parse_status(body).unwrap();
        assert_eq!(
            (st.as_str(), cat.as_str(), at),
            ("Ожидает поддержку", "NEW", 1793568000000)
        );
        assert!(parse_status("{}").is_none());
        let mut list = vec![Ticket {
            key: "DEVOPS-1287".into(),
            summary: "VPN".into(),
            ..Default::default()
        }];
        assert_eq!(open_tickets(&list), ["DEVOPS-1287"]);
        let old = with_status(&mut list, "DEVOPS-1287", "Ожидает поддержку", "NEW", 1).unwrap();
        assert!(status_toast(&list[0], &old).is_none()); // первое узнавание — тихо
        assert!(with_status(&mut list, "DEVOPS-1287", "Ожидает поддержку", "NEW", 1).is_none());
        let old = with_status(&mut list, "DEVOPS-1287", "Решено", "DONE", 2).unwrap();
        assert_eq!(
            status_toast(&list[0], &old).unwrap().0,
            "Заявка DEVOPS-1287 решена"
        );
        assert!(open_tickets(&list).is_empty());
        // Статус "Done" при пустой или COMPLETE категории тоже считается закрытым (кейс ITS-425)
        let done_by_text = vec![
            Ticket {
                key: "ITS-425".into(),
                status: "Done".into(),
                status_category: String::new(),
                ..Default::default()
            },
            Ticket {
                key: "ITS-426".into(),
                status: "Выполнено".into(),
                status_category: "COMPLETE".into(),
                ..Default::default()
            },
        ];
        assert!(open_tickets(&done_by_text).is_empty());
        assert!(is_ticket_closed(&done_by_text[0]));
        assert!(is_ticket_closed(&done_by_text[1]));
    }

    #[test]
    fn tickets_newest_first_no_dupes_and_tolerant() {
        let t = |k: &str| Ticket {
            key: k.into(),
            ..Default::default()
        };
        let l = with_ticket(with_ticket(vec![], t("DEVOPS-1")), t("DEVOPS-2"));
        assert_eq!(
            l.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(),
            ["DEVOPS-2", "DEVOPS-1"]
        );
        assert_eq!(with_ticket(l, t("DEVOPS-1"))[0].key, "DEVOPS-1");
        let old: Vec<Ticket> = serde_json::from_str(r#"[{"key":"DEVOPS-7","future":1}]"#).unwrap();
        assert_eq!(old[0].key, "DEVOPS-7");
    }

    #[test]
    fn errors_are_human() {
        assert!(explain(401, "").contains("войдите заново"));
        assert_eq!(
            explain(400, r#"{"errorMessage":"Поле обязательно"}"#),
            "Jira ответила 400: Поле обязательно"
        );
        assert!(explain(400, r#"{"errors":{"summary":"нужна тема"}}"#).contains("нужна тема"));
        let eof = explain_io_kind(std::io::ErrorKind::UnexpectedEof, "unexpected end of file");
        assert!(eof.contains("Соединение с Jira оборвалось") && eof.contains("VPN"));
        let rst = explain_io_kind(std::io::ErrorKind::ConnectionReset, "connection reset");
        assert!(rst.contains("Соединение с Jira оборвалось"));
        let tm = explain_transport(&ureq::Error::Timeout(ureq::Timeout::Global));
        assert!(tm.contains("таймаут"));
        let dns = explain_transport(&ureq::Error::HostNotFound);
        assert!(dns.contains("DNS"));
    }

    #[test]
    fn parse_issue_key_and_jql_builder() {
        assert_eq!(parse_issue_key("ITS-423").as_deref(), Some("ITS-423"));
        assert_eq!(parse_issue_key(" its-423 ").as_deref(), Some("ITS-423"));
        assert_eq!(
            parse_issue_key("https://jira.corp.dominigames.com/browse/ITS-429?focused=1")
                .as_deref(),
            Some("ITS-429")
        );
        assert_eq!(
            parse_issue_key(
                "https://jira.corp.dominigames.com/servicedesk/customer/portal/1/ITS-424/"
            )
            .as_deref(),
            Some("ITS-424")
        );
        assert!(parse_issue_key("../../etc/passwd").is_none());
        assert!(parse_issue_key("").is_none());

        let base = r#"project = ITS AND labels = "vpn-monitor" ORDER BY created ASC"#;
        assert_eq!(
            build_tickets_jql(base, false),
            r#"(project = ITS AND labels = "vpn-monitor") AND statusCategory != Done ORDER BY updated DESC"#
        );
        assert_eq!(
            build_tickets_jql(base, true),
            r#"(project = ITS AND labels = "vpn-monitor") ORDER BY updated DESC"#
        );
    }

    #[test]
    fn search_response_and_permission_errors() {
        let body = r#"{
            "total": 2,
            "issues": [
                {
                    "key": "ITS-430",
                    "fields": {
                        "summary": "VPN Monitor: SVN медленно",
                        "status": {"name": "Open", "statusCategory": {"key": "new"}},
                        "priority": {"name": "Low"},
                        "reporter": {"displayName": "Иван Иванов", "name": "ivanov_ivan"},
                        "assignee": null,
                        "created": "2026-12-04T10:00:00.000+0300",
                        "updated": "2026-12-04T11:00:00.000+0300",
                        "labels": ["vpn-monitor"],
                        "attachment": [{"filename": "domini_vpn_ivanov_ivan_20261204_1000.zip"}]
                    }
                },
                {
                    "key": "ITS-423",
                    "fields": {
                        "summary": "VPN тормозит",
                        "status": {"name": "Done", "statusCategory": {"key": "done"}},
                        "priority": {"name": "Medium"},
                        "reporter": {"displayName": "Пётр Петров", "name": "petrov"},
                        "assignee": {"displayName": "Админ"},
                        "created": "2026-12-01T10:00:00.000+0300",
                        "updated": "2026-12-02T11:00:00.000+0300",
                        "labels": [],
                        "attachment": [{"filename": "diagnostics.json"}, {"filename": "vpn-monitor.log"}]
                    }
                }
            ]
        }"#;
        let (total, items) =
            parse_search_response("https://jira.corp.dominigames.com", body).unwrap();
        assert_eq!(total, 2);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].key, "ITS-430");
        assert!(!items[0].closed);
        assert!(items[0].has_bundle);
        assert_eq!(
            items[0].bundle_filename.as_deref(),
            Some("domini_vpn_ivanov_ivan_20261204_1000.zip")
        );
        assert_eq!(items[1].key, "ITS-423");
        assert!(items[1].closed);
        assert!(items[1].has_bundle);
        assert_eq!(
            items[1].bundle_filename.as_deref(),
            Some("diagnostics.json")
        );

        assert!(classify_jira_error(401, "").no_permission);
        assert!(classify_jira_error(403, "").no_permission);
        assert!(classify_jira_error(404, "").no_permission);
        let hidden_proj = classify_jira_error(
            400,
            r#"{"errorMessages":["The value 'ITS' does not exist for the field 'project'."]}"#,
        );
        assert!(hidden_proj.no_permission);
        assert!(hidden_proj.message.contains("Нет прав"));
        assert!(!classify_jira_error(500, "internal error").no_permission);
    }
}
