//! Проба: одна попытка достучаться до цели — DNS, задержка (TCP connect), HTTP GET и скорость скачивания.
//! Каждая проба пишет одну подробную строку в лог.

use crate::secrets::Secrets;
use crate::settings::{AuthKind, Internet, Role, Target};
use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime};

/// Почему проба не удалась — для меню и лога.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    Dns,
    Connect,
    Timeout,
    Auth,
    Http,
    Config,
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub target_id: String,
    pub name: String,
    pub role: Option<Role>,
    pub host: String,
    pub at: SystemTime,
    /// Полная проба (большой файл).
    pub full: bool,
    /// Цель отвечает по сети: DNS + TCP + какой-то HTTP-ответ.
    pub reachable: bool,
    /// Всё хорошо: ответ 2xx, доступ есть, данные скачаны.
    pub ok: bool,
    pub resolved: Option<String>,
    pub dns_ms: Option<f64>,
    pub latency_ms: Option<f64>,
    pub http_status: Option<u16>,
    pub bytes: u64,
    pub secs: f64,
    pub mbps: Option<f64>,
    pub fail: Option<Fail>,
    pub error: Option<String>,
    /// Предупреждение без провала (например, нет кредов — проба без авторизации).
    pub note: Option<String>,
    /// Чем и откуда авторизовались (без значения): «Basic (AD)», «Bearer (токен, secrets.env)», «нет».
    pub auth_used: String,
    /// Через какой сетевой адаптер шёл трафик (v0.4).
    pub adapter: Option<String>,
    /// Описание адаптера — для определения клиента VPN.
    pub adapter_desc: Option<String>,
    /// `Some(false)` — «Без ВПН»: трафик к цели мимо туннеля.
    pub via_vpn: Option<bool>,
    /// Замер прерван: качалось медленнее минимальной скорости (`min_probe_kbps`); `mbps` — сколько успело.
    pub slow_abort: bool,
    /// v0.7: `svn info` — PROPFIND Depth 0 к тому же адресу (так `svn info` спрашивает сервер): отвечает ли SVN как
    /// SVN и за сколько, отдельно от скорости скачивания.
    pub svn_info_ms: Option<f64>,
    pub svn_info_ok: Option<bool>,
    /// 0.9.7: время до первого байта ответа HTTP, мс (соединение, запрос, обработка сервером). Скорость считается без
    /// него — по времени тела ответа.
    pub ttfb_ms: Option<f64>,
    /// 0.9.7: DNS вернул подставной адрес туннеля (Happ, fake-ip): TCP «до цели» — это TCP до своего туннеля.
    pub fake_ip: bool,
    /// Скорость отдачи (Upload), Мбит/с — для замера интернета.
    pub upload_mbps: Option<f64>,
    /// Чистое время ответа сервера по прогретому keep-alive соединению (без DNS/TCP/TLS), мс — отзывчивость Jira/Confluence.
    pub server_ms: Option<f64>,
    /// Оценка «мелких файлов/с» к SVN по серии keep-alive `PROPFIND Depth: 0`.
    pub svn_files_per_sec: Option<f64>,
    /// Замер интернета шёл строго мимо VPN через физический интерфейс (`IP_UNICAST_IF`).
    pub physical_bound: bool,
    /// 0.13.0: запущенный локальный процесс десктоп/CLI клиента этой нейросети (например `Claude.exe`, `Antigravity.exe`).
    pub local_process: Option<String>,
}

/// Минимальная скорость пробы, КБ/с (задаёт проверка из настроек; биты f64).
static MIN_PROBE_KBPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0x4049_0000_0000_0000); // 50.0

pub fn set_min_probe_kbps(v: f64) {
    MIN_PROBE_KBPS.store(v.max(1.0).to_bits(), std::sync::atomic::Ordering::Relaxed);
}

fn min_probe_kbps() -> f64 {
    f64::from_bits(MIN_PROBE_KBPS.load(std::sync::atomic::Ordering::Relaxed))
}

impl ProbeResult {
    pub(crate) fn new(id: &str, name: &str, role: Option<Role>, host: &str, full: bool) -> Self {
        Self {
            target_id: id.into(),
            name: name.into(),
            role,
            host: host.into(),
            at: SystemTime::now(),
            full,
            reachable: false,
            ok: false,
            resolved: None,
            dns_ms: None,
            latency_ms: None,
            http_status: None,
            bytes: 0,
            secs: 0.0,
            mbps: None,
            fail: None,
            error: None,
            note: None,
            auth_used: "нет".into(),
            adapter: None,
            adapter_desc: None,
            via_vpn: None,
            slow_abort: false,
            svn_info_ms: None,
            svn_info_ok: None,
            ttfb_ms: None,
            fake_ip: false,
            upload_mbps: None,
            server_ms: None,
            svn_files_per_sec: None,
            physical_bound: false,
            local_process: None,
        }
    }

    fn failed(mut self, fail: Fail, err: impl Into<String>) -> Self {
        self.fail = Some(fail);
        self.error = Some(err.into());
        self.ok = false;
        self
    }

    /// Строка для лога (без секретов: в ней только хост, коды и числа).
    pub fn log_line(&self) -> String {
        let mut s = format!(
            "{}{} {} host={}",
            self.name,
            if self.full { " (полная)" } else { "" },
            if self.ok {
                "OK"
            } else if self.reachable {
                "ЧАСТИЧНО"
            } else {
                "НЕДОСТУПНА"
            },
            self.host
        );
        if let (Some(ms), Some(ip)) = (self.dns_ms, &self.resolved) {
            s += &format!(" dns={ms:.0}мс→{ip}");
        }
        if let Some(a) = &self.adapter {
            s += &format!(
                " через=«{a}»{}",
                if self.via_vpn == Some(false) {
                    "(без ВПН)"
                } else {
                    ""
                }
            );
        }
        if let Some(ms) = self.latency_ms {
            s += &format!(
                " tcp={ms:.0}мс{}",
                if self.fake_ip {
                    "(до туннеля)"
                } else {
                    ""
                }
            );
        }
        if let Some(ms) = self.ttfb_ms {
            s += &format!(" ответ={ms:.0}мс");
        }
        if let Some(ms) = self.server_ms {
            s += &format!(" сервер={ms:.0}мс");
        }
        if let Some(c) = self.http_status {
            s += &format!(" http={c} auth={}", self.auth_used);
        }
        if self.bytes > 0 {
            s += &format!(" скачано={} за {:.2}с", fmt_bytes(self.bytes), self.secs);
        }
        if let Some(m) = self.mbps {
            s += &format!(" скорость={m:.2}Мбит/с");
        }
        if let Some(u) = self.upload_mbps {
            s += &format!(" отдача={u:.2}Мбит/с");
        }
        if let Some(ok) = self.svn_info_ok {
            s += &format!(
                " svn info={}{}{}",
                if ok { "ok" } else { "нет ответа SVN" },
                self.svn_info_ms
                    .map(|m| format!(" за {m:.0}мс"))
                    .unwrap_or_default(),
                self.svn_files_per_sec
                    .map(|f| format!(" ({f:.1} оп/с)"))
                    .unwrap_or_default()
            );
        }
        if let Some(f) = self.fail {
            s += &format!(" ошибка={f:?}: {}", self.error.as_deref().unwrap_or(""));
        }
        if let Some(n) = &self.note {
            s += &format!(" заметка: {n}");
        }
        s
    }
}

pub fn fmt_bytes(b: u64) -> String {
    if b >= 1024 * 1024 {
        format!("{:.2}МБ", b as f64 / 1048576.0)
    } else {
        format!("{:.1}КБ", b as f64 / 1024.0)
    }
}

/// Как авторизоваться у цели: заголовки, подпись для лога и окна (без значений) и заметка, если чего-то не хватает.
pub struct Auth {
    pub headers: Vec<(String, String)>,
    /// Например «Basic (AD)», «Bearer (токен, secrets.env)», «нет».
    pub label: String,
    pub missing: Option<String>,
}

fn basic(u: &str, p: &str) -> Vec<(String, String)> {
    vec![(
        "Authorization".into(),
        format!("Basic {}", base64(format!("{u}:{p}").as_bytes())),
    )]
}

/// Креды для цели. Порядок: токен из окружения / secrets.env → логин и пароль (окружение / secrets.env / AD).
pub fn auth(kind: AuthKind, secrets: &Secrets) -> Auth {
    let none = |missing: &str| Auth {
        headers: vec![],
        label: "нет".into(),
        missing: Some(missing.into()),
    };
    let user_pass = |prefix: &str| -> Option<Auth> {
        let (uk, pk) = (format!("{prefix}_USER"), format!("{prefix}_PASSWORD"));
        let (u, p) = (secrets.get(&uk)?, secrets.get(&pk)?);
        Some(Auth {
            headers: basic(&u, &p),
            label: format!("Basic ({})", secrets.source(&pk).unwrap_or("?")),
            missing: None,
        })
    };
    let token = |key: &str| -> Option<Auth> {
        let t = secrets.get(key)?;
        Some(Auth {
            headers: vec![("Authorization".into(), format!("Bearer {t}"))],
            label: format!("Bearer (токен, {})", secrets.source(key).unwrap_or("?")),
            missing: None,
        })
    };
    match kind {
        AuthKind::None | AuthKind::Unknown => Auth {
            headers: vec![],
            label: "нет".into(),
            missing: None,
        },
        AuthKind::Confluence => token("CONFLUENCE_TOKEN")
            .or_else(|| user_pass("CONFLUENCE"))
            .unwrap_or_else(|| {
                none("нет входа: войдите логином AD в окне (или CONFLUENCE_TOKEN в secrets.env)")
            }),
        AuthKind::Jira => token("JIRA_TOKEN")
            .or_else(|| user_pass("JIRA"))
            .unwrap_or_else(|| {
                none("нет входа: войдите логином AD в окне (или JIRA_TOKEN в secrets.env)")
            }),
        AuthKind::Svn => user_pass("SVN").unwrap_or_else(|| {
            none("нет входа: войдите логином AD в окне (или SVN_USER/SVN_PASSWORD)")
        }),
        AuthKind::Gitlab => {
            if let Some(t) = secrets.get("GITLAB_TOKEN") {
                Auth {
                    // Bearer-заголовок автоматически срезается ureq при редиректах (в отличие от PRIVATE-TOKEN)
                    headers: vec![("Authorization".into(), format!("Bearer {t}"))],
                    label: format!("Bearer ({})", secrets.source("GITLAB_TOKEN").unwrap_or("?")),
                    missing: None,
                }
            } else if let Some(t) = secrets.gitlab_oauth() {
                Auth {
                    headers: vec![("Authorization".into(), format!("Bearer {t}"))],
                    label: "OAuth read_api (по паролю AD)".into(),
                    missing: None,
                }
            } else {
                none(
                    "нет GITLAB_TOKEN и OAuth-токена GitLab (вход паролем AD для GitLab ещё не настроен)",
                )
            }
        }
    }
}

/// Адрес пробы с учётом переопределения из env / secrets.env.
pub fn target_url(t: &Target, secrets: &Secrets, full: bool) -> Option<String> {
    if full {
        let env = t.full_url_env.as_deref().and_then(|k| secrets.get(k));
        env.or_else(|| t.full_url.clone())
    } else {
        t.url_env
            .as_deref()
            .and_then(|k| secrets.get(k))
            .or_else(|| Some(t.url.clone()))
    }
}

/// Длительность потока полной пробы, с (R3.2: 10–20 с).
pub const FULL_PROBE_SECS: u64 = 15;

/// Единая логика оценки ответа мирового сервиса (общая для `probe.rs` и `diag.rs`).
/// В режиме `require_vpn` (сотрудник в РФ) прямой трафик мимо VPN (`via_vpn == Some(false)`) считается предупреждением,
/// даже если Cloudflare/WAF вернул 403 challenge.
/// При уже включённом VPN (`via_vpn == Some(true)`) HTTP 403 без геоблок-редиректа (например, AWS CloudFront WAF у DeepSeek)
/// не считается «закрыт для вашей страны» (ITS-432, ITS-433, ITS-436).
pub fn world_is_ok(
    status: u16,
    final_uri: &str,
    cf_challenge: bool,
    via_vpn: Option<bool>,
    require_vpn: bool,
) -> Result<(), String> {
    let region = final_uri.contains("unavailable") || final_uri.contains("unsupported");
    if require_vpn && via_vpn == Some(false) {
        return Err("идёт напрямую мимо Happ — включите VPN в мир".into());
    }
    if (status < 400 && !region)
        || (status == 403 && !region && (cf_challenge || via_vpn == Some(true)))
    {
        Ok(())
    } else if region || status == 451 || status == 403 {
        Err(format!(
            "закрыт для вашей страны (HTTP {status}) — нужен VPN в мир"
        ))
    } else {
        Err(format!("отвечает ошибкой HTTP {status}"))
    }
}

/// Проба цели с учётом настроек безопасности (pre-flight проверка VPN для HTTP SVN) и политики мира.
pub fn probe_target(t: &Target, secrets: &Secrets, full: bool) -> ProbeResult {
    probe_target_with(
        t,
        secrets,
        full,
        &crate::settings::Settings::embedded(),
        false,
    )
}

/// Проба цели с полным контекстом настроек.
pub fn probe_target_with(
    t: &Target,
    secrets: &Secrets,
    full: bool,
    settings: &crate::settings::Settings,
    require_world_vpn: bool,
) -> ProbeResult {
    let url = match target_url(t, secrets, full) {
        Some(u) => u,
        None => {
            return ProbeResult::new(&t.id, &t.name, Some(t.role), "?", full)
                .failed(Fail::Config, "нет адреса");
        }
    };
    let (a, url) = auth_for_url(t.kind(), secrets, url);
    let (mut headers, note) = (a.headers, a.missing);

    // 0.11.2: пользовательские TCP-цели (`tcp://host:port`) — только DNS + TCP connect без HTTP и без паролей
    if url.to_lowercase().starts_with("tcp://") {
        let mut r = probe_tcp_target(
            &t.id,
            &t.name,
            Some(t.role),
            &url,
            Duration::from_secs(t.timeout_sec.min(10)),
        );
        r.auth_used = a.label;
        return r;
    }

    // Защита пароля AD: никогда не слать секреты по открытому HTTP мимо VPN или на чужие домены!
    if !headers.is_empty()
        && let Err(why) = crate::net::check_credential_transport(&url, settings)
    {
        let host = host_port(&url)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| "?".into());
        let mut r =
            ProbeResult::new(&t.id, &t.name, Some(t.role), &host, full).failed(Fail::Connect, why);
        r.auth_used = a.label;
        return r;
    }

    // Экономия трафика на SVN и GitLab: Range + клиентский лимит байт (если сервер игнорирует Range и шлёт 200)
    // 0.15.5: лёгкая проба SVN выровнена до 1 МБ (как у Confluence vpn-speed и GitLab) — меньше недоразгон TCP на 120+ мс RTT.
    let max_bytes = if t.kind() == AuthKind::Svn {
        let cap = if full { 2 * 1024 * 1024 } else { 1024 * 1024 };
        headers.push(("Range".into(), format!("bytes=0-{}", cap - 1)));
        Some(cap)
    } else if t.role == Role::Speed && t.id == "gitlab" {
        // 0.15.2: 128 КБ застревали в TCP slow-start (~2,7 Мбит/с вместо реальных 11–13 Мбит/с);
        // 1 МБ (как у контроля Confluence vpn-speed) даёт честную скорость и трассировку VPN.
        let cap = 1024 * 1024;
        headers.push(("Range".into(), format!("bytes=0-{}", cap - 1)));
        Some(cap)
    } else if t.role == Role::Custom {
        Some(64 * 1024)
    } else {
        None
    };

    let mut r = probe_url(
        &t.id,
        &t.name,
        Some(t.role),
        &url,
        &headers,
        if full {
            Duration::from_secs(t.timeout_sec.max(FULL_PROBE_SECS + 20))
        } else {
            Duration::from_secs(t.timeout_sec)
        },
        if matches!(t.role, Role::World | Role::Custom) {
            Some(Duration::from_millis(800))
        } else {
            full.then(|| Duration::from_secs(FULL_PROBE_SECS))
        },
        max_bytes,
        full,
        t.role == Role::Light,
    );
    r.auth_used = a.label.clone();
    // Для пользовательских корпоративных целей без пароля: 2xx/3xx/401/403 — сервер отвечает по сети
    if t.role == Role::Custom && r.reachable {
        let st = r.http_status.unwrap_or(0);
        if (200..400).contains(&st) || st == 401 || st == 403 {
            r.ok = true;
            r.fail = None;
            r.error = None;
        }
    }
    // 3× keep-alive PROPFIND для реального RTT метаданных SVN и оценки «мелких файлов/с»
    if t.kind() == AuthKind::Svn && r.reachable {
        let auth_only: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("Range"))
            .cloned()
            .collect();
        let (ok, ms, fps) = svn_info(&url, &auth_only, Duration::from_secs(t.timeout_sec));
        r.svn_info_ok = Some(ok);
        r.svn_info_ms = ms;
        r.svn_files_per_sec = fps;
    }
    if t.role == Role::World && r.reachable {
        // Определяем маршрут заранее, чтобы оценить политику «Мир через Happ»
        let via_vpn = r
            .resolved
            .as_deref()
            .and_then(|x| x.parse::<std::net::IpAddr>().ok())
            .and_then(|ip| {
                crate::vpn::route(&ip, &settings.vpn_clients, &settings.ignore_adapters)
                    .map(|rt| rt.via_vpn)
            });
        match world_is_ok(
            r.http_status.unwrap_or(0),
            &r.final_uri,
            r.cf_challenge,
            via_vpn,
            require_world_vpn,
        ) {
            Ok(()) => {
                r.ok = true;
                r.fail = None;
                r.error = None;
            }
            Err(msg) => {
                r.ok = false;
                r.fail = Some(Fail::Http);
                r.error = Some(msg);
            }
        }
    }
    if r.fail == Some(Fail::Auth) && t.kind() == AuthKind::Jira && note.is_some() {
        r.error =
            Some("Jira требует входа: войдите логином AD в окне (вкладка «Подключение»)".into());
    }
    if r.fail == Some(Fail::Http) && r.http_status == Some(404) && t.kind() == AuthKind::Gitlab {
        r.error = Some(format!(
            "HTTP 404 — пробного файла нет по адресу или у GITLAB_TOKEN нет доступа к проекту; адрес: {}",
            crate::net::sanitize_url(&url)
        ));
    }
    if let Some(n) = note {
        r.note = Some(n);
        if r.ok && t.role == Role::Speed {
            r.ok = false;
        }
    }
    if t.kind() == AuthKind::Confluence
        && r.ok
        && r.error.is_none()
        && r.note.is_none()
        && r.looks_like_login
    {
        r.ok = false;
        r.fail = Some(Fail::Auth);
        r.error = Some("Confluence вернул страницу входа — вход не принят: войдите логином AD заново или задайте CONFLUENCE_TOKEN".into());
    }
    r.into()
}

/// Проба пользовательской TCP-цели (`tcp://host:port`): DNS + TCP connect без HTTP и секретов.
fn probe_tcp_target(
    id: &str,
    name: &str,
    role: Option<Role>,
    url: &str,
    timeout: Duration,
) -> ProbeResult {
    let rest = url
        .strip_prefix("tcp://")
        .or_else(|| url.strip_prefix("TCP://"))
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("");
    let Some((host, port_s)) = rest.rsplit_once(':') else {
        return ProbeResult::new(id, name, role, url, false)
            .failed(Fail::Config, "нет порта tcp://");
    };
    let Ok(port) = port_s.parse::<u16>() else {
        return ProbeResult::new(id, name, role, host, false).failed(Fail::Config, "неверный порт");
    };
    let mut r = ProbeResult::new(id, name, role, host, false);
    let t0 = Instant::now();
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => return r.failed(Fail::Dns, format!("DNS: {e}")),
    };
    r.dns_ms = Some(ms(t0.elapsed()));
    let Some(addr) = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
    else {
        return r.failed(Fail::Dns, "DNS вернул пустой список");
    };
    r.resolved = Some(addr.ip().to_string());
    r.fake_ip = is_fake_ip(&addr);
    let t_tcp = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => {
            r.latency_ms = Some(ms(t_tcp.elapsed()));
            r.reachable = true;
            r.ok = true;
            r
        }
        Err(e) => r.failed(
            if e.kind() == std::io::ErrorKind::TimedOut {
                Fail::Timeout
            } else {
                Fail::Connect
            },
            format!("TCP {host}:{port}: {e}"),
        ),
    }
}

/// Креды и адрес для цели. Для Confluence (и Basic AD, и PAT) ходим в лёгкий `/rest/api/user/current` (~200 байт
/// вместо рендера полной страницы `body.storage`), если адрес — обычная страница Confluence.
pub fn auth_for_url(kind: AuthKind, secrets: &Secrets, url: String) -> (Auth, String) {
    let mut a = auth(kind, secrets);
    if kind == AuthKind::Confluence
        && !a.headers.is_empty()
        && let Some(light) = confluence_user_url(&url)
    {
        if !a.label.contains("REST") {
            a.label += " · REST";
        }
        return (a, light);
    }
    (a, url)
}

fn confluence_user_url(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path_full = format!("/{path}");
    let ctx = ["/spaces/", "/pages/viewpage.action", "/display/"]
        .iter()
        .find_map(|m| path_full.find(m))
        .map(|i| &path_full[..i])?;
    Some(format!("{scheme}://{host}{ctx}/rest/api/user/current"))
}

/// Скорость передачи, Мбит/с (0.9.7): по времени тела ответа, без ожидания первого байта — иначе файл 1 МБ при
/// ответе сервера 0,8 с мерится вдвое медленнее большого (лог заказчика: 965 КБ за 1,32 с — 6 Мбит/с, 2,6 МБ за
/// 1,53 с — 14 Мбит/с). Тело короче 0,2 с (пришло из буфера разом) — по общему времени, чтобы не завысить.
pub fn transfer_mbps(bytes: u64, total_secs: f64, body_secs: f64) -> f64 {
    let secs = if body_secs >= 0.2 {
        body_secs
    } else {
        total_secs
    };
    bytes as f64 * 8.0 / secs.max(1e-3) / 1_000_000.0
}

/// Адрес страницы Confluence → та же страница через REST: `/spaces/IT/pages/37980442[/Имя]` или `?pageId=37980442` →
/// `{origin}/rest/api/content/37980442?expand=body.storage`. Не страница — `None`.
pub fn confluence_rest_url(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let digits = |s: &str| -> Option<String> {
        let d: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        (!d.is_empty()).then_some(d)
    };
    let id = if let Some(i) = path.find("pageId=") {
        digits(&path[i + 7..])
    } else {
        let parts: Vec<&str> = path.split(['/', '?']).collect();
        parts
            .iter()
            .position(|p| *p == "pages")
            .and_then(|i| parts.get(i + 1))
            .and_then(|p| digits(p).filter(|d| d.len() == p.len()))
    }?;
    // контекст приложения (`/wiki/spaces/…`, `/wiki/pages/viewpage.action`) сохраняем
    let path = format!("/{path}");
    let ctx = ["/spaces/", "/pages/viewpage.action", "/display/"]
        .iter()
        .find_map(|m| path.find(m))
        .map_or("", |i| &path[..i]);
    Some(format!(
        "{scheme}://{host}{ctx}/rest/api/content/{id}?expand=body.storage"
    ))
}

/// Лёгкий пинг (0.9.8): `HEAD` к корню сервера цели без входа и без скачивания — ответ в сотни байт, пароль на
/// сервере не проверяется. Любой HTTP-ответ — сервер отвечает через туннель (TCP у Happ «отвечает» всегда — это свой
/// туннель). Возвращает время ответа, мс.
pub fn light_ping(url: &str, timeout: Duration) -> Option<f64> {
    light_ping_why(url, timeout).ok()
}

/// То же, с причиной отказа — для лога микроджоб (0.9.10).
pub fn light_ping_why(url: &str, timeout: Duration) -> Result<f64, String> {
    let u: ureq::http::Uri = url.parse().map_err(|e| format!("адрес: {e}"))?;
    let (Some(scheme), Some(auth)) = (u.scheme_str(), u.authority()) else {
        return Err("адрес без схемы или сервера".into());
    };
    let origin = format!("{scheme}://{auth}/");
    let t = Instant::now();
    let r = crate::net::agent(timeout)
        .head(&origin)
        .config()
        .max_redirects(0)
        .build()
        .call()
        .map_err(|e| format!("{origin}: {e}"))?;
    let _ = r.status();
    Ok(ms(t.elapsed()))
}

/// `svn info` по HTTP: сначала стандартный `OPTIONS` (прогревает keep-alive TCP и гарантированно распознаётся
/// HTTP-сниффером Happ/Xray на `fake-ip` `1.2.3.4:80`, где `PROPFIND` в первом пакете не сниффится),
/// затем 2× `PROPFIND Depth: 0` по тому же сокету (с фолбэком на `OPTIONS`, если прокси режет WebDAV).
fn svn_info(
    url: &str,
    headers: &[(String, String)],
    timeout: Duration,
) -> (bool, Option<f64>, Option<f64>) {
    const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/><getlastmodified/></prop></propfind>"#;
    let step_timeout = timeout.min(Duration::from_secs(6));
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(step_timeout))
        .timeout_connect(Some(step_timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .allow_non_standard_methods(true)
        .user_agent(crate::net::USER_AGENT)
        .build()
        .into();

    // 1. Прогрев keep-alive сокета стандартным HTTP-методом OPTIONS (нужно и для SVN WebDAV, и для Xray SniffHTTP)
    let mut opt_ok = false;
    let mut opt_first_ms = None;
    {
        let mut b = ureq::http::Request::builder().method("OPTIONS").uri(url);
        for (k, v) in headers {
            b = b.header(k.as_str(), v.as_str());
        }
        if let Ok(req) = b.body(()) {
            let t = Instant::now();
            if let Ok(mut resp) = agent.run(req) {
                let st = resp.status().as_u16();
                let _ = resp.body_mut().read_to_string();
                if (200..300).contains(&st) {
                    opt_ok = true;
                    opt_first_ms = Some(ms(t.elapsed()));
                }
            }
        }
    }

    // 2. 2× PROPFIND Depth: 0 по уже прогретому keep-alive соединению
    let mut samples = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut b = ureq::http::Request::builder()
            .method("PROPFIND")
            .uri(url)
            .header("Depth", "0")
            .header("Content-Type", "text/xml; charset=utf-8");
        for (k, v) in headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let Ok(req) = b.body(BODY) else {
            break;
        };
        let t = Instant::now();
        match agent.run(req) {
            Ok(mut resp) => {
                let st = resp.status().as_u16();
                let _ = resp.body_mut().read_to_string();
                if st != 207 {
                    break;
                }
                samples.push(ms(t.elapsed()));
            }
            Err(_) => break,
        }
    }

    // Фолбэк: если OPTIONS прошёл, а PROPFIND был отброшен прокси — домеряем 2× OPTIONS по keep-alive
    if samples.is_empty() && opt_ok {
        for _ in 0..2 {
            let mut b = ureq::http::Request::builder().method("OPTIONS").uri(url);
            for (k, v) in headers {
                b = b.header(k.as_str(), v.as_str());
            }
            if let Ok(req) = b.body(()) {
                let t = Instant::now();
                if let Ok(mut resp) = agent.run(req) {
                    let st = resp.status().as_u16();
                    let _ = resp.body_mut().read_to_string();
                    if (200..300).contains(&st) {
                        samples.push(ms(t.elapsed()));
                    }
                }
            }
        }
    }

    let warm = if !samples.is_empty() {
        samples.iter().sum::<f64>() / samples.len() as f64
    } else if let Some(first) = opt_first_ms {
        first
    } else {
        return (false, None, None);
    };
    let fps = (warm > 0.5).then(|| (1000.0 / warm * 10.0).round() / 10.0);
    (true, Some(warm), fps)
}

/// 75-й перцентиль срезов скорости (методика Ookla/Cloudflare: устойчива к разовым микропросадкам и TCP slow-start).
pub fn p75_mbps(samples: &mut [f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let idx = ((samples.len() as f64 * 0.75).ceil() as usize)
        .saturating_sub(1)
        .min(samples.len() - 1);
    Some(samples[idx])
}

/// Проба интернета v2 (строго мимо VPN через физический интерфейс `IP_UNICAST_IF`):
/// 4 параллельных потока Download (отбрасываем первые 500 мс TCP slow-start, P75 по 250-мс срезам) + 2 потока Upload.
pub fn probe_internet(i: &Internet) -> ProbeResult {
    probe_internet_v2(i, true)
}

pub fn probe_internet_v2(i: &Internet, measure_upload: bool) -> ProbeResult {
    let mut r = ProbeResult::new("internet", &i.name, None, "speed.cloudflare.com", false);
    let (agent, bound) = crate::net::agent_physical(Duration::from_secs(i.timeout_sec.max(12)));
    r.physical_bound = bound;
    if bound {
        r.via_vpn = Some(false);
    }

    // Порядок адресов Download: пользовательские из настроек → Cloudflare Speed API → резервный `i.url` (OVH)
    let mut dl_urls: Vec<String> = i.download_urls.clone();
    if dl_urls.is_empty() {
        dl_urls.push("https://speed.cloudflare.com/__down?bytes=4000000".into());
    }
    if !i.url.is_empty() && !dl_urls.iter().any(|u| u == &i.url) {
        dl_urls.push(i.url.clone());
    }

    let max_dl = Duration::from_secs(i.max_seconds.clamp(3, 6));
    let mut dl_ok = false;
    for url in &dl_urls {
        let host = host_port(url)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| "internet".into());
        let streams = if url.contains("cloudflare.com") { 4 } else { 2 };
        let t_all = Instant::now();
        let total_bytes = std::sync::atomic::AtomicU64::new(0);
        let ok_streams = std::sync::atomic::AtomicUsize::new(0);
        let first_ttfb = std::sync::Mutex::new(None::<f64>);

        // 250-мс сэмплеры скорости для P75 (как у Ookla/Cloudflare)
        let stop = std::sync::atomic::AtomicBool::new(false);
        let slices: Vec<f64> = std::thread::scope(|sc| {
            let sampler = sc.spawn(|| {
                let mut out = vec![];
                let mut prev = 0u64;
                let mut prev_t = Instant::now();
                let start = Instant::now();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    let cur = total_bytes.load(std::sync::atomic::Ordering::Relaxed);
                    let dt = prev_t.elapsed().as_secs_f64();
                    prev_t = Instant::now();
                    let delta = cur.saturating_sub(prev);
                    prev = cur;
                    // Отбрасываем первые 500 мс (TCP slow-start)
                    if start.elapsed() >= Duration::from_millis(500) && dt > 0.05 && delta > 0 {
                        out.push(delta as f64 * 8.0 / dt / 1_000_000.0);
                    }
                }
                out
            });

            let hs: Vec<_> = (0..streams)
                .map(|_| {
                    let agent = agent.clone();
                    let total_bytes = &total_bytes;
                    let ok_streams = &ok_streams;
                    let first_ttfb = &first_ttfb;
                    sc.spawn(move || {
                        let t_req = Instant::now();
                        let Ok(mut resp) = agent.get(url).call() else {
                            return;
                        };
                        if !(200..300).contains(&resp.status().as_u16()) {
                            return;
                        }
                        if let Ok(mut g) = first_ttfb.lock()
                            && g.is_none()
                        {
                            *g = Some(ms(t_req.elapsed()));
                        }
                        ok_streams.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut reader = resp.body_mut().as_reader();
                        let t_body = Instant::now();
                        while t_body.elapsed() < max_dl {
                            match reader.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    total_bytes
                                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                                }
                            }
                        }
                    })
                })
                .collect();
            for h in hs {
                let _ = h.join();
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            sampler.join().unwrap_or_default()
        });

        let bytes = total_bytes.load(std::sync::atomic::Ordering::Relaxed);
        let secs = t_all.elapsed().as_secs_f64();
        if ok_streams.load(std::sync::atomic::Ordering::Relaxed) > 0 && bytes >= 64 * 1024 {
            r.host = host;
            r.reachable = true;
            r.ok = true;
            r.http_status = Some(200);
            r.bytes = bytes;
            r.secs = secs;
            r.ttfb_ms = first_ttfb.lock().ok().and_then(|g| *g);
            let mut sl = slices;
            r.mbps = p75_mbps(&mut sl).or_else(|| Some(bytes as f64 * 8.0 / secs.max(0.1) / 1e6));
            dl_ok = true;
            break;
        }
    }

    if !dl_ok {
        return r.failed(
            Fail::Connect,
            "не удалось замерить скорость скачивания интернета",
        );
    }

    // Замер Upload (2 параллельных потока POST по 512 КБ несжимаемых псевдослучайных байт)
    if measure_upload {
        let up_url = i
            .upload_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("https://speed.cloudflare.com/__up");
        // Детерминированный несжимаемый буфер 512 КБ (быстрый xorshift64, чтобы gzip/прокси не искажали скорость)
        let mut payload = vec![0u8; 512 * 1024];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in payload.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *chunk = x.to_le_bytes();
        }
        let max_up = Duration::from_millis(3500);
        let sent = std::sync::atomic::AtomicU64::new(0);
        let t_up = Instant::now();
        std::thread::scope(|sc| {
            let hs: Vec<_> = (0..2)
                .map(|_| {
                    let agent = agent.clone();
                    let payload = &payload;
                    let sent = &sent;
                    sc.spawn(move || {
                        let start = Instant::now();
                        for _ in 0..4 {
                            if start.elapsed() >= max_up {
                                break;
                            }
                            if let Ok(resp) = agent
                                .post(up_url)
                                .header("Content-Type", "application/octet-stream")
                                .send(payload.as_slice())
                                && (200..300).contains(&resp.status().as_u16())
                            {
                                sent.fetch_add(
                                    payload.len() as u64,
                                    std::sync::atomic::Ordering::Relaxed,
                                );
                            } else {
                                break;
                            }
                        }
                    })
                })
                .collect();
            for h in hs {
                let _ = h.join();
            }
        });
        let up_bytes = sent.load(std::sync::atomic::Ordering::Relaxed);
        let up_secs = t_up.elapsed().as_secs_f64();
        if up_bytes >= 256 * 1024 && up_secs > 0.1 {
            r.upload_mbps = Some(up_bytes as f64 * 8.0 / up_secs / 1_000_000.0);
        }
    }
    r
}

/// Внутренний результат с признаком «похоже на страницу входа».
struct Raw {
    r: ProbeResult,
    looks_like_login: bool,
    /// Куда в итоге привели редиректы и стоит ли проверка Cloudflare (для мировых сервисов).
    final_uri: String,
    cf_challenge: bool,
}
impl std::ops::Deref for Raw {
    type Target = ProbeResult;
    fn deref(&self) -> &ProbeResult {
        &self.r
    }
}
impl std::ops::DerefMut for Raw {
    fn deref_mut(&mut self) -> &mut ProbeResult {
        &mut self.r
    }
}
impl From<Raw> for ProbeResult {
    fn from(r: Raw) -> Self {
        r.r
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_url(
    id: &str,
    name: &str,
    role: Option<Role>,
    url: &str,
    headers: &[(String, String)],
    timeout: Duration,
    max_body_time: Option<Duration>,
    max_bytes: Option<u64>,
    full: bool,
    measure_keepalive: bool,
) -> Raw {
    let (host, port) = match host_port(url) {
        Ok(hp) => hp,
        Err(e) => {
            return Raw {
                r: ProbeResult::new(id, name, role, url, full).failed(Fail::Config, e),
                looks_like_login: false,
                final_uri: String::new(),
                cf_challenge: false,
            };
        }
    };
    let mut r = ProbeResult::new(id, name, role, &host, full);

    // DNS
    let t0 = Instant::now();
    let addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(e) => {
            return Raw {
                r: r.failed(Fail::Dns, format!("DNS: {e}")),
                looks_like_login: false,
                final_uri: String::new(),
                cf_challenge: false,
            };
        }
    };
    r.dns_ms = Some(ms(t0.elapsed()));
    let Some(addr) = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
    else {
        return Raw {
            r: r.failed(Fail::Dns, "DNS: нет адресов"),
            looks_like_login: false,
            final_uri: String::new(),
            cf_challenge: false,
        };
    };
    r.resolved = Some(addr.ip().to_string());
    r.fake_ip = is_fake_ip(&addr);

    // Задержка: установка TCP-соединения
    let t1 = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(10))) {
        Ok(s) => {
            r.latency_ms = Some(ms(t1.elapsed()));
            drop(s);
        }
        Err(e) => {
            let fail = if e.kind() == std::io::ErrorKind::TimedOut {
                Fail::Timeout
            } else {
                Fail::Connect
            };
            let hint = if is_fake_ip(&addr) {
                " (подставной адрес DNS клиента VPN вроде Happ — туннель не пропускает трафик)"
            } else {
                ""
            };
            return Raw {
                r: r.failed(fail, format!("TCP {addr}: {e}{hint}")),
                looks_like_login: false,
                final_uri: String::new(),
                cf_challenge: false,
            };
        }
    }

    // HTTP GET и скорость
    let agent = if !headers.is_empty() {
        crate::net::agent_no_redirect(timeout)
    } else {
        crate::net::agent(timeout)
    };
    let mut req = agent.get(url);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let t2 = Instant::now();
    let mut resp = match req.call() {
        Ok(resp) => resp,
        Err(e) => {
            // Обрыв/сброс TLS/IO на живом туннеле Happ — это сетевой провал (должен уйти в повтор и микроджобы!)
            let fail = match e {
                ureq::Error::Timeout(_) => Fail::Timeout,
                ureq::Error::Io(_) | ureq::Error::ConnectionFailed | ureq::Error::Tls(_) => {
                    Fail::Connect
                }
                ureq::Error::HostNotFound => Fail::Dns,
                _ => Fail::Http,
            };
            return Raw {
                r: r.failed(fail, format!("HTTP: {e}")),
                looks_like_login: false,
                final_uri: String::new(),
                cf_challenge: false,
            };
        }
    };
    // время до заголовков ответа; тело — отдельно (скорость передачи без ожидания сервера)
    r.ttfb_ms = Some(ms(t2.elapsed()));
    let t_body = Instant::now();
    let status = resp.status().as_u16();
    r.http_status = Some(status);
    r.reachable = true;
    let final_uri = crate::net::sanitize_url(&ureq::ResponseExt::get_uri(&resp).to_string());
    let looks_like_login = final_uri.contains("login.action") || final_uri.contains("/login");
    let cf_challenge = resp
        .headers()
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        == Some("challenge")
        || resp.headers().get("x-amz-cf-id").is_some()
        || resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("cloudfront"));

    // бюджет на скачивание: от начала тела ответа (`t_body`), а не от начала TLS handshake
    let kbps = min_probe_kbps();
    let budget = resp
        .headers()
        .get("Content-Length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .map(|len| Duration::from_secs_f64((len as f64 / (kbps * 1024.0)).max(3.0)));
    let mut buf = vec![0u8; 64 * 1024];
    let mut reader = resp.body_mut().as_reader();
    let mut read_err = None;
    let mut slow = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                r.bytes += n as u64;
                if max_bytes.is_some_and(|cap| r.bytes >= cap) {
                    break;
                }
                if max_body_time.is_some_and(|max| t_body.elapsed() >= max) {
                    break;
                }
                if budget.is_some_and(|b| t_body.elapsed() > b) {
                    slow = true;
                    break;
                }
            }
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    let body_secs = t_body.elapsed().as_secs_f64();
    r.secs = t2.elapsed().as_secs_f64();
    if (r.bytes >= 64 * 1024 || slow) && r.secs > 0.0 {
        r.mbps = Some(transfer_mbps(r.bytes, r.secs, body_secs));
    }
    // 2-й лёгкий запрос по уже открытому keep-alive соединению (Jira / Confluence) — чистая отзывчивость сервера + RTT
    if measure_keepalive && (200..300).contains(&status) && read_err.is_none() && !looks_like_login
    {
        drop(resp);
        let mut req2 = agent.get(url);
        for (k, v) in headers {
            req2 = req2.header(k.as_str(), v.as_str());
        }
        let tk = Instant::now();
        if let Ok(mut r2) = req2.call()
            && (200..300).contains(&r2.status().as_u16())
        {
            let _ = r2.body_mut().read_to_string();
            r.server_ms = Some(ms(tk.elapsed()));
        }
    }
    if slow && (200..300).contains(&status) {
        let got = fmt_bytes(r.bytes);
        let secs = r.secs;
        let mbps = r.mbps;
        r = r.failed(
            Fail::Timeout,
            format!("медленнее {kbps:.0} КБ/с — замер прерван через {secs:.0} с (скачано {got})"),
        );
        r.mbps = mbps;
        r.slow_abort = true;
        return Raw {
            r,
            looks_like_login,
            final_uri,
            cf_challenge,
        };
    }

    r.ok = (200..300).contains(&status);
    if status == 401 {
        r = r.failed(
            Fail::Auth,
            "вход не принят (HTTP 401) — войдите логином AD заново в «Настройках»",
        );
    } else if status == 403 {
        r = r.failed(
            Fail::Auth,
            "нет прав доступа (HTTP 403) — учётная запись не имеет доступа к этому ресурсу",
        );
    } else if !r.ok {
        r = r.failed(Fail::Http, format!("HTTP {status} ({final_uri})"));
    } else if let Some(e) = read_err {
        let fail = if e.kind() == std::io::ErrorKind::TimedOut {
            Fail::Timeout
        } else {
            Fail::Http
        };
        let got = fmt_bytes(r.bytes);
        r = r.failed(fail, format!("обрыв при скачивании после {got}: {e}"));
    }
    Raw {
        r,
        looks_like_login,
        final_uri,
        cf_challenge,
    }
}

/// Подставные адреса, которые отдаёт DNS клиентов VPN с раздельным туннелированием (Happ: `1.2.3.4`;
/// sing-box/xray fake-ip: `198.18.0.0/15`).
pub(crate) fn is_fake_ip(addr: &SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            let o = ip.octets();
            o == [1, 2, 3, 4] || (o[0] == 198 && (o[1] & 0xfe) == 18)
        }
        _ => false,
    }
}

fn host_port(url: &str) -> Result<(String, u16), String> {
    let uri: ureq::http::Uri = url
        .parse()
        .map_err(|e| format!("плохой адрес {url}: {e}"))?;
    let host = uri
        .host()
        .ok_or_else(|| format!("нет хоста в адресе {url}"))?
        .to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if uri.scheme_str() == Some("http") {
            80
        } else {
            443
        });
    Ok((host, port))
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_speed_without_waiting() {
        // лог заказчика 03.11: SVN 965,2 КБ за 1,32 с (6,0 Мбит/с), из них ~0,78 с — ожидание ответа
        let b = (965.2 * 1024.0) as u64;
        assert_eq!(
            (transfer_mbps(b, 1.32, 1.32 - 0.78) * 10.0).round() / 10.0,
            14.6
        );
        // тело пришло разом из буфера — общее время
        assert_eq!((transfer_mbps(b, 1.32, 0.05) * 10.0).round() / 10.0, 6.0);
    }

    #[test]
    fn confluence_page_to_rest() {
        // адрес из settings.json заказчика: страница не принимает Basic (AD), REST — принимает
        let rest =
            "https://confluence.corp.dominigames.com/rest/api/content/37980442?expand=body.storage";
        for u in [
            "https://confluence.corp.dominigames.com/spaces/IT/pages/37980442",
            "https://confluence.corp.dominigames.com/spaces/IT/pages/37980442/VPN+test",
            "https://confluence.corp.dominigames.com/pages/viewpage.action?pageId=37980442",
        ] {
            assert_eq!(confluence_rest_url(u).as_deref(), Some(rest), "{u}");
        }
        assert_eq!(
            confluence_rest_url("https://h/wiki/spaces/IT/pages/42").as_deref(),
            Some("https://h/wiki/rest/api/content/42?expand=body.storage")
        );
        assert_eq!(confluence_rest_url("https://h/display/IT/Home"), None);
        assert_eq!(confluence_rest_url("https://h/spaces/IT/pages/abc"), None);
    }

    #[test]
    fn base64_rfc4648() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"user:p@ss"), "dXNlcjpwQHNz");
    }

    #[test]
    fn parses_host_port() {
        assert_eq!(
            host_port("http://svn.corp.x.com/svn/a").unwrap(),
            ("svn.corp.x.com".into(), 80)
        );
        assert_eq!(
            host_port("https://g.x.com/api?x=1").unwrap(),
            ("g.x.com".into(), 443)
        );
        assert_eq!(
            host_port("https://g.x.com:8443/").unwrap(),
            ("g.x.com".into(), 8443)
        );
    }

    #[test]
    fn missing_creds_give_note_not_secret() {
        let s = Secrets::from_text("");
        let a = auth(AuthKind::Svn, &s);
        assert!(a.headers.is_empty());
        assert!(a.missing.unwrap().contains("логином AD"));
        let a = auth(AuthKind::Jira, &Secrets::from_text("").with_ad("u", "p"));
        assert_eq!(a.label, "Basic (AD)");
        assert!(a.headers[0].1.starts_with("Basic "));
    }

    /// Сервер обещает 1 МБ и отдаёт по капле: при минимальной скорости 1000 КБ/с бюджет — 3 с, замер обрывается
    /// по бюджету, а не по общему таймауту в 20 с.
    #[test]
    fn slow_download_is_aborted_by_budget() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // первое соединение — замер задержки (сразу закрывается), второе — сам GET
        std::thread::spawn(move || {
            for mut c in listener.incoming().flatten().take(2) {
                std::thread::spawn(move || {
                    let mut req = [0u8; 1024];
                    if std::io::Read::read(&mut c, &mut req).unwrap_or(0) == 0 {
                        return;
                    }
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n");
                    for _ in 0..200 {
                        if c.write_all(&[0u8; 1024]).is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                });
            }
        });
        set_min_probe_kbps(1000.0);
        let t = Instant::now();
        let r = probe_url(
            "x",
            "X",
            None,
            &format!("http://127.0.0.1:{port}/f"),
            &[],
            Duration::from_secs(20),
            None,
            None,
            false,
            false,
        );
        set_min_probe_kbps(50.0);
        assert!(r.slow_abort, "{:?}", r.error);
        assert_eq!(r.fail, Some(Fail::Timeout));
        assert!(r.mbps.is_some_and(|m| m < 1.0));
        assert!(
            t.elapsed() < Duration::from_secs(8),
            "оборвалось за {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn unreachable_host_fails_fast_with_reason() {
        let r = probe_url(
            "x",
            "X",
            None,
            "http://nonexistent.invalid/",
            &[],
            Duration::from_secs(3),
            None,
            None,
            false,
            false,
        );
        assert!(!r.reachable);
        assert_eq!(r.fail, Some(Fail::Dns));
    }

    #[test]
    fn world_policy_and_p75() {
        assert!(world_is_ok(200, "https://chatgpt.com/", false, Some(true), true).is_ok());
        assert!(world_is_ok(403, "https://claude.ai/", true, Some(true), true).is_ok());
        // В РФ (require_vpn=true) прямой трафик мимо Happ — предупреждение даже при 200 / CF 403!
        assert!(world_is_ok(200, "https://chatgpt.com/", false, Some(false), true).is_err());
        assert!(world_is_ok(403, "https://claude.ai/", true, Some(false), true).is_err());
        // Вне РФ (require_vpn=false) прямой доступ OK
        assert!(world_is_ok(200, "https://chatgpt.com/", false, Some(false), false).is_ok());
        // DeepSeek / CloudFront WAF 403 через рабочий VPN (ITS-432/433/436) — не геоблок
        assert!(world_is_ok(403, "https://chat.deepseek.com/", false, Some(true), true).is_ok());
        // Но реальный редирект на unavailable даже через VPN — геоблок
        assert!(
            world_is_ok(
                200,
                "https://claude.com/app-unavailable-in-region",
                false,
                Some(true),
                true
            )
            .is_err()
        );
        let mut s = [10.0, 45.0, 50.0, 52.0, 55.0, 12.0, 53.0, 51.0];
        assert_eq!(p75_mbps(&mut s), Some(52.0));
    }
}

#[cfg(test)]
pub mod tests_support {
    use super::*;
    pub fn result(id: &str, role: Role) -> ProbeResult {
        ProbeResult::new(id, id, Some(role), "host", false)
    }
}
