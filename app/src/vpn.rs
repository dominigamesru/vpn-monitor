//! Клиент и профиль VPN, «Без ВПН» (R3.3, R3.6): маршрут до цели → сетевой адаптер → клиент (правила «адаптер /
//! процесс → клиент» из настроек) → профиль (чтение конфигов клиента, только имя). Tailscale, WSL и т. п. — не VPN в
//! офис (`ignore_adapters`).

use crate::settings::VpnClientRule;
use crate::{info, warn};
use serde::Serialize;
use std::net::IpAddr;
use std::path::PathBuf;

/// Через какой адаптер идёт трафик до цели.
#[derive(Debug, Clone, Serialize)]
pub struct Route {
    pub adapter: String,
    pub description: String,
    /// Адаптер — VPN в офис (по правилам клиентов или похож на туннель и не в списке исключений).
    pub via_vpn: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Client {
    /// «Happ», «OpenVPN Connect»…
    pub name: String,
    /// Профиль (подключение внутри клиента), если удалось прочитать.
    pub profile: Option<String>,
    pub adapter: String,
    /// 0.9.6: сервер, к которому подключён клиент (`IP:порт`) — по соединениям его процессов. Сотруднику не
    /// показывается (0.9.8) — для админов: лог, отчёт в поддержку, метрики (`vs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// 0.11.1: версия клиента VPN (из FileVersionInfo запущенного exe или реестра Uninstall).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

fn matches_any(text: &str, patterns: &[String]) -> bool {
    let t = text.to_lowercase();
    patterns
        .iter()
        .any(|p| !p.is_empty() && t.contains(&p.to_lowercase()))
}

impl Client {
    /// Ключ нормы (и строка для поддержки): «Happ / AUTO VPN + ОФИС», без имени — «Happ / 45.12.0.7:443», «Happ».
    pub fn key(&self) -> String {
        match self.profile.as_deref().or(self.server.as_deref()) {
            Some(p) => format!("{} / {p}", self.name),
            None => self.name.clone(),
        }
    }

    /// Что показать сотруднику: имя профиля или сервера. Адрес сервера — только админам (лог, отчёт, метрики),
    /// заказчик 03.11.
    pub fn place(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// Полная строка клиента для отчёта/истории: название, версия, профиль/сервер.
    pub fn full_label(&self, include_server: bool) -> String {
        let mut parts = vec![self.name.clone()];
        if let Some(v) = &self.version {
            parts.push(format!("v{v}"));
        }
        let place = if include_server {
            self.profile.as_deref().or(self.server.as_deref())
        } else {
            self.profile.as_deref()
        };
        if let Some(p) = place {
            parts.push(p.to_string());
        }
        parts.join(" · ")
    }
}

/// Маршрут до адреса: адаптер и «через VPN ли».
pub fn route(ip: &IpAddr, rules: &[VpnClientRule], ignore: &[String]) -> Option<Route> {
    let (name, description, vpn_like) = platform::route(ip)?;
    let both = format!("{name} {description}");
    let by_rule = rules.iter().any(|r| matches_any(&both, &r.adapters));
    let via_vpn = by_rule || (vpn_like && !matches_any(&both, ignore));
    Some(Route {
        adapter: name,
        description,
        via_vpn,
    })
}

/// Какой клиент поднял туннель на `adapter`: сначала по адаптеру, при нескольких подходящих — по запущенным процессам.
pub fn detect(
    adapter: &str,
    description: &str,
    rules: &[VpnClientRule],
    processes: &[String],
) -> Option<Client> {
    let both = format!("{adapter} {description}");
    let both_low = both.to_lowercase();
    let generic_wintun = both_low.contains("wintun") && !both_low.contains("openvpn");
    let by_adapter: Vec<&VpnClientRule> = rules
        .iter()
        .filter(|r| matches_any(&both, &r.adapters))
        .collect();
    let running = |r: &VpnClientRule| {
        r.processes
            .iter()
            .any(|p| processes.iter().any(|q| q.eq_ignore_ascii_case(p)))
    };
    let rule = match by_adapter.len() {
        0 => rules.iter().find(|r| running(r)),
        1 if generic_wintun && !running(by_adapter[0]) => rules.iter().find(|r| running(r)),
        1 => Some(by_adapter[0]),
        _ => Some(
            by_adapter
                .iter()
                .copied()
                .find(|r| running(r))
                .unwrap_or(by_adapter[0]),
        ),
    };
    let Some(rule) = rule else {
        // Сторонний Wintun-туннель (например, tun_incy) без процесса OpenVPN: называем по имени адаптера, не врём «OpenVPN GUI»
        if generic_wintun && !adapter.trim().is_empty() {
            return Some(Client {
                name: format!("VPN ({})", adapter.trim()),
                profile: None,
                adapter: adapter.into(),
                server: None,
                version: None,
            });
        }
        return None;
    };
    let mut profile = profile(&rule.name);
    // адрес сервера — по TCP-соединениям процессов клиента (для админов: лог, отчёт, метрики)
    let server = platform::server_of(&rule.processes);
    // 0.9.11: Happ — имя сервера по адресу: в его config.json у каждого сервера есть `server` и `tag`
    if profile.is_none()
        && rule.name.to_lowercase().contains("happ")
        && let Some(s) = &server
    {
        let cfg = env_path("LOCALAPPDATA", "Happ\\config.json")
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        if let Some(v) = &cfg {
            HAPP_OUTBOUNDS_LOGGED.call_once(|| {
                info!("vpn", "Happ: серверы в config.json: {}", proxies_line(v));
            });
            let resolve = |h: &str| -> Vec<String> {
                use std::net::ToSocketAddrs;
                (h, 0u16)
                    .to_socket_addrs()
                    .map(|a| a.map(|x| x.ip().to_string()).collect())
                    .unwrap_or_default()
            };
            profile = tag_for_server(v, s, &resolve);
        }
    }
    let version = platform::version_of(&rule.name, &rule.processes);
    Some(Client {
        name: rule.name.clone(),
        profile,
        adapter: adapter.into(),
        server,
        version,
    })
}

/// Прокси-серверы в конфиге Happ (sing-box): `outbounds[]` с `server` (кроме `direct`, `block`, `dns`, групп).
const PROXY_TYPES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "socks",
    "http",
    "shadowtls",
    "anytls",
];

fn proxies(config: &serde_json::Value) -> Vec<&serde_json::Value> {
    config
        .get("outbounds")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter(|o| {
                    o.get("server").is_some()
                        && o.get("type")
                            .and_then(|t| t.as_str())
                            .is_none_or(|t| PROXY_TYPES.contains(&t))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Имя сервера по адресу (0.9.11, 0.10.0): в конфиге Happ — `outbounds[]` с `server`, `server_port` и `tag`; адрес —
/// «IP:порт» из соединений. `resolve` — адреса домена (в конфиге бывает имя, а не IP). Совпал адрес — `tag`; не
/// совпал, но прокси-сервер в конфиге один — его `tag` (Happ пишет в конфиг выбранный сервер).
pub fn tag_for_server(
    config: &serde_json::Value,
    server: &str,
    resolve: &dyn Fn(&str) -> Vec<String>,
) -> Option<String> {
    let (ip, port) = server.rsplit_once(':').unwrap_or((server, ""));
    let list = proxies(config);
    let tag = |o: &serde_json::Value| o.get("tag").and_then(|x| x.as_str()).and_then(safe_label);
    let port_ok = |o: &serde_json::Value| {
        port.is_empty()
            || o.get("server_port")
                .and_then(|x| x.as_u64())
                .is_none_or(|p| p.to_string() == port)
    };
    let host_ok = |o: &serde_json::Value| {
        let h = o.get("server").and_then(|x| x.as_str()).unwrap_or("");
        h == ip || (h.parse::<std::net::IpAddr>().is_err() && resolve(h).iter().any(|a| a == ip))
    };
    if let Some(o) = list.iter().find(|o| host_ok(o) && port_ok(o)) {
        return tag(o);
    }
    match list.as_slice() {
        [one] => tag(one),
        _ => None,
    }
}

/// Для лога (раз за запуск, данные для админа): прокси-серверы Happ — «тип · тег · адрес:порт», без ключей.
pub fn proxies_line(config: &serde_json::Value) -> String {
    proxies(config)
        .iter()
        .map(|o| {
            format!(
                "{} · {} · {}:{}",
                o.get("type").and_then(|x| x.as_str()).unwrap_or("?"),
                o.get("tag")
                    .and_then(|x| x.as_str())
                    .and_then(safe_label)
                    .unwrap_or_default(),
                o.get("server").and_then(|x| x.as_str()).unwrap_or("?"),
                o.get("server_port").and_then(|x| x.as_u64()).unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Адрес, который можно считать сервером VPN: внешний, не локальный и не подставной (fake-ip 198.18.0.0/15, 1.2.3.x
/// у Happ — это адреса внутри туннеля).
pub fn public_v4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 1 && o[1] == 2 && o[2] == 3))
}

/// Сервер VPN по соединениям: из `(pid, адрес, порт)` — соединения процессов клиента `pids` с внешними адресами;
/// сервер — пара адрес:порт, которая встречается чаще всех (каждый поток через туннель — своё соединение до сервера,
/// а прямые соединения клиента разбросаны по разным адресам).
pub fn pick_server(conns: &[(u32, std::net::Ipv4Addr, u16)], pids: &[u32]) -> Option<String> {
    let mut count: std::collections::BTreeMap<(std::net::Ipv4Addr, u16), usize> =
        Default::default();
    for (pid, ip, port) in conns {
        if pids.contains(pid) && public_v4(*ip) {
            *count.entry((*ip, *port)).or_default() += 1;
        }
    }
    count
        .into_iter()
        .max_by_key(|(k, n)| (*n, std::cmp::Reverse(*k)))
        .map(|((ip, port), _)| format!("{ip}:{port}"))
}

pub fn processes() -> Vec<String> {
    platform::processes()
}

/// Клиент VPN на этой машине — для сводки поддержке.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Installed {
    pub name: String,
    pub running: bool,
    /// Профиль — то же безопасное название, что в меню (без ключей и ссылок).
    pub profile: Option<String>,
    /// Версия клиента VPN (из exe процесса или реестра Uninstall).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Какие клиенты из `vpn_clients` установлены (по папкам программы и настроек) и запущены (по процессам).
pub fn installed(rules: &[VpnClientRule]) -> Vec<Installed> {
    let procs: Vec<String> = processes().iter().map(|p| p.to_lowercase()).collect();
    rules
        .iter()
        .filter_map(|r| {
            let lower = r.name.to_lowercase();
            let places: &[(&str, &str)] = if lower.contains("happ") {
                &[("LOCALAPPDATA", "Happ"), ("ProgramFiles", "Happ")]
            } else if lower.contains("connect") {
                &[
                    ("APPDATA", "OpenVPN Connect"),
                    ("ProgramFiles", "OpenVPN Connect"),
                ]
            } else if lower.contains("openvpn") {
                &[
                    ("ProgramFiles", "OpenVPN"),
                    ("USERPROFILE", "OpenVPN\\config"),
                ]
            } else if lower.contains("wireguard") {
                &[("ProgramFiles", "WireGuard")]
            } else {
                &[]
            };
            let running = r
                .processes
                .iter()
                .any(|p| procs.contains(&p.to_lowercase()));
            let present = places
                .iter()
                .any(|(var, rest)| env_path(var, rest).is_some_and(|p| p.exists()));
            (present || running).then(|| Installed {
                name: r.name.clone(),
                running,
                profile: profile(&r.name),
                version: platform::version_of(&r.name, &r.processes),
            })
        })
        .collect()
}

fn env_path(var: &str, rest: &str) -> Option<PathBuf> {
    std::env::var(var).ok().map(|v| PathBuf::from(v).join(rest))
}

/// Имя профиля — только то, что безопасно показать: имя файла или подпись сервера (после `#` в ссылке).
fn profile(client: &str) -> Option<String> {
    let lower = client.to_lowercase();
    if lower.contains("happ") {
        return happ_profile();
    }
    let dir = if lower.contains("connect") {
        env_path("APPDATA", "OpenVPN Connect\\profiles")
    } else if lower.contains("openvpn") {
        env_path("USERPROFILE", "OpenVPN\\config")
    } else {
        None
    }?;
    let names: Vec<String> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let ext = p.extension()?.to_str()?.to_lowercase();
            matches!(ext.as_str(), "ovpn" | "json")
                .then(|| p.file_stem()?.to_str().map(str::to_string))
                .flatten()
        })
        .collect();
    if names.len() != 1 {
        return None;
    }
    let stem = names[0].clone();
    if !lower.contains("connect") {
        return Some(stem);
    }
    // OpenVPN Connect называет файлы профилей числом (внутренний id, «1780314832991»); человеческое название —
    // «vpn.dominigames.com [DG_Rykov_Sergey_main]» — лежит в его JSON. Формат не документирован: ищем объект с этим
    // id и берём поле с названием; не нашли — FRIENDLY_NAME или сервер из .ovpn; число не показываем.
    let base = env_path("APPDATA", "OpenVPN Connect")?;
    if let Some((title, file)) = connect_title(&base, &stem) {
        CONNECT_LOGGED.call_once(|| info!("vpn", "OpenVPN Connect: название профиля из {file}"));
        return Some(title);
    }
    let ovpn = std::fs::read_to_string(dir.join(format!("{stem}.ovpn"))).unwrap_or_default();
    if let Some(t) = title_from_ovpn(&ovpn) {
        CONNECT_LOGGED.call_once(|| info!("vpn", "OpenVPN Connect: название профиля из .ovpn"));
        return Some(t);
    }
    CONNECT_LOGGED.call_once(|| {
        info!(
            "vpn",
            "OpenVPN Connect: название профиля не найдено — показываю только клиента"
        )
    });
    (!looks_like_id(&stem)).then_some(stem)
}

static CONNECT_LOGGED: std::sync::Once = std::sync::Once::new();

/// Номер вместо названия (внутренний id профиля) — показывать незачем.
fn looks_like_id(s: &str) -> bool {
    s.len() >= 6 && s.chars().all(|c| c.is_ascii_digit())
}

fn connect_title(base: &std::path::Path, id: &str) -> Option<(String, String)> {
    let rd = std::fs::read_dir(base).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        if !text.contains(id) {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if let Some(t) = title_in_json(&v, id) {
            let file = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            return Some((t, file));
        }
    }
    None
}

/// Объект, где встречается `id` (значением или ключом), и в нём поле с названием.
fn title_in_json(v: &serde_json::Value, id: &str) -> Option<String> {
    const NAME_KEYS: &[&str] = &[
        "name",
        "title",
        "profileName",
        "displayName",
        "friendlyName",
        "label",
    ];
    let pick = |o: &serde_json::Map<String, serde_json::Value>| {
        NAME_KEYS
            .iter()
            .filter_map(|k| o.get(*k).and_then(|x| x.as_str()))
            .find(|t| !looks_like_id(t))
            .and_then(safe_label)
    };
    match v {
        serde_json::Value::Object(o) => {
            if o.values().any(|x| x.as_str() == Some(id))
                && let Some(t) = pick(o)
            {
                return Some(t);
            }
            if let Some(serde_json::Value::Object(inner)) = o.get(id)
                && let Some(t) = pick(inner)
            {
                return Some(t);
            }
            o.values().find_map(|x| title_in_json(x, id))
        }
        serde_json::Value::Array(a) => a.iter().find_map(|x| title_in_json(x, id)),
        serde_json::Value::String(s)
            if s.contains(id) && s.trim_start().starts_with(['{', '[']) =>
        {
            // Electron-хранилища кладут JSON строкой внутри JSON
            serde_json::from_str::<serde_json::Value>(s)
                .ok()
                .and_then(|x| title_in_json(&x, id))
        }
        _ => None,
    }
}

/// Из .ovpn — только безопасные строки: `setenv FRIENDLY_NAME "…"` или имя сервера из `remote host port`.
fn title_from_ovpn(text: &str) -> Option<String> {
    for line in text.lines().map(str::trim) {
        let l = line.trim_start_matches(['#', ' ']);
        for prefix in ["setenv FRIENDLY_NAME", "OVPN_ACCESS_SERVER_FRIENDLY_NAME="] {
            if let Some(rest) = l.strip_prefix(prefix) {
                let t = rest.trim().trim_matches('"').trim();
                if !t.is_empty() {
                    return safe_label(t);
                }
            }
        }
    }
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("remote "))
        .and_then(|r| r.split_whitespace().next())
        .filter(|h| {
            h.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        })
        .map(str::to_string)
}

static HAPP_KEYS_LOGGED: std::sync::Once = std::sync::Once::new();
static HAPP_OUTBOUNDS_LOGGED: std::sync::Once = std::sync::Once::new();

/// Имя выбранного сервера Happ («AUTO VPN + ОФИС»): из `%LOCALAPPDATA%\Happ\*.json`. Формат не документирован —
/// ищем по смыслу (`happ_server_name`); один раз пишем в лог файлы и пути полей без значений, чтобы уточнить.
fn happ_profile() -> Option<String> {
    let dir = env_path("LOCALAPPDATA", "Happ")?;
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("json"))
        })
        .collect();
    // config.json — первым
    files.sort_by_key(|p| p.file_name().map(|n| n != "config.json").unwrap_or(true));
    let mut skeleton = vec![];
    let mut found = None;
    for f in &files {
        let Some(v) = std::fs::read_to_string(f)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        else {
            continue;
        };
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        skeleton.push(format!("{name}: {:?}", key_paths(&v, 3)));
        if found.is_none() {
            found = happ_server_name(&v);
        }
    }
    HAPP_KEYS_LOGGED.call_once(|| {
        info!(
            "vpn",
            "Happ: имя сервера {}; файлы и поля (без значений): {}",
            if found.is_some() {
                "найдено"
            } else {
                "не найдено"
            },
            skeleton.join(" | ")
        );
    });
    found
}

/// Пути полей JSON до глубины `depth` (без значений; массивы — `[]`, по первому элементу).
fn key_paths(v: &serde_json::Value, depth: usize) -> Vec<String> {
    fn walk(v: &serde_json::Value, pre: &str, depth: usize, out: &mut Vec<String>) {
        if depth == 0 || out.len() > 60 {
            return;
        }
        match v {
            serde_json::Value::Object(o) => {
                for (k, x) in o {
                    let p = if pre.is_empty() {
                        k.clone()
                    } else {
                        format!("{pre}.{k}")
                    };
                    out.push(p.clone());
                    walk(x, &p, depth - 1, out);
                }
            }
            serde_json::Value::Array(a) => {
                if let Some(x) = a.first() {
                    walk(x, &format!("{pre}[]"), depth - 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = vec![];
    walk(v, "", depth, &mut out);
    out
}

/// Имя выбранного сервера в JSON клиента: (1) поле верхнего уровня вроде `selectedServerName`; (2) id выбранного
/// (`selectedServerId`, `currentServer`…) → объект с этим id → его `name`/`remarks`; (3) объект с `selected: true`.
pub fn happ_server_name(v: &serde_json::Value) -> Option<String> {
    const NAME_KEYS: &[&str] = &["name", "remarks", "remark", "title", "displayName", "tag"];
    for key in [
        "selectedServerName",
        "currentServerName",
        "activeServerName",
        "serverName",
    ] {
        if let Some(t) = v.get(key).and_then(|x| x.as_str()).and_then(safe_label) {
            return Some(t);
        }
    }
    let name_of = |o: &serde_json::Map<String, serde_json::Value>| {
        NAME_KEYS
            .iter()
            .filter_map(|k| o.get(*k).and_then(|x| x.as_str()))
            .find_map(safe_label)
    };
    // id выбранного — значение ключа со словом selected/current/active
    fn ids(v: &serde_json::Value, out: &mut Vec<String>) {
        if let serde_json::Value::Object(o) = v {
            for (k, x) in o {
                let kl = k.to_lowercase();
                if (kl.contains("selected") || kl.contains("current") || kl.contains("active"))
                    && !kl.contains("name")
                {
                    match x {
                        serde_json::Value::String(s) if !s.is_empty() => out.push(s.clone()),
                        serde_json::Value::Number(n) => out.push(n.to_string()),
                        _ => {}
                    }
                }
                ids(x, out);
            }
        } else if let serde_json::Value::Array(a) = v {
            a.iter().for_each(|x| ids(x, out));
        }
    }
    fn find<'a>(
        v: &'a serde_json::Value,
        f: &dyn Fn(&serde_json::Map<String, serde_json::Value>) -> bool,
    ) -> Option<&'a serde_json::Map<String, serde_json::Value>> {
        match v {
            serde_json::Value::Object(o) => {
                if f(o) {
                    return Some(o);
                }
                o.values().find_map(|x| find(x, f))
            }
            serde_json::Value::Array(a) => a.iter().find_map(|x| find(x, f)),
            _ => None,
        }
    }
    let mut sel = vec![];
    ids(v, &mut sel);
    for id in &sel {
        let is_it = |o: &serde_json::Map<String, serde_json::Value>| {
            ["id", "uuid", "guid", "key", "serverId"].iter().any(|k| {
                o.get(*k).is_some_and(|x| {
                    x.as_str() == Some(id.as_str())
                        || x.as_i64().map(|n| n.to_string()).as_deref() == Some(id.as_str())
                })
            }) && name_of(o).is_some()
        };
        if let Some(o) = find(v, &is_it) {
            return name_of(o);
        }
    }
    let flagged = |o: &serde_json::Map<String, serde_json::Value>| {
        ["selected", "isSelected", "active", "isActive", "current"]
            .iter()
            .any(|k| o.get(*k).and_then(|x| x.as_bool()) == Some(true))
            && name_of(o).is_some()
    };
    find(v, &flagged).and_then(name_of)
}

/// Подпись, которую можно показать: из ссылки `vless://…#Подпись` — только подпись; ссылку целиком — никогда
/// (в ней ключи). Длинное — обрезается.
pub fn safe_label(s: &str) -> Option<String> {
    let s = s.trim();
    let label = if s.contains("://") {
        let frag = s.rsplit_once('#')?.1;
        percent_decode(frag)
    } else {
        s.to_string()
    };
    let label = label.trim().to_string();
    if label.is_empty() || label.len() > 80 || label.contains("://") {
        if label.len() > 80 {
            warn!("vpn", "подпись профиля длиннее 80 символов — не показываю");
        }
        return None;
    }
    Some(label)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(windows)]
mod platform {
    use std::net::IpAddr;

    pub fn route(ip: &IpAddr) -> Option<(String, String, bool)> {
        let IpAddr::V4(v4) = ip else { return None };
        let idx = crate::diag::win::best_interface(*v4)?;
        crate::diag::win::adapters()
            .into_iter()
            .find(|(i, _)| *i == idx)
            .map(|(_, a)| (a.name, a.description, a.vpn_like))
    }

    pub fn processes() -> Vec<String> {
        crate::diag::win::processes()
    }

    /// Сервер клиента: процессы по именам из правила и их дочерние (ядро xray/sing-box у Happ) → TCP-соединения.
    pub fn server_of(names: &[String]) -> Option<String> {
        let procs = crate::diag::win::process_tree();
        let mut pids: Vec<u32> = procs
            .iter()
            .filter(|(_, _, n)| names.iter().any(|x| x.eq_ignore_ascii_case(n)))
            .map(|(p, _, _)| *p)
            .collect();
        // дочерние — до двух поколений
        for _ in 0..2 {
            let more: Vec<u32> = procs
                .iter()
                .filter(|(p, parent, _)| pids.contains(parent) && !pids.contains(p))
                .map(|(p, _, _)| *p)
                .collect();
            pids.extend(more);
        }
        if pids.is_empty() {
            return None;
        }
        if let Some(tcp) = super::pick_server(&crate::diag::win::tcp_connections(), &pids) {
            return Some(tcp);
        }
        // UDP-туннели (OpenVPN UDP/1194, Happ Hysteria2 / WireGuard) не видны в TCP-таблице
        let udp = crate::diag::win::udp_pids();
        if let Some((_, port)) = udp.iter().find(|(p, port)| pids.contains(p) && *port > 0) {
            return Some(format!("UDP:{port}"));
        }
        None
    }

    /// Версия клиента VPN: сначала FileVersionInfo запущенного exe процесса, затем DisplayVersion из реестра Uninstall.
    pub fn version_of(client_name: &str, proc_names: &[String]) -> Option<String> {
        if let Some(v) = version_from_processes(proc_names) {
            return Some(v);
        }
        version_from_uninstall(client_name)
    }

    fn version_from_processes(names: &[String]) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        };
        let procs = crate::diag::win::process_tree();
        for (pid, _, pname) in &procs {
            if !names.iter().any(|x| x.eq_ignore_ascii_case(pname)) {
                continue;
            }
            unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, *pid);
                if h.is_null() {
                    continue;
                }
                let mut buf = vec![0u16; 1024];
                let mut len = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
                CloseHandle(h);
                if ok != 0 && len > 0 {
                    buf.truncate(len as usize);
                    buf.push(0);
                    if let Some(v) = file_version_w(&buf) {
                        return Some(v);
                    }
                }
            }
        }
        None
    }

    fn file_version_w(path_w: &[u16]) -> Option<String> {
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
        };
        unsafe {
            let mut handle = 0u32;
            let sz = GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle);
            if sz == 0 {
                return None;
            }
            let mut data = vec![0u8; sz as usize];
            if GetFileVersionInfoW(path_w.as_ptr(), handle, sz, data.as_mut_ptr() as _) == 0 {
                return None;
            }
            let root: [u16; 2] = [b'\\' as u16, 0];
            let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut len = 0u32;
            if VerQueryValueW(data.as_ptr() as _, root.as_ptr(), &mut ptr, &mut len) == 0
                || ptr.is_null()
                || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
            {
                return None;
            }
            let info = &*(ptr as *const VS_FIXEDFILEINFO);
            let (ms, ls) = if info.dwProductVersionMS != 0 || info.dwProductVersionLS != 0 {
                (info.dwProductVersionMS, info.dwProductVersionLS)
            } else {
                (info.dwFileVersionMS, info.dwFileVersionLS)
            };
            let (a, b, c, d) = (
                (ms >> 16) & 0xFFFF,
                ms & 0xFFFF,
                (ls >> 16) & 0xFFFF,
                ls & 0xFFFF,
            );
            if a == 0 && b == 0 && c == 0 && d == 0 {
                return None;
            }
            Some(if d == 0 {
                format!("{a}.{b}.{c}")
            } else {
                format!("{a}.{b}.{c}.{d}")
            })
        }
    }

    fn version_from_uninstall(client_name: &str) -> Option<String> {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let want = client_name.to_lowercase();
        let roots = [
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
            (
                HKEY_CURRENT_USER,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
        ];
        for (hive, path) in roots {
            let Ok(base) = RegKey::predef(hive).open_subkey(path) else {
                continue;
            };
            for sub in base.enum_keys().flatten() {
                let Ok(k) = base.open_subkey(&sub) else {
                    continue;
                };
                let Ok(dn): Result<String, _> = k.get_value("DisplayName") else {
                    continue;
                };
                let dnl = dn.to_lowercase();
                let matched = if want.contains("happ") {
                    dnl == "happ" || dnl.starts_with("happ ") || dnl.contains("happ desktop")
                } else if want.contains("connect") {
                    dnl.contains("openvpn connect")
                } else if want.contains("openvpn") {
                    dnl.contains("openvpn") && !dnl.contains("connect")
                } else {
                    dnl.contains(&want)
                };
                if !matched {
                    continue;
                }
                if let Ok(ver) = k.get_value::<String, _>("DisplayVersion") {
                    let v = ver.trim().trim_start_matches('v').to_string();
                    if !v.is_empty() && v.len() <= 32 {
                        return Some(v);
                    }
                }
            }
        }
        None
    }
}

#[cfg(not(windows))]
mod platform {
    use std::net::IpAddr;
    pub fn route(_ip: &IpAddr) -> Option<(String, String, bool)> {
        None
    }
    pub fn processes() -> Vec<String> {
        vec![]
    }
    pub fn server_of(_names: &[String]) -> Option<String> {
        None
    }
    pub fn version_of(_client_name: &str, _proc_names: &[String]) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happ_server_name_by_meaning() {
        // имена — как у заказчика в Happ (скрин 03.11); ссылки vless:// с ключами наружу не идут
        let by_id = serde_json::json!({"selectedServerId": "s2", "subscriptions": [{"name": "Dominigames VPN",
            "servers": [{"id": "s1", "name": "EU + Офис"}, {"id": "s2", "remarks": "AUTO VPN + ОФИС"}]}]});
        assert_eq!(happ_server_name(&by_id).as_deref(), Some("AUTO VPN + ОФИС"));
        let by_flag = serde_json::json!({"servers": [{"name": "EU + Офис"}, {"name": "Германия + ОФИС", "selected": true}]});
        assert_eq!(
            happ_server_name(&by_flag).as_deref(),
            Some("Германия + ОФИС")
        );
        let top = serde_json::json!({"selectedServerName": "EU + Офис Rezerv"});
        assert_eq!(happ_server_name(&top).as_deref(), Some("EU + Офис Rezerv"));
        let link = serde_json::json!({"servers": [{"name": "vless://uuid@1.2.3.4:443?security=reality#EU + Офис", "selected": true}]});
        assert_eq!(happ_server_name(&link).as_deref(), Some("EU + Офис"));
        assert_eq!(happ_server_name(&serde_json::json!({"servers": []})), None);
    }

    #[test]
    fn happ_tag_by_server_address() {
        // поля — как в config.json Happ у заказчика (лог 03.11): outbounds[].server/server_port/tag
        let c = serde_json::json!({"outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "vless", "tag": "EU + Офис", "server": "77.241.242.96", "server_port": 2221},
            {"type": "vless", "tag": "Германия + ОФИС", "server": "185.144.63.23", "server_port": 2221}]});
        let none = |_: &str| vec![];
        assert_eq!(
            tag_for_server(&c, "77.241.242.96:2221", &none).as_deref(),
            Some("EU + Офис")
        );
        assert_eq!(
            tag_for_server(&c, "185.144.63.23:2221", &none).as_deref(),
            Some("Германия + ОФИС")
        );
        assert_eq!(tag_for_server(&c, "185.144.63.23:443", &none), None);
        assert_eq!(tag_for_server(&c, "1.1.1.1:2221", &none), None);
        // в конфиге — домен: сравниваем по его адресам
        let d = serde_json::json!({"outbounds": [
            {"type": "vless", "tag": "AUTO VPN + ОФИС", "server": "eu1.example.net", "server_port": 2221},
            {"type": "vless", "tag": "EU + Офис Rezerv", "server": "eu2.example.net", "server_port": 2221}]});
        let dns = |h: &str| {
            if h == "eu1.example.net" {
                vec!["77.241.242.96".to_string()]
            } else {
                vec![]
            }
        };
        assert_eq!(
            tag_for_server(&d, "77.241.242.96:2221", &dns).as_deref(),
            Some("AUTO VPN + ОФИС")
        );
        // один прокси в конфиге — его имя, даже если адрес другой (Happ подставил промежуточный)
        let one = serde_json::json!({"outbounds": [{"type": "direct", "tag": "direct"},
            {"type": "vless", "tag": "Германия + ОФИС", "server": "de.example.net", "server_port": 443}]});
        assert_eq!(
            tag_for_server(&one, "185.144.63.23:2221", &none).as_deref(),
            Some("Германия + ОФИС")
        );
        assert_eq!(
            proxies_line(&one),
            "vless · Германия + ОФИС · de.example.net:443"
        );
    }

    #[test]
    fn server_by_connections() {
        use std::net::Ipv4Addr as A;
        let srv = A::new(45, 12, 0, 7);
        // Happ (pid 10) и ядро (pid 11): три потока к серверу, один прямой, адреса туннеля и локальные — мимо
        let conns = vec![
            (10, srv, 443),
            (11, srv, 443),
            (11, srv, 443),
            (11, A::new(87, 250, 250, 242), 443),
            (11, A::new(1, 2, 3, 4), 443),
            (11, A::new(198, 18, 0, 5), 443),
            (11, A::new(127, 0, 0, 1), 10808),
            (11, A::new(192, 168, 1, 1), 53),
            (99, A::new(8, 8, 8, 8), 443),
            (99, A::new(8, 8, 8, 8), 443),
            (99, A::new(8, 8, 8, 8), 443),
            (99, A::new(8, 8, 8, 8), 443),
        ];
        assert_eq!(
            pick_server(&conns, &[10, 11]).as_deref(),
            Some("45.12.0.7:443")
        );
        assert_eq!(pick_server(&conns, &[42]), None);
        assert!(!public_v4(A::new(100, 64, 0, 1)));
        assert!(public_v4(A::new(100, 128, 0, 1)));
    }

    fn rules() -> Vec<VpnClientRule> {
        crate::settings::Settings::embedded().vpn_clients
    }

    #[test]
    fn detects_clients_by_adapter_and_process() {
        let r = rules();
        let c = detect("happ-tun", "sing-tun", &r, &[]).unwrap();
        assert_eq!(c.name, "Happ");
        let c = detect(
            "Ethernet 3",
            "TAP-Windows Adapter V9 for OpenVPN Connect",
            &r,
            &[],
        )
        .unwrap();
        assert_eq!(c.name, "OpenVPN Connect");
        // DCO у обоих OpenVPN — решает процесс
        let c = detect(
            "OpenVPN Data Channel Offload",
            "OpenVPN Data Channel Offload",
            &r,
            &["openvpn-gui.exe".into()],
        )
        .unwrap();
        assert_eq!(c.name, "OpenVPN GUI");
        // Сторонний Wintun-адаптер (tun_incy) без процесса OpenVPN — не выдаём за OpenVPN GUI
        let c = detect("tun_incy", "Wintun Tunnel", &r, &[]).unwrap();
        assert_eq!(c.name, "VPN (tun_incy)");
        // Настоящий OpenVPN GUI на Wintun — с процессом openvpn.exe определяется как OpenVPN GUI
        let c = detect(
            "Local Area Connection",
            "Wintun Userspace Tunnel",
            &r,
            &["openvpn.exe".into()],
        )
        .unwrap();
        assert_eq!(c.name, "OpenVPN GUI");
        assert!(detect("Wi-Fi", "Intel Wi-Fi 6", &r, &[]).is_none());
    }

    #[test]
    fn safe_label_never_leaks_links() {
        assert_eq!(
            safe_label("vless://uuid@host:443?x=1#Lisbon%20VPN").as_deref(),
            Some("Lisbon VPN")
        );
        assert_eq!(safe_label("vless://uuid@host:443?x=1"), None);
        assert_eq!(safe_label("Офис Москва").as_deref(), Some("Офис Москва"));
    }

    #[test]
    fn openvpn_connect_title_from_json_and_ovpn() {
        let id = "1780314832991";
        let v: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"profiles":[{{"id":"{id}","name":"vpn.dominigames.com [DG_Rykov_Sergey_main]"}}]}}"#
        ))
        .unwrap();
        assert_eq!(
            title_in_json(&v, id).as_deref(),
            Some("vpn.dominigames.com [DG_Rykov_Sergey_main]")
        );
        // ключом и строкой с JSON внутри (Electron)
        let v: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"store":"{{\"{id}\":{{\"title\":\"office [me]\"}}}}"}}"#
        ))
        .unwrap();
        assert_eq!(title_in_json(&v, id).as_deref(), Some("office [me]"));
        assert_eq!(
            title_from_ovpn("client\nremote vpn.dominigames.com 1194 udp\n<key>\nsecret\n</key>")
                .as_deref(),
            Some("vpn.dominigames.com")
        );
        assert_eq!(
            title_from_ovpn("setenv FRIENDLY_NAME \"DG main\"\nremote x 1").as_deref(),
            Some("DG main")
        );
        assert!(looks_like_id(id) && !looks_like_id("Lisbon"));
    }
}
