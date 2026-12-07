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
    let ignored = matches_any(&both, ignore);
    let by_rule = !ignored && rules.iter().any(|r| matches_any(&both, &r.adapters));
    let via_vpn = !ignored && (by_rule || vpn_like);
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
        // Сторонний Wintun-адаптер (например `tun_incy` у Прасолова, ITS-436): не переносим его на чужой
        // запущенный клиент вроде OpenVPN Connect, у которого в правилах нет этого адаптера.
        1 if generic_wintun && !running(by_adapter[0]) => None,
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
    let version = platform::version_of(rule, &platform::uninstall_entries()).map(|(v, _)| v);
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
                    let server = o.get("server").and_then(|s| s.as_str()).unwrap_or("");
                    let tag = o.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                    // Happ 4.8+ с ядром Xray кладёт в config.json sing-box TUN-обёртку с единственным
                    // локальным outbound `socks · proxy · 127.0.0.1:10808` — это не имя реального профиля.
                    let is_local_wrapper = matches!(server, "127.0.0.1" | "::1" | "localhost")
                        && tag.eq_ignore_ascii_case("proxy");
                    !server.is_empty()
                        && !is_local_wrapper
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

/// Системный список программ из «Установки и удаления программ» Windows (реестр Uninstall).
pub fn uninstall_entries() -> Vec<UninstallEntry> {
    platform::uninstall_entries()
}

/// Читает `FileVersionInfo` произвольного `.exe` на диске (без запуска процесса).
pub fn file_version_path(path: &std::path::Path) -> Option<String> {
    platform::file_version_path(path)
}

/// Запись из системного списка «Установка и удаление программ» Windows (реестр Uninstall).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallEntry {
    pub display_name: String,
    pub display_version: Option<String>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
}

/// Клиент VPN на этой машине — для API, MCP и сводки поддержке.
#[derive(Debug, Clone, serde::Serialize, PartialEq)]
pub struct Installed {
    pub name: String,
    pub running: bool,
    /// Профиль — то же безопасное название, что в меню (без ключей и ссылок).
    pub profile: Option<String>,
    /// Версия клиента VPN (из FileVersionInfo запущенного/установленного exe, реестра Uninstall или version_cmd).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Откуда получена версия: `process_exe` | `uninstall` | `file_version` | `version_cmd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_source: Option<String>,
    /// Папка или exe установки (если найдено через реестр или пути).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    /// Чем обнаружен клиент: `process`, `uninstall`, `path`, `uninstall_auto`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detected_by: Vec<String>,
}

/// Достаёт путь к `.exe` из поля `DisplayIcon` реестра (убирает кавычки и суффикс `,0`).
pub fn clean_icon_exe(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let without_idx = match s.rsplit_once(',') {
        Some((left, right))
            if right
                .trim()
                .trim_start_matches('-')
                .chars()
                .all(|c| c.is_ascii_digit()) =>
        {
            left
        }
        _ => s,
    };
    let clean = without_idx.trim().trim_matches('"').trim();
    clean
        .to_lowercase()
        .ends_with(".exe")
        .then(|| clean.to_string())
}

/// Проверяет, соответствует ли `DisplayName` из «Установки и удаления программ» правилу `VpnClientRule`.
pub fn matches_uninstall(display_name: &str, rule: &VpnClientRule) -> bool {
    let dnl = display_name.trim().to_lowercase();
    if dnl.is_empty() {
        return false;
    }
    if rule
        .uninstall_exclude
        .iter()
        .any(|ex| !ex.is_empty() && dnl.contains(&ex.to_lowercase()))
    {
        return false;
    }
    let fallback = [rule.name.clone()];
    let patterns: &[String] = if rule.uninstall.is_empty() {
        &fallback
    } else {
        &rule.uninstall
    };
    patterns.iter().any(|p| {
        let pl = p.trim().to_lowercase();
        if pl.is_empty() {
            return false;
        }
        if pl.len() <= 5 {
            // Короткие имена вроде `Happ`: требуем границу слова, чтобы не зацепить «Happy…»
            dnl == pl
                || dnl.starts_with(&format!("{pl} "))
                || dnl.starts_with(&format!("{pl}-"))
                || dnl.contains(&format!(" {pl} "))
                || dnl.ends_with(&format!(" {pl}"))
        } else {
            dnl.contains(&pl)
        }
    })
}

/// Автоматическое обнаружение сторонних VPN-клиентов в «Установке и удалении программ» (кроме нашего приложения и драйверов).
pub fn is_extra_vpn_uninstall(display_name: &str) -> bool {
    let dnl = display_name.trim().to_lowercase();
    if dnl.is_empty() {
        return false;
    }
    const IGNORE: &[&str] = &[
        "domini vpn monitor",
        "tap-windows",
        "wintun",
        "ovpn-dco",
        "openvpn tap",
        "virtual adapter",
        "driver",
        "sdk",
    ];
    if IGNORE.iter().any(|bad| dnl.contains(bad)) {
        return false;
    }
    // Ищем отдельное слово `vpn` (или суффикс `vpn`), чтобы не ловить случайные подстроки
    dnl.split(|c: char| !c.is_alphanumeric())
        .any(|w| w == "vpn" || w.ends_with("vpn"))
}

/// Извлекает версию из вывода CLI (`openvpn --version`, `wg --version`, `warp-cli --version`, `tailscale version`…).
pub fn parse_version_output(stdout: &str) -> Option<String> {
    for line in stdout.lines().take(5) {
        for raw_tok in line
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        {
            let tok = raw_tok
                .trim_start_matches('v')
                .trim_start_matches('V')
                .trim_end_matches('.');
            let mut parts = tok.split('.');
            let (Some(a), Some(b)) = (parts.next(), parts.next()) else {
                continue;
            };
            if !a.is_empty()
                && a.len() <= 4
                && a.chars().all(|c| c.is_ascii_digit())
                && !b.is_empty()
                && b.chars().take_while(|c| c.is_ascii_digit()).count() > 0
            {
                let cleaned: String = tok
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
                    .take(32)
                    .collect();
                if cleaned.len() >= 3 {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

/// Безопасный белый список аргументов CLI для чтения версии (никаких произвольных команд).
pub fn is_safe_version_args(args: &[String]) -> bool {
    const SAFE: &[&str] = &["--version", "-v", "-V", "version", "--cli-version"];
    !args.is_empty() && args.len() <= 2 && args.iter().all(|a| SAFE.contains(&a.as_str()))
}

/// Какие клиенты из `vpn_clients` (и системного списка программ Windows) установлены и запущены.
pub fn installed(rules: &[VpnClientRule]) -> Vec<Installed> {
    let procs: Vec<String> = processes().iter().map(|p| p.to_lowercase()).collect();
    let entries = platform::uninstall_entries();
    let mut matched_uninstall: Vec<usize> = Vec::new();
    let mut out: Vec<Installed> = Vec::new();

    for r in rules {
        let running = r
            .processes
            .iter()
            .any(|p| procs.contains(&p.to_lowercase()));
        let mut detected_by: Vec<String> = Vec::new();
        if running {
            detected_by.push("process".into());
        }

        // 1) Поиск в системном «Установка и удаление программ» (реестр Uninstall)
        let u_match = entries
            .iter()
            .enumerate()
            .find(|(_, e)| matches_uninstall(&e.display_name, r));
        if let Some((idx, _)) = u_match {
            matched_uninstall.push(idx);
            detected_by.push("uninstall".into());
        }

        // 2) Поиск по путям установки из `settings.json` (раскрываем `%VAR%`)
        let existing_path: Option<PathBuf> = r
            .paths
            .iter()
            .map(|p| PathBuf::from(crate::settings::expand_env(p)))
            .find(|p| p.exists());
        if existing_path.is_some() {
            detected_by.push("path".into());
        }

        if detected_by.is_empty() {
            continue;
        }

        let install_path = u_match
            .and_then(|(_, e)| {
                e.install_location
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| e.display_icon.as_deref().and_then(clean_icon_exe))
            })
            .or_else(|| existing_path.as_ref().map(|p| p.display().to_string()))
            .map(|p| normalize_win_path(&p));

        let (version, version_source) = match platform::version_of_with_entry(
            r,
            u_match.map(|(_, e)| e),
            existing_path.as_deref(),
        ) {
            Some((v, src)) => (Some(v), Some(src.to_string())),
            None => (None, None),
        };

        out.push(Installed {
            name: r.name.clone(),
            running,
            profile: profile(&r.name),
            version,
            version_source,
            install_path,
            detected_by,
        });
    }

    // 3) Системно обнаруженные VPN-программы из Add/Remove Programs, не попавшие в правила `vpn_clients`
    for (idx, e) in entries.iter().enumerate() {
        if matched_uninstall.contains(&idx) || !is_extra_vpn_uninstall(&e.display_name) {
            continue;
        }
        let icon_exe = e.display_icon.as_deref().and_then(clean_icon_exe);
        let (version, version_source) = if let Some(v) = e.display_version.clone() {
            (Some(v), Some("uninstall".to_string()))
        } else if let Some(ref exe) = icon_exe
            && let Some(v) = platform::file_version_path(std::path::Path::new(exe))
        {
            (Some(v), Some("file_version".to_string()))
        } else {
            (None, None)
        };
        let running = icon_exe
            .as_deref()
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .filter(|n| !n.is_empty())
            .is_some_and(|exe_name| procs.contains(&exe_name.to_lowercase()));
        let install_path = e
            .install_location
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or(icon_exe);
        let mut detected_by = vec!["uninstall_auto".to_string()];
        if running {
            detected_by.insert(0, "process".to_string());
        }
        out.push(Installed {
            name: e.display_name.clone(),
            running,
            profile: None,
            version,
            version_source,
            install_path,
            detected_by,
        });
    }

    out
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
        "activeRoutingName",
    ] {
        if let Some(t) = v.get(key).and_then(|x| x.as_str()).and_then(safe_label)
            && !t.eq_ignore_ascii_case("default")
        {
            return Some(t);
        }
    }
    if let Some(arr) = v.get("subConfigs").and_then(|x| x.as_array()) {
        for sub in arr {
            if sub.get("enabled").and_then(|x| x.as_bool()) == Some(true)
                && let Some(t) = sub
                    .get("selectedProfile")
                    .and_then(|x| x.as_str())
                    .and_then(safe_label)
                && !t.eq_ignore_ascii_case("default")
            {
                return Some(t);
            }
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

/// Убирает лишние двойные обратные слэши вроде `C:\\Program Files\AmneziaVPN` из реестра Uninstall.
fn normalize_win_path(p: &str) -> String {
    let trimmed = p.trim();
    if let Some(rest) = trimmed.strip_prefix("\\\\") {
        let mut s = rest.to_string();
        while s.contains("\\\\") {
            s = s.replace("\\\\", "\\");
        }
        format!("\\\\{s}")
    } else {
        let mut s = trimmed.to_string();
        while s.contains("\\\\") {
            s = s.replace("\\\\", "\\");
        }
        s
    }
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

    /// Читает список установленных программ из всех трёх веток реестра Uninstall («Установка и удаление программ»).
    pub fn uninstall_entries() -> Vec<super::UninstallEntry> {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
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
        let mut out = Vec::new();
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
                let dn = dn.trim().to_string();
                if dn.is_empty() {
                    continue;
                }
                let dv = k
                    .get_value::<String, _>("DisplayVersion")
                    .ok()
                    .map(|v| v.trim().trim_start_matches('v').to_string())
                    .filter(|v| !v.is_empty() && v.len() <= 32);
                let loc = k
                    .get_value::<String, _>("InstallLocation")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                let icon = k
                    .get_value::<String, _>("DisplayIcon")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                out.push(super::UninstallEntry {
                    display_name: dn,
                    display_version: dv,
                    install_location: loc,
                    display_icon: icon,
                });
            }
        }
        out
    }

    /// Версия клиента VPN для активного туннеля (`detect`).
    pub fn version_of(
        rule: &crate::settings::VpnClientRule,
        entries: &[super::UninstallEntry],
    ) -> Option<(String, &'static str)> {
        let u = entries
            .iter()
            .find(|e| super::matches_uninstall(&e.display_name, rule));
        let disk = rule
            .paths
            .iter()
            .map(|p| std::path::PathBuf::from(crate::settings::expand_env(p)))
            .find(|p| p.exists());
        version_of_with_entry(rule, u, disk.as_deref())
    }

    /// Версия клиента VPN по приоритету:
    /// 1) FileVersionInfo запущенного exe процесса
    /// 2) DisplayVersion из реестра Uninstall (OS Add/Remove Programs)
    /// 3) FileVersionInfo установленного `.exe` на диске (из `paths` или `DisplayIcon`)
    /// 4) Безопасная CLI-команда `version_cmd` (только белый список read-only аргументов, без shell).
    pub fn version_of_with_entry(
        rule: &crate::settings::VpnClientRule,
        u: Option<&super::UninstallEntry>,
        existing_path: Option<&std::path::Path>,
    ) -> Option<(String, &'static str)> {
        if let Some(v) = version_from_processes(&rule.processes) {
            return Some((v, "process_exe"));
        }
        if let Some(v) = u.and_then(|e| e.display_version.clone()) {
            return Some((v, "uninstall"));
        }
        if let Some(p) = existing_path
            && p.extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("exe"))
            && let Some(v) = file_version_path(p)
        {
            return Some((v, "file_version"));
        }
        if let Some(exe) = u
            .and_then(|e| e.display_icon.as_deref())
            .and_then(super::clean_icon_exe)
            && let Some(v) = file_version_path(std::path::Path::new(&exe))
        {
            return Some((v, "file_version"));
        }
        if let Some(cmd) = &rule.version_cmd
            && let Some(v) = version_from_cmd(cmd)
        {
            return Some((v, "version_cmd"));
        }
        None
    }

    pub fn file_version_path(path: &std::path::Path) -> Option<String> {
        if !path.is_file() {
            return None;
        }
        use std::os::windows::ffi::OsStrExt;
        let mut w: Vec<u16> = path.as_os_str().encode_wide().collect();
        w.push(0);
        file_version_w(&w)
    }

    fn version_from_cmd(cmd: &crate::settings::VersionCmd) -> Option<String> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        if !super::is_safe_version_args(&cmd.args) {
            return None;
        }
        let exe_path = std::path::PathBuf::from(crate::settings::expand_env(&cmd.exe));
        if !exe_path.is_file()
            || !exe_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return None;
        }
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut child = Command::new(&exe_path)
            .args(&cmd.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .ok()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        let out = child.wait_with_output().ok()?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        super::parse_version_output(&combined)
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
    pub fn uninstall_entries() -> Vec<super::UninstallEntry> {
        vec![]
    }
    pub fn version_of(
        _rule: &crate::settings::VpnClientRule,
        _entries: &[super::UninstallEntry],
    ) -> Option<(String, &'static str)> {
        None
    }
    pub fn version_of_with_entry(
        _rule: &crate::settings::VpnClientRule,
        _u: Option<&super::UninstallEntry>,
        _existing_path: Option<&std::path::Path>,
    ) -> Option<(String, &'static str)> {
        None
    }
    pub fn file_version_path(_path: &std::path::Path) -> Option<String> {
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
        // Сторонний Wintun-адаптер (tun_incy) без процесса OpenVPN — не выдаём за OpenVPN GUI или OpenVPN Connect (ITS-436)
        let c = detect("tun_incy", "Wintun Tunnel", &r, &[]).unwrap();
        assert_eq!(c.name, "VPN (tun_incy)");
        let c2 = detect(
            "tun_incy",
            "Wintun Tunnel",
            &r,
            &["OpenVPNConnect.exe".into()],
        )
        .unwrap();
        assert_eq!(c2.name, "VPN (tun_incy)");
        assert_eq!(
            normalize_win_path(r"C:\\Program Files\AmneziaVPN"),
            r"C:\Program Files\AmneziaVPN"
        );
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

    #[test]
    fn top20_vpn_rules_and_uninstall_matching_work() {
        let r = rules();
        assert!(
            r.len() >= 20,
            "в settings.json должно быть не меньше 20 известных VPN-клиентов, сейчас {}",
            r.len()
        );
        let happ = r.iter().find(|x| x.name == "Happ").unwrap();
        assert!(matches_uninstall("Happ - Proxy Utility 4.7.2(636)", happ));
        assert!(matches_uninstall("Happ Desktop", happ));
        assert!(!matches_uninstall("Happy Notes 1.0", happ));

        let ovpn_gui = r.iter().find(|x| x.name == "OpenVPN GUI").unwrap();
        assert!(matches_uninstall("OpenVPN 2.6.12-I001 amd64", ovpn_gui));
        assert!(!matches_uninstall("OpenVPN Connect", ovpn_gui));
        assert!(!matches_uninstall("TAP-Windows 9.24.7", ovpn_gui));

        // Автообнаружение сторонних VPN из Add/Remove Programs (исключая себя и драйверы)
        assert!(is_extra_vpn_uninstall("CyberGhost 8 VPN"));
        assert!(is_extra_vpn_uninstall("Hide.me VPN"));
        assert!(!is_extra_vpn_uninstall("Domini VPN Monitor"));
        assert!(!is_extra_vpn_uninstall("TAP-Windows 9.24.7"));

        // Парсинг DisplayIcon и CLI-вывода версий
        assert_eq!(
            clean_icon_exe("\"C:\\Program Files\\FlyFrogLLC\\Happ\\Happ.exe\",0").as_deref(),
            Some("C:\\Program Files\\FlyFrogLLC\\Happ\\Happ.exe")
        );
        assert_eq!(
            parse_version_output("OpenVPN 2.6.12 x86_64-w64-mingw32 [SSL (OpenSSL)]").as_deref(),
            Some("2.6.12")
        );
        assert_eq!(
            parse_version_output("warp-cli 2025.2.600.0").as_deref(),
            Some("2025.2.600.0")
        );
        assert_eq!(
            parse_version_output("1.80.3\n  tailscale commit: abcdef").as_deref(),
            Some("1.80.3")
        );
        assert!(is_safe_version_args(&["--version".into()]));
        assert!(!is_safe_version_args(&["/c".into(), "calc.exe".into()]));

        // Живой smoke-тест `installed(&r)`: не падает и никогда не добавляет сам Domini VPN Monitor
        let live = installed(&r);
        assert!(
            !live
                .iter()
                .any(|c| c.name.to_lowercase().contains("domini vpn monitor"))
        );
    }
}
