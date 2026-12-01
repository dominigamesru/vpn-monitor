//! HTTP-клиент, защита транспорта секретов, привязка к физическому интерфейсу (`IP_UNICAST_IF`) для честного
//! замера интернета и стабильного определения города/страны мимо VPN.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::Duration;
use ureq::tls::{RootCerts, TlsConfig};

pub const USER_AGENT: &str = concat!("DominiVPNMonitor/", env!("CARGO_PKG_VERSION"));

fn shared_tls() -> TlsConfig {
    static TLS: OnceLock<TlsConfig> = OnceLock::new();
    TLS.get_or_init(|| {
        TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build()
    })
    .clone()
}

pub fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(timeout.min(Duration::from_secs(10))))
        .http_status_as_error(false)
        .max_redirects(5)
        .user_agent(USER_AGENT)
        .tls_config(shared_tls())
        .build()
        .into()
}

/// Клиент без редиректов — для запросов с паролями/токенами (вход, PAT, OAuth, JSM).
pub fn agent_no_redirect(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(timeout.min(Duration::from_secs(10))))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(USER_AGENT)
        .tls_config(shared_tls())
        .build()
        .into()
}

/// Убирает логин/пароль (`user:pass@`) и query-параметры (`?token=...`) из URL и прокси перед записью в лог/отчёт.
pub fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if let Some((scheme, rest)) = without_query.split_once("://") {
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
        format!("{scheme}://{host}{path}")
    } else if let Some((_, h)) = without_query.rsplit_once('@') {
        h.to_string()
    } else {
        without_query.to_string()
    }
}

/// Домен корпоративный (`*.dominigames.com`); в тестах также допускается loopback.
pub fn is_corporate_url(url: &str) -> bool {
    let Ok(uri) = url.parse::<ureq::http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    h == "dominigames.com"
        || h.ends_with(".dominigames.com")
        || (cfg!(test) && (h == "127.0.0.1" || h == "localhost"))
}

/// Разрешённые домены для кликабельных ссылок из локального MCP (`vpn_notify`).
pub fn is_trusted_notify_link(url: &str) -> bool {
    let Ok(uri) = url.parse::<ureq::http::Uri>() else {
        return false;
    };
    if uri.scheme_str() != Some("https") {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    h == "dominigames.com" || h.ends_with(".dominigames.com")
}

/// Кэш подтверждённой офисной корпоративной LAN: `(время подтверждения, имя адаптера, физический шлюз)`.
/// Подтверждается валидным TLS-подключением к корпоративному HTTPS-хосту (`*.dominigames.com`) на приватный IPv4
/// напрямую (без VPN) — в публичном Wi‑Fi злоумышленник не подделает валидный TLS-сертификат офиса.
static OFFICE_LAN_CACHE: OnceLock<std::sync::Mutex<Option<(std::time::Instant, String, String)>>> =
    OnceLock::new();
const OFFICE_LAN_TTL: Duration = Duration::from_secs(20 * 60);

fn office_lan_cache_key(adapter_name: &str) -> (String, String) {
    let gw = crate::diag::physical_gateway()
        .map(|(_, g, _)| g)
        .unwrap_or_default();
    (adapter_name.to_string(), gw)
}

/// Чистая проверка, что адрес принадлежит приватной RFC 1918 сети (корпоративная LAN, не публичный интернет).
pub fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

fn office_lan_cached(adapter_name: &str) -> bool {
    let (ad, gw) = office_lan_cache_key(adapter_name);
    let lock = OFFICE_LAN_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .is_some_and(|(at, a, g)| at.elapsed() < OFFICE_LAN_TTL && a == &ad && g == &gw)
}

fn remember_office_lan(adapter_name: &str) {
    let (ad, gw) = office_lan_cache_key(adapter_name);
    let lock = OFFICE_LAN_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some((std::time::Instant::now(), ad, gw));
}

/// Подтверждает, что мы находимся внутри корпоративной LAN офиса (без VPN):
/// хотя бы один корпоративный HTTPS-сервис из `settings.targets` (`jira`/`confluence` на `*.dominigames.com`)
/// резолвится в приватный IPv4 через тот же адаптер `adapter_name` и проходит валидную TLS-проверку.
fn verify_office_lan_tls(adapter_name: &str, settings: &crate::settings::Settings) -> bool {
    if office_lan_cached(adapter_name) {
        return true;
    }
    let https_hosts: Vec<String> = settings
        .targets
        .iter()
        .filter(|t| t.enabled && t.role == crate::settings::Role::Light)
        .filter(|t| t.url.starts_with("https://") && is_corporate_url(&t.url))
        .filter_map(|t| {
            let u: ureq::http::Uri = t.url.parse().ok()?;
            Some(format!("https://{}/", u.authority()?))
        })
        .collect();
    let agent = agent_no_redirect(Duration::from_secs(4));
    for probe_url in https_hosts {
        let Ok(uri) = probe_url.parse::<ureq::http::Uri>() else {
            continue;
        };
        let Some(host) = uri.host() else {
            continue;
        };
        let port = uri.port_u16().unwrap_or(443);
        let Ok(addrs) = (host, port).to_socket_addrs() else {
            continue;
        };
        let Some(IpAddr::V4(v4)) = addrs.filter(|a| a.is_ipv4()).map(|a| a.ip()).next() else {
            continue;
        };
        if !is_private_v4(v4) {
            continue;
        }
        let same_adapter =
            crate::diag::route_for_ip(v4).is_some_and(|a| a.name == adapter_name && !a.vpn_like);
        if !same_adapter {
            continue;
        }
        // Валидный TLS (PlatformVerifier): в кафе/отеле с подменным DNS рукопожатие провалится
        if let Ok(resp) = agent.head(&probe_url).call() {
            let st = resp.status().as_u16();
            if st < 500 {
                remember_office_lan(adapter_name);
                crate::info!(
                    "net",
                    "подтверждена корпоративная сеть офиса через HTTPS {host} ({v4}, адаптер «{adapter_name}»)"
                );
                return true;
            }
        }
    }
    false
}

/// Проверка безопасности транспорта перед отправкой корпоративных секретов (AD / PAT / OAuth):
/// 1. Только корпоративные домены (`*.dominigames.com`).
/// 2. `https://` — разрешён всегда.
/// 3. `http://` (SVN) — если маршрут идёт через активный туннель VPN (`via_vpn == Some(true)`),
///    ИЛИ мы находимся внутри подтверждённой корпоративной LAN офиса (приватный IPv4 + валидный TLS к офисному HTTPS).
///    В публичном Wi‑Fi / кафе пароль AD по открытому HTTP по-прежнему блокируется (ADR 0019 / 0021).
pub fn check_credential_transport(
    url: &str,
    settings: &crate::settings::Settings,
) -> Result<(), String> {
    let uri: ureq::http::Uri = url
        .parse()
        .map_err(|e| format!("плохой адрес {}: {e}", sanitize_url(url)))?;
    if !is_corporate_url(url) {
        return Err(format!(
            "отправка корпоративных кредов на внешний адрес {} заблокирована",
            sanitize_url(url)
        ));
    }
    match uri.scheme_str() {
        Some("https") => Ok(()),
        Some("http") => {
            #[cfg(test)]
            if matches!(uri.host(), Some("127.0.0.1" | "localhost")) {
                return Ok(());
            }
            let host = uri.host().ok_or("нет хоста")?;
            let port = uri.port_u16().unwrap_or(80);
            let addrs: Vec<SocketAddr> = (host, port)
                .to_socket_addrs()
                .map_err(|e| format!("DNS {host}: {e}"))?
                .collect();
            let addr = addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or(addrs.first())
                .copied()
                .ok_or_else(|| format!("DNS {host}: нет адресов"))?;
            if crate::probe::is_fake_ip(&addr) {
                return Ok(());
            }
            if let IpAddr::V4(ip) = addr.ip()
                && let Some(a) = crate::diag::route_for_ip(ip)
            {
                let via_vpn = a.vpn_like
                    && !crate::diag::ignored(&a.name, &a.description, &settings.ignore_adapters);
                if via_vpn {
                    return Ok(());
                }
                if is_private_v4(ip) && verify_office_lan_tls(&a.name, settings) {
                    return Ok(());
                }
                return Err(format!(
                    "HTTP-запрос с паролем AD к {host} заблокирован: трафик идёт мимо VPN через «{}»",
                    a.name
                ));
            }
            Err(format!(
                "HTTP-запрос с паролем AD к {host} заблокирован: не удалось подтвердить маршрут через VPN"
            ))
        }
        _ => Err(format!(
            "неподдерживаемая схема для секретов: {}",
            sanitize_url(url)
        )),
    }
}

/// Геолокация сотрудника (физический интернет, мимо VPN).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoInfo {
    pub city: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub country_name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub asn: String,
    #[serde(default)]
    pub updated_ms: i64,
}

impl GeoInfo {
    pub fn is_valid(&self) -> bool {
        !self.city.is_empty() && self.city.len() <= 60
    }
}

/// Клиент, привязанный к физическому (не-VPN) интерфейсу через `IP_UNICAST_IF` (на Windows) и IPv4-only.
/// Позволяет мерить реальный интернет и город сотрудника даже при включённом Happ full-tunnel или OpenVPN redirect-gateway.
pub fn agent_physical(timeout: Duration) -> (ureq::Agent, bool) {
    #[cfg(windows)]
    if let Some(if_index) = crate::diag::physical_if_index() {
        use ureq::unversioned::transport::Connector;
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .timeout_connect(Some(timeout.min(Duration::from_secs(8))))
            .http_status_as_error(false)
            .max_redirects(3)
            .user_agent(USER_AGENT)
            .tls_config(shared_tls())
            .ip_family(ureq::config::IpFamily::Ipv4Only)
            .build();
        let connector = physical::PhysicalTcpConnector { if_index }
            .chain(ureq::unversioned::transport::RustlsConnector::default());
        let resolver = physical::PhysicalResolver { if_index };
        return (ureq::Agent::with_parts(cfg, connector, resolver), true);
    }
    let a = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(timeout.min(Duration::from_secs(8))))
        .http_status_as_error(false)
        .max_redirects(3)
        .user_agent(USER_AGENT)
        .tls_config(shared_tls())
        .ip_family(ureq::config::IpFamily::Ipv4Only)
        .build()
        .into();
    (a, false)
}

/// Прямой TCP-коннект к IPv4 (через физический интерфейс на Windows, если найден — для проверки «есть ли интернет»).
pub fn connect_physical_tcp(
    addr: SocketAddr,
    timeout: Duration,
) -> std::io::Result<std::net::TcpStream> {
    #[cfg(windows)]
    if let SocketAddr::V4(v4) = addr
        && let Some(if_index) = crate::diag::physical_if_index()
    {
        return physical::connect_v4_on_if(v4, if_index, timeout);
    }
    std::net::TcpStream::connect_timeout(&addr, timeout)
}

/// Прямой UDP A-запрос через физический интерфейс (мимо Happ fake-ip / VPN DNS) — для сравнения DNS в `vpn_probe_host`.
pub fn resolve_physical_v4(host: &str) -> Vec<Ipv4Addr> {
    #[cfg(windows)]
    if let Some(if_index) = crate::diag::physical_if_index() {
        return physical::resolve_v4_direct(host, if_index);
    }
    let _ = host;
    vec![]
}

fn fetch_geo_with(agent: &ureq::Agent, label: &str) -> Result<GeoInfo, String> {
    let mut errs = vec![];
    // 1. ipwho.is — без ключа, отдаёт city, country_code, country, ip, connection.asn
    match fetch_geo_ipwhois(agent) {
        Ok(g) => return Ok(g),
        Err(e) => errs.push(format!("ipwho.is: {e}")),
    }
    // 2. ipinfo.io — стабильный, отдаёт city, country (ISO-2), ip, org (AS...)
    match fetch_geo_ipinfo(agent) {
        Ok(g) => return Ok(g),
        Err(e) => errs.push(format!("ipinfo.io: {e}")),
    }
    // 3. ipapi.co — запасной
    match fetch_geo_ipapi(agent) {
        Ok(g) => return Ok(g),
        Err(e) => errs.push(format!("ipapi.co: {e}")),
    }
    Err(format!("geo ({label}): {}", errs.join("; ")))
}

/// Город и страна сотрудника по физическому каналу (мимо VPN) + флаг `bound_to_physical`.
pub fn geo_direct_checked() -> Result<(GeoInfo, bool), String> {
    let (agent, bound) = agent_physical(Duration::from_secs(8));
    let label = if bound {
        "физ. интерфейс"
    } else {
        "обычный"
    };
    fetch_geo_with(&agent, label).map(|g| (g, bound))
}

/// Город и страна сотрудника по физическому каналу (мимо VPN): цепочка провайдеров (`ipwho.is` → `ipinfo.io` → `ipapi.co`),
/// чтобы не упираться в лимит 429 одного `ipapi.co` на 150 пользователях.
pub fn geo_direct() -> Result<GeoInfo, String> {
    geo_direct_checked().map(|(g, _)| g)
}

/// Город и страна выхода через системный маршрут (активный VPN-туннель).
pub fn geo_via_vpn() -> Result<GeoInfo, String> {
    let agent = agent_no_redirect(Duration::from_secs(8));
    fetch_geo_with(&agent, "через VPN")
}

fn clean_str(v: &serde_json::Value, key: &str, max_len: usize) -> String {
    v[key]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= max_len)
        .unwrap_or("")
        .to_string()
}

fn fetch_json(agent: &ureq::Agent, url: &str) -> Result<serde_json::Value, String> {
    let mut r = agent.get(url).call().map_err(|e| e.to_string())?;
    let st = r.status().as_u16();
    if st != 200 {
        return Err(format!("HTTP {st}"));
    }
    let text = r.body_mut().read_to_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn fetch_geo_ipwhois(agent: &ureq::Agent) -> Result<GeoInfo, String> {
    let v = fetch_json(agent, "https://ipwho.is/")?;
    if v["success"].as_bool() == Some(false) {
        return Err(clean_str(&v, "message", 80));
    }
    let city = clean_str(&v, "city", 60);
    if city.is_empty() {
        return Err("нет city".into());
    }
    let asn = v["connection"]["asn"]
        .as_u64()
        .map(|n| format!("AS{n}"))
        .unwrap_or_default();
    Ok(GeoInfo {
        city,
        country_code: clean_str(&v, "country_code", 4).to_ascii_uppercase(),
        country_name: clean_str(&v, "country", 60),
        ip: clean_str(&v, "ip", 45),
        asn,
        updated_ms: crate::metrics::now_ms(),
    })
}

fn fetch_geo_ipinfo(agent: &ureq::Agent) -> Result<GeoInfo, String> {
    let v = fetch_json(agent, "https://ipinfo.io/json")?;
    let city = clean_str(&v, "city", 60);
    if city.is_empty() {
        return Err("нет city".into());
    }
    let org = clean_str(&v, "org", 100);
    let asn = org
        .split_whitespace()
        .next()
        .filter(|s| s.starts_with("AS"))
        .unwrap_or("")
        .to_string();
    Ok(GeoInfo {
        city,
        country_code: clean_str(&v, "country", 4).to_ascii_uppercase(),
        country_name: String::new(),
        ip: clean_str(&v, "ip", 45),
        asn,
        updated_ms: crate::metrics::now_ms(),
    })
}

fn fetch_geo_ipapi(agent: &ureq::Agent) -> Result<GeoInfo, String> {
    let v = fetch_json(agent, "https://ipapi.co/json/")?;
    let city = clean_str(&v, "city", 60);
    if city.is_empty() {
        return Err("нет city".into());
    }
    Ok(GeoInfo {
        city,
        country_code: clean_str(&v, "country_code", 4).to_ascii_uppercase(),
        country_name: clean_str(&v, "country_name", 60),
        ip: clean_str(&v, "ip", 45),
        asn: clean_str(&v, "asn", 24),
        updated_ms: crate::metrics::now_ms(),
    })
}

/// Совместимая обёртка: только город (по физическому каналу).
pub fn city() -> Result<String, String> {
    geo_direct().map(|g| g.city)
}

/// Проверка, что два IPv4 в одной /24 подсети (CGNAT/DHCP провайдера в одном городе).
pub fn same_ipv4_24(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>()) else {
        return false;
    };
    let (oa, ob) = (a.octets(), b.octets());
    oa[0] == ob[0] && oa[1] == ob[1] && oa[2] == ob[2]
}

#[cfg(windows)]
mod physical {
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
    use std::os::windows::io::FromRawSocket;
    use std::sync::{Arc, Weak};
    use std::time::Duration;
    use ureq::Error;
    use ureq::config::Config;
    use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{
        Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, ShutdownHandle,
        Transport,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, FD_SET, FIONBIO, INVALID_SOCKET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_TCP,
        IPPROTO_UDP, SO_ERROR, SOCK_DGRAM, SOCK_STREAM, SOCKADDR_IN, SOCKET, SOCKET_ERROR,
        SOL_SOCKET, TIMEVAL, WSAEWOULDBLOCK, WSAGetLastError, closesocket, connect, getsockopt,
        ioctlsocket, recv, select, send, setsockopt, socket,
    };

    fn ensure_winsock() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            // TcpListener::bind или любой std::net вызов гарантирует WSAStartup
            let _ = std::net::UdpSocket::bind("0.0.0.0:0");
        });
    }

    pub fn connect_v4_on_if(
        addr: SocketAddrV4,
        if_index: u32,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        ensure_winsock();
        unsafe {
            let s: SOCKET = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
            if s == INVALID_SOCKET {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
            // IP_UNICAST_IF принимает индекс интерфейса в сетевом порядке байт (big-endian)!
            let if_be = if_index.to_be();
            if setsockopt(
                s,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&if_be as *const u32).cast(),
                std::mem::size_of::<u32>() as i32,
            ) == SOCKET_ERROR
            {
                let e = io::Error::from_raw_os_error(WSAGetLastError());
                closesocket(s);
                return Err(e);
            }
            let mut nb: u32 = 1;
            let _ = ioctlsocket(s, FIONBIO, &mut nb);
            let mut sa: SOCKADDR_IN = std::mem::zeroed();
            sa.sin_family = AF_INET;
            sa.sin_port = addr.port().to_be();
            sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.ip().octets());
            let rc = connect(
                s,
                (&sa as *const SOCKADDR_IN).cast(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            );
            if rc == SOCKET_ERROR {
                let err = WSAGetLastError();
                if err != WSAEWOULDBLOCK {
                    closesocket(s);
                    return Err(io::Error::from_raw_os_error(err));
                }
                let mut wfds: FD_SET = std::mem::zeroed();
                wfds.fd_count = 1;
                wfds.fd_array[0] = s;
                let mut efds = wfds;
                let tv = TIMEVAL {
                    tv_sec: timeout.as_secs() as i32,
                    tv_usec: timeout.subsec_micros() as i32,
                };
                let sel = select(0, std::ptr::null_mut(), &mut wfds, &mut efds, &tv);
                if sel <= 0 {
                    closesocket(s);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "таймаут TCP через физический интерфейс",
                    ));
                }
                let mut so_err: i32 = 0;
                let mut len = std::mem::size_of::<i32>() as i32;
                getsockopt(
                    s,
                    SOL_SOCKET,
                    SO_ERROR,
                    (&mut so_err as *mut i32).cast(),
                    &mut len,
                );
                if so_err != 0 {
                    closesocket(s);
                    return Err(io::Error::from_raw_os_error(so_err));
                }
            }
            let mut blk: u32 = 0;
            let _ = ioctlsocket(s, FIONBIO, &mut blk);
            Ok(TcpStream::from_raw_socket(s as _))
        }
    }

    /// Публичный хелпер прямого UDP DNS через `if_index` (1.1.1.1 → 8.8.8.8).
    pub(super) fn resolve_v4_direct(host: &str, if_index: u32) -> Vec<Ipv4Addr> {
        let t = Duration::from_secs(2);
        for dns in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
            if let Some(ips) = dns_a_on_if(host, if_index, dns, t)
                && !ips.is_empty()
            {
                return ips;
            }
        }
        vec![]
    }

    /// Минимальный UDP DNS A-запрос через физический интерфейс (обходит Happ fake-ip `198.18.x.x` / `1.2.3.4`).
    fn dns_a_on_if(
        host: &str,
        if_index: u32,
        dns_ip: Ipv4Addr,
        timeout: Duration,
    ) -> Option<Vec<Ipv4Addr>> {
        ensure_winsock();
        // Собираем стандартный DNS query header (12 байт) + QNAME + QTYPE=A(1) + QCLASS=IN(1)
        let mut pkt = vec![
            0x44, 0x47, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in host.trim_end_matches('.').split('.') {
            let b = label.as_bytes();
            if b.is_empty() || b.len() > 63 {
                return None;
            }
            pkt.push(b.len() as u8);
            pkt.extend_from_slice(b);
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

        unsafe {
            let s: SOCKET = socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP);
            if s == INVALID_SOCKET {
                return None;
            }
            let if_be = if_index.to_be();
            if setsockopt(
                s,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&if_be as *const u32).cast(),
                std::mem::size_of::<u32>() as i32,
            ) == SOCKET_ERROR
            {
                closesocket(s);
                return None;
            }
            let mut sa: SOCKADDR_IN = std::mem::zeroed();
            sa.sin_family = AF_INET;
            sa.sin_port = 53u16.to_be();
            sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(dns_ip.octets());
            if connect(
                s,
                (&sa as *const SOCKADDR_IN).cast(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            ) == SOCKET_ERROR
            {
                closesocket(s);
                return None;
            }
            if send(s, pkt.as_ptr(), pkt.len() as i32, 0) != pkt.len() as i32 {
                closesocket(s);
                return None;
            }
            let mut rfds: FD_SET = std::mem::zeroed();
            rfds.fd_count = 1;
            rfds.fd_array[0] = s;
            let tv = TIMEVAL {
                tv_sec: timeout.as_secs() as i32,
                tv_usec: timeout.subsec_micros() as i32,
            };
            if select(
                0,
                &mut rfds,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &tv,
            ) <= 0
            {
                closesocket(s);
                return None;
            }
            let mut resp = [0u8; 512];
            let n = recv(s, resp.as_mut_ptr(), resp.len() as i32, 0);
            closesocket(s);
            if n < 12 {
                return None;
            }
            parse_dns_a(&resp[..n as usize])
        }
    }

    fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
        let mut jumps = 0;
        loop {
            let b = *buf.get(off)?;
            if b == 0 {
                return Some(off + 1);
            }
            if (b & 0xC0) == 0xC0 {
                return Some(off + 2);
            }
            off += 1 + b as usize;
            jumps += 1;
            if jumps > 64 || off > buf.len() {
                return None;
            }
        }
    }

    fn parse_dns_a(buf: &[u8]) -> Option<Vec<Ipv4Addr>> {
        if buf.len() < 12 || buf[0] != 0x44 || buf[1] != 0x47 {
            return None;
        }
        let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let mut off = 12;
        for _ in 0..qd {
            off = skip_dns_name(buf, off)?;
            off += 4; // QTYPE + QCLASS
        }
        let mut ips = vec![];
        for _ in 0..an {
            off = skip_dns_name(buf, off)?;
            if off + 10 > buf.len() {
                break;
            }
            let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let rlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
            off += 10;
            if off + rlen > buf.len() {
                break;
            }
            if rtype == 1 && rlen == 4 {
                ips.push(Ipv4Addr::new(
                    buf[off],
                    buf[off + 1],
                    buf[off + 2],
                    buf[off + 3],
                ));
            }
            off += rlen;
        }
        (!ips.is_empty()).then_some(ips)
    }

    #[derive(Debug)]
    pub struct PhysicalResolver {
        pub if_index: u32,
    }

    impl Resolver for PhysicalResolver {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            _config: &Config,
            _timeout: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, Error> {
            let host = uri.host().ok_or(Error::HostNotFound)?;
            let port = uri
                .port_u16()
                .unwrap_or(if uri.scheme_str() == Some("http") {
                    80
                } else {
                    443
                });
            let mut out = self.empty();
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                out.push(SocketAddr::new(IpAddr::V4(ip), port));
                return Ok(out);
            }
            // Сначала системный DNS; если он вернул fake-ip (Happ) или не сработал — спрашиваем публичный DNS напрямую через физ. интерфейс
            let mut sys_ips: Vec<SocketAddr> = (host, port)
                .to_socket_addrs()
                .map(|it| it.filter(|a| a.is_ipv4()).collect())
                .unwrap_or_default();
            let has_fake = sys_ips.iter().any(crate::probe::is_fake_ip);
            if sys_ips.is_empty() || has_fake {
                for dns in [
                    Ipv4Addr::new(77, 88, 8, 8), // Яндекс DNS (надёжен в РФ)
                    Ipv4Addr::new(8, 8, 8, 8),
                    Ipv4Addr::new(1, 1, 1, 1),
                ] {
                    if let Some(ips) = dns_a_on_if(host, self.if_index, dns, Duration::from_secs(2))
                    {
                        sys_ips = ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
                            .collect();
                        break;
                    }
                }
            }
            for a in sys_ips.into_iter().filter(|a| !crate::probe::is_fake_ip(a)) {
                if out.len() < 16 {
                    out.push(a);
                }
            }
            if out.is_empty() {
                return Err(Error::HostNotFound);
            }
            Ok(out)
        }
    }

    #[derive(Debug)]
    pub struct PhysicalTcpConnector {
        pub if_index: u32,
    }

    #[derive(Debug)]
    pub struct PhysicalTcpTransport {
        stream: Arc<TcpStream>,
        buffers: LazyBuffers,
    }

    impl PhysicalTcpTransport {
        fn new(stream: TcpStream, buffers: LazyBuffers) -> Self {
            Self {
                stream: Arc::new(stream),
                buffers,
            }
        }
        fn shutdown_handle(&self) -> Weak<dyn ShutdownHandle> {
            Arc::downgrade(&self.stream) as Weak<dyn ShutdownHandle>
        }
    }

    impl Transport for PhysicalTcpTransport {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.buffers
        }
        fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
            let timeout = timeout.for_write();
            if timeout.after.is_zero() {
                return Err(Error::Timeout(timeout.reason));
            }
            let _ = self
                .stream
                .set_write_timeout(timeout.not_zero().map(|t| *t));
            let out = &self.buffers.output()[..amount];
            (&*self.stream).write_all(out).map_err(Error::Io)
        }
        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
            let timeout = timeout.for_read();
            if timeout.after.is_zero() {
                return Err(Error::Timeout(timeout.reason));
            }
            let _ = self.stream.set_read_timeout(timeout.not_zero().map(|t| *t));
            let buf = self.buffers.input_append_buf();
            match (&*self.stream).read(buf) {
                Ok(n) => {
                    self.buffers.input_appended(n);
                    Ok(n > 0)
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    Err(Error::Timeout(timeout.reason))
                }
                Err(e) => Err(Error::Io(e)),
            }
        }
        fn is_open(&mut self) -> bool {
            self.stream.peer_addr().is_ok()
        }
        fn is_tls(&self) -> bool {
            false
        }
    }

    impl<In: Transport> Connector<In> for PhysicalTcpConnector {
        type Out = Either<In, PhysicalTcpTransport>;

        fn connect(
            &self,
            details: &ConnectionDetails,
            chained: Option<In>,
        ) -> Result<Option<Self::Out>, Error> {
            if let Some(c) = chained {
                return Ok(Some(Either::A(c)));
            }
            let timeout = details
                .timeout
                .not_zero()
                .map(|d| *d)
                .unwrap_or(Duration::from_secs(8));
            let mut last_err = None;
            for addr in &details.addrs {
                if let SocketAddr::V4(v4) = addr {
                    match connect_v4_on_if(*v4, self.if_index, timeout) {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            let buffers = LazyBuffers::new(
                                details.config.input_buffer_size(),
                                details.config.output_buffer_size(),
                            );
                            let t = PhysicalTcpTransport::new(stream, buffers);
                            (details.register_shutdown)(t.shutdown_handle())?;
                            return Ok(Some(Either::B(t)));
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            Err(last_err.map(Error::Io).unwrap_or(Error::HostNotFound))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_userinfo_and_query() {
        assert_eq!(
            sanitize_url("http://user:s3cr3t@proxy.corp:8080/path?tok=abc#frag"),
            "http://proxy.corp:8080/path"
        );
        assert_eq!(
            sanitize_url("https://jira.corp.dominigames.com/rest/api/2/myself?x=1"),
            "https://jira.corp.dominigames.com/rest/api/2/myself"
        );
        assert_eq!(sanitize_url("user:pass@10.0.0.1:3128"), "10.0.0.1:3128");
    }

    #[test]
    fn corporate_and_notify_link_allowlists() {
        assert!(is_corporate_url(
            "https://jira.corp.dominigames.com/rest/api/2/myself"
        ));
        assert!(is_corporate_url("http://svn.corp.dominigames.com/svn/a"));
        assert!(!is_corporate_url("https://evil.example.com/steal"));
        assert!(!is_corporate_url("https://dominigames.com.evil.org/steal"));
        assert!(is_trusted_notify_link(
            "https://jira.corp.dominigames.com/browse/IT-1"
        ));
        assert!(is_trusted_notify_link(
            "https://gitlab.dominigames.com/vpn-monitor-public/releases/-/releases"
        ));
        assert!(!is_trusted_notify_link(
            "https://github.com/dominigamesru/vpn-monitor/releases"
        ));
        assert!(!is_trusted_notify_link("https://evil.example/phish"));
        assert!(!is_trusted_notify_link(
            "http://jira.corp.dominigames.com/browse/IT-1"
        ));
    }

    #[test]
    fn same_subnet_check() {
        assert!(same_ipv4_24("95.24.10.12", "95.24.10.200"));
        assert!(!same_ipv4_24("95.24.10.12", "95.24.11.12"));
    }
}
