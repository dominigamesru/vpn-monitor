//! Диагностика подключения (вкладка «Подключение»): по каждой цели — все адреса DNS, подставной ли адрес, через
//! какой сетевой адаптер идёт маршрут, TCP, HTTP (код, кто вошёл, куда перенаправило), вывод и подсказка; плюс
//! окружение — адаптеры, прокси системы и окружения, какие секреты заданы. Секретов в выводе нет.

use crate::info;
use crate::net;
use crate::probe::target_url;
use crate::secrets::{KNOWN_KEYS, Secrets};
use crate::settings::{AuthKind, Settings};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
pub struct Step {
    pub name: String,
    /// `ok` / `warn` / `fail` / `skip`.
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct TargetDiag {
    pub id: String,
    pub name: String,
    pub url: String,
    pub auth: String,
    pub steps: Vec<Step>,
    /// Итог одной строкой и что сделать.
    pub verdict: &'static str,
    pub hint: String,
    /// 0.9.8: что проверено и прошло — пунктами для человека («Сервис доступен: …», «Вход по учётке AD работает»).
    pub passed: Vec<String>,
    /// 0.9.9: не ответил по сети (DNS, TCP, нет ответа HTTP) — повторяется и сторожится микроджобой; ответ сервера
    /// (401, 404) — нет.
    pub network_fail: bool,
}

#[derive(Debug, Serialize)]
pub struct Adapter {
    pub name: String,
    pub description: String,
    pub up: bool,
    pub ipv4: Vec<String>,
    /// Похож на туннель VPN (tun/tap/openvpn/wireguard/happ… или тип интерфейса «туннель»).
    pub vpn_like: bool,
    /// Тип по Windows словами: «Wi‑Fi», «кабель (Ethernet)», «туннель», … (v0.8.1). Имя адаптера пользователь или
    /// программа VPN может задать любое — тип и описание говорят, что это на самом деле.
    pub kind: String,
}

/// Тип интерфейса Windows (`IfType`, IANA ifType) словами.
pub fn kind_of(if_type: u32) -> &'static str {
    match if_type {
        71 => "Wi‑Fi",
        6 => "кабель (Ethernet)",
        131 => "туннель",
        23 | 512 => "PPP/модем",
        243 | 244 => "мобильная сеть",
        24 => "петля (loopback)",
        53 => "виртуальный адаптер",
        _ => "сетевой адаптер",
    }
}

/// Строка «Маршрут» для диагностики: тип, имя, описание и через VPN ли идёт трафик.
pub fn route_line(a: &Adapter) -> String {
    let desc = if a.description.is_empty() || a.description == a.name {
        String::new()
    } else {
        format!(", {}", a.description)
    };
    format!(
        "через {} «{}»{desc} — {}",
        a.kind,
        a.name,
        if a.vpn_like {
            "это VPN, трафик идёт через туннель"
        } else {
            "не VPN, трафик идёт напрямую"
        }
    )
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub at_ms: i64,
    pub targets: Vec<TargetDiag>,
    pub adapters: Vec<Adapter>,
    pub system_proxy: String,
    pub env_proxy: String,
    /// Ключ → откуда задан (`окружение` / `secrets.env` / `AD`), `None` — пусто.
    pub secrets: Vec<(String, Option<String>)>,
    pub ad_login: Option<String>,
    pub took_ms: u64,
}

fn step(name: &str, status: &'static str, detail: impl Into<String>) -> Step {
    Step {
        name: name.into(),
        status,
        detail: detail.into(),
    }
}

fn is_fake(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            o == [1, 2, 3, 4] || (o[0] == 198 && (o[1] & 0xfe) == 18)
        }
        _ => false,
    }
}

const VPN_WORDS: &[&str] = &[
    "tun",
    "tap",
    "openvpn",
    "wireguard",
    "wintun",
    "happ",
    "vpn",
    "sing",
    "xray",
    "tailscale",
    "zerotier",
];

pub fn vpn_like(name: &str, desc: &str) -> bool {
    let s = format!("{name} {desc}").to_lowercase();
    VPN_WORDS.iter().any(|w| s.contains(w))
}

pub fn ignored(name: &str, desc: &str, ignore: &[String]) -> bool {
    let s = format!("{name} {desc}").to_lowercase();
    ignore.iter().any(|w| s.contains(&w.to_lowercase()))
}

/// Виртуальный коммутатор гипервизора/WSL/loopback — не является реальным физическим кабелем Ethernet.
/// Внешний коммутатор Hyper-V (`vEthernet (External)`) — мост к реальной сети на ВМ, его не отбрасываем.
pub fn is_virtual_switch(name: &str, desc: &str) -> bool {
    let low = format!("{name} {desc}").to_lowercase();
    if low.contains("vethernet") && low.contains("external") {
        return false;
    }
    low.contains("hyper-v")
        || low.contains("vethernet")
        || low.contains("wsl")
        || low.contains("vmware")
        || low.contains("virtualbox")
        || low.contains("loopback")
}

/// Полная диагностика. Долгая (до ~30 с при недоступных целях) — звать из фонового потока.
pub fn run(settings: &Settings, secrets: &Secrets) -> Report {
    let t0 = Instant::now();
    let adapters = adapters();
    let mut targets = Vec::new();
    std::thread::scope(|sc| {
        let mut hs = Vec::new();
        for t in &settings.targets {
            if !t.enabled {
                continue;
            }
            // В диагностике проверяем лёгкий адрес (без скачивания мегабайт и без параллельного full_url)
            let Some(url) = target_url(t, secrets, false) else {
                continue;
            };
            let (id, name, auth) = (t.id.clone(), t.name.clone(), t.kind());
            let world = t.role == crate::settings::Role::World;
            let light_range = t.role == crate::settings::Role::Speed;
            let adapters = &adapters;
            hs.push(sc.spawn(move || {
                diag_url(
                    &id,
                    &name,
                    &url,
                    auth,
                    secrets,
                    adapters,
                    world,
                    light_range,
                    settings,
                )
            }));
        }
        let i = &settings.internet;
        let inet_url = i
            .download_urls
            .first()
            .map(String::as_str)
            .unwrap_or(&i.url);
        let adapters = &adapters;
        hs.push(sc.spawn(move || {
            diag_url(
                "internet",
                &i.name,
                inet_url,
                AuthKind::None,
                secrets,
                adapters,
                false,
                true,
                settings,
            )
        }));
        for h in hs {
            if let Ok(d) = h.join() {
                targets.push(d);
            }
        }
    });
    // 0.9.9: не ответил по сети — повтор через 3 с; прошёл — показываем повтор, провал — только в логе
    let again: Vec<usize> = (0..targets.len())
        .filter(|&i| targets[i].verdict == "fail" && targets[i].network_fail)
        .collect();
    if !again.is_empty() {
        std::thread::sleep(Duration::from_secs(3));
        let redo: Vec<(usize, TargetDiag)> = std::thread::scope(|sc| {
            let hs: Vec<_> = again
                .iter()
                .map(|&i| {
                    let (id, name, url) = (
                        targets[i].id.clone(),
                        targets[i].name.clone(),
                        targets[i].url.clone(),
                    );
                    let t = settings.targets.iter().find(|t| t.id == id);
                    let auth = t.map_or(AuthKind::None, |t| t.kind());
                    let world = t.is_some_and(|t| t.role == crate::settings::Role::World);
                    let light_range = id == "internet"
                        || t.is_some_and(|t| t.role == crate::settings::Role::Speed);
                    let adapters = &adapters;
                    sc.spawn(move || {
                        (
                            i,
                            diag_url(
                                &id,
                                &name,
                                &url,
                                auth,
                                secrets,
                                adapters,
                                world,
                                light_range,
                                settings,
                            ),
                        )
                    })
                })
                .collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for (i, d) in redo {
            if d.verdict != "fail" {
                info!(
                    "diag",
                    "{}: повтор прошёл — первый провал не показываю", d.name
                );
                targets[i] = d;
            } else {
                info!("diag", "{}: повтор тоже не прошёл", d.name);
            }
        }
    }
    Report {
        at_ms: crate::metrics::now_ms(),
        targets,
        adapters,
        system_proxy: system_proxy(),
        env_proxy: env_proxy(),
        secrets: KNOWN_KEYS
            .iter()
            .map(|k| (k.to_string(), secrets.source(k).map(str::to_string)))
            .collect(),
        ad_login: secrets.ad_login().map(str::to_string),
        took_ms: t0.elapsed().as_millis() as u64,
    }
}

/// Прокси из переменных окружения (без логинов/паролей в URL).
pub fn env_proxy() -> String {
    let s = [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
    ]
    .iter()
    .filter_map(|k| {
        std::env::var(k)
            .ok()
            .map(|v| format!("{k}={}", net::sanitize_url(&v)))
    })
    .collect::<Vec<_>>()
    .join(" ");
    if s.is_empty() { "нет".into() } else { s }
}

/// 0.11.2: read-only диагностика произвольного хоста для MCP `vpn_probe_host`:
/// системный DNS vs физический UDP DNS, маршрут Windows (адаптер и `via_vpn`), TCP handshake, опционально HTTP(S) HEAD.
/// Пароли и токены никогда не отправляются; loopback и link-local запрещены.
pub fn probe_host(
    raw_host: &str,
    port_arg: Option<u16>,
    scheme_arg: Option<&str>,
    settings: &Settings,
) -> serde_json::Value {
    use serde_json::json;
    // Извлекаем чистый хост/порт/схему, если передали URL или host:port
    let trimmed = raw_host.trim();
    let (inferred_scheme, after_scheme) = if let Some(r) = trimmed.strip_prefix("https://") {
        (Some("https"), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (Some("http"), r)
    } else if let Some(r) = trimmed.strip_prefix("tcp://") {
        (Some("tcp"), r)
    } else {
        (None, trimmed)
    };
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return json!({"ok": false, "error": "Укажите имя хоста или адрес без логина/пароля."});
    }
    let (host, parsed_port) = if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(pn) = p.parse::<u16>()
    {
        (h.trim_matches(['[', ']']), Some(pn))
    } else {
        (authority.trim_matches(['[', ']']), None)
    };
    if host.is_empty()
        || host.len() > 200
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
        || crate::prefs::is_forbidden_host(host)
    {
        return json!({"ok": false, "error": "Недопустимый или запрещённый (localhost/link-local) адрес."});
    }
    let port = port_arg
        .or(parsed_port)
        .unwrap_or(match scheme_arg.or(inferred_scheme) {
            Some("http") => 80,
            _ => 443,
        });
    let scheme = scheme_arg.or(inferred_scheme).unwrap_or(match port {
        80 => "http",
        443 => "https",
        _ => "tcp",
    });

    // 1. Системный DNS (через текущий стек Windows / Happ / OpenVPN)
    let t_dns = Instant::now();
    let sys_addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            let phys_ips: Vec<String> = net::resolve_physical_v4(host)
                .into_iter()
                .map(|ip| ip.to_string())
                .collect();
            return json!({
                "ok": false,
                "host": host, "port": port, "scheme": scheme,
                "dns": {"ok": false, "error": e.to_string(), "ms": t_dns.elapsed().as_millis(), "physical_dns_ips": phys_ips},
                "verdict": if phys_ips.is_empty() {
                    "Имя не разрешается ни через системный, ни через физический DNS — проверьте опечатку или включите корпоративный VPN."
                } else {
                    "Физический DNS хост знает, а системный (VPN) не резолвит — проблема DNS внутри VPN-туннеля."
                },
            });
        }
    };
    let dns_ms = t_dns.elapsed().as_millis() as u64;
    let sys_ips: Vec<String> = sys_addrs.iter().map(|a| a.ip().to_string()).collect();
    let Some(addr) = sys_addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(sys_addrs.first())
        .copied()
    else {
        return json!({"ok": false, "host": host, "error": "DNS вернул пустой список"});
    };
    let fake_ip = crate::probe::is_fake_ip(&addr);
    let phys_ips: Vec<String> = if host.parse::<IpAddr>().is_ok() {
        vec![]
    } else {
        net::resolve_physical_v4(host)
            .into_iter()
            .map(|ip| ip.to_string())
            .collect()
    };

    // 2. Маршрут Windows (адаптер и via_vpn)
    let route_info =
        crate::vpn::route(&addr.ip(), &settings.vpn_clients, &settings.ignore_adapters);
    let via_vpn = route_info.as_ref().map(|r| r.via_vpn);
    let adapter_name = route_info.as_ref().map(|r| r.adapter.clone());
    let adapter_desc = route_info.as_ref().map(|r| r.description.clone());

    // 3. TCP handshake (таймаут 5 с)
    let t_tcp = Instant::now();
    let (tcp_ok, tcp_ms, tcp_err) = match TcpStream::connect_timeout(&addr, Duration::from_secs(5))
    {
        Ok(_) => (true, Some(t_tcp.elapsed().as_millis() as u64), None),
        Err(e) => (false, None, Some(e.to_string())),
    };

    // 4. HTTP(S) HEAD (если scheme = http/https и TCP прошёл)
    let url = match (scheme, port) {
        ("https", 443) => format!("https://{host}/"),
        ("http", 80) => format!("http://{host}/"),
        ("https", p) => format!("https://{host}:{p}/"),
        ("http", p) => format!("http://{host}:{p}/"),
        _ => format!("tcp://{host}:{port}"),
    };
    let http_val = if matches!(scheme, "http" | "https") && tcp_ok {
        let t_http = Instant::now();
        match net::agent_no_redirect(Duration::from_secs(5))
            .head(&url)
            .call()
        {
            Ok(resp) => {
                let st = resp.status().as_u16();
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .map(net::sanitize_url);
                let srv = resp
                    .headers()
                    .get("server")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                json!({
                    "ok": true,
                    "status": st,
                    "ttfb_ms": t_http.elapsed().as_millis() as u64,
                    "location": loc,
                    "server": srv,
                })
            }
            Err(e) => json!({
                "ok": false,
                "error": e.to_string(),
                "ttfb_ms": t_http.elapsed().as_millis() as u64,
            }),
        }
    } else {
        serde_json::Value::Null
    };

    let http_ok = http_val["ok"].as_bool().unwrap_or(false);
    let overall_ok = if matches!(scheme, "http" | "https") {
        tcp_ok && http_ok
    } else {
        tcp_ok
    };
    let is_corp = host.ends_with(".dominigames.com")
        || host.ends_with(".corp")
        || host.ends_with(".local")
        || match addr.ip() {
            IpAddr::V4(v4) => v4.is_private(),
            _ => false,
        };
    let suggested_role = if is_corp { "office" } else { "world" };
    let suggested_name = host
        .split('.')
        .next()
        .map(|s| {
            let mut ch = s.chars();
            match ch.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), ch.as_str()),
                None => host.to_string(),
            }
        })
        .unwrap_or_else(|| host.to_string());

    let verdict = if overall_ok {
        if fake_ip {
            format!(
                "{host}:{port} отвечает через туннель (fake-ip {}, адаптер {}, HTTP {}).",
                addr.ip(),
                adapter_name.as_deref().unwrap_or("?"),
                http_val["status"]
                    .as_u64()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "TCP ok".into())
            )
        } else {
            format!(
                "{host}:{port} доступен ({}, адаптер {}).",
                if via_vpn == Some(true) {
                    "через VPN"
                } else {
                    "напрямую без VPN"
                },
                adapter_name.as_deref().unwrap_or("?")
            )
        }
    } else if !tcp_ok {
        format!(
            "TCP {host}:{port} ({}) не соединился через {}: {}.",
            addr.ip(),
            adapter_name.as_deref().unwrap_or("?"),
            tcp_err.as_deref().unwrap_or("таймаут")
        )
    } else {
        format!(
            "TCP до {host}:{port} открылся{}, но HTTP/TLS не ответил: {}.",
            if fake_ip {
                " (локальный fake-ip TUN)"
            } else {
                ""
            },
            http_val["error"].as_str().unwrap_or("ошибка")
        )
    };

    json!({
        "ok": overall_ok,
        "host": host,
        "port": port,
        "scheme": scheme,
        "dns": {
            "ok": true,
            "ms": dns_ms,
            "system_ips": sys_ips,
            "physical_dns_ips": phys_ips,
            "fake_ip": fake_ip,
        },
        "route": {
            "ip": addr.ip().to_string(),
            "adapter": adapter_name,
            "description": adapter_desc,
            "via_vpn": via_vpn,
        },
        "tcp": {
            "ok": tcp_ok,
            "ms": tcp_ms,
            "error": tcp_err,
            "fake_ip_local_tun": fake_ip && tcp_ok,
        },
        "http": http_val,
        "verdict": verdict,
        "suggested_target": {
            "name": suggested_name,
            "url": url,
            "role": suggested_role,
            "hint": "Чтобы добавить этот сервис в постоянный мониторинг и историю, вызовите vpn_suggest_target — сотрудник утвердит короткое имя в окне.",
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn diag_url(
    id: &str,
    name: &str,
    url: &str,
    auth: AuthKind,
    secrets: &Secrets,
    adapters: &[Adapter],
    world: bool,
    light_range: bool,
    settings: &Settings,
) -> TargetDiag {
    let (a, url) = crate::probe::auth_for_url(auth, secrets, url.to_string());
    let url = url.as_str();
    let (headers, auth_name, missing) = (a.headers, a.label, a.missing);
    let mut d = TargetDiag {
        id: id.into(),
        name: name.into(),
        url: net::sanitize_url(url),
        auth: auth_name.clone(),
        steps: vec![],
        verdict: "fail",
        hint: String::new(),
        passed: vec![],
        network_fail: false,
    };
    if let Some(m) = &missing {
        d.steps.push(step("Креды", "warn", m.clone()));
    } else if auth != AuthKind::None {
        d.steps
            .push(step("Креды", "ok", format!("заданы, вход: {auth_name}")));
    } else {
        d.steps
            .push(step("Креды", "ok", "не нужны — открытый адрес, без логина"));
    }

    let uri: ureq::http::Uri = match url.parse() {
        Ok(u) => u,
        Err(e) => {
            d.steps
                .push(step("Адрес", "fail", format!("плохой адрес: {e}")));
            d.hint = "Проверьте адрес в настройках или в secrets.env.".into();
            return d;
        }
    };
    let host = uri.host().unwrap_or_default().to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if uri.scheme_str() == Some("http") {
            80
        } else {
            443
        });

    // DNS
    let t = Instant::now();
    let addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(e) => {
            d.steps.push(step("DNS", "fail", format!("{host}: {e}")));
            d.network_fail = true;
            d.hint = "Имя не разрешается: VPN выключен или его DNS не отвечает. Включите VPN и повторите.".into();
            return d;
        }
    };
    let ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
    let fake = addrs.iter().any(|a| is_fake(&a.ip()));
    d.steps.push(step(
        "DNS",
        if fake { "warn" } else { "ok" },
        format!(
            "{host} → {} за {} мс{}",
            ips.join(", "),
            t.elapsed().as_millis(),
            if fake {
                " — подставной адрес клиента VPN (Happ / fake-ip)"
            } else {
                ""
            }
        ),
    ));
    let addr = *addrs.iter().find(|a| a.is_ipv4()).unwrap_or(&addrs[0]);

    // Маршрут
    let route_info = route_adapter(&addr.ip(), adapters);
    match &route_info {
        Some(a) => d.steps.push(step("Маршрут", "ok", route_line(a))),
        None => d.steps.push(step("Маршрут", "skip", "не определён")),
    }
    let via_vpn = route_info
        .as_ref()
        .map(|a| a.vpn_like && !ignored(&a.name, &a.description, &settings.ignore_adapters));

    // Защита пароля AD: не отправлять креды по открытому HTTP мимо VPN и на сторонние домены
    if !headers.is_empty()
        && let Err(why) = net::check_credential_transport(url, settings)
    {
        d.steps.push(step("Защита", "fail", why.clone()));
        d.network_fail = true;
        d.hint = why;
        return d;
    }

    // TCP
    let t = Instant::now();
    let tcp_ms: u128;
    match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
        Ok(_) => {
            let ms = t.elapsed().as_millis();
            tcp_ms = ms;
            d.steps.push(step(
                "TCP",
                if ms > 500 { "warn" } else { "ok" },
                format!("{addr} за {ms} мс"),
            ));
        }
        Err(e) => {
            d.steps.push(step("TCP", "fail", format!("{addr}: {e}")));
            d.network_fail = true;
            d.hint = if fake {
                "Адрес подставной, но туннель не пропускает трафик: перезапустите клиент VPN или проверьте, что \
                 этот сервис входит в его правила."
                    .into()
            } else {
                "Соединение не устанавливается: VPN не пропускает трафик до сервиса или сервис недоступен.".into()
            };
            return d;
        }
    }

    // Для пользовательских TCP-целей (`tcp://host:port`) HTTP не нужен
    if uri.scheme_str() == Some("tcp") {
        d.verdict = "ok";
        d.passed
            .push(format!("TCP-порт {host}:{port} открыт ({tcp_ms} мс)"));
        d.hint = format!("Порт {host}:{port} доступен.");
        return d;
    }

    // HTTP (для тяжёлых файлов — Range: bytes=0-0, чтобы диагностика не качала мегабайты)
    let agent = if !headers.is_empty() {
        net::agent_no_redirect(Duration::from_secs(20))
    } else {
        net::agent(Duration::from_secs(20))
    };
    let mut req = agent.get(url);
    if light_range {
        req = req.header("Range", "bytes=0-0");
    }
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let t = Instant::now();
    match req.call() {
        Ok(resp) => {
            let ms = t.elapsed().as_millis();
            let status = resp.status().as_u16();
            let final_uri = net::sanitize_url(&ureq::ResponseExt::get_uri(&resp).to_string());
            let h = |n: &str| {
                resp.headers()
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let who = h("X-AUSERNAME").filter(|u| u != "anonymous");
            let cf_challenge = h("cf-mitigated").as_deref() == Some("challenge")
                || h("x-amz-cf-id").is_some()
                || h("Server").is_some_and(|s| s.to_ascii_lowercase().contains("cloudfront"));
            let mut info = format!("HTTP {status} за {ms} мс");
            if final_uri != net::sanitize_url(url) {
                info += &format!(", перенаправило на {final_uri}");
            }
            if let Some(ct) = h("Content-Type") {
                info += &format!(", {ct}");
            }
            if let Some(srv) = h("Server") {
                info += &format!(", сервер {srv}");
            }
            if let Some(reason) = h("X-Seraph-LoginReason") {
                info += &format!(", вход: {reason}");
            }
            let login_page = final_uri.contains("login.action") || final_uri.contains("/login");
            // Единая логика с probe.rs (одна функция для проверки и диагностики)
            let world_res =
                crate::probe::world_is_ok(status, &final_uri, cf_challenge, via_vpn, false);
            let ok = if world {
                world_res.is_ok()
            } else {
                (200..300).contains(&status) && !login_page
            };
            let region = final_uri.contains("unavailable") || final_uri.contains("unsupported");
            d.steps
                .push(step("HTTP", if ok { "ok" } else { "fail" }, info));
            if let Some(u) = &who {
                d.steps.push(step(
                    "Вход",
                    "ok",
                    format!("сервер узнал пользователя «{u}»"),
                ));
            } else if matches!(auth, AuthKind::Confluence | AuthKind::Jira) && ok {
                d.steps.push(step(
                    "Вход",
                    "warn",
                    "сервер не назвал пользователя — возможно, страница открыта анонимно",
                ));
            }
            if ok {
                d.verdict = if missing.is_some() { "warn" } else { "ok" };
                d.passed = passed_list(
                    tcp_ms,
                    status,
                    ms,
                    fake,
                    world,
                    &auth_name,
                    auth,
                    who.as_deref(),
                    missing.is_some(),
                );
                d.hint = if missing.is_some() {
                    "Сервис отвечает, но без кредов — скорость и доступ проверяются не полностью."
                        .into()
                } else {
                    // коротко для строки: «Доступен · 17 мс · Вход по учётке AD работает»
                    format!(
                        "Доступен · {} мс · {}",
                        if fake { ms } else { tcp_ms },
                        d.passed
                            .get(1)
                            .map(|p| p.split(':').next().unwrap_or(p))
                            .unwrap_or("")
                    )
                };
            } else if world {
                d.hint = match world_res {
                    Err(why) => {
                        let mut chars = why.chars();
                        let cap = match chars.next() {
                            Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
                            None => why,
                        };
                        format!("{cap}.")
                    }
                    Ok(()) if region || status == 451 => {
                        "Закрыт для вашей страны — нужен VPN в мир.".into()
                    }
                    Ok(()) => format!("Сервер ответил {status}."),
                };
            } else {
                d.hint = match status {
                    401 | 403 if auth == AuthKind::None => {
                        format!("Сервер ответил {status} (доступ ограничен; логин для этого адреса не используется).")
                    }
                    401 | 403 => {
                        "Нет доступа: проверьте логин, пароль или токен в secrets.env.".into()
                    }
                    404 if auth == AuthKind::Gitlab => {
                        "404: файла нет по адресу или у GITLAB_TOKEN нет прав на проект (GitLab прячет закрытое за 404).".into()
                    }
                    _ if login_page => {
                        "Сервер перенаправил на страницу входа: креды не приняты.".into()
                    }
                    _ => format!("Сервер ответил {status}."),
                };
            }
        }
        Err(e) => {
            d.steps.push(step("HTTP", "fail", e.to_string()));
            d.network_fail = true;
            d.hint =
                "TCP есть, но HTTP-запрос не прошёл: TLS, прокси или сервер не отвечает.".into();
        }
    }
    d
}

/// Пройденные проверки — пунктами для человека (0.9.8): доступность с задержкой, вход, путь.
#[allow(clippy::too_many_arguments)]
fn passed_list(
    tcp_ms: u128,
    status: u16,
    http_ms: u128,
    fake: bool,
    world: bool,
    auth_name: &str,
    auth: AuthKind,
    who: Option<&str>,
    missing: bool,
) -> Vec<String> {
    let mut v = vec![if fake {
        format!(
            "Сервис доступен: ответ HTTP {status} за {http_ms} мс (через туннель — TCP {tcp_ms} мс до своего туннеля)"
        )
    } else {
        format!("Сервис доступен: TCP {tcp_ms} мс, ответ HTTP {status} за {http_ms} мс")
    }];
    if world {
        v.push(if status == 403 {
            "Главная страница открывается: 403 — проверка Cloudflare для программ, в браузере откроется".into()
        } else {
            "Главная страница скачивается".into()
        });
    } else if auth == AuthKind::None {
        v.push("Доступ по открытой ссылке, без логина".into());
    } else if missing {
        v.push("Вход не задан — проверено без логина".into());
    } else if auth_name.starts_with("Basic") {
        v.push(match who {
            Some(u) => format!("Вход по учётке AD работает: сервер узнал «{u}»"),
            None => "Вход по учётке AD работает".into(),
        });
    } else {
        v.push(format!("Токен работает: {auth_name}"));
    }
    v
}

// ---------- платформенная часть ----------

#[cfg(windows)]
pub fn adapters() -> Vec<Adapter> {
    win::adapters().into_iter().map(|(_, a)| a).collect()
}

#[cfg(windows)]
pub fn route_for_ip(ip: std::net::Ipv4Addr) -> Option<Adapter> {
    let idx = win::best_interface(ip)?;
    win::adapters()
        .into_iter()
        .find(|(i, _)| *i == idx)
        .map(|(_, a)| a)
}

#[cfg(not(windows))]
pub fn route_for_ip(_ip: std::net::Ipv4Addr) -> Option<Adapter> {
    None
}

/// Индекс активного физического (не-VPN) интерфейса с маршрутом по умолчанию — для `IP_UNICAST_IF`.
#[cfg(windows)]
pub fn physical_if_index() -> Option<u32> {
    win::physical_default().map(|(idx, _, _)| idx)
}

#[cfg(not(windows))]
pub fn physical_if_index() -> Option<u32> {
    None
}

/// Активный физический интерфейс с маршрутом по умолчанию: `(if_index, gateway_ip, Adapter)`.
#[cfg(windows)]
pub fn physical_gateway() -> Option<(u32, String, Adapter)> {
    win::physical_default()
}

#[cfg(not(windows))]
pub fn physical_gateway() -> Option<(u32, String, Adapter)> {
    None
}

#[cfg(windows)]
fn route_adapter(ip: &IpAddr, _adapters: &[Adapter]) -> Option<Adapter> {
    let IpAddr::V4(v4) = ip else { return None };
    route_for_ip(*v4)
}

#[cfg(windows)]
pub fn system_proxy() -> String {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let Ok(k) = hkcu.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
    else {
        return "не прочитать".into();
    };
    let enabled: u32 = k.get_value("ProxyEnable").unwrap_or(0);
    let server: String = k.get_value("ProxyServer").unwrap_or_default();
    let pac: String = k.get_value("AutoConfigURL").unwrap_or_default();
    let mut parts = vec![];
    if enabled == 1 && !server.is_empty() {
        parts.push(format!("прокси {}", net::sanitize_url(&server)));
    }
    if !pac.is_empty() {
        parts.push(format!("PAC {}", net::sanitize_url(&pac)));
    }
    if parts.is_empty() {
        "нет".into()
    } else {
        parts.join(", ")
    }
}

/// Почему проверять без скачивания: экономия заряда или лимитная сеть (v0.5); `None` — проверять как обычно.
#[cfg(windows)]
pub fn lite_reason() -> Option<&'static str> {
    if win::battery_saver() {
        Some("экономия заряда")
    } else if win::metered() {
        Some("лимитная сеть")
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn lite_reason() -> Option<&'static str> {
    None
}

#[cfg(not(windows))]
pub fn adapters() -> Vec<Adapter> {
    vec![]
}
#[cfg(not(windows))]
fn route_adapter(_ip: &IpAddr, _adapters: &[Adapter]) -> Option<Adapter> {
    None
}
#[cfg(not(windows))]
pub fn system_proxy() -> String {
    "не Windows".into()
}

#[cfg(windows)]
pub(crate) mod win {
    use super::{Adapter, vpn_like};
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetBestInterface, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

    unsafe fn wstr(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        unsafe {
            while *p.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
        }
    }

    /// (индекс интерфейса, адаптер).
    pub fn adapters() -> Vec<(u32, Adapter)> {
        adapters_with_gw()
            .into_iter()
            .map(|(i, a, _)| (i, a))
            .collect()
    }

    /// (индекс интерфейса, адаптер, IPv4 шлюз по умолчанию).
    fn adapters_with_gw() -> Vec<(u32, Adapter, Option<String>)> {
        let mut size: u32 = 32 * 1024;
        let mut buf: Vec<u64> = Vec::new();
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        for _ in 0..3 {
            buf = vec![0u64; (size as usize).div_ceil(8)];
            let r = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            if r == 0 {
                break;
            }
            if r != 111 {
                // не ERROR_BUFFER_OVERFLOW
                return vec![];
            }
        }
        let mut out = vec![];
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        unsafe {
            while !p.is_null() {
                let a = &*p;
                let name = wstr(a.FriendlyName);
                let description = wstr(a.Description);
                let mut ipv4 = vec![];
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    let sa = (*u).Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let b = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        ipv4.push(Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string());
                    }
                    u = (*u).Next;
                }
                let mut gw = None;
                let mut g = a.FirstGatewayAddress;
                while !g.is_null() {
                    let sa = (*g).Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let b = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        if !ip.is_unspecified() {
                            gw = Some(ip.to_string());
                            break;
                        }
                    }
                    g = (*g).Next;
                }
                let up = a.OperStatus == 1; // IfOperStatusUp
                // туннель по типу интерфейса — VPN, как бы его ни назвали (OpenVPN DCO берёт имя профиля)
                let vpn = vpn_like(&name, &description) || a.IfType == 131;
                out.push((
                    a.Anonymous1.Anonymous.IfIndex,
                    Adapter {
                        name,
                        description,
                        up,
                        ipv4,
                        vpn_like: vpn,
                        kind: crate::diag::kind_of(a.IfType).to_string(),
                    },
                    gw,
                ));
                p = a.Next;
            }
        }
        out
    }

    /// Физический (не-VPN) интерфейс с IPv4-шлюзом: кабель приоритетнее Wi‑Fi, виртуальные/туннели исключены.
    pub fn physical_default() -> Option<(u32, String, Adapter)> {
        let mut cands: Vec<(u8, u32, String, Adapter)> = adapters_with_gw()
            .into_iter()
            .filter_map(|(idx, a, gw)| {
                let gw = gw?;
                if !a.up || a.vpn_like || a.ipv4.is_empty() {
                    return None;
                }
                if super::is_virtual_switch(&a.name, &a.description) {
                    return None;
                }
                let prio = if a.kind.starts_with("кабель") {
                    0
                } else if a.kind == "Wi‑Fi" {
                    1
                } else {
                    2
                };
                Some((prio, idx, gw, a))
            })
            .collect();
        cands.sort_by_key(|(p, _, _, _)| *p);
        cands.into_iter().next().map(|(_, idx, gw, a)| (idx, gw, a))
    }

    /// Активные UDP-сокеты IPv4 по PID (OpenVPN UDP/1194, Happ Hysteria2/WireGuard).
    pub fn udp_pids() -> Vec<(u32, u16)> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, UDP_TABLE_OWNER_PID,
        };
        let mut size: u32 = 0;
        unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
        }
        if size == 0 {
            return vec![];
        }
        let mut buf = vec![0u32; (size as usize + 4096) / 4];
        let mut size = (buf.len() * 4) as u32;
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != 0 {
            return vec![];
        }
        let n = buf[0] as usize;
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_UDPROW_OWNER_PID>(), n)
        };
        rows.iter()
            .map(|r| (r.dwOwningPid, u16::from_be((r.dwLocalPort & 0xffff) as u16)))
            .collect()
    }

    /// Процессы: (pid, pid родителя, имя exe в нижнем регистре) — для поиска сервера VPN (0.9.6).
    pub fn process_tree() -> Vec<(u32, u32, String)> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        let mut out = vec![];
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut e = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    let n = e
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(e.szExeFile.len());
                    out.push((
                        e.th32ProcessID,
                        e.th32ParentProcessID,
                        String::from_utf16_lossy(&e.szExeFile[..n]).to_lowercase(),
                    ));
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    /// Установленные TCP-соединения IPv4: (pid владельца, удалённый адрес, удалённый порт). Прав админа не нужно.
    pub fn tcp_connections() -> Vec<(u32, std::net::Ipv4Addr, u16)> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCPROW_OWNER_PID,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
        };
        use windows_sys::Win32::Networking::WinSock::AF_INET;
        let mut size: u32 = 0;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
        }
        if size == 0 {
            return vec![];
        }
        // запас: между двумя вызовами соединений может стать больше
        let mut buf = vec![0u32; (size as usize + 4096) / 4];
        let mut size = (buf.len() * 4) as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if rc != 0 {
            return vec![];
        }
        let n = buf[0] as usize;
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), n)
        };
        rows.iter()
            .filter(|r| r.dwState == MIB_TCP_STATE_ESTAB as u32)
            .map(|r| {
                (
                    r.dwOwningPid,
                    std::net::Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)),
                    u16::from_be((r.dwRemotePort & 0xffff) as u16),
                )
            })
            .collect()
    }

    /// Имена запущенных exe (в нижнем регистре).
    pub fn processes() -> Vec<String> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        let mut out = vec![];
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut e = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    let n = e
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(e.szExeFile.len());
                    out.push(String::from_utf16_lossy(&e.szExeFile[..n]).to_lowercase());
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    /// Включена экономия заряда Windows.
    pub fn battery_saver() -> bool {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut st: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
        unsafe { GetSystemPowerStatus(&mut st) != 0 && st.SystemStatusFlag == 1 }
    }

    /// Текущая сеть лимитная (тариф с ограничением, роуминг или превышен лимит) — по данным Windows.
    pub fn metered() -> bool {
        use windows::Networking::Connectivity::{NetworkCostType, NetworkInformation};
        let Ok(profile) = NetworkInformation::GetInternetConnectionProfile() else {
            return false;
        };
        let Ok(cost) = profile.GetConnectionCost() else {
            return false;
        };
        let kind = cost.NetworkCostType().unwrap_or(NetworkCostType::Unknown);
        kind == NetworkCostType::Fixed
            || kind == NetworkCostType::Variable
            || cost.Roaming().unwrap_or(false)
            || cost.OverDataLimit().unwrap_or(false)
    }

    /// Подключённый Wi‑Fi (v0.9): (SSID, BSSID, качество сигнала 0–100, канал, скорость приёма Мбит/с). WlanAPI — без прав
    /// администратора; Wi‑Fi нет или служба WLAN выключена — `None`.
    pub fn wifi() -> Option<(String, String, u32, u32, f64)> {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::NetworkManagement::WiFi::{
            WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST,
            WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle,
            WlanQueryInterface, wlan_interface_state_connected, wlan_intf_opcode_channel_number,
            wlan_intf_opcode_current_connection,
        };
        unsafe {
            let mut ver = 0u32;
            let mut h: HANDLE = std::ptr::null_mut();
            if WlanOpenHandle(2, std::ptr::null(), &mut ver, &mut h) != 0 {
                return None;
            }
            let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            let mut out = None;
            if WlanEnumInterfaces(h, std::ptr::null(), &mut list) == 0 && !list.is_null() {
                let n = (*list).dwNumberOfItems as usize;
                let first = (*list).InterfaceInfo.as_ptr();
                for i in 0..n {
                    let info: &WLAN_INTERFACE_INFO = &*first.add(i);
                    if info.isState != wlan_interface_state_connected {
                        continue;
                    }
                    let (mut size, mut data, mut kind) = (0u32, std::ptr::null_mut(), 0i32);
                    if WlanQueryInterface(
                        h,
                        &info.InterfaceGuid,
                        wlan_intf_opcode_current_connection,
                        std::ptr::null(),
                        &mut size,
                        &mut data,
                        &mut kind,
                    ) != 0
                        || data.is_null()
                    {
                        continue;
                    }
                    let c = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                    let a = &c.wlanAssociationAttributes;
                    let len = (a.dot11Ssid.uSSIDLength as usize).min(32);
                    let ssid = String::from_utf8_lossy(&a.dot11Ssid.ucSSID[..len]).into_owned();
                    let b = a.dot11Bssid;
                    let bssid = format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        b[0], b[1], b[2], b[3], b[4], b[5]
                    );
                    let (signal, rx) = (a.wlanSignalQuality, a.ulRxRate as f64 / 1000.0);
                    WlanFreeMemory(data);
                    let (mut size2, mut data2, mut kind2) = (0u32, std::ptr::null_mut(), 0i32);
                    let mut channel = 0u32;
                    if WlanQueryInterface(
                        h,
                        &info.InterfaceGuid,
                        wlan_intf_opcode_channel_number,
                        std::ptr::null(),
                        &mut size2,
                        &mut data2,
                        &mut kind2,
                    ) == 0
                        && !data2.is_null()
                    {
                        channel = *(data2 as *const u32);
                        WlanFreeMemory(data2);
                    }
                    out = Some((ssid, bssid, signal, channel, rx));
                    break;
                }
                WlanFreeMemory(list as *const _);
            }
            WlanCloseHandle(h, std::ptr::null());
            out
        }
    }

    pub fn best_interface(ip: Ipv4Addr) -> Option<u32> {
        let mut idx = 0u32;
        let dest = u32::from_ne_bytes(ip.octets());
        let r = unsafe { GetBestInterface(dest, &mut idx) };
        (r == 0).then_some(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_vpn_adapters() {
        assert!(vpn_like("happ-tun", "sing-tun"));
        assert!(vpn_like(
            "Ethernet 3",
            "TAP-Windows Adapter V9 for OpenVPN Connect"
        ));
        assert!(!vpn_like("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"));
    }

    #[test]
    fn route_line_says_kind_and_description() {
        // имя адаптера задал не Windows (заказчик: «через Type-C - Local Cable - Sergio», а кабеля нет)
        let a = Adapter {
            name: "Type-C - Local Cable - Sergio".into(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".into(),
            up: true,
            ipv4: vec![],
            vpn_like: false,
            kind: kind_of(71).into(),
        };
        assert_eq!(
            route_line(&a),
            "через Wi‑Fi «Type-C - Local Cable - Sergio», Intel(R) Wi-Fi 6 AX201 160MHz — не VPN, трафик идёт напрямую"
        );
        assert_eq!(kind_of(131), "туннель");
    }

    #[test]
    fn diag_reports_dns_failure_with_hint() {
        let s = Secrets::default();
        let cfg = Settings::embedded();
        let d = diag_url(
            "x",
            "X",
            "http://nonexistent.invalid/",
            AuthKind::None,
            &s,
            &[],
            false,
            false,
            &cfg,
        );
        assert_eq!(d.verdict, "fail");
        assert_eq!(d.steps.last().unwrap().name, "DNS");
        assert!(!d.hint.is_empty());
    }
}
