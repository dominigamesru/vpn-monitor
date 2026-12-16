//! Контекст сети (v0.9, `docs/specs/v0.9-context.md`): через что сотрудник в интернете — Wi‑Fi (сигнал, диапазон),
//! кабель, телефон (хотспот, лимит); какая это сеть — для своей нормы у каждой сети; можно ли звонить (разброс
//! задержки и потери); сколько займёт 1 ГБ из SVN. Здесь — чистые функции; чтение Windows — в `win`.

use serde::{Deserialize, Serialize};

/// Сеть сейчас. Имя сети (SSID) остаётся на машине сотрудника — в историю и отчёт для поддержки, никуда больше.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Net {
    /// `wifi` / `cable` / `phone` / `unknown`.
    pub kind: String,
    /// Имя для нормы: SSID для Wi‑Fi и телефона, «кабель» для проводной сети.
    pub name: String,
    /// Wi‑Fi: качество сигнала 0–100 (Windows), диапазон «2,4 ГГц» / «5 ГГц» / «6 ГГц», скорость Wi‑Fi, Мбит/с.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub band: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_mbps: Option<f64>,
    /// Лимитная сеть (Windows) — проверки без скачивания.
    #[serde(default)]
    pub metered: bool,
    /// MAC точки доступа Wi‑Fi (для стабильного кеша города; остаётся только локально).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bssid: String,
    /// Стабильный отпечаток сети (`wifi:SSID|BSSID` или `cable:GW`) — ключ кеша города.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
}

/// Порог слабого сигнала, % (заказчик 2026-11-02: «годится»).
pub const WEAK_SIGNAL: u32 = 40;

/// Wi‑Fi слабый: сигнал ниже порога. Скорость связи с роутером не учитываем (0.9.5, заказчик): Windows показывает
/// согласованную скорость, а не реальную — она «погоды не делает» и сбивала с толку.
pub fn weak_wifi(net: &Net, _inet_mbps: Option<f64>) -> bool {
    net.kind == "wifi" && net.signal.is_some_and(|s| s < WEAK_SIGNAL)
}

/// Диапазон по номеру канала Wi‑Fi: 1–14 — 2,4 ГГц, 32–177 — 5 ГГц (6 ГГц Windows здесь не различает).
pub fn band_of(channel: u32) -> &'static str {
    match channel {
        1..=14 => "2,4 ГГц",
        32..=177 => "5 ГГц",
        _ => "",
    }
}

/// Хотспот телефона: iPhone (`/28`: `172.20.10.2`–`.14`, шлюз `172.20.10.1`), Android Wi‑Fi (`192.168.43.x`),
/// Android USB (`192.168.42.x`) или имя сети. Проверка шлюза и диапазона `/28` защищает от корпоративных сетей
/// вроде `172.20.8.0/21` (шлюз `172.20.8.1`, клиент `172.20.10.96`).
pub fn phone_hotspot_with_gw(ipv4: &[String], gateway: Option<&str>, ssid: &str) -> bool {
    let s = ssid.to_lowercase();
    let by_name = s.contains("iphone")
        || s.contains("android")
        || s.contains("galaxy")
        || s.contains("samsung")
        || s.contains("redmi")
        || s.contains("poco")
        || s.contains("pixel")
        || s.contains("xiaomi")
        || s.contains("oneplus")
        || s.contains("realme")
        || s.contains("oppo")
        || s.contains("vivo")
        || s.contains("nothing")
        || s.contains("tecno")
        || s.contains("infinix")
        || s.contains("honor")
        || s.contains("huawei")
        || s.contains("hotspot");
    if by_name {
        return true;
    }
    let gw = gateway.map(str::trim).filter(|g| !g.is_empty());
    ipv4.iter().any(|a| {
        if let Some(rest) = a.strip_prefix("172.20.10.") {
            let in_iphone_28 = rest.parse::<u8>().is_ok_and(|n| (2..=14).contains(&n));
            in_iphone_28 && gw.is_none_or(|g| g == "172.20.10.1")
        } else if a.starts_with("192.168.43.") {
            gw.is_none_or(|g| g.starts_with("192.168.43."))
        } else if a.starts_with("192.168.42.") {
            gw.is_none_or(|g| g.starts_with("192.168.42."))
        } else {
            false
        }
    })
}

/// Хотспот телефона без сведений о шлюзе (совместимость).
pub fn phone_hotspot(ipv4: &[String], ssid: &str) -> bool {
    phone_hotspot_with_gw(ipv4, None, ssid)
}

/// Звонок по задержкам серии пингов (мс; `None` — не ответил): медианный разброс соседних замеров и потери, %.
/// В 0.14.0 джиттер считается медианой (устойчив к одиночному выбросу), а сырые мс сохраняются в `samples_ms`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Call {
    pub jitter_ms: f64,
    pub loss_pct: f64,
    /// `good` — звонок пойдёт, `warn` — лучше без видео, `bad` — связь рвётся.
    pub st: String,
    /// Сырые задержки серии (мс, `None` — таймаут), для прозрачной диагностики в логе, MCP и `#admin`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples_ms: Vec<Option<f64>>,
}

pub fn call_quality(pings: &[Option<f64>]) -> Option<Call> {
    if pings.len() < 4 {
        return None;
    }
    let ok: Vec<f64> = pings.iter().flatten().copied().collect();
    let loss = 100.0 * (pings.len() - ok.len()) as f64 / pings.len() as f64;
    let jitter = if ok.len() > 1 {
        let mut diffs: Vec<f64> = ok.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        diffs.sort_by(|a, b| a.total_cmp(b));
        let n = diffs.len();
        if n % 2 == 1 {
            diffs[n / 2]
        } else {
            (diffs[n / 2 - 1] + diffs[n / 2]) / 2.0
        }
    } else {
        0.0
    };
    let st = if loss > 10.0 || jitter > 150.0 || (jitter > 120.0 && loss > 0.0) {
        "bad"
    } else if loss > 2.0 || jitter > 40.0 {
        "warn"
    } else {
        "good"
    };
    let samples_ms: Vec<Option<f64>> = pings
        .iter()
        .map(|p| p.map(|v| (v * 10.0).round() / 10.0))
        .collect();
    Some(Call {
        jitter_ms: (jitter * 10.0).round() / 10.0,
        loss_pct: (loss * 10.0).round() / 10.0,
        st: st.into(),
        samples_ms,
    })
}

/// Сколько минут займёт 1 ГБ при скорости SVN, Мбит/с (1 ГБ = 8192 Мбит).
pub fn minutes_per_gb(svn_mbps: f64) -> Option<f64> {
    (svn_mbps > 0.05).then(|| 8192.0 / svn_mbps / 60.0)
}

/// Баблы под вердиктом в меню (0.9.11) — те же правила, что в `flyout.html` (`ctxRow`): (ключ, текст, почему).
/// Нужны для лога «повесил / снял и почему».
pub fn bubbles(
    net: &Net,
    call: Option<&Call>,
    svn_mbps: Option<f64>,
    usual_svn_mbps: Option<f64>,
    in_office: bool,
) -> Vec<(&'static str, String, String)> {
    let mut out = vec![];
    if in_office {
        out.push((
            "office",
            "Из офиса".into(),
            "корпоративные сервисы доступны напрямую из офисной сети без VPN".into(),
        ));
    }
    if weak_wifi(net, None) {
        out.push((
            "wifi",
            format!("слабый Wi‑Fi {}%", net.signal.unwrap_or(0)),
            format!("сигнал {}% < {WEAK_SIGNAL}%", net.signal.unwrap_or(0)),
        ));
    } else if net.kind == "phone" || net.metered {
        out.push((
            "net",
            if net.kind == "phone" {
                "через телефон"
            } else {
                "лимитная сеть"
            }
            .into(),
            if net.kind == "phone" {
                "адрес или имя сети — хотспот телефона".into()
            } else {
                "Windows отмечает сеть как лимитную".into()
            },
        ));
    }
    if let Some(c) = call.filter(|c| c.st != "good") {
        let raw = if c.samples_ms.is_empty() {
            String::new()
        } else {
            let s: Vec<String> = c
                .samples_ms
                .iter()
                .map(|x| x.map_or_else(|| "×".into(), |v| format!("{v:.0}")))
                .collect();
            format!(", замеры: [{}] мс", s.join(", "))
        };
        out.push((
            "call",
            if c.st == "warn" {
                "лучше без видео"
            } else {
                "связь рвётся"
            }
            .into(),
            format!(
                "потери {:.1}%, медианный разброс задержки {:.0} мс{} ({} TCP до интернета)",
                c.loss_pct,
                c.jitter_ms,
                raw,
                c.samples_ms.len().max(8)
            ),
        ));
    }
    if let (Some(now), Some(usual)) = (svn_mbps, usual_svn_mbps)
        && let (Some(a), Some(b)) = (minutes_per_gb(now), minutes_per_gb(usual))
        && a > 2.0 * b
    {
        out.push((
            "gb",
            format!("1 ГБ ≈ {a:.0} мин"),
            format!("SVN {now:.1} Мбит/с — вдвое медленнее обычных {usual:.1}"),
        ));
    }
    out
}

/// Есть ли среди адаптеров реальный (не виртуальный Hyper-V/WSL/VMware) поднятый кабель Ethernet.
pub fn has_physical_cable(adapters: &[crate::diag::Adapter]) -> bool {
    adapters.iter().any(|a| {
        a.up && !a.vpn_like
            && a.kind.starts_with("кабель")
            && !crate::diag::is_virtual_switch(&a.name, &a.description)
    })
}

/// Сеть сейчас — по Windows: приоритет активному физическому маршруту по умолчанию (кабель > Wi‑Fi), хотспот, лимит.
#[cfg(windows)]
pub fn current() -> Net {
    let adapters = crate::diag::adapters();
    let ipv4: Vec<String> = adapters
        .iter()
        .filter(|a| a.up && !a.vpn_like && !crate::diag::is_virtual_switch(&a.name, &a.description))
        .flat_map(|a| a.ipv4.clone())
        .collect();
    let metered = crate::diag::win::metered();
    let phys = crate::diag::physical_gateway();
    let phys_gw = phys.as_ref().map(|(_, gw, _)| gw.as_str());
    // Если активный физический маршрут по умолчанию — кабель (Ethernet), он главнее фонового Wi‑Fi!
    if let Some((_, gw, a)) = &phys
        && a.kind.starts_with("кабель")
    {
        let phone = phone_hotspot_with_gw(&a.ipv4, Some(gw.as_str()), &a.name);
        return Net {
            kind: if phone { "phone" } else { "cable" }.into(),
            name: if phone {
                "телефон (USB)".into()
            } else {
                format!("кабель: {gw}")
            },
            metered,
            fingerprint: format!("cable:{gw}"),
            ..Default::default()
        };
    }
    if let Some((ssid, bssid, signal, channel, rx)) = crate::diag::win::wifi() {
        let phone = phone_hotspot_with_gw(&ipv4, phys_gw, &ssid);
        let fp = if bssid.is_empty() || bssid == "00:00:00:00:00:00" {
            format!("wifi:{ssid}")
        } else {
            format!("wifi:{ssid}|{bssid}")
        };
        return Net {
            kind: if phone { "phone" } else { "wifi" }.into(),
            name: ssid,
            signal: Some(signal),
            band: band_of(channel).into(),
            link_mbps: (rx > 0.0).then_some(rx),
            metered,
            bssid,
            fingerprint: fp,
        };
    }
    // 0.15.5: виртуальные коммутаторы Hyper-V / WSL не считаются реальным кабелем (убирает фантомную сеть «кабель» в офлайне)
    let cable = has_physical_cable(&adapters);
    let gw_name = phys
        .as_ref()
        .map(|(_, gw, _)| format!("кабель: {gw}"))
        .unwrap_or_else(|| "кабель".into());
    let gw_fp = phys
        .as_ref()
        .map(|(_, gw, _)| format!("cable:{gw}"))
        .unwrap_or_default();
    Net {
        kind: if phone_hotspot_with_gw(&ipv4, phys_gw, "") {
            "phone"
        } else if cable {
            "cable"
        } else {
            "unknown"
        }
        .into(),
        name: if cable { gw_name } else { String::new() },
        metered,
        fingerprint: gw_fp,
        ..Default::default()
    }
}

#[cfg(not(windows))]
pub fn current() -> Net {
    Net::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_wifi_by_signal_or_link() {
        let mut n = Net {
            kind: "wifi".into(),
            name: "Rykov_2G".into(),
            signal: Some(32),
            band: "2,4 ГГц".into(),
            link_mbps: Some(26.0),
            metered: false,
            ..Default::default()
        };
        assert!(weak_wifi(&n, Some(3.1)));
        n.signal = Some(82);
        n.link_mbps = Some(433.0);
        assert!(!weak_wifi(&n, Some(15.0)));
        n.link_mbps = Some(20.0); // скорость связи с роутером не в счёт — сигнал хороший
        assert!(!weak_wifi(&n, Some(15.0)));
        n.signal = Some(32);
        n.kind = "cable".into();
        assert!(!weak_wifi(&n, Some(15.0)));
        assert_eq!(band_of(6), "2,4 ГГц");
        assert_eq!(band_of(44), "5 ГГц");
    }

    #[test]
    fn bubbles_with_reasons() {
        // лог заказчика 03.11: одна потеря из 8 TCP — бабл «связь рвётся» и почему
        let call = call_quality(&[
            Some(1.0),
            Some(2.0),
            None,
            Some(1.0),
            Some(1.0),
            Some(2.0),
            Some(1.0),
            Some(1.0),
        ])
        .unwrap();
        let wifi = Net {
            kind: "wifi".into(),
            name: "Home".into(),
            signal: Some(80),
            ..Default::default()
        };
        let b = bubbles(&wifi, Some(&call), Some(10.0), Some(10.0), false);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].0, "call");
        assert_eq!(b[0].1, "связь рвётся");
        assert!(b[0].2.contains("потери 12.5%"));
        let b_office = bubbles(&wifi, None, Some(10.0), Some(10.0), true);
        assert_eq!(b_office.len(), 1);
        assert_eq!(b_office[0].0, "office");
        assert_eq!(b_office[0].1, "Из офиса");
        let weak = Net {
            signal: Some(30),
            ..wifi
        };
        let b = bubbles(&weak, None, Some(2.0), Some(10.0), false);
        assert_eq!(
            b.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec!["wifi", "gb"]
        );
    }

    #[test]
    fn hotspot_and_call_and_forecast() {
        assert!(phone_hotspot(&["172.20.10.3".into()], "Home"));
        assert!(phone_hotspot_with_gw(
            &["172.20.10.3".into()],
            Some("172.20.10.1"),
            "Home"
        ));
        // Офисный Wi‑Fi DominiGames-5.0 (172.20.8.0/21, шлюз 172.20.8.1, клиент 172.20.10.96) — не телефон!
        assert!(!phone_hotspot_with_gw(
            &["172.20.10.96".into()],
            Some("172.20.8.1"),
            "DominiGames-5.0"
        ));
        assert!(!phone_hotspot_with_gw(
            &["172.20.10.5".into()],
            Some("172.20.8.1"),
            "DominiGames-5.0"
        ));
        assert!(!phone_hotspot(&["172.20.10.96".into()], "DominiGames-5.0"));
        assert!(phone_hotspot(&[], "iPhone Сергея"));
        // Реальный кейс заказчика (01.12.2026): хотспот POCO F7 Pro
        assert!(phone_hotspot(
            &["10.208.33.136".into()],
            "Sergio POCO F7 Pro"
        ));
        assert!(phone_hotspot(&[], "OnePlus 13"));
        assert!(!phone_hotspot(&["192.168.1.5".into()], "Rykov_5G"));
        let good =
            call_quality(&[Some(50.0), Some(52.0), Some(49.0), Some(51.0), Some(50.0)]).unwrap();
        assert_eq!(good.st, "good");
        // Реальный кейс заказчика (01.12.2026): 1 разовый спайк +360 мс при 0% потерь не должен давать «связь рвётся»!
        let spike = call_quality(&[
            Some(160.0),
            Some(160.0),
            Some(520.0),
            Some(160.0),
            Some(160.0),
            Some(160.0),
            Some(160.0),
            Some(160.0),
        ])
        .unwrap();
        assert_eq!(spike.st, "good");
        assert_eq!(spike.samples_ms.len(), 8);
        // Реальный живой замер на POCO-хотспоте к 1.1.1.1
        let poco_live = call_quality(&[
            Some(54.4),
            Some(48.1),
            Some(37.2),
            Some(36.3),
            Some(25.2),
            Some(67.0),
            Some(34.7),
            Some(32.6),
        ])
        .unwrap();
        assert_eq!(poco_live.st, "good");
        let bad = call_quality(&[Some(50.0), Some(180.0), None, Some(40.0), Some(200.0)]).unwrap();
        assert_eq!(bad.st, "bad");
        assert!(call_quality(&[Some(1.0)]).is_none());
        // SVN 12,4 Мбит/с — 1 ГБ ≈ 11 мин; 1,9 — ≈ 72 мин (лог заказчика)
        assert_eq!(minutes_per_gb(12.4).unwrap().round(), 11.0);
        assert_eq!(minutes_per_gb(1.9).unwrap().round(), 72.0);
    }

    #[test]
    fn virtual_switches_are_not_detected_as_physical_cable() {
        // Обезличенный кейс ITS-425: при выключенном Wi-Fi подняты только Hyper-V Default Switch и WSL
        let only_virtual = vec![
            crate::diag::Adapter {
                name: "vEthernet (Default Switch)".into(),
                description: "Hyper-V Virtual Ethernet Adapter".into(),
                kind: "кабель (Ethernet)".into(),
                ipv4: vec!["172.30.48.1".into()],
                up: true,
                vpn_like: false,
            },
            crate::diag::Adapter {
                name: "vEthernet (WSL (Hyper-V firewall))".into(),
                description: "Hyper-V Virtual Ethernet Adapter #2".into(),
                kind: "кабель (Ethernet)".into(),
                ipv4: vec!["172.27.192.1".into()],
                up: true,
                vpn_like: false,
            },
        ];
        assert!(!has_physical_cable(&only_virtual));

        // Внешний коммутатор Hyper-V (vEthernet (External)) — рабочий Ethernet-мост на ВМ.
        let external_vm = vec![crate::diag::Adapter {
            name: "vEthernet (External)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            kind: "кабель (Ethernet)".into(),
            ipv4: vec!["192.168.102.33".into()],
            up: true,
            vpn_like: false,
        }];
        assert!(has_physical_cable(&external_vm));

        let mut with_real = only_virtual;
        with_real.push(crate::diag::Adapter {
            name: "Ethernet".into(),
            description: "Realtek PCIe GbE Family Controller".into(),
            kind: "кабель (Ethernet)".into(),
            ipv4: vec!["192.168.1.42".into()],
            up: true,
            vpn_like: false,
        });
        assert!(has_physical_cable(&with_real));
    }
}
