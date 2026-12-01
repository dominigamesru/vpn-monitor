//! Советы по известным причинам (v0.7, «меньше обращений в поддержку»): по результатам проверки — что сделать
//! самому, до звонка в поддержку. Узоры — из реальных логов: подставной DNS клиента VPN, 401, закрытый для страны
//! сервис, VPN режет скорость при нормальной задержке.

use crate::metrics::Record;
use crate::probe::{Fail, ProbeResult};
use crate::route::Route;
use crate::settings::Role;
use serde::Serialize;

/// Быстрая диагностика «что изменилось» (работало → перестало) по локальной истории проверок.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChangeDiff {
    /// Код причины: `office_vpn_conflict` | `vpn_changed` | `vpn_stopped` | `net_changed` | `same_env_drop`.
    pub kind: &'static str,
    /// Короткое объяснение с временем, сетью и клиентом VPN.
    pub summary: String,
    /// Что сделать прямо сейчас.
    pub action: String,
    pub last_good_ms: i64,
    pub last_good_net: String,
    pub last_good_vpn: String,
    pub now_net: String,
    pub now_vpn: String,
}

fn fmt_hhmm_ms(ms: i64) -> String {
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms.max(0) as u64);
    crate::log::hhmm(ts)
}

fn rec_vpn_name(r: &Record) -> String {
    if let Some(vc) = &r.vc
        && !vc.is_empty()
    {
        if let Some(vp) = &r.vp
            && !vp.is_empty()
        {
            return format!("{vc} · {vp}");
        }
        return vc.clone();
    }
    r.vpn.clone().unwrap_or_default()
}

/// Сравнивает текущую проблемную проверку с последним моментом в истории, когда офис работал стабильно.
/// Возвращает `None`, если сейчас проблем нет или в истории ещё не было рабочих проверок.
pub fn what_changed(
    records: &[Record],
    now_net: &str,
    now_vpn: Option<&str>,
    now_bad: bool,
    now_fake_ip_broken: bool,
) -> Option<ChangeDiff> {
    if !now_bad {
        return None;
    }
    let last_good = records.iter().rev().find(|r| {
        r.b != "novpn"
            && r.b != "offline"
            && r.b != "captive"
            && (r.c == "green" || r.s.is_some_and(|s| s >= 70))
    })?;
    let when = fmt_hhmm_ms(last_good.t);
    let lg_net = last_good.net.clone().unwrap_or_default();
    let lg_vpn = rec_vpn_name(last_good);
    let cur_net = now_net.trim().to_string();
    let cur_vpn = now_vpn.unwrap_or("").trim().to_string();
    let same_net = !lg_net.is_empty() && !cur_net.is_empty() && lg_net == cur_net;

    let (kind, summary, action) = if same_net && lg_vpn.is_empty() && !cur_vpn.is_empty() {
        (
            "office_vpn_conflict",
            format!(
                "В сети «{cur_net}» в {when} всё работало напрямую без VPN, а после включения {cur_vpn} связь пропала."
            ),
            format!(
                "Проверьте {cur_vpn} — возможно, в этой сети корпоративные сервисы работают напрямую без него."
            ),
        )
    } else if same_net && !lg_vpn.is_empty() && !cur_vpn.is_empty() && lg_vpn != cur_vpn {
        (
            "vpn_changed",
            format!(
                "В {when} в сети «{cur_net}» всё работало через {lg_vpn}, а после переключения на {cur_vpn} начались проблемы."
            ),
            format!("Вернитесь на {lg_vpn} или выберите другой сервер VPN."),
        )
    } else if same_net && !lg_vpn.is_empty() && cur_vpn.is_empty() {
        (
            "vpn_stopped",
            format!(
                "В {when} в сети «{cur_net}» офис работал через {lg_vpn}, а сейчас туннель выключен."
            ),
            format!("Включите {lg_vpn}."),
        )
    } else if !lg_net.is_empty() && !cur_net.is_empty() && lg_net != cur_net {
        (
            "net_changed",
            format!(
                "В {when} в сети «{lg_net}» всё работало; проблемы начались после перехода в сеть «{cur_net}»."
            ),
            format!("Причина в новой сети «{cur_net}» — проверьте Wi‑Fi или переподключите VPN."),
        )
    } else if now_fake_ip_broken && !cur_vpn.is_empty() {
        (
            "vpn_stall_fakeip",
            format!(
                "В {when} связь была, а сейчас {cur_vpn} перехватывает трафик (fake-ip), но не пропускает его."
            ),
            format!("Проверьте или перезапустите {cur_vpn}."),
        )
    } else {
        let env_txt = match (cur_net.is_empty(), cur_vpn.is_empty()) {
            (false, false) => format!("в сети «{cur_net}» через {cur_vpn}"),
            (false, true) => format!("в сети «{cur_net}»"),
            (true, false) => format!("через {cur_vpn}"),
            (true, true) => "на этом же подключении".into(),
        };
        (
            "same_env_drop",
            format!(
                "Последний раз всё работало в {when} ({env_txt}) — сеть и клиент VPN не менялись."
            ),
            "Скорее всего, сбой на сервере VPN или у провайдера — попробуйте сменить сервер или подождать пару минут."
                .into(),
        )
    };

    Some(ChangeDiff {
        kind,
        summary,
        action,
        last_good_ms: last_good.t,
        last_good_net: lg_net,
        last_good_vpn: lg_vpn,
        now_net: cur_net,
        now_vpn: cur_vpn,
    })
}

/// Советы по порядку важности; пусто — советовать нечего.
pub fn advice(
    route: Option<&Route>,
    targets: &[ProbeResult],
    client: &str,
    captive: bool,
) -> Vec<String> {
    let mut out = vec![];
    if captive {
        out.push("Откройте браузер и войдите на странице Wi‑Fi (отель, кафе) — до этого VPN не подключится.".into());
        return out;
    }
    let office: Vec<&ProbeResult> = targets
        .iter()
        .filter(|t| matches!(t.role, Some(Role::Light) | Some(Role::Speed)))
        .collect();
    if office.iter().any(|t| {
        t.error
            .as_deref()
            .is_some_and(|e| e.contains("подставной адрес DNS"))
    }) {
        out.push(format!(
            "{client} отдаёт подставной адрес DNS — туннель не пропускает трафик. Отключите и снова подключите профиль."
        ));
    } else if office.iter().all(|t| !t.ok) && office.iter().any(|t| t.fake_ip) && !office.is_empty()
    {
        out.push(format!(
            "{client} перехватывает запросы (fake-ip), но не пропускает трафик — проверьте или перезапустите {client} (особенно если вы в офисе)."
        ));
    }
    let auth: Vec<&str> = office
        .iter()
        .filter(|t| t.fail == Some(Fail::Auth))
        .map(|t| t.name.as_str())
        .collect();
    if !auth.is_empty() {
        out.push(format!(
            "{} не принимает вход — возможно, сменился пароль AD. Войдите заново в «Настройках».",
            auth.join(", ")
        ));
    }
    if let Some(r) = route {
        if r.cause == Some("vpn") && (r.why == Some("speed") || r.why == Some("lat")) {
            // вывод уже говорит «переподключите» — совет о следующем шаге
            out.push(
                "Не помогло переподключение — выберите другой сервер VPN или создайте запрос в поддержку \
                 (вкладка «Настройки»)."
                    .into(),
            );
        }
        if r.cause == Some("inet") {
            out.push(
                "Причина — интернет: подойдите ближе к роутеру, смените сеть или подождите.".into(),
            );
        }
    }
    let closed: Vec<&str> = targets
        .iter()
        .filter(|t| t.role == Some(Role::World) && !t.ok && t.via_vpn == Some(false))
        .filter(|t| {
            t.error
                .as_deref()
                .is_some_and(|e| e.contains("закрыт для вашей страны"))
        })
        .map(|t| t.name.as_str())
        .collect();
    if !closed.is_empty() {
        out.push(format!(
            "{} закрыт напрямую — включите в {client} доступ в мир (весь трафик через VPN).",
            closed.join(", ")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(
        name: &str,
        role: Role,
        ok: bool,
        fail: Option<Fail>,
        err: Option<&str>,
        via: Option<bool>,
    ) -> ProbeResult {
        let mut r = crate::probe::tests_support::result(&name.to_lowercase(), role);
        r.name = name.into();
        r.ok = ok;
        r.reachable = ok;
        r.fail = fail;
        r.error = err.map(str::to_string);
        r.via_vpn = via;
        r
    }

    #[test]
    fn fake_dns_auth_and_closed_world() {
        let targets = vec![
            t(
                "Confluence",
                Role::Light,
                false,
                Some(Fail::Timeout),
                Some(
                    "TCP 1.2.3.4:443 (подставной адрес DNS клиента VPN вроде Happ — туннель не пропускает трафик)",
                ),
                None,
            ),
            t(
                "Jira",
                Role::Light,
                false,
                Some(Fail::Auth),
                Some("401"),
                Some(true),
            ),
            t(
                "Claude",
                Role::World,
                false,
                Some(Fail::Http),
                Some("закрыт для вашей страны (HTTP 403) — нужен VPN в мир"),
                Some(false),
            ),
        ];
        let a = advice(None, &targets, "Happ", false);
        assert!(a[0].contains("подставной адрес DNS") && a[0].contains("Happ"));
        assert!(a.iter().any(|x| x.contains("Jira не принимает вход")));
        assert!(a.iter().any(|x| x.contains("Claude закрыт напрямую")));
    }

    #[test]
    fn captive_first_and_alone() {
        assert_eq!(advice(None, &[], "VPN", true).len(), 1);
    }

    #[test]
    fn what_changed_detects_office_vpn_conflict_and_switches() {
        // Реальный кейс ITS-423 (обезличенный): в офисной сети всё работало без VPN, затем включили сторонний TUN
        let good_office = Record {
            t: 1_796_128_100_000,
            c: "green".into(),
            b: "score".into(),
            s: Some(92),
            net: Some("Office-5G".into()),
            ..Default::default()
        };
        let d = what_changed(
            std::slice::from_ref(&good_office),
            "Office-5G",
            Some("VPN (tun_custom)"),
            true,
            true,
        )
        .unwrap();
        assert_eq!(d.kind, "office_vpn_conflict");
        assert!(d.summary.contains("без VPN") && d.summary.contains("tun_custom"));
        assert!(d.action.contains("Проверьте"));

        // Смена сети
        let d2 = what_changed(
            std::slice::from_ref(&good_office),
            "Hotel-WiFi",
            Some("Happ"),
            true,
            false,
        )
        .unwrap();
        assert_eq!(d2.kind, "net_changed");
        assert!(d2.summary.contains("Office-5G") && d2.summary.contains("Hotel-WiFi"));

        // Когда сейчас всё хорошо — diff не нужен
        assert!(what_changed(&[good_office], "Office-5G", None, false, false).is_none());
    }
}
