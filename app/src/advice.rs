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
    strip_vpn_version(r.vpn.as_deref().unwrap_or(""))
}

/// Убирает версию клиента (`v3.9.0`, `v4.7.2.636`) из метки VPN-клиента перед сравнением.
fn strip_vpn_version(s: &str) -> String {
    s.split(" · ")
        .map(str::trim)
        .filter(|part| {
            !part.is_empty()
                && !(part.starts_with('v')
                    && part.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Один выданный совет вместе с кодом сработавшего правила (для лога и метрик пост-анализа).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AdviceItem {
    pub rule: &'static str,
    pub text: String,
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
    let lg_vpn = strip_vpn_version(&rec_vpn_name(last_good));
    let cur_net = now_net.trim().to_string();
    let cur_vpn = strip_vpn_version(now_vpn.unwrap_or(""));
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

/// Порог длительности просадки скорости/задержки VPN (мин), после которого уместно советовать сменить сервер или
/// написать в поддержку. Кратковременные лаги (< 30 мин) отражаются цифрами/цветом, но не вызывают паники.
pub const SUPPORT_ADVICE_MIN_MINUTES: u64 = 30;

/// Сколько минут подряд длится текущая не-зелёная просадка (жёлтый/красный) по истории проверок.
/// Возвращает `0`, если предыдущая проверка была зелёной или история пустая.
pub fn degraded_minutes(records: &[Record], now_ms: i64, now_degraded: bool) -> u64 {
    if !now_degraded {
        return 0;
    }
    let mut earliest_bad: Option<i64> = None;
    for r in records.iter().rev() {
        let is_good = r.b != "novpn" && r.b != "offline" && r.b != "captive" && r.c == "green";
        if is_good {
            break;
        }
        earliest_bad = Some(r.t);
    }
    match earliest_bad {
        Some(t0) if now_ms > t0 => ((now_ms - t0) / 60_000) as u64,
        _ => 0,
    }
}

/// Советы по порядку важности; пусто — советовать нечего.
/// Совместимая обёртка без фильтра сети, длительности просадки и видимых нейросетей.
pub fn advice(
    route: Option<&Route>,
    targets: &[ProbeResult],
    client: &str,
    captive: bool,
) -> Vec<String> {
    advice_with_context(
        route,
        targets,
        client,
        captive,
        None,
        None,
        SUPPORT_ADVICE_MIN_MINUTES,
    )
}

/// Советы с полным контекстом (v0.14): учитывают тип сети (`wifi`/`cable`/`phone`), список видимых нейросетей
/// и длительность текущей деградации `degraded_for_min` (порог 30 мин, без упоминания числа минут в тексте совета).
pub fn advice_with_context(
    route: Option<&Route>,
    targets: &[ProbeResult],
    client: &str,
    captive: bool,
    net_kind: Option<&str>,
    visible_world_ids: Option<&[String]>,
    degraded_for_min: u64,
) -> Vec<String> {
    advice_detailed_with_context(
        route,
        targets,
        client,
        captive,
        net_kind,
        visible_world_ids,
        degraded_for_min,
    )
    .into_iter()
    .map(|x| x.text)
    .collect()
}

/// Советы вместе с кодами сработавших правил (v0.15.3 — для лога и структурированных метрик пост-анализа).
pub fn advice_detailed_with_context(
    route: Option<&Route>,
    targets: &[ProbeResult],
    client: &str,
    captive: bool,
    net_kind: Option<&str>,
    visible_world_ids: Option<&[String]>,
    degraded_for_min: u64,
) -> Vec<AdviceItem> {
    let mut out = vec![];
    if captive {
        out.push(AdviceItem {
            rule: "captive_portal",
            text: "Откройте браузер и войдите на странице Wi‑Fi (отель, кафе) — до этого VPN не подключится.".into(),
        });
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
        out.push(AdviceItem {
            rule: "fake_dns",
            text: format!(
                "{client} отдаёт подставной адрес DNS — туннель не пропускает трафик. Отключите и снова подключите профиль."
            ),
        });
    } else if office.iter().all(|t| !t.ok) && office.iter().any(|t| t.fake_ip) && !office.is_empty()
    {
        out.push(AdviceItem {
            rule: "fake_ip_stall",
            text: format!(
                "{client} перехватывает запросы (fake-ip), но не пропускает трафик — проверьте или перезапустите {client} (особенно если вы в офисе)."
            ),
        });
    }
    let other_office_ok = office.iter().any(|t| t.target_id != "svn" && t.ok);
    let auth: Vec<&str> = office
        .iter()
        .filter(|t| {
            t.fail == Some(Fail::Auth)
                && !(t.target_id == "svn" && t.http_status == Some(403) && other_office_ok)
        })
        .map(|t| t.name.as_str())
        .collect();
    if !auth.is_empty() {
        out.push(AdviceItem {
            rule: "auth_failed",
            text: format!(
                "{} не принимает вход — возможно, сменился пароль AD. Войдите заново в «Настройках».",
                auth.join(", ")
            ),
        });
    }
    if let Some(r) = route {
        if r.cause == Some("vpn")
            && (r.why == Some("speed") || r.why == Some("lat"))
            && degraded_for_min >= SUPPORT_ADVICE_MIN_MINUTES
        {
            // Порог 30 мин оставляем для защиты от коротких лагов, но длительность в минутах в тексте не пишем.
            out.push(AdviceItem {
                rule: "vpn_slow_persistent",
                text: "Попробуйте переподключить VPN или выбрать другой сервер.".into(),
            });
        }
        if r.cause == Some("inet") {
            let (rule, msg) = match net_kind {
                Some("cable") => (
                    "inet_slow_cable",
                    "Причина — интернет: проверьте кабель, роутер или провайдера (VPN не виноват).",
                ),
                Some("phone") => (
                    "inet_slow_phone",
                    "Причина — мобильный интернет: сигнал нестабилен, по возможности перейдите на Wi‑Fi.",
                ),
                _ => (
                    "inet_slow_wifi",
                    "Причина — интернет: подойдите ближе к роутеру, переключитесь на 5 ГГц или подождите.",
                ),
            };
            out.push(AdviceItem {
                rule,
                text: msg.into(),
            });
        }
    }
    let closed: Vec<&str> = targets
        .iter()
        .filter(|t| t.role == Some(Role::World) && !t.ok && t.via_vpn == Some(false))
        .filter(|t| {
            t.target_id.starts_with("custom_")
                || visible_world_ids.is_none_or(|vis| vis.iter().any(|id| id == &t.target_id))
        })
        .filter(|t| {
            t.error
                .as_deref()
                .is_some_and(|e| e.contains("закрыт для вашей страны"))
        })
        .map(|t| t.name.as_str())
        .collect();
    if !closed.is_empty() {
        out.push(AdviceItem {
            rule: "world_geo_blocked",
            text: format!(
                "{} закрыт напрямую — включите VPN для мира (например, Happ).",
                closed.join(", ")
            ),
        });
    }
    out
}

/// Совет при конфликте ≥ 2 одновременно запущенных VPN-клиентов (кейсы ITS-432, ITS-433, ITS-435):
/// показываем только когда есть сбой VPN или предупреждение по «Миру», чтобы не шуметь в норме.
pub fn multi_vpn_advice(
    route: Option<&Route>,
    world_warning: Option<&str>,
    running_vpn_names: &[&str],
) -> Option<String> {
    if running_vpn_names.len() < 2 {
        return None;
    }
    let has_vpn_issue = route.is_some_and(|r| r.cause == Some("vpn"))
        || world_warning.is_some_and(|w| !w.trim().is_empty());
    if !has_vpn_issue {
        return None;
    }
    Some(format!(
        "Запущено несколько VPN-клиентов ({}) — закройте лишние, чтобы они не конфликтовали за маршруты Windows.",
        running_vpn_names.join(", ")
    ))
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

    #[test]
    fn support_advice_waits_30_min_and_respects_visible_world_and_net_kind() {
        let now = 1_796_136_000_000i64;
        // Просадка длится 10 мин — не паникуем
        let short_recs = vec![
            Record {
                t: now - 25 * 60_000,
                c: "green".into(),
                b: "score".into(),
                ..Default::default()
            },
            Record {
                t: now - 10 * 60_000,
                c: "yellow".into(),
                b: "score".into(),
                ..Default::default()
            },
        ];
        assert_eq!(degraded_minutes(&short_recs, now, true), 10);
        // Просадка длится 35 мин — пора советовать смену сервера / поддержку
        let long_recs = vec![
            Record {
                t: now - 50 * 60_000,
                c: "green".into(),
                b: "score".into(),
                ..Default::default()
            },
            Record {
                t: now - 35 * 60_000,
                c: "yellow".into(),
                b: "score".into(),
                ..Default::default()
            },
            Record {
                t: now - 15 * 60_000,
                c: "yellow".into(),
                b: "score".into(),
                ..Default::default()
            },
        ];
        assert_eq!(degraded_minutes(&long_recs, now, true), 35);

        let th = crate::settings::Settings::embedded().thresholds;
        let r_vpn_slow = crate::route::evaluate(
            &crate::route::Input {
                inet_mbps: &[100.0],
                inet_ms: &[30.0],
                vpn_ms: &[150.0],
                svn_mbps: &[5.0],
                vpn_up: true,
                office: &[("SVN".into(), crate::route::Svc::Up, true)],
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th,
        );
        let ds_closed = t(
            "DeepSeek",
            Role::World,
            false,
            Some(Fail::Http),
            Some("закрыт для вашей страны (HTTP 403) — нужен VPN в мир"),
            Some(false),
        );
        let vis = vec!["chatgpt".into(), "claude".into(), "gemini".into()];
        // 10 мин просадки + скрытый DeepSeek → никаких панических советов!
        let a_short = advice_with_context(
            Some(&r_vpn_slow),
            std::slice::from_ref(&ds_closed),
            "OpenVPN",
            false,
            Some("phone"),
            Some(&vis),
            10,
        );
        assert!(
            a_short.is_empty(),
            "не ждали советов при 10 мин лаге: {a_short:?}"
        );
        // 35 мин просадки → совет про переподключение / смену сервера появился (без упоминания минут и без поддержки)
        let a_long = advice_detailed_with_context(
            Some(&r_vpn_slow),
            &[ds_closed],
            "OpenVPN",
            false,
            Some("phone"),
            Some(&vis),
            35,
        );
        assert!(
            a_long
                .iter()
                .any(|x| x.rule == "vpn_slow_persistent" && x.text.contains("другой сервер"))
        );
        assert!(
            a_long
                .iter()
                .all(|x| !x.text.contains("поддержк") && !x.text.contains("мин"))
        );
    }

    #[test]
    fn what_changed_ignores_vpn_client_version() {
        let prev = Record {
            t: 1_796_161_860_000,
            c: "green".into(),
            b: "score".into(),
            s: Some(90),
            net: Some("Sergio POCO F7 Pro".into()),
            vc: Some("OpenVPN Connect".into()),
            ..Default::default()
        };
        let d = what_changed(
            std::slice::from_ref(&prev),
            "Sergio POCO F7 Pro",
            Some("OpenVPN Connect · v3.9.0"),
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            d.kind, "same_env_drop",
            "версия VPN-клиента не должна считаться сменой VPN: {d:?}"
        );
        assert_eq!(d.now_vpn, "OpenVPN Connect");
    }

    #[test]
    fn multi_vpn_advice_triggers_only_on_issue_with_two_plus_clients() {
        let two = ["Happ", "AmneziaVPN"];
        // В норме без предупреждений не шумим
        assert!(multi_vpn_advice(None, None, &two).is_none());
        // При world_warning (кейс ITS-433) — советуем закрыть лишний VPN
        let tip =
            multi_vpn_advice(None, Some("ChatGPT, Claude идут напрямую без Happ"), &two).unwrap();
        assert!(tip.contains("Happ") && tip.contains("AmneziaVPN"));
        // С одним VPN совета нет
        assert!(
            multi_vpn_advice(None, Some("ChatGPT идёт напрямую без Happ"), &["Happ"]).is_none()
        );
    }
}
