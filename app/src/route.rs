//! Маршрут v0.6 (`docs/ux/scenarios.md`, прототип `docs/prototypes/flyout-v06.html`): звенья интернет → VPN → офис,
//! статус каждого — по медиане трёх последних проверок (один выпад картину не меняет; в истории — как есть).
//! Виновник — первое звено не в норме; звенья ниже, которые хуже из‑за него, помечаются «из‑за интернета» /
//! «из‑за VPN». Цвет — худшее звено. Пороги — `thresholds` в `settings.json`.

use crate::settings::Thresholds;
use serde::Serialize;

/// Сколько последних проверок сглаживает статус звена.
pub const LAST: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum St {
    Good,
    Warn,
    Bad,
}

fn worst(a: St, b: St) -> St {
    a.max(b)
}

/// Значение звена: медиана последних проверок и сами проверки (для подсказки).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Metric {
    pub value: Option<f64>,
    pub raw: Vec<f64>,
}

impl Metric {
    pub fn from(raw: &[f64]) -> Self {
        let raw: Vec<f64> = raw.iter().rev().take(LAST).rev().copied().collect();
        Self {
            value: median(&raw),
            raw,
        }
    }
}

pub fn median(v: &[f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let n = s.len();
    Some(if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    })
}

/// Сервис офиса в этой проверке.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Svc {
    Up,
    Down,
    AuthFailed,
    /// Вход AD принят на других сервисах, но на этот ресурс нет прав доступа (например, HTTP 403 в SVN).
    NoAccess,
}

pub struct Input<'a> {
    pub inet_mbps: &'a [f64],
    pub inet_ms: &'a [f64],
    pub vpn_ms: &'a [f64],
    pub svn_mbps: &'a [f64],
    /// Цели офиса отвечают через туннель (VPN включён).
    pub vpn_up: bool,
    /// Сервисы офиса: имя, состояние, меряет ли скорость (SVN).
    pub office: &'a [(String, Svc, bool)],
    /// Другие офисные цели (например, GitLab через VPN или Confluence) качают быстро при хорошей задержке VPN → тормозит именно сервер SVN, не VPN.
    pub svn_server_suspect: bool,
    /// Скорости доп. сервисов офиса (например, GitLab): (имя, Мбит/с, via_vpn).
    /// Красят только чип самого сервиса; прямой сервис (`via_vpn == Some(false)`) на оценку VPN и офиса не влияет.
    pub extra_speeds: &'a [(String, f64, Option<bool>)],
}

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub name: String,
    pub st: St,
    /// Словами: «отвечает», «вход AD не принят», «не отвечает», «качает 1,9 Мбит/с — медленно».
    pub what: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Route {
    pub inet: Metric,
    pub inet_ms: Metric,
    pub vpn: Metric,
    pub svn: Metric,
    pub st_inet_speed: St,
    pub st_inet_lat: St,
    pub st_inet: St,
    /// VPN: по задержке; если VPN режет скорость при нормальной задержке — по скорости SVN.
    pub st_vpn: St,
    /// Только задержка VPN (для строк «Задержка VPN»: при виноватом по скорости VPN `st_vpn` — цвет скорости), v0.6.1.
    pub st_vpn_lat: St,
    pub st_svn: St,
    pub st_office: St,
    pub services: Vec<Service>,
    /// Первое звено не в норме: `inet` / `vpn` / `office`; `None` — всё в норме.
    pub cause: Option<&'static str>,
    /// Почему: `speed` / `lat` / `off` / `auth` / `svc`.
    pub why: Option<&'static str>,
    pub because_vpn: Option<&'static str>,
    pub because_office: Option<&'static str>,
    pub color: St,
    pub score: Option<u32>,
    /// Сервисы, не принявшие вход AD.
    pub auth_failed: Vec<String>,
    /// Точка у учётной записи: все приняли вход / один не принял / два и больше.
    pub st_user: St,
    /// Корпоративные сервисы доступны напрямую из офисной сети без VPN (v0.22).
    #[serde(default)]
    pub in_office: bool,
}

fn by_min(v: Option<f64>, good: f64, bad: f64) -> St {
    match v {
        None => St::Good, // не мерили — не виним
        Some(x) if x >= good => St::Good,
        Some(x) if x >= bad => St::Warn,
        Some(_) => St::Bad,
    }
}

fn by_max(v: Option<f64>, good: f64, bad: f64) -> St {
    match v {
        None => St::Good,
        Some(x) if x <= good => St::Good,
        Some(x) if x <= bad => St::Warn,
        Some(_) => St::Bad,
    }
}

fn rank(s: St) -> f64 {
    match s {
        St::Good => 0.0,
        St::Warn => 1.0,
        St::Bad => 2.0,
    }
}

/// Проверяет, сильно ли быстрее другой сервис внутри того же VPN (`alt_vpn_mbps`) по сравнению с SVN:
/// если оба сервиса под VPN просели или скорости похожи — виноват сам VPN (`false`);
/// если другой сервис под VPN держит норму (`>= good_mbps`) и существенно быстрее SVN (`>= 1.5×`, либо уверенно `>= 1.25×` нормы и `>= 1.4×` SVN) — тормозит именно сервер SVN (`true`).
pub fn is_vpn_service_outlier(
    svn_mbps: Option<f64>,
    alt_vpn_mbps: Option<f64>,
    good_mbps: f64,
) -> bool {
    let Some(alt) = alt_vpn_mbps else {
        return false;
    };
    if alt < good_mbps {
        return false;
    }
    match svn_mbps {
        Some(svn) => alt >= svn * 1.5 || (alt >= good_mbps * 1.25 && alt >= svn * 1.4),
        None => true,
    }
}

pub fn evaluate(i: &Input, th: &Thresholds) -> Route {
    let inet = Metric::from(i.inet_mbps);
    let inet_ms = Metric::from(i.inet_ms);
    let vpn = if i.vpn_up {
        Metric::from(i.vpn_ms)
    } else {
        Metric::default()
    };
    let svn = if i.vpn_up {
        Metric::from(i.svn_mbps)
    } else {
        Metric::default()
    };
    let st_inet_speed = by_min(inet.value, th.inet_good_mbps, th.inet_bad_mbps);
    let st_inet_lat = by_max(inet_ms.value, th.inet_lat_warn_ms, th.inet_lat_bad_ms);
    let st_inet = worst(st_inet_speed, st_inet_lat);
    let raw_vpn_lat = if i.vpn_up {
        by_max(vpn.value, th.vpn_good_ms, th.vpn_bad_ms)
    } else {
        St::Bad
    };
    let st_svn = if i.vpn_up {
        by_min(svn.value, th.svn_good_mbps, th.svn_bad_mbps)
    } else {
        St::Bad
    };

    let auth_failed: Vec<String> = i
        .office
        .iter()
        .filter(|(_, s, _)| *s == Svc::AuthFailed)
        .map(|(n, _, _)| n.clone())
        .collect();
    let services: Vec<Service> = i
        .office
        .iter()
        .map(|(name, s, speed)| {
            let extra = i.extra_speeds.iter().find(|(n, _, _)| n == name);
            let (st, what) = match s {
                Svc::AuthFailed => (St::Warn, "вход AD не принят".to_string()),
                Svc::NoAccess => (St::Good, "нет прав (не требуется)".to_string()),
                Svc::Down if !i.vpn_up => (St::Bad, "недоступен без VPN".into()),
                Svc::Down => (St::Bad, "не отвечает".into()),
                Svc::Up if *speed && st_svn != St::Good => (
                    st_svn,
                    format!(
                        "качает {} Мбит/с — медленно",
                        fmt1(svn.value.unwrap_or_default())
                    ),
                ),
                Svc::Up => {
                    if let Some((_, mbps, via_vpn)) = extra {
                        let est = by_min(Some(*mbps), th.svn_good_mbps, th.svn_bad_mbps);
                        if est != St::Good {
                            let suffix = if *via_vpn == Some(false) {
                                " (напрямую)"
                            } else {
                                ""
                            };
                            (
                                est,
                                format!("качает {} Мбит/с — медленно{suffix}", fmt1(*mbps)),
                            )
                        } else {
                            (St::Good, "отвечает".into())
                        }
                    } else {
                        (St::Good, "отвечает".into())
                    }
                }
            };
            Service {
                name: name.clone(),
                st,
                what,
            }
        })
        .collect();
    let up = i
        .office
        .iter()
        .filter(|(_, s, _)| matches!(s, Svc::Up | Svc::NoAccess))
        .count();
    let st_svc = if up == i.office.len() {
        St::Good
    } else if up > 0 || !auth_failed.is_empty() {
        St::Warn
    } else {
        St::Bad
    };
    let st_office = worst(st_svn, st_svc);
    // Не пугаем красным по одной только задержке VPN, если все сервисы офиса отвечают (200 OK)
    // и скорость SVN в норме (≥ svn_good_mbps), пока задержка не запредельная (≤ 1.5× vpn_bad_ms, ~2.25 с).
    let st_vpn_lat = if i.vpn_up
        && raw_vpn_lat == St::Bad
        && st_svc == St::Good
        && st_svn == St::Good
        && vpn.value.is_some_and(|v| v <= th.vpn_bad_ms * 1.5)
    {
        St::Warn
    } else {
        raw_vpn_lat
    };

    let (cause, why) = if st_inet != St::Good {
        (
            Some("inet"),
            Some(if st_inet_lat != St::Good {
                "lat"
            } else {
                "speed"
            }),
        )
    } else if !i.vpn_up {
        (Some("vpn"), Some("off"))
    } else if st_vpn_lat != St::Good {
        (Some("vpn"), Some("lat"))
    } else if st_svn != St::Good {
        if i.svn_server_suspect && st_vpn_lat == St::Good {
            (Some("office"), Some("svn_slow"))
        } else {
            (Some("vpn"), Some("speed"))
        }
    } else if auth_failed.len() >= 2 {
        (Some("office"), Some("auth"))
    } else if st_office != St::Good {
        (Some("office"), Some("svc"))
    } else {
        (None, None)
    };
    let st_vpn = if why == Some("speed") && cause == Some("vpn") {
        worst(st_vpn_lat, st_svn)
    } else {
        st_vpn_lat
    };
    let (because_vpn, because_office) = match cause {
        Some("inet") => (
            (st_vpn != St::Good).then_some("из‑за интернета"),
            (st_office != St::Good).then_some("из‑за интернета"),
        ),
        Some("vpn") => (
            None,
            (st_office != St::Good).then_some(if why == Some("off") {
                "без VPN"
            } else {
                "из‑за VPN"
            }),
        ),
        _ => (None, None),
    };
    let color = worst(st_inet, worst(st_vpn, st_office));
    let score = (i.vpn_up).then(|| {
        let v = vpn.value.unwrap_or(0.0);
        let s = svn.value.unwrap_or(th.svn_good_mbps);
        // каждое звено — один раз: медленный SVN уже красит и VPN, и офис, но в оценку идёт только как SVN
        // (0.6.0 считала его трижды — SVN 1,6 Мбит/с при нормальной задержке давал оценку 1)
        let raw = 99.0
            - rank(st_inet) * 18.0
            - rank(st_vpn_lat) * 20.0
            - rank(st_svn) * 20.0
            - rank(st_svc) * 15.0
            - ((v - th.vpn_good_ms * 0.66) / 20.0).clamp(0.0, 15.0)
            - ((th.svn_good_mbps - s) * 1.5).clamp(0.0, 12.0);
        raw.clamp(1.0, 99.0).round() as u32
    });
    let st_user = match auth_failed.len() {
        0 => St::Good,
        1 => St::Warn,
        _ => St::Bad,
    };
    Route {
        inet,
        inet_ms,
        vpn,
        svn,
        st_inet_speed,
        st_inet_lat,
        st_inet,
        st_vpn,
        st_vpn_lat,
        st_svn,
        st_office,
        services,
        cause,
        why,
        because_vpn,
        because_office,
        color,
        score,
        auth_failed,
        st_user,
        in_office: false,
    }
}

/// Вывод одной строкой — для подсказки иконки в трее (та же логика, что в меню).
pub fn headline(r: &Route, client: &str) -> String {
    match (r.cause, r.why) {
        (Some("inet"), Some("lat")) => "Интернет отвечает с задержкой — VPN не виноват".into(),
        (Some("inet"), Some("wifi")) => "Слабый Wi‑Fi — VPN не виноват".into(),
        (Some("inet"), _) => "Медленный интернет — VPN в порядке".into(),
        (Some("vpn"), Some("off")) => format!("VPN выключен — включите {client}"),
        (Some("vpn"), Some("stall")) => format!("{client} включён, но не пропускает трафик"),
        (Some("vpn"), Some("lat")) => format!("VPN медленный — переподключите {client}"),
        (Some("vpn"), _) => "SVN качает медленно — режет VPN".into(),
        (Some("office"), Some("svn_slow")) => "Сервер SVN отвечает медленно — VPN в порядке".into(),
        (Some("office"), Some("auth")) => "Пароль AD не подошёл — войдите заново".into(),
        (Some("office"), _) => {
            if !r.auth_failed.is_empty()
                && r.services
                    .iter()
                    .filter(|s| s.st != St::Good)
                    .all(|s| r.auth_failed.contains(&s.name))
            {
                format!(
                    "{}: вход AD не принят — войдите заново",
                    r.auth_failed.join(", ")
                )
            } else {
                let bad: Vec<&str> = r
                    .services
                    .iter()
                    .filter(|s| s.st != St::Good && !s.what.starts_with("качает "))
                    .map(|s| s.name.as_str())
                    .collect();
                format!("{} не отвечает — остальное работает", bad.join(", "))
            }
        }
        _ if r.in_office => "Из офиса — можно работать".into(),
        _ => "Можно работать".into(),
    }
}

/// Цифры звеньев одной строкой: «SVN 1,9 Мбит/с · VPN 240 мс · канал 15 Мбит/с» (канал — интернет без VPN).
pub fn numbers(r: &Route) -> String {
    let mut parts = vec![];
    if let Some(s) = r.svn.value {
        parts.push(format!("SVN {} Мбит/с", fmt1(s)));
    }
    if let Some(v) = r.vpn.value {
        parts.push(format!("VPN {v:.0} мс"));
    }
    if let Some(i) = r.inet.value {
        parts.push(format!(
            "канал {} Мбит/с",
            if i < 10.0 { fmt1(i) } else { format!("{i:.0}") }
        ));
    }
    parts.join(" · ")
}

/// Подсказка иконки в трее: несколько строк, не длиннее 127 символов (предел Windows).
pub fn tooltip(lines: &[String]) -> String {
    let mut out = String::new();
    for l in lines.iter().filter(|l| !l.is_empty()) {
        let next = if out.is_empty() {
            l.clone()
        } else {
            format!("{out}\n{l}")
        };
        if next.chars().count() > 127 {
            break;
        }
        out = next;
    }
    out
}

fn fmt1(x: f64) -> String {
    format!("{x:.1}").replace('.', ",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn th() -> Thresholds {
        crate::settings::Settings::embedded().thresholds
    }
    fn office(svn: Svc) -> Vec<(String, Svc, bool)> {
        vec![
            ("Confluence".into(), Svc::Up, false),
            ("Jira".into(), Svc::Up, false),
            ("SVN".into(), svn, true),
        ]
    }

    #[test]
    fn median_of_three_ignores_one_spike() {
        // выпад в последней проверке не меняет картину (регрессия по трём точкам его бы усилила)
        assert_eq!(Metric::from(&[12.1, 11.8, 1.1]).value, Some(11.8));
        assert_eq!(
            Metric::from(&[9.0, 14.0, 9.0, 4.0]).raw,
            vec![14.0, 9.0, 4.0]
        );
    }

    #[test]
    fn slow_svn_with_good_internet_blames_vpn() {
        // лог заказчика 1 ноября: интернет 15 Мбит/с, SVN 1,3–3,4
        let o = office(Svc::Up);
        let r = evaluate(
            &Input {
                inet_mbps: &[15.6, 14.2, 15.0],
                inet_ms: &[94.0, 223.0, 120.0],
                vpn_ms: &[348.0, 223.0, 240.0],
                svn_mbps: &[1.9, 3.4, 1.3],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!((r.cause, r.why), (Some("vpn"), Some("speed")));
        assert_eq!(r.st_svn, St::Bad);
        assert_eq!(r.st_vpn, St::Bad, "звено VPN — цветом того, что оно ломает");
        assert_eq!(r.services[2].st, St::Bad, "у SVN не зелёная точка");
        assert_eq!(r.services[0].st, St::Good);
        assert_eq!(r.because_office, Some("из‑за VPN"));
        let n = r.score.unwrap();
        assert!(
            (35..=60).contains(&n),
            "медленный SVN — красный, но не «1»: {n}"
        );
        // Если GitLab/другой офисный сервис быстрый и задержка VPN в норме — виним сам сервер SVN, не VPN
        let r2 = evaluate(
            &Input {
                inet_mbps: &[50.0],
                inet_ms: &[30.0],
                vpn_ms: &[180.0],
                svn_mbps: &[1.5],
                vpn_up: true,
                office: &o,
                svn_server_suspect: true,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!((r2.cause, r2.why), (Some("office"), Some("svn_slow")));
        assert!(headline(&r2, "Happ").contains("Сервер SVN"));
    }

    #[test]
    fn slow_internet_is_the_cause_and_cascades() {
        let o = office(Svc::Up);
        let r = evaluate(
            &Input {
                inet_mbps: &[4.1, 3.8, 4.4],
                inet_ms: &[70.0, 85.0, 80.0],
                vpn_ms: &[260.0, 280.0, 270.0],
                svn_mbps: &[3.5, 3.2, 3.6],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!((r.cause, r.why), (Some("inet"), Some("speed")));
        assert_eq!(r.st_vpn, St::Good, "VPN не виноват");
        assert_eq!(r.because_office, Some("из‑за интернета"));
        assert_eq!(r.color, St::Warn);
    }

    #[test]
    fn internet_latency_over_a_second_is_orange() {
        let o = office(Svc::Up);
        let r = evaluate(
            &Input {
                inet_mbps: &[20.0],
                inet_ms: &[1200.0, 1350.0, 1100.0],
                vpn_ms: &[1450.0],
                svn_mbps: &[9.0],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!(r.st_inet_lat, St::Warn);
        assert_eq!((r.cause, r.why), (Some("inet"), Some("lat")));
        assert_eq!(r.because_vpn, Some("из‑за интернета"));
    }

    #[test]
    fn vpn_off_and_auth() {
        let o = vec![
            ("Confluence".to_string(), Svc::Down, false),
            ("Jira".into(), Svc::Down, false),
            ("SVN".into(), Svc::Down, true),
        ];
        let r = evaluate(
            &Input {
                inet_mbps: &[48.0],
                inet_ms: &[40.0],
                vpn_ms: &[200.0],
                svn_mbps: &[12.0],
                vpn_up: false,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!((r.cause, r.why), (Some("vpn"), Some("off")));
        assert_eq!(r.color, St::Bad);
        assert!(r.score.is_none());
        let o = vec![
            ("Confluence".to_string(), Svc::AuthFailed, false),
            ("Jira".into(), Svc::AuthFailed, false),
            ("SVN".into(), Svc::Up, true),
        ];
        let r = evaluate(
            &Input {
                inet_mbps: &[48.0],
                inet_ms: &[40.0],
                vpn_ms: &[200.0],
                svn_mbps: &[12.0],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!(r.st_user, St::Bad);
        assert_eq!((r.cause, r.why), (Some("office"), Some("auth")));
    }

    #[test]
    fn all_good() {
        let o = office(Svc::Up);
        let r = evaluate(
            &Input {
                inet_mbps: &[46.0, 52.0, 48.0],
                inet_ms: &[38.0, 41.0, 40.0],
                vpn_ms: &[192.0, 205.0, 198.0],
                svn_mbps: &[13.9, 12.8, 13.5],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!(r.cause, None);
        assert_eq!(r.color, St::Good);
        assert!(r.score.unwrap() >= 90);
    }

    #[test]
    fn direct_slow_gitlab_colors_chip_without_blaming_vpn_or_office() {
        // Лог заказчика 1 декабря: интернет 113 Мбит/с, VPN 125 мс, Confluence 11,9 Мбит/с (через VPN),
        // SVN 4,5 Мбит/с (через VPN), GitLab 2,7 Мбит/с (напрямую без VPN).
        let o = vec![
            ("Confluence".to_string(), Svc::Up, false),
            ("Jira".into(), Svc::Up, false),
            ("SVN".into(), Svc::Up, true),
            ("GitLab".into(), Svc::Up, false),
        ];
        let extra = vec![("GitLab".to_string(), 2.7, Some(false))];
        let r = evaluate(
            &Input {
                inet_mbps: &[113.2],
                inet_ms: &[46.0],
                vpn_ms: &[125.0],
                svn_mbps: &[4.5],
                vpn_up: true,
                office: &o,
                svn_server_suspect: true,
                extra_speeds: &extra,
            },
            &th(),
        );
        assert_eq!((r.cause, r.why), (Some("office"), Some("svn_slow")));
        assert_eq!(r.st_vpn, St::Good);
        assert_eq!(r.services[2].st, St::Warn);
        assert_eq!(
            r.services[3].st,
            St::Warn,
            "чип GitLab отражает его скорость 2,7 Мбит/с"
        );
        assert!(r.services[3].what.contains("2,7 Мбит/с"));
        assert!(r.services[3].what.contains("напрямую"));

        // Когда SVN быстрый, медленный прямой GitLab красит только свой чип — VPN и офис зелёные
        let r_ok = evaluate(
            &Input {
                inet_mbps: &[113.2],
                inet_ms: &[46.0],
                vpn_ms: &[125.0],
                svn_mbps: &[12.0],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &extra,
            },
            &th(),
        );
        assert_eq!(r_ok.cause, None);
        assert_eq!(r_ok.color, St::Good);
        assert_eq!(r_ok.st_vpn, St::Good);
        assert_eq!(r_ok.st_office, St::Good);
        assert_eq!(r_ok.services[3].st, St::Warn);
    }

    #[test]
    fn vpn_gitlab_slow_does_not_masquerade_as_down_in_headline() {
        let o = vec![
            ("Confluence".to_string(), Svc::Up, false),
            ("Jira".into(), Svc::Down, false),
            ("SVN".into(), Svc::Up, true),
            ("GitLab".into(), Svc::Up, false),
        ];
        let extra = vec![("GitLab".to_string(), 2.7, Some(true))];
        let r = evaluate(
            &Input {
                inet_mbps: &[80.0],
                inet_ms: &[30.0],
                vpn_ms: &[110.0],
                svn_mbps: &[12.0],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &extra,
            },
            &th(),
        );
        assert_eq!((r.cause, r.why), (Some("office"), Some("svc")));
        assert_eq!(r.services[3].st, St::Warn);
        assert!(!r.services[3].what.contains("напрямую"));
        assert_eq!(
            headline(&r, "OpenVPN"),
            "Jira не отвечает — остальное работает"
        );
    }

    #[test]
    fn vpn_speed_comparison_separates_vpn_from_single_service() {
        // Реальные замеры заказчика 2 декабря (00:51, 00:56, 01:05, 01:09):
        // 00:51: SVN 1.85, Confluence 2.31 — похожи и оба ниже нормы → виноват VPN
        assert!(!is_vpn_service_outlier(Some(1.85), Some(2.31), 8.0));
        // 00:56: SVN 0.98, Confluence 1.83 — оба красные → виноват VPN
        assert!(!is_vpn_service_outlier(Some(0.98), Some(1.83), 8.0));
        // 01:09: SVN 1.1, Confluence 2.7 — оба просели → виноват VPN
        assert!(!is_vpn_service_outlier(Some(1.1), Some(2.7), 8.0));
        // Похожие скорости возле порога (6.5 vs 8.5, разница 1.31×) → не обвиняем сервер SVN
        assert!(!is_vpn_service_outlier(Some(6.5), Some(8.5), 8.0));
        // 02:24: SVN 6.65 (медиана ~7), Confluence 13.28 (1.99×) → туннель быстрый, виноват сервер SVN
        assert!(is_vpn_service_outlier(Some(6.65), Some(13.28), 8.0));
        assert!(is_vpn_service_outlier(Some(7.0), Some(13.0), 8.0));
        // 01:05: SVN 1.9, Confluence 9.92 — Confluence ≥ 8 и в 5× быстрее → виноват сервер SVN
        assert!(is_vpn_service_outlier(Some(1.9), Some(9.92), 8.0));
        // 21:19: SVN 4.5, Confluence 11.94 — ≥ 8 и 2.65× быстрее → виноват сервер SVN
        assert!(is_vpn_service_outlier(Some(4.5), Some(11.94), 8.0));

        // Единые пороги скорости для SVN и Confluence: в 00:56 оба красные (1.0 и 1.8)
        let o = vec![
            ("Confluence".to_string(), Svc::Up, false),
            ("Jira".into(), Svc::Up, false),
            ("SVN".into(), Svc::Up, true),
        ];
        let extra = vec![("Confluence".to_string(), 1.83, Some(true))];
        let r = evaluate(
            &Input {
                inet_mbps: &[110.0],
                inet_ms: &[40.0],
                vpn_ms: &[140.0],
                svn_mbps: &[0.98],
                vpn_up: true,
                office: &o,
                svn_server_suspect: is_vpn_service_outlier(Some(0.98), Some(1.83), 8.0),
                extra_speeds: &extra,
            },
            &th(),
        );
        assert_eq!((r.cause, r.why), (Some("vpn"), Some("speed")));
        assert_eq!(r.st_vpn, St::Bad);
        assert_eq!(
            r.services[0].st,
            St::Bad,
            "Confluence 1,83 Мбит/с — красный, как и SVN"
        );
        assert_eq!(r.services[2].st, St::Bad);
    }

    #[test]
    fn tray_tooltip_lines_fit_windows_limit() {
        let o = office(Svc::Up);
        let r = evaluate(
            &Input {
                inet_mbps: &[15.0],
                inet_ms: &[100.0],
                vpn_ms: &[240.0],
                svn_mbps: &[1.9],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &th(),
        );
        assert_eq!(
            headline(&r, "OpenVPN Connect"),
            "SVN качает медленно — режет VPN"
        );
        assert_eq!(numbers(&r), "SVN 1,9 Мбит/с · VPN 240 мс · канал 15 Мбит/с");
        let t = tooltip(&[
            "Domini VPN Monitor — 42/99".into(),
            headline(&r, "OpenVPN Connect"),
            numbers(&r),
            "Проверено в 19:36".into(),
            "очень длинная строка, которая уже не влезет в предел Windows и должна быть отброшена целиком".into(),
        ]);
        assert!(t.chars().count() <= 127);
        assert_eq!(t.lines().count(), 4);
    }

    #[test]
    fn elevated_vpn_latency_with_healthy_office_and_fast_svn_is_warn_not_red() {
        // Реальный кейс из лога 2026-12-03 10:51: tcp=736 мс при SVN 13.38 Мбит/с, svn info 122 мс и 200 OK всех сервисов.
        let o = office(Svc::Up);
        let t = th();
        let r_736 = evaluate(
            &Input {
                inet_mbps: &[91.7],
                inet_ms: &[29.0],
                vpn_ms: &[736.0],
                svn_mbps: &[13.38],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &t,
        );
        assert_eq!(r_736.color, St::Warn);
        assert_eq!(r_736.st_vpn_lat, St::Warn);
        assert_eq!((r_736.cause, r_736.why), (Some("vpn"), Some("lat")));

        // Даже 1800 мс (> vpn_bad_ms=1500, но ≤ 1.5×) при живых сервисах и быстром SVN — жёлтый, не красный
        let r_1800 = evaluate(
            &Input {
                inet_mbps: &[91.7],
                inet_ms: &[29.0],
                vpn_ms: &[1800.0],
                svn_mbps: &[13.38],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &t,
        );
        assert_eq!(r_1800.color, St::Warn);
        assert_eq!(r_1800.st_vpn_lat, St::Warn);

        // Но 2500 мс (> 1.5× vpn_bad_ms) или 1800 мс вместе с просадкой SVN (1.5 Мбит/с) — уже красный
        let r_2500 = evaluate(
            &Input {
                inet_mbps: &[91.7],
                inet_ms: &[29.0],
                vpn_ms: &[2500.0],
                svn_mbps: &[13.38],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &t,
        );
        assert_eq!(r_2500.color, St::Bad);

        let r_slow = evaluate(
            &Input {
                inet_mbps: &[91.7],
                inet_ms: &[29.0],
                vpn_ms: &[1800.0],
                svn_mbps: &[1.5],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &t,
        );
        assert_eq!(r_slow.color, St::Bad);
    }

    #[test]
    fn svn_no_access_does_not_degrade_and_in_office_headline() {
        let t = th();
        let o = [
            ("Confluence".to_string(), Svc::Up, false),
            ("Jira".into(), Svc::Up, false),
            ("SVN".into(), Svc::NoAccess, true),
        ];
        let mut r = evaluate(
            &Input {
                inet_mbps: &[250.0],
                inet_ms: &[12.0],
                vpn_ms: &[2.0],
                svn_mbps: &[],
                vpn_up: true,
                office: &o,
                svn_server_suspect: false,
                extra_speeds: &[],
            },
            &t,
        );
        assert_eq!(r.color, St::Good);
        assert!(r.auth_failed.is_empty());
        assert_eq!(r.st_user, St::Good);
        assert_eq!(headline(&r, "Happ"), "Можно работать");

        r.in_office = true;
        assert_eq!(headline(&r, "Happ"), "Из офиса — можно работать");
    }
}
