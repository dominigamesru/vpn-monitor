//! Метрики в файлах папки установки (R5.2–R5.3, ADR 0002): `metrics_1d.json` — календарные сутки,
//! `metrics_7d.json` — текущий день и 7 полных дней до него. Одна запись — одна проверка.
//! Метаданные (компьютер, пользователь, версия) — один раз в шапке файла (R5.4). Архив по неделям — позже.

use crate::monitor::Snapshot;
use crate::score::{Badge, Color};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetRec {
    /// Цель ответила по сети.
    pub r: bool,
    /// Проба прошла полностью.
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbps: Option<f64>,
    /// Причина провала (`Dns`, `Connect`, `Timeout`, `Auth`, `Http`, `Config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub f: Option<String>,
    /// `true` — трафик к цели идёт мимо VPN («Без ВПН», v0.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nv: Option<bool>,
}

/// Одна проверка.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Record {
    /// Время, мс UNIX.
    pub t: i64,
    /// Цвет светофора: `green` / `yellow` / `red`.
    pub c: String,
    /// Знак: `score` / `novpn` / `weak` / `unknown`.
    pub b: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<u32>,
    /// Задержка в оценке (медиана), мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    /// Скорость в оценке (медиана), Мбит/с.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spd: Option<f64>,
    /// Интернет, Мбит/с — только в проверке, где он мерился.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inet: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stab: Option<f64>,
    #[serde(default)]
    pub tg: BTreeMap<String, TargetRec>,
    /// Клиент VPN (и профиль), v0.4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<String>,
    /// v0.5: задержка до интернета, мс; надбавка VPN, мс; доля канала, 0..1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ilat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<f64>,
    /// v0.9: сеть (SSID или «кабель») — своя норма для каждой сети; тип (`wifi`/`cable`/`phone`); сигнал Wi‑Fi, %;
    /// разброс задержки до офиса, мс (звонок).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jit: Option<f64>,
    /// 0.9.6: клиент VPN отдельно («OpenVPN Connect», «Happ») и куда подключён — профиль
    /// («vpn.dominigames.com [DG_…]») или сервер («45.12.0.7:443»). `vpn` — как раньше, оба вместе.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vp: Option<String>,
    /// 0.9.8: адрес сервера VPN (`IP:порт`) — для админов; `vp` с 0.9.8 — только имя профиля или сервера.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vs: Option<String>,
    /// 0.11.1: версия клиента VPN (`"2.4.1"`) и скорость отдачи интернета (`ul`, Мбит/с).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ul: Option<f64>,
    /// 0.11.5: реальная локация без VPN (`rc` ISO-2, `rci` город) и локация выхода под VPN (`vc_cc`, `vc_ci`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rci: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vc_cc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vc_ci: Option<String>,
    /// 0.15.3: коды сработавших правил диагностики/советов (для пост-анализа, в UI не показываются).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// 0.15.3: тексты выданных советов на этой проверке (для пост-анализа).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adv: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub computer: String,
    pub user: String,
    pub version: String,
    /// Логин AD (R5.4); пусто — не вошли.
    #[serde(default)]
    pub login: String,
    /// Позже — клиент и профиль VPN, город.
    #[serde(default)]
    pub period: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct File {
    meta: Meta,
    records: Vec<Record>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Record {
    pub fn from_snapshot(s: &Snapshot, internet_measured_now: bool) -> Self {
        let v = &s.verdict;
        let c = match v.color {
            Color::Green => "green",
            Color::Yellow => "yellow",
            Color::Red => "red",
            Color::Gray => "gray",
        };
        let b = match v.badge {
            Badge::Score(_) => "score",
            Badge::NoVpn => "novpn",
            Badge::WeakInternet(_) => "weak",
            Badge::Unknown => "unknown",
            Badge::NoInternet => "offline",
            Badge::Captive => "captive",
            Badge::Paused => "paused",
        };
        let tg = s
            .targets
            .iter()
            .map(|r| {
                (
                    r.target_id.clone(),
                    TargetRec {
                        r: r.reachable,
                        ok: r.ok,
                        lat: r.latency_ms.map(round1),
                        mbps: r.mbps.map(round2),
                        f: r.fail.map(|f| format!("{f:?}")),
                        nv: r.via_vpn.map(|v| !v).filter(|nv| *nv),
                    },
                )
            })
            .collect();
        Record {
            t: s.at
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
            c: c.into(),
            b: b.into(),
            s: v.score,
            lat: v.latency.map(round1),
            spd: v.speed.map(round2),
            inet: if internet_measured_now {
                s.internet.as_ref().and_then(|i| i.mbps).map(round2)
            } else {
                None
            },
            stab: v.stability.map(round2),
            tg,
            vpn: s.client.as_ref().map(crate::vpn::Client::key),
            ilat: s.internet_latency_ms.map(round1),
            ovh: s.overhead_ms.map(round1),
            share: s.share.map(round2),
            net: s
                .net
                .as_ref()
                .map(|n| n.name.clone())
                .filter(|n| !n.is_empty()),
            nk: s.net.as_ref().map(|n| n.kind.clone()),
            sig: s.net.as_ref().and_then(|n| n.signal),
            jit: s.call.as_ref().map(|c| c.jitter_ms),
            vc: s.client.as_ref().map(|c| c.name.clone()),
            vp: s
                .client
                .as_ref()
                .and_then(|c| c.place().map(str::to_string)),
            vs: s.client.as_ref().and_then(|c| c.server.clone()),
            vv: s.client.as_ref().and_then(|c| c.version.clone()),
            ul: if internet_measured_now {
                s.internet.as_ref().and_then(|i| i.upload_mbps).map(round2)
            } else {
                None
            },
            rc: None,
            rci: None,
            vc_cc: None,
            vc_ci: None,
            rules: Vec::new(),
            adv: Vec::new(),
        }
    }

    pub fn with_geo(
        mut self,
        real_cc: Option<String>,
        real_city: Option<String>,
        vpn_cc: Option<String>,
        vpn_city: Option<String>,
    ) -> Self {
        self.rc = real_cc.filter(|s| !s.is_empty());
        self.rci = real_city.filter(|s| !s.is_empty());
        if self.b != "novpn" && self.b != "offline" && self.b != "captive" {
            self.vc_cc = vpn_cc.filter(|s| !s.is_empty());
            self.vc_ci = vpn_city.filter(|s| !s.is_empty());
        }
        self
    }

    pub fn with_advice(mut self, rules: Vec<String>, adv: Vec<String>) -> Self {
        self.rules = rules;
        self.adv = adv;
        self
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// История проверок в памяти (текущий день + 30 полных) и запись файлов `metrics_1d.json`, `metrics_7d.json`, `metrics_30d.json`.
pub struct Store {
    dir: PathBuf,
    meta: Meta,
    pub records: Vec<Record>,
}

/// Начало местных суток (мс UNIX), в которые попадает `t_ms`.
pub fn local_day_start(t_ms: i64) -> i64 {
    let off = crate::log::local_offset_secs() * 1000;
    let day = 86_400_000;
    (t_ms + off).div_euclid(day) * day - off
}

impl Store {
    /// Загружает историю из `metrics_30d.json`, а при первом запуске после обновления — из `metrics_7d.json`.
    pub fn open(dir: &Path, meta: Meta) -> Self {
        let records = ["metrics_30d.json", "metrics_7d.json"]
            .iter()
            .find_map(|name| {
                std::fs::read_to_string(dir.join(name))
                    .ok()
                    .and_then(|t| serde_json::from_str::<File>(&t).ok())
                    .map(|f| f.records)
            })
            .unwrap_or_default();
        let mut s = Store {
            dir: dir.to_path_buf(),
            meta,
            records,
        };
        s.trim(now_ms());
        s
    }

    fn trim(&mut self, now: i64) {
        let from = local_day_start(now) - 30 * 86_400_000;
        self.records.retain(|r| r.t >= from);
    }

    /// Добавляет проверку и переписывает `metrics_1d.json`, `metrics_7d.json` и `metrics_30d.json`.
    pub fn push(&mut self, rec: Record) -> Result<(), String> {
        let now = rec.t;
        self.records.push(rec);
        self.trim(now);
        self.flush(now)
    }

    fn flush(&self, now: i64) -> Result<(), String> {
        let today = local_day_start(now);
        let day: Vec<Record> = self
            .records
            .iter()
            .filter(|r| r.t >= today)
            .cloned()
            .collect();
        let week_from = today - 7 * 86_400_000;
        let week: Vec<Record> = self
            .records
            .iter()
            .filter(|r| r.t >= week_from)
            .cloned()
            .collect();
        self.write("metrics_1d.json", "сутки", day)?;
        self.write("metrics_7d.json", "сегодня и 7 полных дней", week)?;
        self.write(
            "metrics_30d.json",
            "сегодня и 30 полных дней",
            self.records.clone(),
        )
    }

    /// Дополняет свежую последнюю запись (до 60 с) геолокацией, если фоновый GeoIP-запрос завершился сразу после проверки.
    pub fn backfill_latest_geo(
        &mut self,
        real_cc: Option<&str>,
        real_city: Option<&str>,
        vpn_cc: Option<&str>,
        vpn_city: Option<&str>,
    ) {
        let now = now_ms();
        let Some(last) = self.records.last_mut() else {
            return;
        };
        if now - last.t > 60_000 {
            return;
        }
        let mut changed = false;
        if last.rc.is_none()
            && let Some(cc) = real_cc.filter(|s| !s.is_empty())
        {
            last.rc = Some(cc.to_string());
            changed = true;
        }
        if last.rci.is_none()
            && let Some(ci) = real_city.filter(|s| !s.is_empty())
        {
            last.rci = Some(ci.to_string());
            changed = true;
        }
        if last.b != "novpn" && last.b != "offline" && last.b != "captive" {
            if last.vc_cc.is_none()
                && let Some(cc) = vpn_cc.filter(|s| !s.is_empty())
            {
                last.vc_cc = Some(cc.to_string());
                changed = true;
            }
            if last.vc_ci.is_none()
                && let Some(ci) = vpn_city.filter(|s| !s.is_empty())
            {
                last.vc_ci = Some(ci.to_string());
                changed = true;
            }
        }
        if changed {
            let t = last.t;
            let _ = self.flush(t);
        }
    }

    fn write(&self, name: &str, period: &str, records: Vec<Record>) -> Result<(), String> {
        let mut meta = self.meta.clone();
        meta.period = period.into();
        let text = serde_json::to_string(&File { meta, records }).map_err(|e| e.to_string())?;
        let path = self.dir.join(name);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Логин AD для шапки файлов (после входа или выхода в окне).
    pub fn set_login(&mut self, login: &str) {
        self.meta.login = login.into();
    }

    /// Своя норма (v0.4): медианы задержки и скорости за `baseline_days` по проверкам, когда VPN работал. Пока
    /// проверок меньше `baseline_min_samples` — нормы нет, оценка идёт по абсолютным порогам.
    /// Норма своя для каждого клиента и профиля VPN (`client` — «Happ / Lisbon»); пока по нему мало проверок —
    /// общая.
    pub fn baseline(
        &self,
        th: &crate::settings::Thresholds,
        client: Option<&str>,
    ) -> Option<crate::score::Baseline> {
        self.baseline_for(th, client, None, &BTreeMap::new())
    }

    /// Своя норма (v0.9): сначала по сети и клиенту VPN, потом по сети, по клиенту, по всем — что набрало
    /// `baseline_min_samples`. «Забытая» сеть (`forgot`: сеть → мс) не учитывает свои записи до забывания.
    pub fn baseline_for(
        &self,
        th: &crate::settings::Thresholds,
        client: Option<&str>,
        net: Option<&str>,
        forgot: &BTreeMap<String, i64>,
    ) -> Option<crate::score::Baseline> {
        let from = now_ms() - th.baseline_days as i64 * 86_400_000;
        let all: Vec<&Record> = self
            .records
            .iter()
            .filter(|r| r.t >= from && r.b == "score")
            .filter(|r| {
                match (
                    r.net.as_deref(),
                    r.net.as_deref().and_then(|n| forgot.get(n)),
                ) {
                    (Some(_), Some(at)) => r.t > *at,
                    _ => true,
                }
            })
            .collect();
        let of_net: Vec<&Record> = net
            .map(|n| {
                all.iter()
                    .copied()
                    .filter(|r| r.net.as_deref() == Some(n))
                    .collect()
            })
            .unwrap_or_default();
        let net_samples = of_net.len();
        fn by_client<'a>(v: &[&'a Record], client: Option<&str>) -> Vec<&'a Record> {
            client
                .map(|c| {
                    v.iter()
                        .copied()
                        .filter(|r| r.vpn.as_deref() == Some(c))
                        .collect()
                })
                .unwrap_or_default()
        }
        let enough = |v: &Vec<&Record>| v.len() >= th.baseline_min_samples;
        let (ok, used_client, used_net) = {
            let nc = by_client(&of_net, client);
            if enough(&nc) {
                (nc, client.map(str::to_string), net.map(str::to_string))
            } else if enough(&of_net) {
                (of_net, None, net.map(str::to_string))
            } else {
                let c = by_client(&all, client);
                if enough(&c) {
                    (c, client.map(str::to_string), None)
                } else {
                    (all, None, None)
                }
            }
        };
        let med = |mut v: Vec<f64>, min: usize| -> Option<f64> {
            if v.len() < min {
                return None;
            }
            v.sort_by(|a, b| a.total_cmp(b));
            Some(v[v.len() / 2])
        };
        let n = th.baseline_min_samples;
        let lat = med(ok.iter().filter_map(|r| r.lat).collect(), n);
        let spd = med(ok.iter().filter_map(|r| r.spd).collect(), n);
        let ovh = med(ok.iter().filter_map(|r| r.ovh).collect(), n);
        let share = med(ok.iter().filter_map(|r| r.share).collect(), n);
        // интернет мерится реже — хватит 5 замеров
        let inet = med(ok.iter().filter_map(|r| r.inet).collect(), 5);
        (lat.is_some() || spd.is_some() || ovh.is_some() || share.is_some()).then_some(
            crate::score::Baseline {
                latency_ms: lat,
                speed_mbps: spd,
                samples: ok.len(),
                overhead_ms: ovh,
                share,
                client: used_client,
                net: used_net,
                net_samples,
                inet_mbps: inet,
            },
        )
    }

    /// Записи с момента `from_ms`.
    pub fn since(&self, from_ms: i64) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| r.t >= from_ms)
            .cloned()
            .collect()
    }
}

/// Статистика по сети за неделю (v0.9) — раздел «Ваши сети» и описание запроса в Jira.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NetStat {
    pub name: String,
    pub kind: String,
    pub checks: usize,
    pub last_ms: i64,
    pub inet_mbps: Option<f64>,
    pub vpn_ms: Option<f64>,
    pub svn_mbps: Option<f64>,
    pub signal: Option<u32>,
    /// Доля проверок «плохо» (красный), 0..1.
    pub bad: f64,
}

/// Сети из записей: по каждой — сколько проверок, медианы, доля «плохо»; свежие первыми.
pub fn networks(records: &[Record]) -> Vec<NetStat> {
    let mut by: BTreeMap<String, Vec<&Record>> = BTreeMap::new();
    for r in records {
        if let Some(n) = r.net.as_deref().filter(|n| !n.is_empty()) {
            by.entry(n.to_string()).or_default().push(r);
        }
    }
    let med = |mut v: Vec<f64>| -> Option<f64> {
        if v.is_empty() {
            return None;
        }
        v.sort_by(|a, b| a.total_cmp(b));
        Some(v[v.len() / 2])
    };
    let mut out: Vec<NetStat> = by
        .into_iter()
        .map(|(name, rs)| NetStat {
            kind: rs
                .iter()
                .rev()
                .find_map(|r| r.nk.clone())
                .unwrap_or_default(),
            checks: rs.len(),
            last_ms: rs.iter().map(|r| r.t).max().unwrap_or(0),
            inet_mbps: med(rs.iter().filter_map(|r| r.inet).collect()),
            vpn_ms: med(rs.iter().filter_map(|r| r.lat).collect()),
            svn_mbps: med(rs.iter().filter_map(|r| r.spd).collect()),
            signal: med(rs.iter().filter_map(|r| r.sig.map(f64::from)).collect()).map(|v| v as u32),
            bad: rs.iter().filter(|r| r.c == "red").count() as f64 / rs.len() as f64,
            name,
        })
        .collect();
    out.sort_by_key(|n| std::cmp::Reverse(n.last_ms));
    out
}

/// Те же сети текстом — для описания запроса в Jira.
pub fn networks_text(list: &[NetStat]) -> String {
    let f = |v: Option<f64>, u: &str| {
        v.map(|x| format!("{x:.1} {u}"))
            .unwrap_or_else(|| "—".into())
    };
    let mut out = vec![
        "Сети за неделю (сеть, тип, проверок, интернет, VPN, SVN, сигнал, плохо):".to_string(),
    ];
    for n in list {
        out.push(format!(
            "- {} ({}): {}, интернет {}, VPN {}, SVN {}, сигнал {}, плохо {:.0}%",
            n.name,
            if n.kind.is_empty() { "?" } else { &n.kind },
            n.checks,
            f(n.inet_mbps, "Мбит/с"),
            f(n.vpn_ms, "мс"),
            f(n.svn_mbps, "Мбит/с"),
            n.signal
                .map(|s| format!("{s}%"))
                .unwrap_or_else(|| "—".into()),
            n.bad * 100.0
        ));
    }
    out.join("\n")
}

/// 0.11.1: сводка по клиентам VPN из истории (название, версия, профиль) — для отчёта в поддержку.
#[derive(Debug, Clone, Serialize)]
pub struct VpnClientStat {
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    pub checks: usize,
    pub bad: f64,
    pub vpn_ms: Option<f64>,
    pub svn_mbps: Option<f64>,
}

pub fn vpn_clients_summary(records: &[Record]) -> Vec<VpnClientStat> {
    #[derive(Default)]
    struct Acc {
        checks: usize,
        bad: usize,
        lats: Vec<f64>,
        spds: Vec<f64>,
        server: Option<String>,
    }
    let mut map: BTreeMap<(String, Option<String>, Option<String>), Acc> = BTreeMap::new();
    for r in records {
        let Some(vc) = r.vc.as_deref().or(r.vpn.as_deref()) else {
            continue;
        };
        let key = (vc.to_string(), r.vv.clone(), r.vp.clone());
        let a = map.entry(key).or_default();
        a.checks += 1;
        if r.c == "red" {
            a.bad += 1;
        }
        if let Some(l) = r.lat {
            a.lats.push(l);
        }
        if let Some(s) = r.spd {
            a.spds.push(s);
        }
        // 0.15.5: эфемерные локальные порты вида `UDP:55355` (OpenVPN UDP) меняются при каждом переподключении
        // и не являются адресом сервера — не склеиваем всю неделю под случайным первым портом.
        if a.server.is_none()
            && let Some(vs) = r.vs.as_deref()
            && !vs.starts_with("UDP:")
        {
            a.server = Some(vs.to_string());
        }
    }
    let mut out: Vec<VpnClientStat> = map
        .into_iter()
        .map(|((client, version, profile), a)| VpnClientStat {
            client,
            version,
            profile,
            server: a.server,
            checks: a.checks,
            bad: (a.bad as f64 / a.checks.max(1) as f64 * 100.0).round() / 100.0,
            vpn_ms: crate::route::median(&a.lats).map(round1),
            svn_mbps: crate::route::median(&a.spds).map(round2),
        })
        .collect();
    out.sort_by(|a, b| b.checks.cmp(&a.checks).then(a.client.cmp(&b.client)));
    out
}

pub fn vpn_clients_text(stats: &[VpnClientStat]) -> String {
    if stats.is_empty() {
        return String::new();
    }
    let mut out = vec!["Клиенты VPN за 7 дней:".to_string()];
    let f = |v: Option<f64>, u: &str| {
        v.map(|x| format!("{x:.1} {u}"))
            .unwrap_or_else(|| "—".into())
    };
    for s in stats {
        let mut label = s.client.clone();
        if let Some(v) = &s.version {
            label.push_str(&format!(" v{v}"));
        }
        if let Some(p) = &s.profile {
            label.push_str(&format!(" · профиль «{p}»"));
        } else if let Some(srv) = &s.server {
            label.push_str(&format!(" · сервер {srv}"));
        }
        out.push(format!(
            "  {} ({} пров.): задержка {}, SVN {}, плохо {:.0}%",
            label,
            s.checks,
            f(s.vpn_ms, "мс"),
            f(s.svn_mbps, "Мбит/с"),
            s.bad * 100.0
        ));
    }
    out.join("\n")
}

/// Сводка по одной гео-точке (реальной или через VPN) за период.
#[derive(Debug, Clone, Serialize)]
pub struct GeoPlaceStat {
    pub country_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    pub checks: usize,
    pub share_pct: u32,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// Географическая сводка за период (для Jira и `diagnostics.json`): реальные страны (вкл. поездки) и страны выхода через VPN.
#[derive(Debug, Clone, Serialize)]
pub struct GeoSummary {
    pub total_checks: usize,
    pub real_places: Vec<GeoPlaceStat>,
    pub vpn_places: Vec<GeoPlaceStat>,
    pub no_vpn_checks: usize,
}

fn collect_places(
    items: impl Iterator<Item = (String, Option<String>, i64)>,
    denom: usize,
) -> Vec<GeoPlaceStat> {
    struct Acc {
        checks: usize,
        first_ms: i64,
        last_ms: i64,
    }
    let mut map: BTreeMap<(String, Option<String>), Acc> = BTreeMap::new();
    for (cc, city, t) in items {
        let key = (cc, city);
        map.entry(key)
            .and_modify(|a| {
                a.checks += 1;
                a.first_ms = a.first_ms.min(t);
                a.last_ms = a.last_ms.max(t);
            })
            .or_insert(Acc {
                checks: 1,
                first_ms: t,
                last_ms: t,
            });
    }
    let d = denom.max(1) as f64;
    let mut out: Vec<GeoPlaceStat> = map
        .into_iter()
        .map(|((country_code, city), a)| GeoPlaceStat {
            country_code,
            city,
            checks: a.checks,
            share_pct: ((a.checks as f64 / d) * 100.0).round() as u32,
            first_ms: a.first_ms,
            last_ms: a.last_ms,
        })
        .collect();
    out.sort_by(|a, b| {
        b.checks
            .cmp(&a.checks)
            .then(a.country_code.cmp(&b.country_code))
    });
    out
}

pub fn geo_summary(records: &[Record]) -> GeoSummary {
    let total_checks = records.len();
    let real_total = records.iter().filter(|r| r.rc.is_some()).count();
    let real_places = collect_places(
        records
            .iter()
            .filter_map(|r| r.rc.as_ref().map(|cc| (cc.clone(), r.rci.clone(), r.t))),
        real_total,
    );
    let vpn_total = records
        .iter()
        .filter(|r| r.b != "novpn" && r.vc_cc.is_some())
        .count();
    let vpn_places = collect_places(
        records.iter().filter_map(|r| {
            if r.b == "novpn" {
                return None;
            }
            r.vc_cc
                .as_ref()
                .map(|cc| (cc.clone(), r.vc_ci.clone(), r.t))
        }),
        vpn_total,
    );
    let no_vpn_checks = records.iter().filter(|r| r.b == "novpn").count();
    GeoSummary {
        total_checks,
        real_places,
        vpn_places,
        no_vpn_checks,
    }
}

fn short_date_ru(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let local_s = ms / 1000 + crate::log::local_offset_secs();
    let (_, m, d, _, _, _) = crate::log::civil(local_s);
    const MON: [&str; 12] = [
        "янв", "фев", "мар", "апр", "май", "июн", "июл", "авг", "сен", "окт", "ноя", "дек",
    ];
    let mn = MON
        .get((m.saturating_sub(1)) as usize)
        .copied()
        .unwrap_or("");
    format!("{d} {mn}")
}

fn fmt_place(p: &GeoPlaceStat, with_dates: bool) -> String {
    let name = match &p.city {
        Some(ci) if !ci.is_empty() => format!("{} {ci}", p.country_code),
        _ => p.country_code.clone(),
    };
    if with_dates && p.first_ms > 0 && p.last_ms > 0 {
        let d0 = short_date_ru(p.first_ms);
        let d1 = short_date_ru(p.last_ms);
        let span = if d0 == d1 {
            d0
        } else {
            format!("{d0} – {d1}")
        };
        format!("{name} — {}% ({} пров., {span})", p.share_pct, p.checks)
    } else {
        format!("{name} — {}% ({} пров.)", p.share_pct, p.checks)
    }
}

/// Текстовая сводка для Jira за 7 дней: реальные страны (вкл. поездки), страны выхода через VPN и клиенты VPN.
pub fn geo_and_vpn_text(records: &[Record]) -> String {
    let g = geo_summary(records);
    let clients = vpn_clients_summary(records);
    if g.real_places.is_empty() && g.vpn_places.is_empty() && clients.is_empty() {
        return String::new();
    }
    let mut out = vec![format!(
        "География и VPN за 7 дней ({} пров.):",
        g.total_checks
    )];
    if !g.real_places.is_empty() {
        let show_dates = g.real_places.len() > 1;
        let list: Vec<String> = g
            .real_places
            .iter()
            .map(|p| fmt_place(p, show_dates))
            .collect();
        out.push(format!("  Реальная локация (без VPN): {}", list.join(", ")));
    }
    if !g.vpn_places.is_empty() || g.no_vpn_checks > 0 {
        let mut parts: Vec<String> = g.vpn_places.iter().map(|p| fmt_place(p, false)).collect();
        if g.no_vpn_checks > 0 {
            let pct =
                ((g.no_vpn_checks as f64 / g.total_checks.max(1) as f64) * 100.0).round() as u32;
            parts.push(format!("без VPN — {pct}% ({} пров.)", g.no_vpn_checks));
        }
        out.push(format!("  Страны выхода через VPN: {}", parts.join("; ")));
    }
    if !clients.is_empty() {
        let vpn_total: usize = clients.iter().map(|c| c.checks).sum::<usize>().max(1);
        out.push("  Клиенты VPN:".into());
        let f = |v: Option<f64>, u: &str| {
            v.map(|x| format!("{x:.1} {u}"))
                .unwrap_or_else(|| "—".into())
        };
        for s in &clients {
            let mut label = s.client.clone();
            if let Some(v) = &s.version {
                label.push_str(&format!(" v{v}"));
            }
            if let Some(p) = &s.profile {
                label.push_str(&format!(" · профиль «{p}»"));
            } else if let Some(srv) = &s.server {
                label.push_str(&format!(" · сервер {srv}"));
            }
            let share = ((s.checks as f64 / vpn_total as f64) * 100.0).round() as u32;
            out.push(format!(
                "    {} — {}% ({} пров.): задержка {}, SVN {}, плохо {:.0}%",
                label,
                share,
                s.checks,
                f(s.vpn_ms, "мс"),
                f(s.svn_mbps, "Мбит/с"),
                s.bad * 100.0
            ));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(t: i64) -> Record {
        Record {
            t,
            c: "green".into(),
            b: "score".into(),
            s: Some(80),
            lat: Some(180.0),
            spd: Some(3.0),
            inet: None,
            stab: None,
            tg: BTreeMap::new(),
            vpn: None,
            ilat: None,
            ovh: None,
            share: None,
            net: None,
            nk: None,
            sig: None,
            jit: None,
            vc: None,
            vp: None,
            vs: None,
            vv: None,
            ul: None,
            rc: None,
            rci: None,
            vc_cc: None,
            vc_ci: None,
            rules: Vec::new(),
            adv: Vec::new(),
        }
    }

    #[test]
    fn baseline_per_network_and_forget() {
        let th = crate::settings::Settings::embedded().thresholds;
        let now = now_ms();
        let meta = Meta {
            computer: "PC".into(),
            user: "u".into(),
            version: "0".into(),
            login: String::new(),
            period: String::new(),
        };
        let dir = std::env::temp_dir().join(format!("vpnmon-net-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = Store::open(&dir, meta);
        for i in 0..80 {
            let mut r = rec(now - i * 60_000);
            r.net = Some("Rykov_5G".into());
            r.spd = Some(12.0);
            st.records.push(r);
            let mut r = rec(now - i * 60_000 - 30_000);
            r.net = Some("Rykov_2G".into());
            r.spd = Some(3.0);
            st.records.push(r);
        }
        let b = st
            .baseline_for(&th, None, Some("Rykov_5G"), &BTreeMap::new())
            .unwrap();
        assert_eq!(
            (b.speed_mbps, b.net.as_deref(), b.net_samples),
            (Some(12.0), Some("Rykov_5G"), 80)
        );
        // новая сеть — норма общая, проверок в сети 0 («здесь вы впервые»)
        let b = st
            .baseline_for(&th, None, Some("Hotel_Lisboa"), &BTreeMap::new())
            .unwrap();
        assert_eq!((b.net, b.net_samples), (None, 0));
        // «Забыть сеть» — её старые записи не в счёт
        let forgot = BTreeMap::from([("Rykov_5G".to_string(), now + 1)]);
        assert_eq!(
            st.baseline_for(&th, None, Some("Rykov_5G"), &forgot)
                .unwrap()
                .net_samples,
            0
        );
    }

    #[test]
    fn networks_stats() {
        let now = now_ms();
        let mut v = vec![];
        for i in 0..10 {
            let mut r = rec(now - i * 60_000);
            r.net = Some("Rykov_2G".into());
            r.nk = Some("wifi".into());
            r.sig = Some(30 + i as u32);
            if i < 4 {
                r.c = "red".into();
            }
            v.push(r);
        }
        let mut r = rec(now - 86_400_000);
        r.net = Some("кабель".into());
        v.push(r);
        let n = networks(&v);
        assert_eq!(
            (n[0].name.as_str(), n[0].checks, n[0].kind.as_str()),
            ("Rykov_2G", 10, "wifi")
        );
        assert!((n[0].bad - 0.4).abs() < 1e-9);
        assert_eq!(n[1].name, "кабель");
        assert!(networks_text(&n).contains("Rykov_2G (wifi): 10"));
    }

    #[test]
    fn baseline_needs_enough_samples() {
        let meta = Meta {
            computer: "PC".into(),
            user: "u".into(),
            version: "0".into(),
            login: String::new(),
            period: String::new(),
        };
        let dir = std::env::temp_dir().join(format!("vpnmon-base-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = Store::open(&dir, meta);
        let th = crate::settings::Settings::embedded().thresholds;
        let now = now_ms();
        for i in 0..10 {
            st.records.push(rec(now - i * 60_000));
        }
        assert!(st.baseline(&th, None).is_none(), "10 проверок — мало");
        for i in 10..100 {
            st.records.push(rec(now - i * 60_000));
        }
        let b = st.baseline(&th, None).unwrap();
        assert_eq!(b.latency_ms, Some(180.0));
        assert_eq!(b.speed_mbps, Some(3.0));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn writes_day_and_week_and_trims() {
        let dir = std::env::temp_dir().join(format!("vpnmon-metrics-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let meta = Meta {
            computer: "PC".into(),
            user: "u".into(),
            version: "0".into(),
            login: String::new(),
            period: String::new(),
        };
        let mut st = Store::open(&dir, meta.clone());
        let now = now_ms();
        st.records.push(rec(now - 35 * 86_400_000)); // старше 30 дней — уйдёт
        st.records.push(rec(now - 12 * 86_400_000)); // в 30d, но не в 7d
        st.records.push(rec(now - 2 * 86_400_000)); // в 7d и 30d
        st.push(rec(now)).unwrap();
        assert_eq!(st.records.len(), 3);
        let st2 = Store::open(&dir, meta);
        assert_eq!(st2.records.len(), 3, "история читается из metrics_30d.json");
        let day: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("metrics_1d.json")).unwrap())
                .unwrap();
        let week: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("metrics_7d.json")).unwrap())
                .unwrap();
        let month: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("metrics_30d.json")).unwrap())
                .unwrap();
        assert_eq!(day["records"].as_array().unwrap().len(), 1);
        assert_eq!(week["records"].as_array().unwrap().len(), 2);
        assert_eq!(month["records"].as_array().unwrap().len(), 3);
        assert_eq!(day["meta"]["computer"], "PC");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Все JSON обратно совместимы: файл старой версии (без новых полей) и файл будущей (с незнакомыми) читаются.
    #[test]
    fn metrics_files_are_backward_and_forward_compatible() {
        let old = r#"{"meta":{"computer":"PC","user":"u","version":"0.2.0","period":"сутки"},
            "records":[{"t":1,"c":"green","b":"score","s":80,"tg":{"svn":{"r":true,"ok":true}}}]}"#;
        let f: File = serde_json::from_str(old).unwrap();
        assert_eq!(f.meta.login, "");
        let future = r#"{"meta":{"computer":"PC","user":"u","version":"9.0.0","login":"x","city":"Lisbon"},
            "records":[{"t":1,"c":"green","b":"newbadge","vpn_client":"Happ","tg":{}}],"extra":1}"#;
        assert!(serde_json::from_str::<File>(future).is_ok());
    }

    #[test]
    fn day_start_is_before_or_equal() {
        let t = now_ms();
        let d = local_day_start(t);
        assert!(d <= t && t - d < 86_400_000);
    }

    #[test]
    fn vpn_clients_summary_groups_by_client_version_profile() {
        let mut r1 = rec(1);
        r1.vc = Some("Happ".into());
        r1.vv = Some("2.4.1".into());
        r1.vp = Some("AUTO VPN".into());
        r1.vs = Some("198.51.100.10:2221".into());
        r1.spd = Some(14.0);
        let mut r2 = rec(2);
        r2.vc = Some("Happ".into());
        r2.vv = Some("2.4.1".into());
        r2.vp = Some("AUTO VPN".into());
        r2.spd = Some(16.0);
        let mut r3 = rec(3);
        r3.vc = Some("OpenVPN Connect".into());
        r3.vv = Some("3.5.0".into());
        r3.vp = Some("DG_Office".into());
        r3.vs = Some("UDP:63422".into());
        r3.c = "red".into();
        r3.spd = Some(1.5);
        let stats = vpn_clients_summary(&[r1, r2, r3]);
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].client, "Happ");
        assert_eq!(stats[0].version.as_deref(), Some("2.4.1"));
        assert_eq!(stats[0].server.as_deref(), Some("198.51.100.10:2221"));
        assert_eq!(stats[0].checks, 2);
        assert_eq!(stats[0].svn_mbps, Some(15.0));
        assert_eq!(stats[1].client, "OpenVPN Connect");
        assert_eq!(
            stats[1].server, None,
            "эфемерный локальный UDP-порт не пишем как сервер"
        );
        assert_eq!(stats[1].bad, 1.0);
        let text = vpn_clients_text(&stats);
        assert!(text.contains("Happ v2.4.1") && text.contains("OpenVPN Connect v3.5.0"));
    }

    #[test]
    fn geo_and_vpn_summary_tracks_travel_and_vpn_countries() {
        let day = 86_400_000i64;
        let base = 1_764_000_000_000i64;
        let mut r1 = rec(base);
        r1.rc = Some("PT".into());
        r1.rci = Some("Lisbon".into());
        r1.vc_cc = Some("DE".into());
        r1.vc_ci = Some("Frankfurt".into());
        r1.vc = Some("Happ".into());
        r1.vv = Some("4.7.2".into());
        r1.vp = Some("DE-02".into());

        let mut r2 = rec(base + 2 * day);
        r2.rc = Some("ES".into());
        r2.rci = Some("Madrid".into());
        r2.vc_cc = Some("NL".into());
        r2.vc_ci = Some("Amsterdam".into());
        r2.vc = Some("Happ".into());
        r2.vv = Some("4.7.2".into());
        r2.vp = Some("NL-01".into());

        let mut r3 = rec(base + 3 * day);
        r3.b = "novpn".into();
        r3.c = "red".into();
        r3.rc = Some("ES".into());
        r3.rci = Some("Madrid".into());

        let g = geo_summary(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(g.total_checks, 3);
        assert_eq!(g.real_places.len(), 2);
        assert_eq!(g.real_places[0].country_code, "ES");
        assert_eq!(g.real_places[0].checks, 2);
        assert_eq!(g.real_places[1].country_code, "PT");
        assert_eq!(g.vpn_places.len(), 2);
        assert_eq!(g.no_vpn_checks, 1);

        let txt = geo_and_vpn_text(&[r1, r2, r3]);
        assert!(txt.contains("Реальная локация (без VPN)"));
        assert!(txt.contains("PT Lisbon") && txt.contains("ES Madrid"));
        assert!(txt.contains("DE Frankfurt") && txt.contains("NL Amsterdam"));
        assert!(txt.contains("без VPN"));
        assert!(txt.contains("Happ v4.7.2"));
    }
}
