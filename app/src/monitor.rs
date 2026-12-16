//! Проверка: пробы ко всем целям (параллельно) и итог — вердикт светофора. Общая для трея и `--check`.

use crate::probe::{self, ProbeResult};
use crate::score::{self, History, Verdict};
use crate::secrets::Secrets;
use crate::settings::{Role, Settings};
use crate::{info, warn};
use std::collections::{HashMap, VecDeque};
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

/// Срез: последние результаты и вердикт — то, что видно в меню трея.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub at: SystemTime,
    /// Последний результат по каждой цели (в порядке настроек).
    pub targets: Vec<ProbeResult>,
    pub internet: Option<ProbeResult>,
    /// Интернет мерился в этой проверке (а не взят из прошлой).
    pub internet_fresh: bool,
    /// Клиент и профиль VPN, через который идут цели светофора (v0.4).
    pub client: Option<crate::vpn::Client>,
    /// Клиент VPN, через который идут сервисы мира (если отличается или два VPN одновременно — OpenVPN + Happ).
    pub world_client: Option<crate::vpn::Client>,
    /// Предупреждение по «Миру» (в РФ: мир идёт напрямую мимо Happ или Happ не пропускает мир).
    pub world_warning: Option<String>,
    /// После сна: провалы первых 2 минут не считаются (сеть поднимается), v0.5.
    pub waking: bool,
    /// Проверка без скачивания и почему («экономия заряда», «лимитная сеть»), v0.5.
    pub lite: Option<String>,
    /// v0.5: канал и туннель — задержка до интернета, надбавка VPN (медиана), доля канала (медиана).
    pub internet_latency_ms: Option<f64>,
    pub overhead_ms: Option<f64>,
    pub share: Option<f64>,
    pub verdict: Verdict,
    /// v0.6: маршрут — звенья по медиане трёх проверок, виновник, каскад; цвет и оценка иконки — из него.
    pub route: Option<crate::route::Route>,
    /// v0.6: была ли полная проба со скачиванием и сколько заняла проверка.
    pub full: bool,
    pub took_ms: u64,
    /// v0.9: сеть (Wi‑Fi, кабель, телефон) и качество звонка до офиса.
    pub net: Option<crate::netctx::Net>,
    pub call: Option<crate::netctx::Call>,
    /// 0.9.7: короткие обрывы туннеля за последний час — офис не ответил, а через 3 с ответил.
    pub drops_hour: u32,
    /// v0.22: корпоративные сервисы доступны напрямую из офисной сети без VPN.
    pub in_office: bool,
}

pub struct Monitor {
    pub settings: Settings,
    secrets_path: PathBuf,
    history: History,
    last_full: Option<Instant>,
    last_internet_at: Option<Instant>,
    last_internet: Option<ProbeResult>,
    /// Последний результат цели; полная проба перекрывает лёгкую по скорости.
    last: HashMap<String, ProbeResult>,
    weak_internet: bool,
    check_no: u64,
    /// Последние задержки целей светофора и скорости целей скорости — оценка считается по медиане, чтобы один
    /// выброс не ронял светофор.
    latencies: VecDeque<f64>,
    speeds: VecDeque<f64>,
    overheads: VecDeque<f64>,
    shares: VecDeque<f64>,
    /// v0.6: последние три проверки по звеньям маршрута (route.rs).
    r_inet: VecDeque<f64>,
    r_inet_ms: VecDeque<f64>,
    r_vpn: VecDeque<f64>,
    r_svn: VecDeque<f64>,
    /// Своя норма (медианы за неделю) — задаёт трей перед проверкой из файлов метрик (v0.4).
    pub baseline: Option<crate::score::Baseline>,
    /// Клиент и профиль VPN прошлой проверки — по нему трей выбирает норму (v0.5).
    pub last_client: Option<String>,
    /// До этого момента — льготные минуты после сна (ставит трей), v0.5.
    pub grace_until: Option<Instant>,
    /// 0.9.7: когда были короткие обрывы туннеля (для «обрывов за час»).
    drops: VecDeque<Instant>,
    /// 0.9.11: какие баблы висят (ключ → текст) — в лог «повесил / снял и почему».
    bubbles: HashMap<&'static str, String>,
    /// Режим «Мир только через Happ» (РФ — авто или выбор сотрудника в настройках).
    pub require_world_vpn: bool,
    /// Джиттер повтора (секунда из `slot`) — разводит 150+ машин при сетевых сбоях.
    pub retry_jitter_sec: u64,
    /// Отпечаток прошлой сети — при смене сети интернет перемеривается сразу.
    last_net_fp: String,
    /// Режим мастера до входа AD: пропускаем офисные цели, которым нужны креды, проверяем интернет, VPN и мир.
    pub skip_auth_targets: bool,
    /// 0.13.0: выбранные пользователем нейросети для показа в трее и предупреждений «мира» (`None` — авто).
    pub world_visible: Option<Vec<String>>,
    /// 0.15.1: последний контрольный замер скорости внутри VPN (Confluence/Jira) — сохраняется между лёгкими проверками.
    last_corp_alt: Option<(Instant, &'static str, f64)>,
}

/// Сколько последних проверок сглаживает оценку.
pub const SMOOTH_CHECKS: usize = 5;

fn push_capped(q: &mut VecDeque<f64>, v: f64, cap: usize) {
    q.push_back(v);
    while q.len() > cap {
        q.pop_front();
    }
}

pub fn median(q: &VecDeque<f64>) -> Option<f64> {
    if q.is_empty() {
        return None;
    }
    let mut v: Vec<f64> = q.iter().copied().collect();
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

impl Monitor {
    pub fn new(settings: Settings, secrets_path: PathBuf) -> Self {
        Self {
            settings,
            secrets_path,
            history: History::default(),
            last_full: None,
            last_internet_at: None,
            last_internet: None,
            last: HashMap::new(),
            weak_internet: false,
            check_no: 0,
            latencies: VecDeque::new(),
            speeds: VecDeque::new(),
            overheads: VecDeque::new(),
            shares: VecDeque::new(),
            r_inet: VecDeque::new(),
            r_inet_ms: VecDeque::new(),
            r_vpn: VecDeque::new(),
            r_svn: VecDeque::new(),
            baseline: None,
            last_client: None,
            grace_until: None,
            drops: VecDeque::new(),
            bubbles: HashMap::new(),
            require_world_vpn: false,
            retry_jitter_sec: 0,
            last_net_fp: String::new(),
            skip_auth_targets: false,
            world_visible: None,
            last_corp_alt: None,
        }
    }

    /// Прогревает буферы медианы трёх проверок последними свежими записями из `metrics_7d.json` (младше 45 мин,
    /// той же сети и того же клиента VPN), чтобы одиночный выброс на проверке #1 сразу после перезапуска или
    /// автообновления не пробивал ложный красный статус. Возвращает число загруженных записей (0..=2).
    pub fn seed_recent_window(&mut self, records: &[crate::metrics::Record], now_ms: i64) -> usize {
        const MAX_AGE_MS: i64 = 45 * 60 * 1000;
        let fresh: Vec<&crate::metrics::Record> = records
            .iter()
            .filter(|r| {
                r.t <= now_ms
                    && now_ms - r.t <= MAX_AGE_MS
                    && !matches!(r.b.as_str(), "novpn" | "offline" | "captive")
            })
            .collect();
        let Some(latest) = fresh.last().copied() else {
            return 0;
        };
        let mut picked: Vec<&crate::metrics::Record> = fresh
            .into_iter()
            .rev()
            .take_while(|r| r.vc == latest.vc && r.net == latest.net)
            .take(crate::route::LAST.saturating_sub(1))
            .collect();
        picked.reverse();
        for r in &picked {
            if let Some(lat) = r.lat.filter(|v| *v > 0.0) {
                push_capped(&mut self.r_vpn, lat, crate::route::LAST);
                push_capped(&mut self.latencies, lat, SMOOTH_CHECKS);
            }
            if let Some(spd) = r.spd.filter(|v| *v > 0.0) {
                push_capped(&mut self.r_svn, spd, crate::route::LAST);
                push_capped(&mut self.speeds, spd, SMOOTH_CHECKS);
            }
            if let Some(inet) = r.inet.filter(|v| *v > 0.0) {
                push_capped(&mut self.r_inet, inet, crate::route::LAST);
            }
        }
        if let Some(vc) = &latest.vc {
            self.last_client = Some(vc.clone());
        }
        picked.len()
    }

    /// Одна проверка. `manual` — по клику: интернет мерится, только если подошёл его интервал (рейт-лимиты).
    pub fn run_check(&mut self, manual: bool) -> Snapshot {
        self.run_check_for(manual, None)
    }

    /// 0.9.9: проверка только этих целей (микроджоба «SVN снова отвечает» → перепроверить SVN): без интернета и
    /// большого файла; остальные цели — из прошлой проверки.
    pub fn run_check_for(&mut self, manual: bool, only: Option<&[String]>) -> Snapshot {
        self.check_no += 1;
        crate::progress::begin();
        crate::gitlab::ensure_fresh(self.settings.gitlab_oauth.as_ref());
        crate::probe::set_min_probe_kbps(self.settings.thresholds.min_probe_kbps);
        let secrets = Secrets::load(&self.secrets_path);
        let s = &self.settings;
        let check_started = Instant::now();
        let net_now = crate::netctx::current();
        let net_changed = !net_now.fingerprint.is_empty()
            && !self.last_net_fp.is_empty()
            && net_now.fingerprint != self.last_net_fp;
        if !net_now.fingerprint.is_empty() {
            self.last_net_fp = net_now.fingerprint.clone();
        }
        let lite = if s.disable_downloads {
            Some("скачивания отключены админами (режим обслуживания)")
        } else {
            crate::diag::lite_reason()
        };
        let skip_auth = self.skip_auth_targets;
        let full_due = only.is_none()
            && !skip_auth
            && lite.is_none()
            && self
                .last_full
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(s.full_probe_interval_min * 60));
        let waking = self.grace_until.is_some_and(|g| Instant::now() < g);
        // Граничная поправка 30 с — убирает гонку, из-за которой 15-минутный интервал пропускал каждую вторую проверку
        let inet_interval = Duration::from_secs((s.internet_interval_min * 60).saturating_sub(30));
        let internet_due = lite.is_none()
            && only.is_none()
            && (manual
                || net_changed
                || self
                    .last_internet_at
                    .is_none_or(|t| t.elapsed() >= inet_interval));
        let require_world_vpn = self.require_world_vpn;
        info!(
            "check",
            "проверка #{} ({}), полная проба: {}, интернет: {}{}",
            self.check_no,
            match only {
                Some(o) => format!("только {}", o.join(", ")),
                None if manual => "по клику".into(),
                None => "по расписанию".into(),
            },
            if full_due { "да" } else { "нет" },
            if internet_due { "да" } else { "нет" },
            if net_changed {
                " (смена сети)"
            } else {
                ""
            }
        );

        let t0 = Instant::now();
        // 1. Сначала пробы офиса/мира + проверка связности (интернет-спидтест идёт ПОСЛЕ, чтобы не делить канал с SVN!)
        let (results, online_hint) = std::thread::scope(|sc| {
            let handles: Vec<_> = s
                .targets
                .iter()
                .filter(|t| {
                    t.enabled
                        && (!skip_auth || t.kind() == crate::settings::AuthKind::None)
                        && (lite.is_none() || matches!(t.role, Role::Light | Role::World))
                        && only.is_none_or(|o| o.contains(&t.id))
                })
                .map(|t| {
                    let secrets = &secrets;
                    sc.spawn(move || {
                        // Без двойного скачивания SVN: если пора full — качаем один Range 2 МБ вместо 965 КБ + 2.6 МБ!
                        let do_full = full_due && t.full_url.is_some();
                        let key = format!("{}{}", t.id, if do_full { ":full" } else { "" });
                        crate::progress::probe_started(&key, Some(t.role), &t.name, do_full);
                        let r = probe::probe_target_with(t, secrets, do_full, s, require_world_vpn);
                        crate::progress::probe_done(&key, &r);
                        vec![r]
                    })
                })
                .collect();
            let conn = sc.spawn(|| {
                crate::progress::start("conn", "inet", "Проверяю: есть ли интернет…".into());
                let c = connectivity(&s.internet.check_hosts);
                crate::progress::done(
                    "conn",
                    if c.is_some() { "good" } else { "bad" },
                    match c {
                        Some(ms) if ms > 0.0 => format!("✓ Интернет есть · {ms:.0} мс"),
                        Some(_) => "✓ Интернет есть".into(),
                        None => "✗ Интернет: проверочные адреса не отвечают".into(),
                    },
                );
                c
            });
            let results: Vec<ProbeResult> = handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect();
            let online_hint = conn.join().unwrap_or(Some(0.0));
            (results, online_hint)
        });

        let mut results = results;
        // 0.9.9: провал по сети — повтор с джиттером (3..6 с); во время пробуждения после сна ретраи не шлём
        let light_ids: Vec<&str> = s
            .targets
            .iter()
            .filter(|t| t.enabled && t.role == Role::Light)
            .map(|t| t.id.as_str())
            .collect();
        let light_silent = !light_ids.is_empty()
            && results
                .iter()
                .filter(|r| light_ids.contains(&r.target_id.as_str()))
                .all(|r| !r.reachable)
            && results
                .iter()
                .any(|r| light_ids.contains(&r.target_id.as_str()));
        let retry: Vec<&crate::settings::Target> = s
            .targets
            .iter()
            .filter(|t| {
                results
                    .iter()
                    .any(|r| r.target_id == t.id && crate::jobs::network_fail(r.fail))
            })
            .collect();
        if !retry.is_empty() && online_hint.is_some() && lite.is_none() && !waking {
            let delay_s = 3 + (self.retry_jitter_sec % 4);
            info!(
                "check",
                "не ответили по сети: {} — повтор через {delay_s} с",
                retry
                    .iter()
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            std::thread::sleep(Duration::from_secs(delay_s));
            let again: Vec<ProbeResult> = std::thread::scope(|sc| {
                let hs: Vec<_> = retry
                    .iter()
                    .map(|t| {
                        let secrets = &secrets;
                        sc.spawn(move || {
                            let key = format!("{}:again", t.id);
                            crate::progress::probe_started(&key, Some(t.role), &t.name, false);
                            let r =
                                probe::probe_target_with(t, secrets, false, s, require_world_vpn);
                            crate::progress::probe_done(&key, &r);
                            r
                        })
                    })
                    .collect();
                hs.into_iter().filter_map(|h| h.join().ok()).collect()
            });
            let mut light_back = false;
            for a in again {
                if a.reachable {
                    info!("check", "повтор: {} ответил — провал не считаю", a.name);
                    light_back |= light_ids.contains(&a.target_id.as_str());
                    if let Some(x) = results.iter_mut().find(|r| r.target_id == a.target_id) {
                        *x = a;
                    }
                } else {
                    info!("check", "повтор: {} снова не ответил", a.name);
                }
            }
            if light_silent && light_back {
                self.drops.push_back(Instant::now());
                info!(
                    "check",
                    "короткий обрыв туннеля; обрывов за час: {}",
                    drops_in_hour(&mut self.drops)
                );
            }
        }

        // 2. Последовательный замер скорости интернета (DL + UL строго мимо VPN, не мешает SVN!).
        // Также запускаем немедленно, если SVN вдруг просел ниже порога, а свежий замер интернета старше 10 мин.
        let svn_dropped = results.iter().any(|r| {
            r.role == Some(Role::Speed)
                && r.target_id == "svn"
                && r.mbps.is_some_and(|m| m < s.thresholds.svn_good_mbps)
        });
        let need_inet_now = internet_due
            || (lite.is_none()
                && only.is_none()
                && svn_dropped
                && self
                    .last_internet_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(10 * 60)));
        let mut internet = if need_inet_now && online_hint.is_some() {
            crate::progress::probe_started("internet", None, "скорость без VPN (DL/UL)", false);
            let r = probe::probe_internet_v2(&s.internet, true);
            crate::progress::probe_done("internet", &r);
            Some(r)
        } else {
            None
        };
        for r in results.iter_mut() {
            annotate_route(r, &self.settings);
        }
        if let Some(i) = &mut internet
            && !i.physical_bound
        {
            annotate_route(i, &self.settings);
        }
        crate::progress::start(
            "vpn",
            "vpn",
            "Определяю клиент VPN по маршруту до офиса…".into(),
        );
        let client = detect_client(&results, &self.settings);
        crate::progress::done(
            "vpn",
            if client.is_some() { "good" } else { "warn" },
            match &client {
                Some(c) => format!(
                    "✓ VPN: {}{} (адаптер «{}»)",
                    c.name,
                    c.place().map(|p| format!(" · {p}")).unwrap_or_default(),
                    c.adapter
                ),
                None => "VPN: клиент не определён".into(),
            },
        );
        match &client {
            Some(c) => info!(
                "vpn",
                "клиент VPN: {}{} (адаптер «{}»)",
                c.name,
                format!(
                    "{}{}{}",
                    c.version
                        .as_deref()
                        .map(|v| format!(" v{v}"))
                        .unwrap_or_default(),
                    c.profile
                        .as_deref()
                        .map(|p| format!(", профиль «{p}»"))
                        .unwrap_or_default(),
                    c.server
                        .as_deref()
                        .map(|s| format!(", сервер {s}"))
                        .unwrap_or_default()
                ),
                c.adapter
            ),
            None => info!("vpn", "клиент VPN не определён"),
        }
        let internet_fresh = internet.is_some();
        let internet_reachable = internet.as_ref().is_some_and(|i| i.reachable);
        // нет интернета: не отвечают ни проверочные адреса, ни одна живая цель (оборванный по таймауту SVN не в счёт)
        let internet_latency = online_hint;
        let online = is_online(online_hint, internet_reachable, &results);
        let running_ai = crate::prefs::detect_local_ai_apps_with_targets(
            &crate::vpn::processes(),
            &self.settings.targets,
        );
        let world_catalog_ids: Vec<String> = self
            .settings
            .targets
            .iter()
            .filter(|t| t.enabled && t.role == Role::World && !t.id.starts_with("custom_"))
            .map(|t| t.id.clone())
            .collect();
        let visible_world_ids = crate::prefs::effective_world_visible(
            self.world_visible.as_deref(),
            &running_ai,
            &world_catalog_ids,
        );
        for r in results.iter().chain(internet.iter()) {
            let hidden_world = r.role == Some(Role::World)
                && !r.target_id.starts_with("custom_")
                && !visible_world_ids.iter().any(|id| id == &r.target_id);
            if r.ok || !online || hidden_world {
                info!("probe", "{}", r.log_line());
            } else {
                warn!("probe", "{}", r.log_line());
            }
        }

        // Кулдаун полной пробы ставим всегда, чтобы при аварии SVN 150+ клиентов не долбили 2 МБ каждые 10 минут
        if full_due {
            self.last_full = Some(check_started);
        }
        if let Some(i) = internet {
            self.last_internet_at = Some(check_started);
            // Не портим замер «интернета» если без IP_UNICAST_IF трафик случайно ушёл через VPN
            if i.physical_bound || i.via_vpn != Some(true) {
                self.last_internet = Some(i);
            } else {
                warn!(
                    "check",
                    "интернет пошёл через VPN (без физ. привязки) — скорость канала не обновляю"
                );
            }
        }
        let now = SystemTime::now();
        let light_results: Vec<&ProbeResult> = results
            .iter()
            .filter(|r| r.role == Some(Role::Light))
            .collect();
        if let Some(why) = lite {
            info!("check", "проверка без скачивания: {why}");
        }
        // Wi‑Fi со страницей входа: интернета «нет», но сеть отдаёт свою страницу вместо проверки Windows
        let captive = !online && captive_portal();
        // после сна провалы не считаем: туннель и Wi‑Fi поднимаются не сразу
        let light_down = results
            .iter()
            .filter(|r| r.role == Some(Role::Light))
            .all(|r| !r.reachable);
        let skip_history = waking && (!online || light_down);
        if skip_history {
            info!(
                "check",
                "после сна: провалы не считаю — сеть ещё поднимается"
            );
        }
        if !online {
            warn!(
                "check",
                "нет интернета: проверочные адреса и цели не отвечают — VPN не оцениваю"
            );
        }
        if !light_results.is_empty() && online && !skip_history {
            let reachable = light_results.iter().any(|r| r.reachable);
            self.history.push_check(now, reachable);
            if reachable {
                // Для Happ fake-ip TCP latency = 0-15 мс до локального TUN — берём серверную задержку!
                // Среди нескольких fake-ip целей берём минимум (ближайшее к чистому RTT канала без шума рендера Jira/Confluence).
                let all_fake = light_results
                    .iter()
                    .filter(|r| r.reachable)
                    .all(|r| r.fake_ip);
                let eff_lat = |r: &&ProbeResult| -> Option<f64> {
                    if r.fake_ip {
                        r.server_ms.or(r.ttfb_ms)
                    } else {
                        r.latency_ms
                    }
                };
                let picked = if all_fake {
                    light_results.iter().filter_map(eff_lat).reduce(f64::min)
                } else {
                    light_results.iter().filter_map(eff_lat).reduce(f64::max)
                };
                if let Some(l) = picked {
                    push_capped(&mut self.latencies, l, SMOOTH_CHECKS);
                }
            } else {
                // VPN не включён — прошлые замеры относятся к другому подключению
                self.latencies.clear();
                self.speeds.clear();
                self.overheads.clear();
                self.shares.clear();
                self.r_vpn.clear();
                self.r_svn.clear();
                self.last_corp_alt = None;
            }
        }
        let mut office_speed: Option<f64> = None;
        // 0.9.8: скорость в оценке — только SVN (GitLab тоже качает пробный файл, но это другой сервер — его скорость
        // видна у самого GitLab и не подменяет «SVN»)
        let svn_ids: Vec<&str> = s
            .targets
            .iter()
            .filter(|t| t.kind() == crate::settings::AuthKind::Svn)
            .map(|t| t.id.as_str())
            .collect();
        if let Some(sp) = results
            .iter()
            .filter(|r| svn_ids.is_empty() || svn_ids.contains(&r.target_id.as_str()))
            // «Без ВПН» — это скорость интернета, а не VPN: в оценку VPN не идёт; прерванный медленный замер —
            // идёт (это и есть «очень медленно»), но только когда интернет есть
            .filter(|r| {
                online
                    && r.role == Some(Role::Speed)
                    && (r.ok || r.slow_abort)
                    && r.via_vpn != Some(false)
            })
            .filter_map(|r| r.mbps)
            .reduce(f64::max)
        {
            office_speed = Some(sp);
            push_capped(&mut self.speeds, sp, SMOOTH_CHECKS);
            if !skip_history {
                push_capped(&mut self.r_svn, sp, crate::route::LAST);
            }
        }
        // v0.6: звенья маршрута — интернет (скорость, если мерили; задержка), средняя задержка до офиса через VPN
        if online && !skip_history {
            if let Some(ms) = internet_latency.filter(|m| *m > 0.0) {
                push_capped(&mut self.r_inet_ms, ms, crate::route::LAST);
            }
            if internet_fresh && let Some(m) = self.last_internet.as_ref().and_then(|r| r.mbps) {
                push_capped(&mut self.r_inet, m, crate::route::LAST);
            }
            let office_ms: Vec<f64> = light_results
                .iter()
                .filter(|r| r.reachable && r.via_vpn != Some(false))
                .filter_map(|r| {
                    if r.fake_ip {
                        r.server_ms.or(r.ttfb_ms)
                    } else {
                        r.latency_ms
                    }
                })
                .collect();
            if let Some(m) = crate::route::median(&office_ms) {
                push_capped(&mut self.r_vpn, m, crate::route::LAST);
            }
        }
        for r in &results {
            // полная проба точнее по скорости — лёгкая не затирает её скорость, но обновляет доступность
            let keep_full_speed = !r.full
                && self.last.get(&r.target_id).is_some_and(|p| {
                    p.full && p.ok && p.at.elapsed().unwrap_or_default() < Duration::from_secs(3600)
                });
            if keep_full_speed && r.ok {
                let mut merged = r.clone();
                merged.mbps = self.last[&r.target_id].mbps;
                self.last.insert(r.target_id.clone(), merged);
            } else {
                self.last.insert(r.target_id.clone(), r.clone());
            }
        }

        let mut targets: Vec<ProbeResult> = self
            .settings
            .targets
            .iter()
            .filter_map(|t| {
                let mut r = self.last.get(&t.id).cloned()?;
                if r.role == Some(Role::World) {
                    r.local_process = running_ai.get(&r.target_id).cloned();
                }
                Some(r)
            })
            .collect();
        // в оценку — медианы последних проверок (в меню остаются последние значения по целям)
        let smooth_latency = median(&self.latencies);
        let light: Vec<ProbeResult> = targets
            .iter()
            .filter(|r| r.role == Some(Role::Light))
            .cloned()
            .map(|mut r| {
                if r.reachable {
                    r.latency_ms = smooth_latency.or(r.latency_ms);
                }
                r
            })
            .collect();
        let speeds: Vec<f64> = median(&self.speeds).into_iter().collect();
        let baseline = self.baseline.clone();
        let inet_mbps = self.last_internet.as_ref().and_then(|r| r.mbps);
        // туннель (v0.5): надбавка VPN = задержка до офиса − задержка до интернета; доля канала = скорость до офиса /
        // скорость канала, если замер канала свежий
        if online {
            let office_lat = light
                .iter()
                .filter(|r| r.reachable)
                .filter_map(|r| r.latency_ms)
                .reduce(f64::max);
            if let (Some(o), Some(i)) = (office_lat, internet_latency) {
                push_capped(&mut self.overheads, (o - i).max(0.0), SMOOTH_CHECKS);
            }
            let fresh = Duration::from_secs(self.settings.thresholds.share_fresh_min * 60);
            let channel = self
                .last_internet
                .as_ref()
                .filter(|r| r.at.elapsed().unwrap_or_default() <= fresh)
                .and_then(|r| r.mbps)
                .filter(|m| *m > 0.0);
            if let (Some(sp), Some(ch)) = (office_speed, channel) {
                push_capped(&mut self.shares, (sp / ch).min(1.5), SMOOTH_CHECKS);
            }
        }
        self.last_client = client.as_ref().map(crate::vpn::Client::key);
        let tunnel = score::Tunnel {
            overhead_ms: median(&self.overheads),
            share: median(&self.shares),
        };
        let mut verdict = score::evaluate_tunnel(
            &light,
            &speeds,
            inet_mbps,
            self.weak_internet,
            &self.history,
            &self.settings.thresholds,
            now,
            baseline,
            online,
            tunnel,
        );
        if captive {
            verdict.badge = score::Badge::Captive;
            verdict.color = score::Color::Gray;
            verdict.explain = "Wi‑Fi требует входа на своей странице".into();
        } else if skip_history {
            verdict.badge = score::Badge::Unknown;
            verdict.color = score::Color::Gray;
            verdict.explain = "проверяю после сна — сеть ещё поднимается".into();
        }
        // v0.9 / v0.14: сеть и звонок — 8 TCP-замеров к прямому интернету мимо VPN (туда, куда идут звонки)
        let net = net_now;
        let call = if online {
            call_pings(&self.settings.internet.check_hosts)
        } else {
            None
        };
        let world_client = detect_world_client(&targets, &self.settings);
        let world_warning = if require_world_vpn && online {
            let worlds: Vec<&ProbeResult> = targets
                .iter()
                .filter(|r| {
                    r.role == Some(Role::World)
                        && (r.target_id.starts_with("custom_")
                            || visible_world_ids.iter().any(|id| id == &r.target_id))
                })
                .collect();
            let direct: Vec<&str> = worlds
                .iter()
                .filter(|r| r.via_vpn == Some(false))
                .map(|r| r.name.as_str())
                .collect();
            let down: Vec<&str> = worlds
                .iter()
                .filter(|r| !r.ok)
                .map(|r| r.name.as_str())
                .collect();
            if !direct.is_empty() {
                let verb = if direct.len() == 1 {
                    "идёт"
                } else {
                    "идут"
                };
                Some(format!(
                    "{} {verb} напрямую без Happ — включите VPN в мир",
                    direct.join(", ")
                ))
            } else if !down.is_empty() {
                let verb = if down.len() == 1 {
                    "не отвечает"
                } else {
                    "не отвечают"
                };
                let vpn_hint = match world_client
                    .as_ref()
                    .or(client.as_ref())
                    .map(|c| c.name.as_str())
                {
                    Some("Happ") | None => "проверьте сервер Happ".to_string(),
                    Some(name) => format!("проверьте {name}"),
                };
                Some(format!("{} {verb} через VPN — {vpn_hint}", down.join(", ")))
            } else {
                None
            }
        } else {
            None
        };
        // v0.6: маршрут; цвет и оценка иконки — из него (кроме «нет интернета», Wi‑Fi со входом, после сна)
        // v0.15.1: контрольный замер Confluence/Jira внутри VPN сохраняется на самой цели (mbps), чтобы в UI было
        // видно, почему VPN зелёный при просевшем SVN, и не слетал на следующих лёгких проверках.
        let vpn_up = targets.iter().any(|r| {
            matches!(r.role, Some(Role::Light) | Some(Role::Speed))
                && r.reachable
                && r.via_vpn != Some(false)
        }) || light.iter().any(|r| r.reachable);
        let svn_eff = median(&self.r_svn);
        let gitlab_fast = targets.iter().any(|r| {
            r.target_id == "gitlab"
                && r.ok
                && r.via_vpn == Some(true)
                && crate::route::is_vpn_service_outlier(
                    svn_eff,
                    r.mbps,
                    self.settings.thresholds.svn_good_mbps,
                )
        });
        let svn_median_low = svn_eff.is_some_and(|m| m < self.settings.thresholds.svn_good_mbps);
        let need_corp_alt = online
            && !gitlab_fast
            && vpn_up
            && lite.is_none()
            && (svn_dropped
                || (manual
                    && svn_median_low
                    && self
                        .last_corp_alt
                        .is_none_or(|(at, _, _)| at.elapsed() >= Duration::from_secs(10 * 60))));
        if need_corp_alt && let Some((tid, mbps)) = probe_corp_alt_speed(&self.settings, &secrets) {
            self.last_corp_alt = Some((Instant::now(), tid, mbps));
        }
        let mut corp_alt_fast = false;
        if vpn_up
            && let Some((at, tid, mbps)) = self.last_corp_alt
            && at.elapsed() < Duration::from_secs(3600)
            && let Some(t) = targets
                .iter_mut()
                .find(|r| r.target_id == tid && r.ok && r.via_vpn != Some(false))
        {
            t.mbps = Some(mbps);
            corp_alt_fast = crate::route::is_vpn_service_outlier(
                svn_eff,
                Some(mbps),
                self.settings.thresholds.svn_good_mbps,
            );
        }
        let in_office = online
            && targets.iter().any(|r| {
                matches!(r.role, Some(Role::Light) | Some(Role::Speed))
                    && r.reachable
                    && r.via_vpn == Some(false)
            })
            && !targets.iter().any(|r| {
                matches!(r.role, Some(Role::Light) | Some(Role::Speed))
                    && r.reachable
                    && r.via_vpn == Some(true)
            });
        let other_office_ok = targets
            .iter()
            .any(|r| matches!(r.role, Some(Role::Light)) && r.reachable && r.ok);
        let route = online.then(|| {
            let office: Vec<(String, crate::route::Svc, bool)> = targets
                .iter()
                .filter(|r| matches!(r.role, Some(Role::Light) | Some(Role::Speed)))
                .map(|r| {
                    let st = if r.fail == Some(crate::probe::Fail::Auth) {
                        if r.target_id == "svn" && r.http_status == Some(403) && other_office_ok {
                            crate::route::Svc::NoAccess
                        } else {
                            crate::route::Svc::AuthFailed
                        }
                    } else if r.reachable && r.ok {
                        crate::route::Svc::Up
                    } else {
                        crate::route::Svc::Down
                    };
                    (
                        r.name.clone(),
                        st,
                        r.role == Some(Role::Speed) && r.target_id == "svn",
                    )
                })
                .collect();
            // 0.15.3: единые правила скорости для всех офисных сервисов с замером (Confluence, GitLab, SVN)
            let extra_speeds: Vec<(String, f64, Option<bool>)> = targets
                .iter()
                .filter(|r| {
                    matches!(r.role, Some(Role::Light) | Some(Role::Speed))
                        && r.target_id != "svn"
                        && r.ok
                })
                .filter_map(|r| r.mbps.map(|m| (r.name.clone(), m, r.via_vpn)))
                .collect();
            let (inet, inet_ms, vpn, svn) = (
                Vec::from(self.r_inet.clone()),
                Vec::from(self.r_inet_ms.clone()),
                Vec::from(self.r_vpn.clone()),
                Vec::from(self.r_svn.clone()),
            );
            crate::route::evaluate(
                &crate::route::Input {
                    inet_mbps: &inet,
                    inet_ms: &inet_ms,
                    vpn_ms: &vpn,
                    svn_mbps: &svn,
                    vpn_up,
                    office: &office,
                    svn_server_suspect: gitlab_fast || corp_alt_fast,
                    extra_speeds: &extra_speeds,
                },
                &self.settings.thresholds,
            )
        });
        let any_vpn_adapter_up = client.is_some()
            || crate::diag::adapters().iter().any(|a| {
                a.up && a.vpn_like
                    && !crate::diag::ignored(
                        &a.name,
                        &a.description,
                        &self.settings.ignore_adapters,
                    )
            });
        let route = route.map(|mut r| {
            if r.cause == Some("inet") && crate::netctx::weak_wifi(&net, r.inet.value) {
                r.why = Some("wifi");
            }
            // 0.9.7+: клиент VPN найден (или туннельный адаптер поднят даже при провале DNS), а офис молчит → «stall»
            if r.cause == Some("vpn") && r.why == Some("off") && any_vpn_adapter_up {
                r.why = Some("stall");
                r.because_office = Some("из‑за VPN");
            }
            r.in_office = in_office;
            r
        });
        if let Some(r) = &route
            && !captive
            && !skip_history
            && matches!(
                verdict.badge,
                score::Badge::Score(_) | score::Badge::WeakInternet(_)
            )
        {
            verdict.color = match r.color {
                crate::route::St::Good => score::Color::Green,
                crate::route::St::Warn => score::Color::Yellow,
                crate::route::St::Bad => score::Color::Red,
            };
            if let Some(n) = r.score {
                verdict.score = Some(n);
                if matches!(verdict.badge, score::Badge::Score(_)) {
                    verdict.badge = score::Badge::Score(n);
                }
            }
            info!(
                "route",
                "маршрут: интернет {:?}/{:?}, VPN {:?}, SVN {:?}, офис {:?}; виновник {:?} ({:?})",
                r.st_inet_speed,
                r.st_inet_lat,
                r.st_vpn,
                r.st_svn,
                r.st_office,
                r.cause,
                r.why
            );
        }
        self.weak_internet = matches!(verdict.badge, score::Badge::WeakInternet(_));
        info!(
            "score",
            "итог: {} знак={:?} оценка={:?} задержка={:?} скорость={:?} стабильность={:?} ({}) за {:.1}с",
            verdict.color.ru(),
            verdict.badge,
            verdict.score,
            verdict.latency.map(|v| v.round()),
            verdict.speed.map(|v| (v * 10.0).round() / 10.0),
            verdict.stability.map(|v| (v * 100.0).round()),
            verdict.explain,
            t0.elapsed().as_secs_f64()
        );
        {
            let svn_now = route.as_ref().and_then(|r| r.svn.value);
            let usual = self.baseline.as_ref().and_then(|b| b.speed_mbps);
            let list = crate::netctx::bubbles(&net, call.as_ref(), svn_now, usual, in_office);
            let (sig, c) = (net.signal, call.clone());
            self.log_bubbles(list, &|k| match k {
                "office" => "трафик офиса больше не идёт напрямую из офисной сети".into(),
                "call" => match &c {
                    Some(c) => format!(
                        "звонок в норме — потери {:.1}%, разброс {:.0} мс",
                        c.loss_pct, c.jitter_ms
                    ),
                    None => "звонок не измерялся в этой проверке (нет офиса или подставной адрес туннеля)".into(),
                },
                "wifi" => format!("сигнал {}%", sig.map_or("—".into(), |s| s.to_string())),
                "net" => "сеть сменилась на обычную".into(),
                "gb" => format!(
                    "SVN {}",
                    svn_now.map_or("не мерили".into(), |v| format!("{v:.1} Мбит/с"))
                ),
                _ => String::new(),
            });
        }
        Snapshot {
            at: now,
            targets,
            internet: self.last_internet.clone(),
            internet_fresh,
            client,
            world_client,
            world_warning,
            waking: skip_history,
            lite: lite.map(str::to_string),
            internet_latency_ms: internet_latency,
            overhead_ms: tunnel.overhead_ms,
            share: tunnel.share,
            verdict,
            route,
            full: results.iter().any(|r| r.full),
            took_ms: t0.elapsed().as_millis() as u64,
            net: (!net.kind.is_empty() && net.kind != "unknown").then_some(net),
            call,
            drops_hour: drops_in_hour(&mut self.drops),
            in_office,
        }
    }

    /// Баблы меню: что повесили и что сняли с прошлой проверки — одной строкой с причиной (заказчик 03.11).
    fn log_bubbles(
        &mut self,
        now: Vec<(&'static str, String, String)>,
        why_gone: &dyn Fn(&str) -> String,
    ) {
        for (k, text, why) in &now {
            if self.bubbles.get(k) != Some(text) {
                info!("bubble", "повесил «{text}»: {why}");
            }
        }
        let keys: Vec<&'static str> = now.iter().map(|b| b.0).collect();
        let gone: Vec<(&'static str, String)> = self
            .bubbles
            .iter()
            .filter(|(k, _)| !keys.contains(k))
            .map(|(k, t)| (*k, t.clone()))
            .collect();
        for (k, text) in gone {
            info!("bubble", "снял «{text}»: {}", why_gone(k));
        }
        self.bubbles = now.into_iter().map(|(k, t, _)| (k, t)).collect();
    }
}

impl Monitor {
    /// Адреса целей для микроджоб (0.9.9): (id, имя, роль, адрес лёгкой пробы).
    pub fn target_urls(&self) -> Vec<(String, String, Role, String)> {
        let secrets = Secrets::load(&self.secrets_path);
        self.settings
            .targets
            .iter()
            .filter(|t| t.enabled)
            .filter_map(|t| {
                probe::target_url(t, &secrets, false)
                    .map(|u| (t.id.clone(), t.name.clone(), t.role, u))
            })
            .collect()
    }
}

/// Обрывов за последний час; старые забываются.
fn drops_in_hour(d: &mut VecDeque<Instant>) -> u32 {
    while d
        .front()
        .is_some_and(|t| t.elapsed() > Duration::from_secs(3600))
    {
        d.pop_front();
    }
    d.len() as u32
}

/// Контрольный замер скорости скачивания внутри того же VPN по статическому JS-бандлу Confluence или Jira
/// (без паролей, до 512 КБ). Запускается только когда SVN упал ниже нормы, чтобы отличить тормоза сервера SVN
/// от ограничения канала самим VPN. Ссылка на бандл извлекается динамически из `/login.action` / `/login.jsp`
/// и кэшируется на 24 часа.
fn probe_corp_alt_speed(settings: &Settings, secrets: &Secrets) -> Option<(&'static str, f64)> {
    use std::io::Read;
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(Instant, &'static str, String, String)>> = Mutex::new(None);
    let cached = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|(t, _, _, _)| t.elapsed() < Duration::from_secs(24 * 3600))
        .map(|(_, tid, label, url)| (*tid, label.clone(), url.clone()));

    let agent = crate::net::agent(Duration::from_secs(8));
    let mut use_conf_auth = false;
    let (target_id, label, asset_url) = if let Some(u) = settings
        .vpn_speed_url
        .as_deref()
        .map(str::trim)
        .filter(|s| s.starts_with("https://"))
    {
        use_conf_auth = true;
        let tid = if u.to_ascii_lowercase().contains("jira") {
            "jira"
        } else {
            "confluence"
        };
        (tid, "Confluence vpn-speed".to_string(), u.to_string())
    } else {
        match cached {
            Some(triple) => triple,
            None => {
                // Ищем базовые URL Confluence / Jira из настроек
                let mut found = None;
                for (tid, page) in [("confluence", "/login.action"), ("jira", "/login.jsp")] {
                    let Some(t) = settings.targets.iter().find(|t| t.id == tid && t.enabled) else {
                        continue;
                    };
                    let Some((scheme, rest)) = t.url.split_once("://") else {
                        continue;
                    };
                    let host = rest.split('/').next().unwrap_or("");
                    if host.is_empty() {
                        continue;
                    }
                    let base = format!("{scheme}://{host}");
                    let Ok(mut resp) = agent.get(&format!("{base}{page}")).call() else {
                        continue;
                    };
                    let html = resp.body_mut().read_to_string().unwrap_or_default();
                    let best_path = html
                        .split(['"', '\''])
                        .filter(|s| {
                            s.starts_with("/s/") && s.ends_with(".js") && s.contains("batch")
                        })
                        .max_by_key(|s| s.len())
                        .map(str::to_string);
                    if let Some(p) = best_path {
                        found = Some((tid, format!("{} статика", t.name), format!("{base}{p}")));
                        break;
                    }
                }
                let triple = found?;
                *CACHE.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Instant::now(), triple.0, triple.1.clone(), triple.2.clone()));
                triple
            }
        }
    };

    let mut req = agent
        .get(&asset_url)
        .header("Accept-Encoding", "identity")
        .header("Range", "bytes=0-1048575");
    if use_conf_auth && crate::net::is_corporate_url(&asset_url) {
        let a = crate::probe::auth(crate::settings::AuthKind::Confluence, secrets);
        for (k, v) in a.headers {
            req = req.header(&k, &v);
        }
    }
    let Ok(mut resp) = req.call() else {
        return None;
    };
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if resp.status().as_u16() >= 400 || (use_conf_auth && ct.contains("text/html")) {
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        return None;
    }
    let mut reader = resp.body_mut().as_reader().take(1024 * 1024);
    let mut first = [0u8; 1];
    if reader.read(&mut first).ok()? == 0 {
        return None;
    }
    let t0 = Instant::now();
    let mut buf = [0u8; 32 * 1024];
    let mut bytes = 1usize;
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        bytes += n;
    }
    let secs = t0.elapsed().as_secs_f64();
    if bytes < 64 * 1024 || secs <= 0.005 {
        return None;
    }
    let mbps = (bytes as f64 * 8.0) / 1_000_000.0 / secs;
    info!(
        "probe",
        "Контроль VPN ({label}): {mbps:.2} Мбит/с ({:.0} КБ за {secs:.2} с)",
        bytes as f64 / 1024.0
    );
    Some((target_id, mbps))
}

/// Серия TCP-соединений до прямого интернета (v0.14): 8 штук через 120 мс мимо VPN (`IP_UNICAST_IF`) —
/// туда, куда реально идут звонки (Meet / Zoom / Telegram / Pachca). Медиана разностей отсекает разовые выбросы.
fn call_pings(hosts: &[String]) -> Option<crate::netctx::Call> {
    use std::net::ToSocketAddrs;
    let target = hosts.first().map(String::as_str).unwrap_or("1.1.1.1:443");
    let addr = target
        .to_socket_addrs()
        .ok()?
        .find(|x| x.is_ipv4())
        .or_else(|| target.to_socket_addrs().ok()?.next())?;
    let mut pings = Vec::with_capacity(8);
    for i in 0..8 {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(120));
        }
        let t = Instant::now();
        pings.push(
            crate::net::connect_physical_tcp(addr, Duration::from_secs(1))
                .ok()
                .map(|_| t.elapsed().as_secs_f64() * 1000.0),
        );
    }
    crate::netctx::call_quality(&pings)
}

/// Wi‑Fi со страницей входа: проверка Windows (`connecttest.txt`) вернула не свой текст или перенаправила.
fn captive_portal() -> bool {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();
    match agent
        .get("http://www.msftconnecttest.com/connecttest.txt")
        .call()
    {
        Ok(mut r) => {
            let st = r.status().as_u16();
            let body = r.body_mut().read_to_string().unwrap_or_default();
            (300..400).contains(&st) || (st == 200 && body.trim() != "Microsoft Connect Test")
        }
        Err(_) => false,
    }
}

/// Есть ли интернет и какая до него задержка: TCP через физический интерфейс (мимо VPN!), `None` — ни один не ответил.
fn connectivity(hosts: &[String]) -> Option<f64> {
    if hosts.is_empty() {
        return Some(0.0);
    }
    std::thread::scope(|sc| {
        let hs: Vec<_> = hosts
            .iter()
            .map(|h| {
                sc.spawn(move || {
                    let a = h.to_socket_addrs().ok()?.find(|x| x.is_ipv4())?;
                    let t = Instant::now();
                    crate::net::connect_physical_tcp(a, Duration::from_secs(3)).ok()?;
                    Some(t.elapsed().as_secs_f64() * 1000.0)
                })
            })
            .collect();
        hs.into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .reduce(f64::min)
    })
}

/// Маршрут до цели: адаптер и «через VPN ли» (по правилам клиентов из настроек).
fn annotate_route(r: &mut ProbeResult, s: &Settings) {
    let Some(ip) = r
        .resolved
        .as_deref()
        .and_then(|x| x.parse::<std::net::IpAddr>().ok())
    else {
        return;
    };
    if let Some(route) = crate::vpn::route(&ip, &s.vpn_clients, &s.ignore_adapters) {
        r.adapter = Some(route.adapter);
        r.adapter_desc = Some(route.description);
        r.via_vpn = Some(route.via_vpn);
    }
}

/// Клиент VPN — по адаптеру, через который идут цели светофора (если они идут через VPN).
/// В режиме мастера до входа AD офисные цели ещё не опрашиваются — определяем клиент по поднятому VPN-адаптеру.
fn detect_client(results: &[ProbeResult], s: &Settings) -> Option<crate::vpn::Client> {
    let procs = crate::vpn::processes();
    if let Some(r) = results
        .iter()
        .find(|r| r.role == Some(Role::Light) && r.via_vpn == Some(true))
    {
        return crate::vpn::detect(
            r.adapter.as_deref()?,
            r.adapter_desc.as_deref().unwrap_or(""),
            &s.vpn_clients,
            &procs,
        );
    }
    if !results.iter().any(|r| r.role == Some(Role::Light)) {
        for a in crate::diag::adapters()
            .into_iter()
            .filter(|a| a.up && a.vpn_like)
        {
            if let Some(c) = crate::vpn::detect(&a.name, &a.description, &s.vpn_clients, &procs) {
                return Some(c);
            }
        }
    }
    None
}

/// Клиент VPN для «Мира» (например, Happ при одновременном OpenVPN для офиса).
fn detect_world_client(results: &[ProbeResult], s: &Settings) -> Option<crate::vpn::Client> {
    let r = results
        .iter()
        .find(|r| r.role == Some(Role::World) && r.via_vpn == Some(true))?;
    let procs = crate::vpn::processes();
    crate::vpn::detect(
        r.adapter.as_deref()?,
        r.adapter_desc.as_deref().unwrap_or(""),
        &s.vpn_clients,
        &procs,
    )
}

/// Есть ли живой интернет в этой проверке.
/// Если проверочные хосты (`online_hint`) и спидтест недоступны, а все цели упали (или единственная
/// «дотянувшаяся» цель оборвалась по `timeout` в процессе скачивания) — считаем это обрывом интернета,
/// а не `NoVpn` + `office/svc` (кейс ITS-425 13:17).
pub fn is_online(
    online_hint: Option<f64>,
    internet_reachable: bool,
    results: &[ProbeResult],
) -> bool {
    if online_hint.is_some() || internet_reachable {
        return true;
    }
    if results.iter().any(|r| r.ok) {
        return true;
    }
    results.iter().any(|r| {
        r.reachable
            && r.fail != Some(crate::probe::Fail::Timeout)
            && !r
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("timeout"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_ignores_single_spike() {
        let q: VecDeque<f64> = [171.0, 165.0, 1133.0, 176.0, 160.0].into_iter().collect();
        assert_eq!(median(&q), Some(171.0));
        let q: VecDeque<f64> = [2.0, 4.0].into_iter().collect();
        assert_eq!(median(&q), Some(3.0));
        assert_eq!(median(&VecDeque::new()), None);
    }

    #[test]
    fn offline_not_fooled_by_single_timed_out_svn() {
        // Обезличенный кейс ITS-425 (13:17): интернет пропал (online_hint=None, все цели в таймауте),
        // но SVN успел принять заголовки и оборвался после 8.9 КБ с `timeout: global`.
        let mut conf = crate::probe::tests_support::result("confluence", Role::Light);
        conf.reachable = false;
        conf.ok = false;
        conf.fail = Some(crate::probe::Fail::Timeout);
        let mut svn = crate::probe::tests_support::result("svn", Role::Speed);
        svn.reachable = true;
        svn.ok = false;
        svn.fail = Some(crate::probe::Fail::Http);
        svn.error = Some("обрыв при скачивании после 8.9КБ: timeout: global".into());
        assert!(!is_online(None, false, &[conf.clone(), svn]));

        // А если сервер реально ответил HTTP 401 (без timeout) при закрытых check_hosts — интернет есть
        let mut auth_denied = crate::probe::tests_support::result("jira", Role::Light);
        auth_denied.reachable = true;
        auth_denied.ok = false;
        auth_denied.fail = Some(crate::probe::Fail::Auth);
        auth_denied.error = Some("HTTP 401".into());
        assert!(is_online(None, false, &[conf, auth_denied]));
    }

    #[test]
    fn seed_recent_window_dampens_first_restart_spike() {
        let mut m = Monitor::new(Settings::embedded(), PathBuf::from("secrets.env"));
        let now = 1_800_000_000_000_i64;
        let mk = |ago_min: i64, lat: f64, spd: f64, vc: &str| crate::metrics::Record {
            t: now - ago_min * 60_000,
            c: "green".into(),
            b: "score".into(),
            s: Some(99),
            lat: Some(lat),
            spd: Some(spd),
            inet: Some(90.0),
            stab: Some(1.0),
            vc: Some(vc.into()),
            net: Some("HomeWiFi".into()),
            nk: Some("wifi".into()),
            sig: Some(90),
            ..Default::default()
        };
        let recs = vec![
            mk(60, 500.0, 4.0, "OpenVPN Connect"), // слишком старая (> 45 мин)
            mk(30, 118.0, 11.2, "OpenVPN Connect"),
            mk(15, 122.0, 10.8, "OpenVPN Connect"),
        ];
        let n = m.seed_recent_window(&recs, now);
        assert_eq!(n, 2);
        // На проверке #1 после автообновления прилетает одиночный скачок 736 мс — медиана трёх = 122 мс!
        push_capped(&mut m.r_vpn, 736.0, crate::route::LAST);
        assert_eq!(median(&m.r_vpn), Some(122.0));
    }
}
