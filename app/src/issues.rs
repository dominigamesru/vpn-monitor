//! Журнал критичных проблем (`issues.json`, до 90 дней, ADR 0024): собирает во время работы эпизоды реальной
//! деградации (красные сбои, зависания туннеля, падения сервисов, сбои входа и затяжные жёлтые просадки от
//! 2 проверок / 20 минут), отсеивает шум (обычный выключенный VPN без клиента, ночные «нет интернета»,
//! гостиничный Wi-Fi, сон), группирует повторяющиеся проблемы в «типичные» с однострочным описанием и
//! рекомендует создать тикет, если корпоративная проблема идёт прямо сейчас.

use crate::announce::Shown as AnnounceShown;
use crate::jsm::Ticket;
use crate::metrics::Record;
use crate::settings::Thresholds;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const ISSUES_FILE: &str = "issues.json";
/// Сколько дней храним историю критичных эпизодов.
pub const RETENTION_DAYS: i64 = 90;
/// Максимальный разрыв между проверками внутри одного эпизода (35 мин — дальше сон или новая сессия).
pub const MAX_EPISODE_GAP_MS: i64 = 35 * 60_000;
/// Минимум проверок подряд или минут, чтобы жёлтая просадка попала в критичные проблемы.
pub const YELLOW_MIN_CHECKS: u32 = 2;
pub const YELLOW_MIN_MINUTES: u64 = 20;
/// Возраст открытого тикета Jira (7 дней), при котором считаем проблему уже заведённой.
const OPEN_TICKET_WINDOW_MS: i64 = 7 * 86_400_000;

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IssueFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    backfilled_from_metrics: bool,
    #[serde(default)]
    issues: Vec<IssueEpisode>,
}

/// Один непрерывный эпизод деградации. JSON обратно совместим: поля только добавляются.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IssueEpisode {
    #[serde(default)]
    pub id: String,
    /// Код причины: `vpn_stall` | `vpn_speed` | `vpn_latency` | `svn_slow` | `service_down` |
    /// `auth_failed` | `inet_slow` | `inet_latency` | `wifi_weak` | `world_blocked` | `vpn_degraded`.
    #[serde(default)]
    pub kind: String,
    /// `corp` (VPN/офис — зона сисадминов) или `local` (интернет, Wi-Fi, пароль AD, мир).
    #[serde(default)]
    pub scope: String,
    /// `critical` (красный / обрыв / падение сервиса / вход AD) или `degraded` (затяжной жёлтый ≥ 2 пров. / ≥ 20 мин).
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub started_ms: i64,
    #[serde(default)]
    pub last_ms: i64,
    #[serde(default)]
    pub duration_min: u64,
    #[serde(default)]
    pub checks: u32,
    #[serde(default)]
    pub ongoing: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst_svn_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst_vpn_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst_inet_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst_inet_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst_signal: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Однострочное описание эпизода для человека и MCP.
    #[serde(default)]
    pub one_line: String,
}

/// Повторяющаяся («типичная») проблема за период.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TypicalIssue {
    pub kind: String,
    pub scope: String,
    pub severity: String,
    pub occurrences: usize,
    pub total_minutes: u64,
    pub avg_minutes: u64,
    pub last_seen_ms: i64,
    pub ticket_worthy: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worst_svn_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worst_vpn_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worst_inet_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worst_inet_ms: Option<f64>,
    /// Описание проблемы ровно в одну строчку.
    pub one_line: String,
}

/// Рекомендация по созданию тикета в Jira Service Desk на текущий момент.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TicketRecommendation {
    pub should_create: bool,
    /// `create_now` | `covered_by_announce` | `ticket_already_open` | `local_cause` | `no_active_issue`
    pub status: &'static str,
    pub one_line: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_ticket_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_ticket_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announce_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_ui_url: Option<String>,
}

/// Готовый отчёт по критичным проблемам для MCP (`vpn_issues`), HTTP API и `diagnostics.json`.
#[derive(Debug, Clone, Serialize)]
pub struct IssuesReport {
    pub range: String,
    pub period_days: i64,
    pub total_episodes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_issue: Option<IssueEpisode>,
    pub ticket_recommendation: TicketRecommendation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recurring_hint: Option<String>,
    pub typical_issues: Vec<TypicalIssue>,
    pub recent_issues: Vec<IssueEpisode>,
}

/// Результат классификации одной проверки `Record`.
#[derive(Debug, Clone, PartialEq)]
struct Signal {
    kind: &'static str,
    scope: &'static str,
    critical: bool,
    targets: Vec<String>,
    vpn_client: Option<String>,
    network: Option<String>,
    svn_mbps: Option<f64>,
    vpn_ms: Option<f64>,
    inet_mbps: Option<f64>,
    inet_ms: Option<f64>,
    signal: Option<u32>,
    rules: Vec<String>,
}

/// Хранилище журнала критичных проблем (`issues.json`) с in-memory кандидатом для затяжных жёлтых.
pub struct IssueStore {
    dir: PathBuf,
    backfilled: bool,
    pub issues: Vec<IssueEpisode>,
    /// Кандидат (1 жёлтая проверка подряд): попадёт в `issues`, если перейдёт в красный или продержится ≥ 2 пров. / ≥ 20 мин.
    pending: Option<IssueEpisode>,
}

impl IssueStore {
    /// Открывает `issues.json`. Если его нет или он ещё не наполнялся из истории — импортирует эпизоды из `metrics_records`.
    pub fn open(dir: &Path, metrics_records: &[Record], th: &Thresholds, now_ms: i64) -> Self {
        let path = dir.join(ISSUES_FILE);
        let file = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<IssueFile>(&t).ok())
            .unwrap_or_default();
        let mut store = Self {
            dir: dir.to_path_buf(),
            backfilled: file.backfilled_from_metrics,
            issues: file.issues,
            pending: None,
        };
        let mut dirty = false;
        if !store.backfilled {
            if !metrics_records.is_empty() {
                let imported = extract_episodes(metrics_records, th, now_ms);
                for ep in imported {
                    if !store.issues.iter().any(|x| x.id == ep.id) {
                        store.issues.push(ep);
                    }
                }
                store.issues.sort_by_key(|e| e.started_ms);
            }
            store.backfilled = true;
            dirty = true;
        }
        // Очищаем старые ложные vpn_stall, записанные при выключенном VPN с остаточным 1.2.3.4 в DNS (ITS-432/435/436)
        let before_clean = store.issues.len();
        store.issues.retain(|ep| {
            !(ep.kind == "vpn_stall"
                && ep.vpn_client.is_none()
                && ep.rules.iter().any(|r| r == "cause:vpn/off")
                && !ep
                    .rules
                    .iter()
                    .any(|r| r == "cause:vpn/stall" || r == "advice:fake_ip_stall"))
        });
        if store.issues.len() != before_clean {
            dirty = true;
        }
        // Закрываем устаревшие ongoing-эпизоды после перезапуска или долгого сна
        for ep in &mut store.issues {
            if ep.ongoing && now_ms.saturating_sub(ep.last_ms) > MAX_EPISODE_GAP_MS {
                ep.ongoing = false;
                ep.one_line = format_episode_one_line(ep);
                dirty = true;
            }
        }
        if store.trim(now_ms) {
            dirty = true;
        }
        if dirty {
            let _ = store.flush();
        }
        store
    }

    /// Обрабатывает новую проверку: открывает, продлевает или закрывает критичный эпизод и сохраняет `issues.json`.
    pub fn observe(&mut self, rec: &Record, th: &Thresholds) -> Result<(), String> {
        let mut dirty = false;
        let sig = classify_record(rec, th);
        match sig {
            None => {
                // Норма, обычный выключенный VPN или офлайн — закрываем открытые эпизоды и сбрасываем кандидата
                self.pending = None;
                if self.close_ongoing(rec.t) {
                    dirty = true;
                }
            }
            Some(sig) => {
                // 1) Пробуем продолжить активный подтверждённый эпизод
                let merged_into_active = self
                    .issues
                    .last_mut()
                    .filter(|ep| ep.ongoing && can_merge(ep, &sig, rec.t))
                    .map(|ep| {
                        merge_signal(ep, &sig, rec.t);
                        true
                    })
                    .unwrap_or(false);

                if merged_into_active {
                    self.pending = None;
                    dirty = true;
                } else {
                    // Старый открытый эпизод другого типа закрываем
                    if self.close_ongoing(rec.t) {
                        dirty = true;
                    }
                    // 2) Если это уже критичный сигнал (красный / обрыв / падение сервиса / вход AD) — сразу фиксируем
                    if sig.critical {
                        if let Some(mut p) = self.pending.take()
                            && can_merge(&p, &sig, rec.t)
                        {
                            merge_signal(&mut p, &sig, rec.t);
                            self.issues.push(p);
                        } else {
                            self.issues.push(new_episode(&sig, rec.t));
                        }
                        dirty = true;
                    } else {
                        // 3) Жёлтая деградация: держим в `pending`, пока не наберётся ≥ 2 проверки или ≥ 20 мин
                        if let Some(mut p) = self.pending.take()
                            && can_merge(&p, &sig, rec.t)
                        {
                            merge_signal(&mut p, &sig, rec.t);
                            if qualifies(&p) {
                                self.issues.push(p);
                                dirty = true;
                            } else {
                                self.pending = Some(p);
                            }
                        } else {
                            self.pending = Some(new_episode(&sig, rec.t));
                        }
                    }
                }
            }
        }
        if self.trim(rec.t) {
            dirty = true;
        }
        if dirty {
            self.flush()?;
        }
        Ok(())
    }

    /// Текущий активный критичный эпизод (если не устарел больше `MAX_EPISODE_GAP_MS`).
    pub fn active_issue(&self, now_ms: i64) -> Option<IssueEpisode> {
        self.issues
            .iter()
            .rev()
            .find(|ep| ep.ongoing && now_ms.saturating_sub(ep.last_ms) <= MAX_EPISODE_GAP_MS)
            .cloned()
    }

    /// Строит сводный отчёт за период (`week` | `month` | `all`).
    pub fn report(
        &self,
        range: &str,
        include_local: bool,
        now_ms: i64,
        announces: &[AnnounceShown],
        tickets: &[Ticket],
        support_ui_url: Option<&str>,
    ) -> IssuesReport {
        let (norm_range, days) = match range {
            "week" | "7d" => ("week", 7i64),
            "all" | "90d" => ("all", RETENTION_DAYS),
            _ => ("month", 30i64),
        };
        let from_ms = now_ms - days * 86_400_000;
        let filtered: Vec<IssueEpisode> = self
            .issues
            .iter()
            .filter(|ep| ep.last_ms >= from_ms)
            .filter(|ep| include_local || ep.scope == "corp")
            .cloned()
            .collect();
        let active = self.active_issue(now_ms);
        let rec = recommend_ticket(active.as_ref(), announces, tickets, now_ms, support_ui_url);
        let typical = aggregate_typical(&filtered, days);
        let recurring_hint = if active.is_none() {
            typical
                .iter()
                .find(|t| t.ticket_worthy && t.occurrences >= 2)
                .map(|t| {
                    format!(
                        "Повторяющаяся проблема: {} — при следующем проявлении стоит завести тикет в поддержку.",
                        t.one_line
                    )
                })
        } else {
            None
        };
        let mut recent: Vec<IssueEpisode> = filtered.iter().rev().take(10).cloned().collect();
        for ep in &mut recent {
            if ep.ongoing && now_ms.saturating_sub(ep.last_ms) > MAX_EPISODE_GAP_MS {
                ep.ongoing = false;
            }
        }
        IssuesReport {
            range: norm_range.into(),
            period_days: days,
            total_episodes: filtered.len(),
            active_issue: active,
            ticket_recommendation: rec,
            recurring_hint,
            typical_issues: typical,
            recent_issues: recent,
        }
    }

    fn close_ongoing(&mut self, _now_ms: i64) -> bool {
        let mut changed = false;
        for ep in &mut self.issues {
            if ep.ongoing {
                ep.ongoing = false;
                ep.one_line = format_episode_one_line(ep);
                changed = true;
            }
        }
        changed
    }

    fn trim(&mut self, now_ms: i64) -> bool {
        let from = now_ms - RETENTION_DAYS * 86_400_000;
        let before = self.issues.len();
        self.issues.retain(|ep| ep.last_ms >= from);
        self.issues.len() != before
    }

    fn flush(&self) -> Result<(), String> {
        let file = IssueFile {
            version: 1,
            backfilled_from_metrics: self.backfilled,
            issues: self.issues.clone(),
        };
        let text = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
        let path = self.dir.join(ISSUES_FILE);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Чистое извлечение квалифицированных эпизодов из массива записей метрик (используется для первичного импорта и тестов).
pub fn extract_episodes(records: &[Record], th: &Thresholds, now_ms: i64) -> Vec<IssueEpisode> {
    let mut out: Vec<IssueEpisode> = Vec::new();
    let mut cur: Option<IssueEpisode> = None;
    for r in records {
        match classify_record(r, th) {
            None => {
                if let Some(mut ep) = cur.take() {
                    ep.ongoing = false;
                    ep.one_line = format_episode_one_line(&ep);
                    if qualifies(&ep) {
                        out.push(ep);
                    }
                }
            }
            Some(sig) => {
                if let Some(ref mut ep) = cur
                    && can_merge(ep, &sig, r.t)
                {
                    merge_signal(ep, &sig, r.t);
                } else {
                    if let Some(mut prev) = cur.take() {
                        prev.ongoing = false;
                        prev.one_line = format_episode_one_line(&prev);
                        if qualifies(&prev) {
                            out.push(prev);
                        }
                    }
                    cur = Some(new_episode(&sig, r.t));
                }
            }
        }
    }
    if let Some(mut ep) = cur {
        ep.ongoing = now_ms.saturating_sub(ep.last_ms) <= MAX_EPISODE_GAP_MS;
        ep.one_line = format_episode_one_line(&ep);
        if qualifies(&ep) {
            out.push(ep);
        }
    }
    out
}

fn qualifies(ep: &IssueEpisode) -> bool {
    ep.severity == "critical"
        || ep.checks >= YELLOW_MIN_CHECKS
        || ep.duration_min >= YELLOW_MIN_MINUTES
}

fn can_merge(ep: &IssueEpisode, sig: &Signal, t: i64) -> bool {
    if ep.kind != sig.kind {
        return false;
    }
    if t < ep.last_ms || t - ep.last_ms > MAX_EPISODE_GAP_MS {
        return false;
    }
    if ep.kind == "service_down"
        && !ep.targets.is_empty()
        && !sig.targets.is_empty()
        && !ep.targets.iter().any(|x| sig.targets.contains(x))
    {
        return false;
    }
    true
}

fn new_episode(sig: &Signal, t: i64) -> IssueEpisode {
    let mut ep = IssueEpisode {
        id: format!("i-{t}-{}", sig.kind),
        kind: sig.kind.into(),
        scope: sig.scope.into(),
        severity: if sig.critical {
            "critical".into()
        } else {
            "degraded".into()
        },
        started_ms: t,
        last_ms: t,
        duration_min: 1,
        checks: 1,
        ongoing: true,
        targets: sig.targets.clone(),
        vpn_client: sig.vpn_client.clone(),
        network: sig.network.clone(),
        worst_svn_mbps: sig.svn_mbps,
        worst_vpn_ms: sig.vpn_ms,
        worst_inet_mbps: sig.inet_mbps,
        worst_inet_ms: sig.inet_ms,
        worst_signal: sig.signal,
        rules: sig.rules.clone(),
        one_line: String::new(),
    };
    ep.one_line = format_episode_one_line(&ep);
    ep
}

fn merge_signal(ep: &mut IssueEpisode, sig: &Signal, t: i64) {
    ep.last_ms = ep.last_ms.max(t);
    ep.checks = ep.checks.saturating_add(1);
    ep.duration_min = ((ep.last_ms - ep.started_ms).max(0) / 60_000) as u64 + 1;
    ep.ongoing = true;
    if sig.critical {
        ep.severity = "critical".into();
    }
    for tg in &sig.targets {
        if !ep.targets.contains(tg) {
            ep.targets.push(tg.clone());
        }
    }
    if ep.vpn_client.is_none() && sig.vpn_client.is_some() {
        ep.vpn_client = sig.vpn_client.clone();
    }
    if ep.network.is_none() && sig.network.is_some() {
        ep.network = sig.network.clone();
    }
    if let Some(v) = sig.svn_mbps {
        ep.worst_svn_mbps = Some(ep.worst_svn_mbps.map_or(v, |p| p.min(v)));
    }
    if let Some(v) = sig.vpn_ms {
        ep.worst_vpn_ms = Some(ep.worst_vpn_ms.map_or(v, |p| p.max(v)));
    }
    if let Some(v) = sig.inet_mbps {
        ep.worst_inet_mbps = Some(ep.worst_inet_mbps.map_or(v, |p| p.min(v)));
    }
    if let Some(v) = sig.inet_ms {
        ep.worst_inet_ms = Some(ep.worst_inet_ms.map_or(v, |p| p.max(v)));
    }
    if let Some(v) = sig.signal {
        ep.worst_signal = Some(ep.worst_signal.map_or(v, |p| p.min(v)));
    }
    for r in &sig.rules {
        if !ep.rules.contains(r) {
            ep.rules.push(r.clone());
        }
    }
    ep.one_line = format_episode_one_line(ep);
}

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

fn rec_vpn_label(r: &Record) -> Option<String> {
    if let Some(vc) = r.vc.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(vp) = r.vp.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(format!("{vc} · {vp}"));
        }
        return Some(vc.to_string());
    }
    r.vpn
        .as_deref()
        .map(strip_vpn_version)
        .filter(|s| !s.is_empty())
}

fn pretty_target(id: &str) -> String {
    match id {
        "confluence" => "Confluence".into(),
        "jira" => "Jira".into(),
        "svn" => "SVN".into(),
        "gitlab" => "GitLab".into(),
        "chatgpt" => "ChatGPT".into(),
        "claude" => "Claude".into(),
        "gemini" => "Gemini".into(),
        other => other.to_string(),
    }
}

fn is_office_target_id(id: &str) -> bool {
    matches!(id, "confluence" | "jira" | "svn" | "gitlab") || id.starts_with("custom_")
}

fn classify_record(r: &Record, th: &Thresholds) -> Option<Signal> {
    // 1. Отсеиваем явный шум: нет интернета (ночные офлайны), гостиничный Wi-Fi, пауза, неизвестно
    if matches!(r.b.as_str(), "offline" | "captive" | "paused" | "unknown") {
        return None;
    }

    let has = |code: &str| r.rules.iter().any(|x| x == code);
    let vpn_client = rec_vpn_label(r);
    let network = r
        .net
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let auth_targets: Vec<String> =
        r.tg.iter()
            .filter(|(id, tr)| is_office_target_id(id) && tr.f.as_deref() == Some("Auth"))
            .map(|(id, _)| pretty_target(id))
            .collect();
    let down_office: Vec<String> =
        r.tg.iter()
            .filter(|(id, tr)| is_office_target_id(id) && !tr.ok && tr.f.as_deref() != Some("Auth"))
            .map(|(id, _)| pretty_target(id))
            .collect();

    let make =
        |kind: &'static str, scope: &'static str, critical: bool, targets: Vec<String>| -> Signal {
            Signal {
                kind,
                scope,
                critical,
                targets,
                vpn_client: vpn_client.clone(),
                network: network.clone(),
                svn_mbps: r.spd,
                vpn_ms: r.lat,
                inet_mbps: r.inet,
                inet_ms: r.ilat,
                signal: r.sig,
                rules: r.rules.clone(),
            }
        };

    // 2. Туннель завис / подставной DNS (клиент реально запущен, но трафик не проходит).
    // Если vpn_client == None и cause == vpn/off (обычный выключенный Happ с остаточным 1.2.3.4 в DNS-кэше),
    // это НЕ критичное зависание туннеля (кейсы ITS-432, ITS-435, ITS-436).
    if has("advice:fake_ip_stall")
        || has("cause:vpn/stall")
        || (vpn_client.is_some() && (r.b == "novpn" || has("advice:fake_dns")))
    {
        return Some(make("vpn_stall", "corp", true, vec![]));
    }

    // 3. Обычный выключенный VPN (без клиента) — шум, не критичная проблема
    if r.b == "novpn" || has("cause:vpn/off") {
        return None;
    }

    // 4. Сбой входа AD (401)
    if has("cause:office/auth") || has("advice:auth_failed") || !auth_targets.is_empty() {
        return Some(make("auth_failed", "local", true, auth_targets));
    }

    // 5. Зелёная проверка: реагируем только на заблокированный «мир», если правило сработало
    if r.c == "green" {
        if has("advice:world_geo_blocked") {
            let world_down: Vec<String> =
                r.tg.iter()
                    .filter(|(id, tr)| !is_office_target_id(id) && !tr.ok && tr.nv == Some(true))
                    .map(|(id, _)| pretty_target(id))
                    .collect();
            return Some(make("world_blocked", "local", false, world_down));
        }
        return None;
    }

    let is_red = r.c == "red";

    // 6. Явная классификация по сохранённым правилам (v0.15.3+)
    if has("cause:inet/wifi") {
        return Some(make("wifi_weak", "local", is_red, vec![]));
    }
    if has("cause:inet/lat") {
        return Some(make("inet_latency", "local", is_red, vec![]));
    }
    if has("cause:inet/speed") {
        return Some(make("inet_slow", "local", is_red, vec![]));
    }
    if has("cause:office/svn_slow") {
        return Some(make("svn_slow", "corp", is_red, vec!["SVN".into()]));
    }
    if has("cause:office/svc") {
        let crit = is_red
            || down_office
                .iter()
                .any(|n| matches!(n.as_str(), "Confluence" | "Jira" | "SVN" | "GitLab"));
        return Some(make("service_down", "corp", crit, down_office));
    }
    if has("cause:vpn/lat") {
        return Some(make("vpn_latency", "corp", is_red, vec![]));
    }
    if has("cause:vpn/speed") {
        return Some(make("vpn_speed", "corp", is_red, vec!["SVN".into()]));
    }

    // 7. Фолбэк для старых записей (до v0.15.3 без поля `rules`)
    if r.b == "weak" || r.inet.is_some_and(|v| v < th.inet_good_mbps) {
        if r.nk.as_deref() == Some("wifi") && r.sig.is_some_and(|s| s < 40) {
            return Some(make("wifi_weak", "local", is_red, vec![]));
        }
        return Some(make("inet_slow", "local", is_red, vec![]));
    }
    if r.ilat.is_some_and(|v| v > th.inet_lat_warn_ms) {
        return Some(make("inet_latency", "local", is_red, vec![]));
    }
    if !down_office.is_empty() {
        let crit = is_red
            || down_office
                .iter()
                .any(|n| matches!(n.as_str(), "Confluence" | "Jira" | "SVN" | "GitLab"));
        return Some(make("service_down", "corp", crit, down_office));
    }
    if r.lat.is_some_and(|v| v > th.vpn_good_ms) {
        return Some(make("vpn_latency", "corp", is_red, vec![]));
    }
    if r.spd.is_some_and(|v| v < th.svn_good_mbps) {
        let alt_vpn_mbps = ["confluence", "gitlab"]
            .iter()
            .filter_map(|id| r.tg.get(*id))
            .filter(|tr| tr.ok && tr.nv != Some(true))
            .filter_map(|tr| tr.mbps)
            .reduce(f64::max);
        if crate::route::is_vpn_service_outlier(r.spd, alt_vpn_mbps, th.svn_good_mbps) {
            return Some(make("svn_slow", "corp", is_red, vec!["SVN".into()]));
        }
        return Some(make("vpn_speed", "corp", is_red, vec!["SVN".into()]));
    }

    if is_red || r.c == "yellow" {
        return Some(make("vpn_degraded", "corp", is_red, vec![]));
    }
    None
}

/// Агрегирует эпизоды в «типичные проблемы» (сортировка: сначала корпоративные, потом по числу повторений и длительности).
pub fn aggregate_typical(episodes: &[IssueEpisode], period_days: i64) -> Vec<TypicalIssue> {
    #[derive(Default)]
    struct Acc {
        kind: String,
        scope: String,
        has_critical: bool,
        occurrences: usize,
        total_minutes: u64,
        last_seen_ms: i64,
        targets: Vec<String>,
        clients: Vec<String>,
        networks: Vec<String>,
        worst_svn: Option<f64>,
        worst_vpn_ms: Option<f64>,
        worst_inet: Option<f64>,
        worst_inet_ms: Option<f64>,
    }

    let mut groups: BTreeMap<(String, String), Acc> = BTreeMap::new();
    for ep in episodes {
        let bucket = match ep.kind.as_str() {
            "vpn_stall" | "vpn_speed" | "vpn_latency" | "vpn_degraded" => ep
                .vpn_client
                .as_deref()
                .and_then(|c| c.split(" · ").next())
                .unwrap_or("")
                .to_string(),
            "service_down" => {
                let mut t = ep.targets.clone();
                t.sort();
                t.join(",")
            }
            "inet_slow" | "inet_latency" | "wifi_weak" => ep.network.clone().unwrap_or_default(),
            _ => String::new(),
        };
        let key = (ep.kind.clone(), bucket);
        let a = groups.entry(key).or_insert_with(|| Acc {
            kind: ep.kind.clone(),
            scope: ep.scope.clone(),
            ..Default::default()
        });
        a.occurrences += 1;
        a.total_minutes = a.total_minutes.saturating_add(ep.duration_min.max(1));
        a.last_seen_ms = a.last_seen_ms.max(ep.last_ms);
        if ep.severity == "critical" {
            a.has_critical = true;
        }
        for tg in &ep.targets {
            if !a.targets.contains(tg) {
                a.targets.push(tg.clone());
            }
        }
        if let Some(c) = &ep.vpn_client
            && !a.clients.contains(c)
        {
            a.clients.push(c.clone());
        }
        if let Some(n) = &ep.network
            && !a.networks.contains(n)
        {
            a.networks.push(n.clone());
        }
        if let Some(v) = ep.worst_svn_mbps {
            a.worst_svn = Some(a.worst_svn.map_or(v, |p| p.min(v)));
        }
        if let Some(v) = ep.worst_vpn_ms {
            a.worst_vpn_ms = Some(a.worst_vpn_ms.map_or(v, |p| p.max(v)));
        }
        if let Some(v) = ep.worst_inet_mbps {
            a.worst_inet = Some(a.worst_inet.map_or(v, |p| p.min(v)));
        }
        if let Some(v) = ep.worst_inet_ms {
            a.worst_inet_ms = Some(a.worst_inet_ms.map_or(v, |p| p.max(v)));
        }
    }

    let mut out: Vec<TypicalIssue> = groups
        .into_values()
        .map(|a| {
            let avg = (a.total_minutes as f64 / a.occurrences.max(1) as f64).round() as u64;
            let ticket_worthy = a.scope == "corp";
            let mut item = TypicalIssue {
                kind: a.kind,
                scope: a.scope,
                severity: if a.has_critical {
                    "critical".into()
                } else {
                    "degraded".into()
                },
                occurrences: a.occurrences,
                total_minutes: a.total_minutes,
                avg_minutes: avg.max(1),
                last_seen_ms: a.last_seen_ms,
                ticket_worthy,
                targets: a.targets,
                clients: a.clients,
                networks: a.networks,
                worst_svn_mbps: a.worst_svn,
                worst_vpn_ms: a.worst_vpn_ms,
                worst_inet_mbps: a.worst_inet,
                worst_inet_ms: a.worst_inet_ms,
                one_line: String::new(),
            };
            item.one_line = format_typical_one_line(&item, period_days);
            item
        })
        .collect();

    out.sort_by(|a, b| {
        b.ticket_worthy
            .cmp(&a.ticket_worthy)
            .then(b.occurrences.cmp(&a.occurrences))
            .then(b.total_minutes.cmp(&a.total_minutes))
            .then(b.last_seen_ms.cmp(&a.last_seen_ms))
    });
    out
}

/// Рекомендует ли создавать тикет в Jira прямо сейчас (учитывает зону проблемы, объявления админов и открытые заявки).
pub fn recommend_ticket(
    active: Option<&IssueEpisode>,
    announces: &[AnnounceShown],
    tickets: &[Ticket],
    now_ms: i64,
    support_ui_url: Option<&str>,
) -> TicketRecommendation {
    let Some(ep) = active else {
        return TicketRecommendation {
            should_create: false,
            status: "no_active_issue",
            one_line: "Сейчас критичных проблем нет — тикет создавать не нужно.".into(),
            suggested_summary: None,
            existing_ticket_key: None,
            existing_ticket_url: None,
            announce_title: None,
            support_ui_url: None,
        };
    };

    if ep.scope != "corp" {
        let one_line = match ep.kind.as_str() {
            "auth_failed" => {
                "Тикет не нужен — обновите пароль AD в «Настройках» VPN Monitor.".into()
            }
            "world_blocked" => "Тикет не нужен — включите VPN для мира (например, Happ).".into(),
            _ => "Тикет в поддержку не нужен — причина в интернете или Wi‑Fi, а не в VPN/офисе."
                .into(),
        };
        return TicketRecommendation {
            should_create: false,
            status: "local_cause",
            one_line,
            suggested_summary: None,
            existing_ticket_key: None,
            existing_ticket_url: None,
            announce_title: None,
            support_ui_url: None,
        };
    }

    // Если админы уже объявили аварию — не плодим тикеты
    if let Some(a) = announces.iter().find(|a| {
        matches!(a.level.as_str(), "outage" | "warn")
            && (a.targets.is_empty()
                || ep.targets.is_empty()
                || ep.targets.iter().any(|t| {
                    let tl = t.to_lowercase();
                    a.targets.iter().any(|at| at.to_lowercase() == tl)
                }))
    }) {
        return TicketRecommendation {
            should_create: false,
            status: "covered_by_announce",
            one_line: format!(
                "Админы уже объявили аварию («{}») — новый тикет создавать не нужно.",
                a.title
            ),
            suggested_summary: None,
            existing_ticket_key: None,
            existing_ticket_url: None,
            announce_title: Some(a.title.clone()),
            support_ui_url: None,
        };
    }

    // Если за последние 7 дней уже есть открытая заявка в Jira — предлагаем дополнить её
    if let Some(t) = tickets.iter().find(|t| {
        !t.key.is_empty()
            && !crate::jsm::is_ticket_closed(t)
            && now_ms.saturating_sub(t.created_ms) <= OPEN_TICKET_WINDOW_MS
    }) {
        let st = if t.status.is_empty() {
            "открыта".to_string()
        } else {
            t.status.clone()
        };
        return TicketRecommendation {
            should_create: false,
            status: "ticket_already_open",
            one_line: format!(
                "Уже есть открытая заявка {} ({st}) — лучше дополнить её, а не создавать дубль.",
                t.key
            ),
            suggested_summary: None,
            existing_ticket_key: Some(t.key.clone()),
            existing_ticket_url: (!t.url.is_empty()).then(|| t.url.clone()),
            announce_title: None,
            support_ui_url: support_ui_url.map(String::from),
        };
    }

    let summary = format!("VPN Monitor: {}", ep.one_line);
    let where_hint = support_ui_url
        .map(|u| format!(" Откройте {u} или используйте промпт prepare-support-ticket."))
        .unwrap_or_else(|| {
            " Откройте вкладку поддержки в окне VPN Monitor или промпт prepare-support-ticket."
                .into()
        });
    TicketRecommendation {
        should_create: true,
        status: "create_now",
        one_line: format!(
            "Рекомендуется создать тикет в поддержку прямо сейчас: {}.{}",
            ep.one_line, where_hint
        ),
        suggested_summary: Some(summary),
        existing_ticket_key: None,
        existing_ticket_url: None,
        announce_title: None,
        support_ui_url: support_ui_url.map(String::from),
    }
}

/// Однострочное описание конкретного эпизода.
pub fn format_episode_one_line(ep: &IssueEpisode) -> String {
    let dur = fmt_dur(ep.duration_min);
    let vpn = ep.vpn_client.as_deref().unwrap_or("VPN");
    let net = ep.network.as_deref().unwrap_or("сеть");
    let raw = match ep.kind.as_str() {
        "vpn_stall" => format!("{vpn} включён, но не пропускает трафик ({dur})"),
        "vpn_speed" => match ep.worst_svn_mbps {
            Some(v) => format!(
                "VPN режет скорость ({vpn}): просадка до {} Мбит/с ({dur})",
                fmt1(v)
            ),
            None => format!("VPN режет скорость ({vpn}) ({dur})"),
        },
        "vpn_latency" => match ep.worst_vpn_ms {
            Some(v) => format!("Высокая задержка VPN ({vpn}): до {v:.0} мс ({dur})"),
            None => format!("Высокая задержка VPN ({vpn}) ({dur})"),
        },
        "svn_slow" => match ep.worst_svn_mbps {
            Some(v) => format!(
                "Тормозит сам сервер SVN (VPN в порядке): до {} Мбит/с ({dur})",
                fmt1(v)
            ),
            None => format!("Тормозит сам сервер SVN (VPN в порядке) ({dur})"),
        },
        "service_down" => {
            let tg = if ep.targets.is_empty() {
                "Сервис офиса".into()
            } else {
                ep.targets.join(", ")
            };
            format!("{tg} не отвечает ({dur})")
        }
        "auth_failed" => {
            let tg = if ep.targets.is_empty() {
                "сервисы офиса".into()
            } else {
                ep.targets.join(", ")
            };
            format!("Сбился вход AD ({tg}) — нужно войти заново")
        }
        "inet_slow" => match ep.worst_inet_mbps {
            Some(v) => format!(
                "Медленный интернет ({net}): до {} Мбит/с — VPN не виноват ({dur})",
                fmt1(v)
            ),
            None => format!("Медленный интернет ({net}) — VPN не виноват ({dur})"),
        },
        "inet_latency" => match ep.worst_inet_ms {
            Some(v) => {
                format!("Высокая задержка интернета ({net}): до {v:.0} мс — VPN не виноват ({dur})")
            }
            None => format!("Высокая задержка интернета ({net}) — VPN не виноват ({dur})"),
        },
        "wifi_weak" => match ep.worst_signal {
            Some(s) => format!("Слабый Wi‑Fi ({net}, сигнал {s}%) — VPN не виноват ({dur})"),
            None => format!("Слабый Wi‑Fi ({net}) — VPN не виноват ({dur})"),
        },
        "world_blocked" => {
            let tg = if ep.targets.is_empty() {
                "Сервисы мира".into()
            } else {
                ep.targets.join(", ")
            };
            format!("{tg} закрыты напрямую — нужен VPN в мир ({dur})")
        }
        _ => format!("Деградация VPN ({vpn}) ({dur})"),
    };
    sanitize_one_line(&raw)
}

/// Однострочное описание повторяющейся («типичной») проблемы.
pub fn format_typical_one_line(t: &TypicalIssue, period_days: i64) -> String {
    let freq = format!(
        "{} {} за {} дн.",
        t.occurrences,
        plural_times(t.occurrences),
        period_days
    );
    let dur_part = if t.occurrences > 1 {
        format!("в среднем {}", fmt_dur(t.avg_minutes))
    } else {
        fmt_dur(t.total_minutes)
    };
    let vpn_ctx = t
        .clients
        .first()
        .map(|c| format!(" ({c})"))
        .unwrap_or_default();
    let net_ctx = t
        .networks
        .first()
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();

    let raw = match t.kind.as_str() {
        "vpn_stall" => format!("VPN включён, но не пропускает трафик{vpn_ctx}: {freq}, {dur_part}"),
        "vpn_speed" => {
            let m = t
                .worst_svn_mbps
                .map(|v| format!(", минимум {} Мбит/с", fmt1(v)))
                .unwrap_or_default();
            format!("VPN режет скорость{vpn_ctx}: {freq}, {dur_part}{m}")
        }
        "vpn_latency" => {
            let m = t
                .worst_vpn_ms
                .map(|v| format!(", до {v:.0} мс"))
                .unwrap_or_default();
            format!("Высокая задержка VPN{vpn_ctx}: {freq}, {dur_part}{m}")
        }
        "svn_slow" => {
            let m = t
                .worst_svn_mbps
                .map(|v| format!(", минимум {} Мбит/с", fmt1(v)))
                .unwrap_or_default();
            format!("Тормозит сам сервер SVN (VPN в порядке): {freq}, {dur_part}{m}")
        }
        "service_down" => {
            let tg = if t.targets.is_empty() {
                "Сервис офиса".into()
            } else {
                t.targets.join(", ")
            };
            format!("{tg} не отвечает: {freq}, {dur_part}")
        }
        "auth_failed" => {
            let tg = if t.targets.is_empty() {
                String::new()
            } else {
                format!(" ({})", t.targets.join(", "))
            };
            format!("Сбивается вход AD{tg}: {freq}")
        }
        "inet_slow" => {
            let m = t
                .worst_inet_mbps
                .map(|v| format!(", минимум {} Мбит/с", fmt1(v)))
                .unwrap_or_default();
            format!("Медленный интернет{net_ctx}: {freq}, {dur_part}{m} — VPN не виноват")
        }
        "inet_latency" => {
            let m = t
                .worst_inet_ms
                .map(|v| format!(", до {v:.0} мс"))
                .unwrap_or_default();
            format!("Высокая задержка интернета{net_ctx}: {freq}, {dur_part}{m} — VPN не виноват")
        }
        "wifi_weak" => {
            format!("Слабый Wi‑Fi{net_ctx}: {freq}, {dur_part} — VPN не виноват")
        }
        "world_blocked" => {
            let tg = if t.targets.is_empty() {
                "Сервисы мира".into()
            } else {
                t.targets.join(", ")
            };
            format!("{tg} закрыты напрямую: {freq}")
        }
        _ => format!("Деградация VPN{vpn_ctx}: {freq}, {dur_part}"),
    };
    sanitize_one_line(&raw)
}

/// Читаемый текстовый формат отчёта для MCP (`content[0].text` — дублирует ключевые поля `structuredContent`).
pub fn format_report_text(rep: &IssuesReport) -> String {
    let mut lines = Vec::new();
    match &rep.active_issue {
        Some(ep) => {
            lines.push(format!(
                "Прямо сейчас: [{}] {}",
                scope_ru(&ep.scope),
                ep.one_line
            ));
            lines.push(format!("Тикет: {}", rep.ticket_recommendation.one_line));
        }
        None => {
            lines.push("Прямо сейчас: критичных проблем нет.".into());
            if let Some(hint) = &rep.recurring_hint {
                lines.push(hint.clone());
            }
        }
    }

    lines.push(String::new());
    if rep.typical_issues.is_empty() {
        lines.push(format!(
            "Типичные проблемы за {} дн.: не зафиксировано.",
            rep.period_days
        ));
    } else {
        lines.push(format!(
            "Типичные проблемы за {} дн. (всего эпизодов: {}):",
            rep.period_days, rep.total_episodes
        ));
        for (i, t) in rep.typical_issues.iter().enumerate() {
            lines.push(format!(
                "{}. [{}] {}",
                i + 1,
                scope_ru(&t.scope),
                t.one_line
            ));
        }
    }

    if !rep.recent_issues.is_empty() {
        lines.push(String::new());
        lines.push("Последние эпизоды:".into());
        for ep in rep.recent_issues.iter().take(8) {
            let mark = if ep.ongoing {
                " (идёт сейчас)"
            } else {
                ""
            };
            lines.push(format!(
                "- {} [{}] {}{mark}",
                fmt_date_hhmm(ep.started_ms),
                scope_ru(&ep.scope),
                ep.one_line
            ));
        }
    }
    lines.join("\n")
}

fn scope_ru(scope: &str) -> &'static str {
    if scope == "corp" {
        "корп"
    } else {
        "локально"
    }
}

fn fmt1(v: f64) -> String {
    format!("{v:.1}").replace('.', ",")
}

fn fmt_dur(min: u64) -> String {
    let m = min.max(1);
    if m < 60 {
        format!("{m} мин")
    } else {
        let h = m / 60;
        let rem = m % 60;
        if rem == 0 {
            format!("{h} ч")
        } else {
            format!("{h} ч {rem} мин")
        }
    }
}

fn plural_times(n: usize) -> &'static str {
    let m100 = n % 100;
    let m10 = n % 10;
    if (11..=14).contains(&m100) {
        "раз"
    } else if (2..=4).contains(&m10) {
        "раза"
    } else {
        "раз"
    }
}

fn fmt_date_hhmm(ms: i64) -> String {
    if ms <= 0 {
        return "—".into();
    }
    let local_s = ms / 1000 + crate::log::local_offset_secs();
    let (_, m, d, h, min, _) = crate::log::civil(local_s);
    const MON: [&str; 12] = [
        "янв", "фев", "мар", "апр", "май", "июн", "июл", "авг", "сен", "окт", "ноя", "дек",
    ];
    let mn = MON
        .get((m.saturating_sub(1)) as usize)
        .copied()
        .unwrap_or("");
    format!("{d} {mn} {h:02}:{min:02}")
}

fn sanitize_one_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::TargetRec;

    fn th() -> Thresholds {
        crate::settings::Settings::embedded().thresholds
    }

    fn base_rec(t: i64) -> Record {
        Record {
            t,
            c: "green".into(),
            b: "score".into(),
            s: Some(92),
            lat: Some(125.0),
            spd: Some(12.0),
            inet: Some(120.0),
            vc: Some("OpenVPN Connect".into()),
            vv: Some("3.9.0".into()),
            net: Some("Sergio POCO F7 Pro".into()),
            nk: Some("phone".into()),
            ..Default::default()
        }
    }

    #[test]
    fn noise_is_ignored_and_real_issues_are_grouped() {
        let t0 = 1_796_200_000_000i64;
        let min = 60_000i64;

        // 1) Обычный выключенный VPN (без клиента) — шум
        let mut novpn_off = base_rec(t0);
        novpn_off.c = "red".into();
        novpn_off.b = "novpn".into();
        novpn_off.vc = None;
        novpn_off.vpn = None;

        // 2) Ночной offline — шум
        let mut offline = base_rec(t0 + 10 * min);
        offline.c = "gray".into();
        offline.b = "offline".into();

        // 3) Одиночная жёлтая просадка (1 проверка) — шум
        let mut single_yellow = base_rec(t0 + 20 * min);
        single_yellow.c = "yellow".into();
        single_yellow.spd = Some(5.5);
        single_yellow.rules = vec!["cause:vpn/speed".into()];

        let ok1 = base_rec(t0 + 30 * min);

        // 4) Затяжная жёлтая просадка SVN (2 проверки подряд = 11 мин) — попадает!
        let mut svn_y1 = base_rec(t0 + 40 * min);
        svn_y1.c = "yellow".into();
        svn_y1.spd = Some(4.5);
        svn_y1.rules = vec!["cause:office/svn_slow".into()];
        let mut svn_y2 = base_rec(t0 + 50 * min);
        svn_y2.c = "yellow".into();
        svn_y2.spd = Some(3.8);
        svn_y2.rules = vec!["cause:office/svn_slow".into()];

        let ok2 = base_rec(t0 + 60 * min);

        // 5) Красная просадка скорости VPN (как в логе 2 декабря: 1.2 и 1.8 Мбит/с)
        let mut vpn_r1 = base_rec(t0 + 100 * min);
        vpn_r1.c = "red".into();
        vpn_r1.spd = Some(1.2);
        vpn_r1.rules = vec!["cause:vpn/speed".into()];

        let ok3 = base_rec(t0 + 115 * min);

        // 6) Вторая красная просадка скорости VPN через 2 часа
        let mut vpn_r2 = base_rec(t0 + 240 * min);
        vpn_r2.c = "red".into();
        vpn_r2.spd = Some(1.8);
        vpn_r2.rules = vec!["cause:vpn/speed".into()];

        let ok4 = base_rec(t0 + 255 * min);

        // 7) Зависание туннеля при включённом клиенте OpenVPN Connect
        let mut stall = base_rec(t0 + 300 * min);
        stall.c = "red".into();
        stall.b = "novpn".into();
        stall.vc = Some("OpenVPN Connect".into());

        let recs = vec![
            novpn_off,
            offline,
            single_yellow,
            ok1,
            svn_y1,
            svn_y2,
            ok2,
            vpn_r1,
            ok3,
            vpn_r2,
            ok4,
            stall,
        ];
        let now = t0 + 305 * min;
        let eps = extract_episodes(&recs, &th(), now);
        assert_eq!(
            eps.len(),
            4,
            "ожидали 4 реальных эпизода, без шума: {eps:#?}"
        );
        assert_eq!(eps[0].kind, "svn_slow");
        assert_eq!(eps[0].severity, "degraded");
        assert_eq!(eps[0].checks, 2);
        assert_eq!(eps[1].kind, "vpn_speed");
        assert_eq!(eps[2].kind, "vpn_speed");
        assert_eq!(eps[3].kind, "vpn_stall");
        assert!(eps[3].ongoing);
        for ep in &eps {
            assert!(!ep.one_line.is_empty() && !ep.one_line.contains('\n'));
        }

        let typical = aggregate_typical(&eps, 30);
        assert_eq!(typical[0].kind, "vpn_speed");
        assert_eq!(typical[0].occurrences, 2);
        assert_eq!(typical[0].worst_svn_mbps, Some(1.2));
        assert!(typical[0].one_line.contains("2 раза за 30 дн."));
        assert!(typical[0].one_line.contains("1,2 Мбит/с"));
    }

    #[test]
    fn fallback_classifies_legacy_records_without_rules() {
        let t0 = 1_796_200_000_000i64;
        // Старая запись без `rules`: Confluence 12 Мбит/с, SVN 1.9 Мбит/с → svn_slow
        let mut svn_rec = base_rec(t0);
        svn_rec.c = "red".into();
        svn_rec.spd = Some(1.9);
        svn_rec.tg.insert(
            "confluence".into(),
            TargetRec {
                r: true,
                ok: true,
                lat: Some(120.0),
                mbps: Some(12.0),
                f: None,
                nv: None,
            },
        );
        let sig = classify_record(&svn_rec, &th()).unwrap();
        assert_eq!(sig.kind, "svn_slow");

        // Падение Jira без `rules` → service_down
        let mut jira_down = base_rec(t0 + 60_000);
        jira_down.c = "yellow".into();
        jira_down.tg.insert(
            "jira".into(),
            TargetRec {
                r: false,
                ok: false,
                lat: None,
                mbps: None,
                f: Some("Timeout".into()),
                nv: None,
            },
        );
        let sig2 = classify_record(&jira_down, &th()).unwrap();
        assert_eq!(sig2.kind, "service_down");
        assert!(sig2.critical);
        assert_eq!(sig2.targets, vec!["Jira"]);
    }

    #[test]
    fn ticket_recommendation_respects_scope_announce_and_open_tickets() {
        let now = 1_796_200_000_000i64;
        let corp_ep = IssueEpisode {
            kind: "vpn_speed".into(),
            scope: "corp".into(),
            severity: "critical".into(),
            targets: vec!["SVN".into()],
            ongoing: true,
            one_line: "VPN режет скорость (OpenVPN Connect): просадка до 1,2 Мбит/с (20 мин)"
                .into(),
            ..Default::default()
        };
        let local_ep = IssueEpisode {
            kind: "wifi_weak".into(),
            scope: "local".into(),
            severity: "critical".into(),
            ongoing: true,
            one_line: "Слабый Wi‑Fi (Home, сигнал 28%) — VPN не виноват (15 мин)".into(),
            ..Default::default()
        };

        // 1) Нет активной проблемы
        let r0 = recommend_ticket(None, &[], &[], now, None);
        assert!(!r0.should_create);
        assert_eq!(r0.status, "no_active_issue");

        // 2) Локальная проблема — тикет не рекомендуем
        let r_loc = recommend_ticket(Some(&local_ep), &[], &[], now, None);
        assert!(!r_loc.should_create);
        assert_eq!(r_loc.status, "local_cause");

        // 3) Корпоративная проблема, нет аварий и открытых тикетов → рекомендуем создать!
        let r_go = recommend_ticket(
            Some(&corp_ep),
            &[],
            &[],
            now,
            Some("http://domini-vpn.localhost:5151/#support"),
        );
        assert!(r_go.should_create);
        assert_eq!(r_go.status, "create_now");
        assert!(r_go.suggested_summary.is_some());

        // 4) Активная авария в announce → не плодим тикеты
        let ann = AnnounceShown {
            id: "a1".into(),
            level: "outage".into(),
            title: "Работы на VPN-шлюзе".into(),
            text: String::new(),
            link: String::new(),
            targets: vec![],
            dismiss_key: "a1".into(),
        };
        let r_ann = recommend_ticket(Some(&corp_ep), &[ann], &[], now, None);
        assert!(!r_ann.should_create);
        assert_eq!(r_ann.status, "covered_by_announce");

        // 5) Уже есть открытая заявка за последние 7 дней → дополнить её
        let tk = Ticket {
            key: "ITS-425".into(),
            url: "https://jira.corp.dominigames.com/browse/ITS-425".into(),
            summary: "VPN тормозит".into(),
            created_ms: now - 86_400_000,
            status: "Ожидает поддержку".into(),
            status_category: "INDETERMINATE".into(),
            status_ms: now - 86_400_000,
        };
        let r_tk = recommend_ticket(Some(&corp_ep), &[], &[tk], now, None);
        assert!(!r_tk.should_create);
        assert_eq!(r_tk.status, "ticket_already_open");
        assert_eq!(r_tk.existing_ticket_key.as_deref(), Some("ITS-425"));
    }

    #[test]
    fn issue_store_persists_backfills_and_is_json_compatible() {
        let dir = std::env::temp_dir().join(format!("vpnmon-issues-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = 1_796_200_000_000i64;

        let mut r1 = base_rec(now - 3_600_000);
        r1.c = "red".into();
        r1.spd = Some(1.4);
        r1.rules = vec!["cause:vpn/speed".into()];
        let r2 = base_rec(now - 3_000_000);

        let mut store = IssueStore::open(&dir, &[r1, r2], &th(), now);
        assert_eq!(store.issues.len(), 1);
        assert!(!store.issues[0].ongoing);

        // Наблюдаем новую активную проблему прямо сейчас
        let mut live = base_rec(now);
        live.c = "red".into();
        live.spd = Some(1.1);
        live.rules = vec!["cause:vpn/speed".into()];
        store.observe(&live, &th()).unwrap();
        assert_eq!(store.issues.len(), 2);
        assert!(store.active_issue(now).is_some());

        let rep = store.report(
            "month",
            true,
            now,
            &[],
            &[],
            Some("http://domini-vpn.localhost:5151/#support"),
        );
        assert!(rep.ticket_recommendation.should_create);
        assert_eq!(rep.typical_issues[0].occurrences, 2);
        let txt = format_report_text(&rep);
        assert!(txt.contains("Прямо сейчас:"));
        assert!(txt.contains("Рекомендуется создать тикет"));
        assert!(txt.contains("Типичные проблемы за 30 дн."));

        // Повторное открытие читает с диска и не дублирует backfill
        let store2 = IssueStore::open(&dir, &[], &th(), now);
        assert_eq!(store2.issues.len(), 2);

        // Обратная и прямая совместимость JSON (старый минимальный файл и будущий с лишними полями)
        let future = r#"{"version":2,"backfilled_from_metrics":true,"future_flag":123,
            "issues":[{"id":"x","kind":"vpn_speed","scope":"corp","started_ms":1,"last_ms":1,"extra_field":"ok"}]}"#;
        let parsed: IssueFile = serde_json::from_str(future).unwrap();
        assert_eq!(parsed.issues.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vpn_off_with_leftover_fake_dns_is_not_critical_stall() {
        // Реальные кейсы ITS-432 / ITS-435 / ITS-436: ночью/на выходных Happ выключен (vpn_client=None),
        // но в кэше Windows остался 1.2.3.4 → advice:fake_dns при cause:vpn/off. Нельзя писать 55 часов в vpn_stall!
        let now = 1_796_200_000_000i64;
        let mut r_off = base_rec(now);
        r_off.b = "novpn".into();
        r_off.c = "red".into();
        r_off.vpn = None;
        r_off.vc = None;
        r_off.vp = None;
        r_off.rules = vec![
            "cause:vpn/off".into(),
            "what_changed:vpn_stopped".into(),
            "advice:fake_dns".into(),
        ];
        assert!(classify_record(&r_off, &th()).is_none());

        // А вот когда клиент VPN реально поднят, но трафик не идёт — это настоящий critical vpn_stall
        let mut r_stall = r_off.clone();
        r_stall.vc = Some("Happ".into());
        let sig = classify_record(&r_stall, &th()).unwrap();
        assert_eq!(sig.kind, "vpn_stall");
        assert!(sig.critical);
    }
}
