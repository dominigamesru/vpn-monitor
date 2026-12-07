//! Диагностика безопасности ПК (Endpoint Security / ИБ) без прав администратора (`docs/specs/endpoint-security.md`).
//!
//! Проверяет 4 блока:
//! 1. Антивирус и базы (`SecurityCenter2\AntiVirusProduct` + Microsoft Defender WMI/реестр, учёт Passive Mode и конфликта 2+ AV).
//! 2. Защита от вымогателей (Controlled Folder Access из реестра или покрытие сторонним AV).
//! 3. Шифрование дисков BitLocker / «Шифрование устройства» (`System.Volume.BitLockerProtection` без прав админа).
//! 4. Сеть и обновления Windows (Брандмауэр по профилям + сторонний FW, актуальность обновлений, Pending Reboot, UAC).
//!
//! Приватность: никогда не собирает пути файлов, списки папок, названия угроз и ключи восстановления BitLocker.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecStatus {
    Good,
    Warn,
    Bad,
    Idle,
}

impl SecStatus {
    pub fn rank(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Good => 1,
            Self::Warn => 2,
            Self::Bad => 3,
        }
    }

    pub fn ru(self) -> &'static str {
        match self {
            Self::Good => "норма",
            Self::Warn => "требует внимания",
            Self::Bad => "есть риск",
            Self::Idle => "нет данных",
        }
    }
}

/// Разобранная 24-битная битовая маска `productState` из `root\SecurityCenter2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AvState {
    Enabled,
    Disabled,
    Snoozed,
    Expired,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvProduct {
    pub name: String,
    pub vendor: String,
    pub is_defender: bool,
    pub state: AvState,
    pub signatures_up_to_date: bool,
    pub raw_state: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderDetails {
    pub running_mode: Option<String>,
    pub realtime: Option<bool>,
    pub behavior: Option<bool>,
    pub tamper: Option<bool>,
    pub cloud: Option<bool>,
    /// Версия платформы Microsoft Defender (`AMProductVersion`, например `4.18.26100.4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    pub sig_version: Option<String>,
    pub sig_age_hours: Option<u32>,
    pub last_quick_scan_days: Option<u32>,
    pub last_full_scan_days: Option<u32>,
}

/// Установленный на ПК антивирус (объединение SecurityCenter2, «Установки и удаления программ» Windows и процессов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAv {
    pub name: String,
    pub vendor: String,
    pub is_defender: bool,
    /// Активен ли в реальном времени (`state == enabled`).
    pub active: bool,
    /// Запущен ли процесс/служба антивируса сейчас.
    pub running: bool,
    /// Статус из SecurityCenter2 (`enabled`/`disabled`/`snoozed`/`expired`/`unknown`).
    pub state: AvState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures_up_to_date: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Откуда получена версия: `defender_wmi` | `uninstall` | `file_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    /// Источники обнаружения: `wsc`, `defender`, `uninstall`, `uninstall_auto`, `process`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detected_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitLockerDrive {
    pub drive: String,
    /// Сырой код `System.Volume.BitLockerProtection` (0..=8): 1=вкл, 2=выкл, 3=шифруется, 5=приостановлен, 8=ожидает активации.
    pub code: u32,
    pub status: SecStatus,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallDetails {
    pub domain: Option<bool>,
    pub private: Option<bool>,
    pub public: Option<bool>,
    pub third_party: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateEntry {
    pub date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb: Option<String>,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesDetails {
    pub os_display: String,
    pub build: String,
    pub ubr: Option<u32>,
    pub last_update_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_update_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_update_kb: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_updates: Vec<UpdateEntry>,
    pub reboot_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_days: Option<u32>,
    pub uac_enabled: Option<bool>,
}

/// Замечание или риск с уровнем важности (для подсветки в тултипе и UI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecIssue {
    pub status: SecStatus,
    pub text: String,
}

/// Один из 4 блоков диагностики для UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckBlock {
    pub id: String,
    pub title: String,
    pub status: SecStatus,
    pub summary: String,
    pub details: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<(String, String)>,
}

/// Запущенная служба Windows (для точной диагностики VPN/антивирусов/фильтров без прав администратора).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningService {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub checked_at_ms: i64,
    pub status: SecStatus,
    pub code: String,
    pub title: String,
    pub subtitle: String,
    pub issues: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues_detail: Vec<SecIssue>,
    pub blocks: Vec<CheckBlock>,
    pub av_products: Vec<AvProduct>,
    /// Установленные антивирусы с версиями, путями установки и статусами `active`/`running` (как `vpn_clients`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub antiviruses: Vec<InstalledAv>,
    /// Список запущенных служб Windows (`Status == Running`) для диагностики (v0.18.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub running_services: Vec<RunningService>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defender: Option<DefenderDetails>,
    pub ransomware_mode: String,
    pub bitlocker: Vec<BitLockerDrive>,
    pub firewall: FirewallDetails,
    pub updates: UpdatesDetails,
    pub jira_line: String,
}

/// Сырые факты с Windows (вход для чистой функции `evaluate`).
#[derive(Debug, Clone, Default)]
pub struct RawSecurity {
    pub av_raw: Vec<(String, u32)>,
    /// `displayName` → `pathToSignedProductExe` из `SecurityCenter2\AntiVirusProduct` (только реальные пути к exe).
    pub av_paths: std::collections::BTreeMap<String, String>,
    pub fw_third_party: Vec<String>,
    pub defender: Option<DefenderDetails>,
    /// `None` — не прочитано; `Some(0)` выкл, `Some(1)` блок, `Some(2)` аудит.
    pub cfa_mode: Option<u32>,
    /// `(drive_letter_like_"C:", raw_code_0_to_8)`
    pub bitlocker_raw: Vec<(String, u32)>,
    pub fw_domain: Option<bool>,
    pub fw_private: Option<bool>,
    pub fw_public: Option<bool>,
    pub os_display: String,
    pub build: String,
    pub ubr: Option<u32>,
    pub last_update_days: Option<u32>,
    pub last_update_date: Option<String>,
    pub last_update_kb: Option<String>,
    pub recent_updates: Vec<UpdateEntry>,
    pub reboot_pending: bool,
    pub uptime_days: Option<u32>,
    pub uac_enabled: Option<bool>,
    /// Статус службы `WinDefend` (`Some(true)` — работает, `Some(false)` — остановлена/отключена/отсутствует).
    #[allow(dead_code)]
    pub defender_service_running: Option<bool>,
    /// Defender отключён политикой `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`.
    pub defender_policy_disabled: bool,
    /// Запущен ли процесс `MsMpEng.exe`.
    pub defender_process_running: Option<bool>,
    /// Запущенные службы Windows (`Status == Running`).
    pub running_services: Vec<RunningService>,
}

/// Разбор 24-битной битовой маски `productState` из `root\SecurityCenter2`.
pub fn parse_product_state(raw: u32) -> (AvState, bool) {
    let state = match (raw >> 12) & 0xF {
        0x1 => AvState::Enabled,
        0x0 => AvState::Disabled,
        0x2 => AvState::Snoozed,
        0x3 => AvState::Expired,
        _ => AvState::Unknown,
    };
    let up_to_date = ((raw >> 4) & 0xF) == 0x0;
    (state, up_to_date)
}

/// Нормализация имени антивируса в стабильный идентификатор вендора (для метрик и логики).
pub fn normalize_vendor(display_name: &str) -> &'static str {
    let l = display_name.to_lowercase();
    if l.contains("defender") || l.contains("защитник windows") {
        "defender"
    } else if l.contains("kaspersky") || l.contains("касперск") {
        "kaspersky"
    } else if l.contains("dr.web") || l.contains("drweb") {
        "drweb"
    } else if l.contains("eset") || l.contains("nod32") {
        "eset"
    } else if l.contains("bitdefender") {
        "bitdefender"
    } else if l.contains("pro32") {
        "pro32"
    } else if l.contains("nano") {
        "nano"
    } else if l.contains("norton") {
        "norton"
    } else if l.contains("avast") || l.contains("avg") {
        "avast"
    } else if l.contains("malwarebytes") {
        "malwarebytes"
    } else if l.contains("mcafee") {
        "mcafee"
    } else if l.contains("sophos") {
        "sophos"
    } else if l.contains("trend micro") || l.contains("trendmicro") {
        "trendmicro"
    } else if l.contains("crowdstrike") || l.contains("falcon") {
        "crowdstrike"
    } else if l.contains("sentinelone") || l.contains("sentinel agent") {
        "sentinelone"
    } else if l.contains("avira") {
        "avira"
    } else if l.contains("f-secure") || l.contains("fsecure") {
        "fsecure"
    } else if l.contains("comodo") {
        "comodo"
    } else if l.contains("webroot") {
        "webroot"
    } else if l.contains("emsisoft") {
        "emsisoft"
    } else if l.contains("hitmanpro") {
        "hitmanpro"
    } else if l.contains("g data") || l.contains("gdata") {
        "gdata"
    } else if l.contains("totalav") {
        "totalav"
    } else if l.contains("panda") {
        "panda"
    } else if l.is_empty() {
        "none"
    } else {
        "other"
    }
}

/// Является ли запись «Установки и удаления программ» антивирусом/EDR (исключаем VPN-продукты, менеджеры паролей и чистилки).
pub fn is_antivirus_uninstall(display_name: &str) -> bool {
    let l = display_name.trim().to_lowercase();
    if l.is_empty() {
        return false;
    }
    const EXCLUDE: &[&str] = &[
        "vpn",
        "secureline",
        "password",
        "cleanup",
        "cleaner",
        "browser",
        "driver updater",
        "safe kids",
        "parental",
        "domini vpn monitor",
    ];
    if EXCLUDE.iter().any(|bad| l.contains(bad)) {
        return false;
    }
    const PATTERNS: &[&str] = &[
        "antivirus",
        "anti-virus",
        "антивирус",
        "endpoint security",
        "internet security",
        "total security",
        "kaspersky",
        "касперск",
        "dr.web",
        "drweb",
        "eset",
        "nod32",
        "bitdefender",
        "pro32",
        "nano antivirus",
        "norton 360",
        "norton security",
        "norton antivirus",
        "avast",
        "avg antivirus",
        "avg internet",
        "malwarebytes",
        "mcafee",
        "sophos",
        "trend micro",
        "crowdstrike",
        "sentinelone",
        "sentinel agent",
        "avira",
        "f-secure",
        "comodo",
        "webroot",
        "emsisoft",
        "hitmanpro",
        "g data",
        "totalav",
        "panda dome",
    ];
    PATTERNS.iter().any(|p| l.contains(p))
}

fn uninstall_matches_av(display_name: &str, av: &AvProduct) -> bool {
    if !is_antivirus_uninstall(display_name) {
        return false;
    }
    let dl = display_name.to_lowercase();
    let al = av.name.to_lowercase();
    if dl.contains(&al) || al.contains(&dl) {
        return true;
    }
    av.vendor != "other" && av.vendor != "none" && normalize_vendor(display_name) == av.vendor
}

/// Объединяет данные SecurityCenter2, Defender, реестра Uninstall и процессов в единый список `InstalledAv`.
pub fn merge_installed_antiviruses(
    av_products: &[AvProduct],
    av_paths: &std::collections::BTreeMap<String, String>,
    defender: Option<&DefenderDetails>,
    uninstall: &[crate::vpn::UninstallEntry],
    processes: &[String],
) -> Vec<InstalledAv> {
    let procs: Vec<String> = processes.iter().map(|p| p.to_lowercase()).collect();
    let mut matched_u: Vec<usize> = Vec::new();
    let mut out: Vec<InstalledAv> = Vec::new();

    for av in av_products {
        let mut detected_by = vec![if av.raw_state != 0 {
            "wsc".to_string()
        } else {
            "defender".to_string()
        }];

        let u_match = if av.is_defender {
            None
        } else {
            uninstall
                .iter()
                .enumerate()
                .find(|(_, e)| uninstall_matches_av(&e.display_name, av))
        };
        if let Some((idx, _)) = u_match {
            matched_u.push(idx);
            detected_by.push("uninstall".into());
        }

        let wsc_exe = av_paths
            .get(&av.name)
            .map(|p| p.trim().trim_matches('"').to_string())
            .filter(|p| !p.is_empty() && !p.contains("://"));
        let icon_exe = u_match
            .and_then(|(_, e)| e.display_icon.as_deref())
            .and_then(crate::vpn::clean_icon_exe);

        let exe_running = |path: &str| {
            path.rsplit(['\\', '/'])
                .next()
                .filter(|bn| !bn.is_empty())
                .is_some_and(|bn| procs.contains(&bn.to_lowercase()))
        };

        let proc_running = if av.is_defender {
            procs.iter().any(|p| p == "msmpeng.exe")
        } else {
            wsc_exe.as_deref().is_some_and(exe_running)
                || icon_exe.as_deref().is_some_and(exe_running)
        };
        if proc_running {
            detected_by.push("process".into());
        }
        let active = av.state == AvState::Enabled;
        let running = if av.is_defender {
            proc_running
        } else {
            proc_running || active
        };

        let (version, version_source) = if av.is_defender {
            if let Some(v) = defender.and_then(|d| d.product_version.clone()) {
                (Some(v), Some("defender_wmi".into()))
            } else {
                (None, None)
            }
        } else if let Some(v) = u_match.and_then(|(_, e)| e.display_version.clone()) {
            (Some(v), Some("uninstall".into()))
        } else if let Some(ref p) = wsc_exe
            && let Some(v) = crate::vpn::file_version_path(std::path::Path::new(p))
        {
            (Some(v), Some("file_version".into()))
        } else if let Some(ref p) = icon_exe
            && let Some(v) = crate::vpn::file_version_path(std::path::Path::new(p))
        {
            (Some(v), Some("file_version".into()))
        } else {
            (None, None)
        };

        let install_path = u_match
            .and_then(|(_, e)| e.install_location.clone())
            .or(wsc_exe)
            .or(icon_exe);

        out.push(InstalledAv {
            name: av.name.clone(),
            vendor: av.vendor.clone(),
            is_defender: av.is_defender,
            active,
            running,
            state: av.state,
            signatures_up_to_date: Some(av.signatures_up_to_date),
            version,
            version_source,
            install_path,
            detected_by,
        });
    }

    // Дополнительно: антивирусы/сканеры из «Установки и удаления программ», не зарегистрированные в SecurityCenter2
    for (idx, e) in uninstall.iter().enumerate() {
        if matched_u.contains(&idx) || !is_antivirus_uninstall(&e.display_name) {
            continue;
        }
        let icon_exe = e
            .display_icon
            .as_deref()
            .and_then(crate::vpn::clean_icon_exe);
        let running = icon_exe
            .as_deref()
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .filter(|bn| !bn.is_empty())
            .is_some_and(|bn| procs.contains(&bn.to_lowercase()));
        let (version, version_source) = if let Some(v) = e.display_version.clone() {
            (Some(v), Some("uninstall".into()))
        } else if let Some(ref p) = icon_exe
            && let Some(v) = crate::vpn::file_version_path(std::path::Path::new(p))
        {
            (Some(v), Some("file_version".into()))
        } else {
            (None, None)
        };
        let vendor = normalize_vendor(&e.display_name).to_string();
        let mut detected_by = vec!["uninstall_auto".to_string()];
        if running {
            detected_by.insert(0, "process".to_string());
        }
        out.push(InstalledAv {
            name: e.display_name.clone(),
            is_defender: vendor == "defender",
            vendor,
            active: false,
            running,
            state: AvState::Unknown,
            signatures_up_to_date: None,
            version,
            version_source,
            install_path: e.install_location.clone().or(icon_exe),
            detected_by,
        });
    }

    out
}

/// Быстро собирает список установленных антивирусов (из готового `SecurityReport` или живых Uninstall/процессов).
pub fn installed_antiviruses(report: Option<&SecurityReport>) -> Vec<InstalledAv> {
    if let Some(rep) = report
        && !rep.antiviruses.is_empty()
    {
        return rep.antiviruses.clone();
    }
    let uninstall = crate::vpn::uninstall_entries();
    let procs = crate::vpn::processes();
    let empty_paths = std::collections::BTreeMap::new();
    match report {
        Some(rep) => merge_installed_antiviruses(
            &rep.av_products,
            &empty_paths,
            rep.defender.as_ref(),
            &uninstall,
            &procs,
        ),
        None => merge_installed_antiviruses(&[], &empty_paths, None, &uninstall, &procs),
    }
}

fn bitlocker_info(drive: &str, code: u32) -> BitLockerDrive {
    let (status, label) = match code {
        1 => (SecStatus::Good, "зашифрован и защищён"),
        6 => (SecStatus::Good, "зашифрован (заблокирован)"),
        3 => (SecStatus::Warn, "идёт шифрование"),
        5 => (SecStatus::Warn, "защита приостановлена"),
        8 => (SecStatus::Warn, "ожидает активации"),
        2 => (SecStatus::Warn, "не зашифрован"),
        4 => (SecStatus::Warn, "расшифровывается"),
        _ => (SecStatus::Idle, "нет данных"),
    };
    BitLockerDrive {
        drive: drive.to_string(),
        code,
        status,
        label: label.to_string(),
    }
}

fn fmt_ru_date(iso: &str) -> String {
    let mut parts = iso.split('-');
    if let (Some(y), Some(m), Some(d)) = (parts.next(), parts.next(), parts.next())
        && y.len() == 4
        && m.len() == 2
        && d.len() == 2
    {
        return format!("{d}.{m}.{y}");
    }
    iso.to_string()
}

fn av_state_ru(s: AvState) -> &'static str {
    match s {
        AvState::Enabled => "включён",
        AvState::Disabled => "выключен",
        AvState::Snoozed => "на паузе",
        AvState::Expired => "истекла лицензия",
        AvState::Unknown => "неизвестно",
    }
}

fn fmt_age_hours(h: u32) -> String {
    if h < 24 {
        format!("{h} ч назад")
    } else {
        format!("{} дн. назад", h / 24)
    }
}

/// Чистая функция оценки безопасности ПК (покрыта unit-тестами).
pub fn evaluate(raw: &RawSecurity, now_ms: i64) -> SecurityReport {
    let mut av_products: Vec<AvProduct> = raw
        .av_raw
        .iter()
        .map(|(name, st)| {
            let (state, up_to_date) = parse_product_state(*st);
            let vendor = normalize_vendor(name).to_string();
            AvProduct {
                name: name.clone(),
                is_defender: vendor == "defender",
                vendor,
                state,
                signatures_up_to_date: up_to_date,
                raw_state: *st,
            }
        })
        .collect();

    // Если WSC пуст, но Defender прочитался напрямую из реестра/WMI — синтезируем запись Defender,
    // проверяя, что служба WinDefend / процесс MsMpEng.exe и политики не отключены (кейс вырезанного Defender, ITS-435).
    if av_products.is_empty() {
        let def_hard_off = raw.defender_policy_disabled
            || raw.defender_service_running == Some(false)
            || (raw.defender_service_running.is_none()
                && raw.defender_process_running == Some(false));
        if def_hard_off {
            av_products.push(AvProduct {
                name: "Microsoft Defender".into(),
                vendor: "defender".into(),
                is_defender: true,
                state: AvState::Disabled,
                signatures_up_to_date: false,
                raw_state: 0,
            });
        } else if let Some(def) = &raw.defender
            && let Some(rt) = def.realtime
        {
            let up_to_date = def.sig_age_hours.map(|h| h <= 72).unwrap_or(true);
            av_products.push(AvProduct {
                name: "Microsoft Defender".into(),
                vendor: "defender".into(),
                is_defender: true,
                state: if rt {
                    AvState::Enabled
                } else {
                    AvState::Disabled
                },
                signatures_up_to_date: up_to_date,
                raw_state: 0,
            });
        }
    }

    let active_avs: Vec<&AvProduct> = av_products
        .iter()
        .filter(|a| a.state == AvState::Enabled)
        .collect();
    let third_party_active: Vec<&AvProduct> = active_avs
        .iter()
        .copied()
        .filter(|a| !a.is_defender)
        .collect();
    let defender_active = active_avs.iter().any(|a| a.is_defender);
    let conflict = active_avs.len() >= 2;

    let mut issues: Vec<String> = vec![];
    let mut issues_detail: Vec<SecIssue> = vec![];
    let mut add_issue = |st: SecStatus, text: String| {
        issues.push(text.clone());
        issues_detail.push(SecIssue { status: st, text });
    };

    // ---- Блок 1: Антивирус и базы ----
    let mut av_details: Vec<(String, String)> = vec![];
    let (av_status, av_summary, av_actions) = if av_products.is_empty() {
        add_issue(SecStatus::Warn, "антивирус не определён".into());
        (
            SecStatus::Idle,
            "Не удалось прочитать список антивирусов".into(),
            vec![("Открыть Безопасность Windows".into(), "threat".into())],
        )
    } else if active_avs.is_empty() {
        let names: Vec<&str> = av_products.iter().map(|a| a.name.as_str()).collect();
        av_details.push(("Найдены (выключены)".into(), names.join(", ")));
        add_issue(SecStatus::Bad, "антивирус выключен".into());
        (
            SecStatus::Bad,
            "Нет активного антивируса — защита в реальном времени выключена".into(),
            vec![("Включить защиту".into(), "threat".into())],
        )
    } else if conflict {
        let names: Vec<&str> = active_avs.iter().map(|a| a.name.as_str()).collect();
        av_details.push(("Активны одновременно".into(), names.join(" + ")));
        add_issue(SecStatus::Warn, "конфликт двух антивирусов".into());
        (
            SecStatus::Warn,
            format!(
                "Работают два антивируса одновременно ({})",
                names.join(" и ")
            ),
            vec![
                ("Открыть установленные программы".into(), "apps".into()),
                ("Открыть Безопасность Windows".into(), "threat".into()),
            ],
        )
    } else {
        let primary = active_avs[0];
        let mut st = SecStatus::Good;
        let mut warn_reasons: Vec<String> = vec![];
        av_details.push((
            "Активный антивирус".into(),
            format!("{} ({})", primary.name, av_state_ru(primary.state)),
        ));
        let has_sig_info = primary.raw_state != 0
            || raw
                .defender
                .as_ref()
                .is_some_and(|d| d.sig_age_hours.is_some());
        if has_sig_info {
            av_details.push((
                "Базы (WSC)".into(),
                if primary.signatures_up_to_date {
                    "актуальны".into()
                } else {
                    "устарели".into()
                },
            ));
            if !primary.signatures_up_to_date {
                st = SecStatus::Warn;
                warn_reasons.push("базы устарели".into());
                add_issue(SecStatus::Warn, "устарели антивирусные базы".into());
            }
        } else {
            av_details.push(("Базы".into(), "нет данных".into()));
        }
        if primary.is_defender {
            if let Some(def) = &raw.defender {
                if let Some(v) = &def.sig_version {
                    let age = def
                        .sig_age_hours
                        .map(|h| format!(" ({})", fmt_age_hours(h)))
                        .unwrap_or_default();
                    av_details.push(("Версия баз Defender".into(), format!("{v}{age}")));
                }
                if let Some(h) = def.sig_age_hours
                    && h > 72
                    && st == SecStatus::Good
                {
                    st = SecStatus::Warn;
                    warn_reasons.push(format!("базам {} дн.", h / 24));
                    add_issue(SecStatus::Warn, format!("базам Defender {} дн.", h / 24));
                }
                let scan_days = def
                    .last_quick_scan_days
                    .into_iter()
                    .chain(def.last_full_scan_days)
                    .min();
                match scan_days {
                    Some(d) => {
                        av_details.push((
                            "Последнее сканирование".into(),
                            if d == 0 {
                                "сегодня".into()
                            } else {
                                format!("{d} дн. назад")
                            },
                        ));
                        if d > 14 {
                            if st == SecStatus::Good {
                                st = SecStatus::Warn;
                            }
                            warn_reasons.push(format!("не сканировался {d} дн."));
                            add_issue(SecStatus::Warn, format!("нет сканирования {d} дн."));
                        }
                    }
                    None => {
                        av_details.push(("Последнее сканирование".into(), "нет данных".into()));
                    }
                }
                if let Some(tp) = def.tamper {
                    av_details.push((
                        "Защита от подделки (Tamper)".into(),
                        if tp {
                            "включена"
                        } else {
                            "выключена"
                        }
                        .into(),
                    ));
                    if !tp && st == SecStatus::Good {
                        st = SecStatus::Warn;
                        warn_reasons.push("Tamper Protection выключен".into());
                        add_issue(SecStatus::Warn, "Tamper Protection выключен".into());
                    }
                }
                if let Some(bm) = def.behavior {
                    av_details.push((
                        "Контроль поведения".into(),
                        if bm {
                            "включён"
                        } else {
                            "выключен"
                        }
                        .into(),
                    ));
                }
            }
        } else {
            // Сторонний AV: выключенный Defender в Passive Mode — это норма
            if av_products
                .iter()
                .any(|a| a.is_defender && a.state != AvState::Enabled)
            {
                av_details.push((
                    "Microsoft Defender".into(),
                    "пассивный режим (норма при стороннем AV)".into(),
                ));
            }
            av_details.push((
                "Детали сканирования".into(),
                format!("в окне {}", primary.name),
            ));
        }

        let summary = if warn_reasons.is_empty() {
            format!("{} активен, базы актуальны", primary.name)
        } else {
            format!("{}: {}", primary.name, warn_reasons.join(", "))
        };
        (
            st,
            summary,
            vec![("Открыть Безопасность Windows".into(), "threat".into())],
        )
    };

    // ---- Блок 2: Защита от вымогателей (Ransomware / CFA) ----
    let (ransom_status, ransom_mode, ransom_summary, ransom_details, ransom_actions) =
        if !third_party_active.is_empty() && !defender_active {
            let name = &third_party_active[0].name;
            (
                SecStatus::Good,
                "third_party".to_string(),
                format!("Покрыто сторонним антивирусом ({name})"),
                vec![
                    ("Модуль".into(), format!("управляется {name}")),
                    (
                        "Controlled Folder Access".into(),
                        "не требуется при стороннем AV".into(),
                    ),
                ],
                vec![("Открыть Безопасность Windows".into(), "threat".into())],
            )
        } else {
            match raw.cfa_mode {
                Some(1) => (
                    SecStatus::Good,
                    "block".to_string(),
                    "Контролируемый доступ к папкам включён (блокировка)".into(),
                    vec![(
                        "Режим CFA".into(),
                        "блокировка несанкционированных изменений".into(),
                    )],
                    vec![("Настройки защиты папок".into(), "cfa".into())],
                ),
                Some(2) => (
                    SecStatus::Good,
                    "audit".to_string(),
                    "Контролируемый доступ к папкам работает в режиме аудита".into(),
                    vec![(
                        "Режим CFA".into(),
                        "аудит (фиксирует попытки без блокировки IDE/ПО)".into(),
                    )],
                    vec![("Настроить защиту папок".into(), "cfa".into())],
                ),
                Some(0) => {
                    add_issue(
                        SecStatus::Warn,
                        "выключена защита от вымогателей (CFA)".into(),
                    );
                    (
                        SecStatus::Warn,
                        "off".to_string(),
                        "Защита от программ-вымогателей (CFA) выключена".into(),
                        vec![
                            ("Режим CFA".into(), "выключен".into()),
                            (
                                "Совет".into(),
                                "Включите защиту папок; для Unity/IDE можно добавить исключение"
                                    .into(),
                            ),
                        ],
                        vec![("Включить защиту папок".into(), "cfa".into())],
                    )
                }
                _ => (
                    SecStatus::Idle,
                    "unknown".to_string(),
                    "Не удалось проверить Controlled Folder Access".into(),
                    vec![("Режим CFA".into(), "нет данных".into())],
                    vec![("Открыть защиту папок".into(), "cfa".into())],
                ),
            }
        };

    // ---- Блок 3: Шифрование дисков (BitLocker / Шифрование устройства) ----
    let bitlocker: Vec<BitLockerDrive> = raw
        .bitlocker_raw
        .iter()
        .map(|(d, c)| bitlocker_info(d, *c))
        .collect();
    let sys_drive = bitlocker
        .iter()
        .find(|d| d.drive.eq_ignore_ascii_case("C:"))
        .or_else(|| bitlocker.first());
    let mut bl_details: Vec<(String, String)> = bitlocker
        .iter()
        .map(|d| (format!("Диск {}", d.drive), d.label.clone()))
        .collect();
    let (bl_status, bl_summary, bl_actions) = match sys_drive {
        Some(c) => {
            let worst = bitlocker
                .iter()
                .map(|d| d.status)
                .max_by_key(|s| s.rank())
                .unwrap_or(c.status);
            if c.status == SecStatus::Warn || c.status == SecStatus::Bad {
                add_issue(c.status, format!("диск {} {}", c.drive, c.label));
            } else if worst == SecStatus::Warn || worst == SecStatus::Bad {
                for d in &bitlocker {
                    if d.drive != c.drive
                        && (d.status == SecStatus::Warn || d.status == SecStatus::Bad)
                    {
                        add_issue(d.status, format!("диск {} {}", d.drive, d.label));
                    }
                }
            }
            let summary = format!("Системный диск {} — {}", c.drive, c.label);
            (
                worst,
                summary,
                vec![("Открыть настройки BitLocker".into(), "bitlocker".into())],
            )
        }
        None => {
            bl_details.push(("Диск C:".into(), "нет данных (без прав админа)".into()));
            (
                SecStatus::Idle,
                "Статус шифрования дисков не определён".into(),
                vec![("Открыть настройки BitLocker".into(), "bitlocker".into())],
            )
        }
    };

    // ---- Блок 4: Сеть и обновления Windows ----
    let mut net_status = SecStatus::Good;
    let mut net_details: Vec<(String, String)> = vec![];
    let mut net_notes: Vec<String> = vec![];
    let mut fw_problem = false;

    if !raw.fw_third_party.is_empty() {
        net_details.push((
            "Брандмауэр".into(),
            format!("сторонний ({})", raw.fw_third_party.join(", ")),
        ));
    } else {
        let fmt_b = |v: Option<bool>| match v {
            Some(true) => "вкл",
            Some(false) => "выкл",
            None => "—",
        };
        net_details.push((
            "Брандмауэр Windows".into(),
            format!(
                "Домен: {} · Частная: {} · Общая: {}",
                fmt_b(raw.fw_domain),
                fmt_b(raw.fw_private),
                fmt_b(raw.fw_public)
            ),
        ));
        if raw.fw_public == Some(false) {
            net_status = SecStatus::Bad;
            fw_problem = true;
            net_notes.push("брандмауэр выключен для общих сетей".into());
            add_issue(SecStatus::Bad, "выключен брандмауэр (общая сеть)".into());
        } else if raw.fw_private == Some(false) || raw.fw_domain == Some(false) {
            if net_status.rank() < SecStatus::Warn.rank() {
                net_status = SecStatus::Warn;
            }
            fw_problem = true;
            net_notes.push("часть профилей брандмауэра выключена".into());
            add_issue(SecStatus::Warn, "отключён профиль брандмауэра".into());
        }
    }

    let os_str = if raw.os_display.is_empty() {
        "Windows".to_string()
    } else if let Some(ubr) = raw.ubr {
        format!("{} ({}.{ubr})", raw.os_display, raw.build)
    } else {
        raw.os_display.clone()
    };
    net_details.push(("Система".into(), os_str));

    match raw.last_update_days {
        Some(d) => {
            let age_txt = if d == 0 {
                "сегодня".to_string()
            } else {
                format!("{d} дн. назад")
            };
            let date_part = raw
                .last_update_date
                .as_deref()
                .map(|iso| format!("{} ({age_txt})", fmt_ru_date(iso)))
                .unwrap_or(age_txt);
            let kb_part = raw
                .last_update_kb
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|kb| format!(" · {kb}"))
                .unwrap_or_default();
            net_details.push((
                "Последнее обновление".into(),
                format!("{date_part}{kb_part}"),
            ));
            if d > 90 {
                net_status = SecStatus::Bad;
                net_notes.push(format!("обновлений не было {d} дн."));
                add_issue(SecStatus::Bad, format!("Windows не обновлялась {d} дн."));
            } else if d > 45 {
                if net_status.rank() < SecStatus::Warn.rank() {
                    net_status = SecStatus::Warn;
                }
                net_notes.push(format!("обновления {d} дн. назад"));
                add_issue(SecStatus::Warn, format!("обновлениям Windows {d} дн."));
            }
        }
        None => net_details.push(("Последнее обновление".into(), "нет данных".into())),
    }

    if raw.reboot_pending {
        if let Some(u) = raw.uptime_days
            && u >= 7
        {
            net_details.push((
                "Перезагрузка".into(),
                format!("требуется после обновлений (без перезагрузки {u} дн.)"),
            ));
            if net_status.rank() < SecStatus::Warn.rank() {
                net_status = SecStatus::Warn;
            }
            net_notes.push(format!("нужна перезагрузка (ПК не перезагружался {u} дн.)"));
            add_issue(
                SecStatus::Warn,
                format!("ожидается перезагрузка Windows ({u} дн. без перезагрузки)"),
            );
        } else {
            let note = match raw.uptime_days {
                Some(u) => format!(
                    "ожидается после обновлений (без перезагрузки {u} дн., предупреждение через 7 дн.)"
                ),
                None => "ожидается после обновлений (предупреждение через 7 дн. без перезагрузки)"
                    .into(),
            };
            net_details.push(("Перезагрузка".into(), note));
        }
    } else if let Some(u) = raw.uptime_days {
        net_details.push((
            "Без перезагрузки".into(),
            if u == 0 {
                "меньше дня".into()
            } else {
                format!("{u} дн.")
            },
        ));
    }

    if let Some(uac) = raw.uac_enabled {
        net_details.push((
            "Контроль учётных записей (UAC)".into(),
            if uac {
                "включён"
            } else {
                "выключен"
            }
            .into(),
        ));
        if !uac {
            if net_status.rank() < SecStatus::Warn.rank() {
                net_status = SecStatus::Warn;
            }
            net_notes.push("UAC выключен".into());
            add_issue(SecStatus::Warn, "UAC выключен".into());
        }
    }

    let net_actions = if fw_problem {
        vec![
            ("Открыть брандмауэр".into(), "firewall".into()),
            ("Открыть обновления Windows".into(), "updates".into()),
        ]
    } else {
        vec![
            ("Открыть обновления Windows".into(), "updates".into()),
            ("Открыть брандмауэр".into(), "firewall".into()),
        ]
    };

    let net_summary = if net_notes.is_empty() {
        "Брандмауэр и обновления Windows в норме".into()
    } else {
        net_notes.join("; ")
    };

    let mk_block = |id: &str,
                    title: &str,
                    status: SecStatus,
                    summary: String,
                    details: Vec<(String, String)>,
                    actions: Vec<(String, String)>| CheckBlock {
        id: id.into(),
        title: title.into(),
        status,
        summary,
        details,
        action_label: actions.first().map(|a| a.0.clone()),
        action_target: actions.first().map(|a| a.1.clone()),
        actions,
    };

    let blocks = vec![
        mk_block(
            "av",
            "Антивирус и базы",
            av_status,
            av_summary,
            av_details,
            av_actions,
        ),
        mk_block(
            "ransomware",
            "Защита от вымогателей",
            ransom_status,
            ransom_summary,
            ransom_details,
            ransom_actions,
        ),
        mk_block(
            "bitlocker",
            "Шифрование дисков (BitLocker)",
            bl_status,
            bl_summary,
            bl_details,
            bl_actions,
        ),
        mk_block(
            "system",
            "Сеть и обновления Windows",
            net_status,
            net_summary,
            net_details,
            net_actions,
        ),
    ];

    let overall = blocks
        .iter()
        .map(|b| b.status)
        .max_by_key(|s| s.rank())
        .unwrap_or(SecStatus::Idle);
    let any_idle = blocks.iter().any(|b| b.status == SecStatus::Idle);

    let (code, title, subtitle) = if conflict {
        (
            "sec_conflict".to_string(),
            "Конфликт антивирусов".to_string(),
            "Работают два антивируса одновременно — оставьте один, чтобы не тормозить ПК и VPN"
                .to_string(),
        )
    } else if overall == SecStatus::Bad {
        (
            "sec_bad".to_string(),
            "Есть риск для ПК".to_string(),
            issues.join(" · "),
        )
    } else if overall == SecStatus::Warn {
        (
            "sec_warn".to_string(),
            "Защита требует внимания".to_string(),
            issues.join(" · "),
        )
    } else if overall == SecStatus::Idle
        || (overall == SecStatus::Good && any_idle && av_products.is_empty())
    {
        (
            "sec_partial".to_string(),
            "Проверено не всё".to_string(),
            "Часть параметров защиты недоступна без прав администратора".to_string(),
        )
    } else {
        let av_name = active_avs
            .first()
            .map(|a| a.name.as_str())
            .unwrap_or("Антивирус");
        (
            "sec_ok".to_string(),
            "ПК защищён".to_string(),
            format!("{av_name}, шифрование, брандмауэр и обновления в порядке"),
        )
    };

    // Компактная строка для сводки Jira (без приватных данных)
    let av_short = if active_avs.is_empty() {
        "AV выключен".to_string()
    } else {
        active_avs
            .iter()
            .map(|a| {
                if a.is_defender
                    && let Some(h) = raw.defender.as_ref().and_then(|d| d.sig_age_hours)
                {
                    format!("{} (базы {})", a.name, fmt_age_hours(h))
                } else if a.signatures_up_to_date {
                    format!("{} (базы ок)", a.name)
                } else {
                    format!("{} (базы устарели)", a.name)
                }
            })
            .collect::<Vec<_>>()
            .join(" + ")
    };
    let bl_short = sys_drive
        .map(|d| format!("BitLocker {} {}", d.drive, d.label))
        .unwrap_or_else(|| "BitLocker: нет данных".into());
    let fw_short = if !raw.fw_third_party.is_empty() {
        format!("FW: {}", raw.fw_third_party[0])
    } else if raw.fw_public == Some(false) {
        "FW Public: выкл".into()
    } else if raw.fw_private == Some(false) || raw.fw_domain == Some(false) {
        "FW: частично выкл".into()
    } else {
        "FW: вкл".into()
    };
    let wu_short = match raw.last_update_days {
        Some(d) => match raw.last_update_kb.as_deref().filter(|s| !s.is_empty()) {
            Some(kb) => format!(", WU: {d} дн. ({kb})"),
            None => format!(", WU: {d} дн."),
        },
        None => String::new(),
    };
    let jira_line = format!(
        "Защита ПК: {} · {}, CFA: {}, {}, {}{}",
        overall.ru(),
        av_short,
        ransom_mode,
        bl_short,
        fw_short,
        wu_short
    );

    SecurityReport {
        checked_at_ms: now_ms,
        status: overall,
        code,
        title,
        subtitle,
        issues,
        issues_detail,
        blocks,
        av_products,
        antiviruses: vec![],
        running_services: raw.running_services.clone(),
        defender: raw.defender.clone(),
        ransomware_mode: ransom_mode,
        bitlocker,
        firewall: FirewallDetails {
            domain: raw.fw_domain,
            private: raw.fw_private,
            public: raw.fw_public,
            third_party: raw.fw_third_party.clone(),
        },
        updates: UpdatesDetails {
            os_display: raw.os_display.clone(),
            build: raw.build.clone(),
            ubr: raw.ubr,
            last_update_days: raw.last_update_days,
            last_update_date: raw.last_update_date.clone(),
            last_update_kb: raw.last_update_kb.clone(),
            recent_updates: raw.recent_updates.clone(),
            reboot_pending: raw.reboot_pending,
            uptime_days: raw.uptime_days,
            uac_enabled: raw.uac_enabled,
        },
        jira_line,
    }
}

/// Куда ведёт кнопка «Открыть … настройки» (белый список, работает без прав админа).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityAction {
    Uri(&'static str),
    Control(&'static str),
}

/// Белый список системных URI Windows (для обратной совместимости).
pub fn allowed_action_uri(target: &str) -> Option<&'static str> {
    match target {
        "threat" => Some("windowsdefender://threat/"),
        "cfa" => Some("windowsdefender://protectedfolders/"),
        "firewall" => Some("windowsdefender://network/"),
        "bitlocker" => Some("ms-settings:deviceencryption"),
        "updates" => Some("ms-settings:windowsupdate"),
        "apps" => Some("ms-settings:appsfeatures"),
        _ => None,
    }
}

/// Выбор команды открытия системного раздела: на Windows Pro/Enterprise `ms-settings:deviceencryption`
/// часто перекидывает на главную «Параметры» (особенно с локальной учёткой), поэтому открываем
/// панель управления BitLocker (`control.exe /name Microsoft.BitLockerDriveEncryption`).
/// Если на ПК вырезан `SecHealthUI` (`windowsdefender://` не зарегистрирован), откатываемся на
/// `ms-settings:windowsdefender` или классическую панель брандмауэра (ITS-435).
pub fn resolve_action(target: &str, is_windows_home: bool) -> Option<SecurityAction> {
    resolve_action_with_defender_ui(target, is_windows_home, true)
}

pub fn resolve_action_with_defender_ui(
    target: &str,
    is_windows_home: bool,
    has_defender_uri: bool,
) -> Option<SecurityAction> {
    match target {
        "bitlocker" if !is_windows_home => Some(SecurityAction::Control(
            "Microsoft.BitLockerDriveEncryption",
        )),
        "firewall" if !has_defender_uri => {
            Some(SecurityAction::Control("Microsoft.WindowsFirewall"))
        }
        "threat" | "cfa" if !has_defender_uri => {
            Some(SecurityAction::Uri("ms-settings:windowsdefender"))
        }
        other => allowed_action_uri(other).map(SecurityAction::Uri),
    }
}

/// Зарегистрирован ли URI-обработчик `windowsdefender://` (`SecHealthUI`).
#[cfg(windows)]
pub fn has_windowsdefender_uri() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_CLASSES_ROOT)
        .open_subkey("windowsdefender")
        .is_ok()
}

#[cfg(not(windows))]
pub fn has_windowsdefender_uri() -> bool {
    true
}

/// Windows Home (`EditionID` начинается с `"Core"`, например `Core`, `CoreSingleLanguage`).
#[cfg(windows)]
pub fn is_windows_home() -> bool {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    hklm.open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .ok()
        .and_then(|k| k.get_value::<String, _>("EditionID").ok())
        .is_some_and(|ed| ed.starts_with("Core"))
}

#[cfg(not(windows))]
pub fn is_windows_home() -> bool {
    false
}

/// Открывает разрешённый раздел настроек безопасности Windows.
#[cfg(windows)]
pub fn open_action(target: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let act = resolve_action_with_defender_ui(target, is_windows_home(), has_windowsdefender_uri())
        .ok_or_else(|| "неизвестный раздел".to_string())?;
    match act {
        SecurityAction::Control(name) => std::process::Command::new("control.exe")
            .args(["/name", name])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("control.exe: {e}")),
        SecurityAction::Uri(uri) => std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", uri])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("rundll32: {e}")),
    }
}

#[cfg(not(windows))]
pub fn open_action(target: &str) -> Result<(), String> {
    resolve_action(target, false)
        .map(|_| ())
        .ok_or_else(|| "неизвестный раздел".to_string())
}

/// Собирает диагностику безопасности на текущем ПК (без прав администратора).
pub fn collect() -> SecurityReport {
    let raw = collect_raw();
    let mut rep = evaluate(&raw, crate::metrics::now_ms());
    let uninstall = crate::vpn::uninstall_entries();
    let procs = crate::vpn::processes();
    rep.antiviruses = merge_installed_antiviruses(
        &rep.av_products,
        &raw.av_paths,
        rep.defender.as_ref(),
        &uninstall,
        &procs,
    );
    rep
}

#[cfg(not(windows))]
fn collect_raw() -> RawSecurity {
    RawSecurity::default()
}

#[cfg(windows)]
fn uptime_days_now() -> Option<u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetTickCount64() -> u64;
    }
    let ms = unsafe { GetTickCount64() };
    Some((ms / 86_400_000) as u32)
}

#[cfg(windows)]
fn collect_raw() -> RawSecurity {
    use std::os::windows::process::CommandExt;
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut raw = RawSecurity {
        uptime_days: uptime_days_now(),
        ..Default::default()
    };

    // 1. OS версия, билд, UBR (мгновенно из реестра)
    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion") {
        let build: String = k.get_value("CurrentBuild").unwrap_or_default();
        let mut product: String = k.get_value("ProductName").unwrap_or_default();
        if build.parse::<u32>().unwrap_or(0) >= 22000 {
            product = product.replace("Windows 10", "Windows 11");
        }
        let disp: String = k.get_value("DisplayVersion").unwrap_or_default();
        raw.os_display = format!("{product} {disp}").trim().to_string();
        raw.build = build;
        raw.ubr = k.get_value::<u32, _>("UBR").ok();
    }

    // 2. Pending reboot + UAC
    raw.reboot_pending = hklm
        .open_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired")
        .is_ok()
        || hklm
            .open_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending")
            .is_ok();
    if let Ok(k) =
        hklm.open_subkey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System")
    {
        raw.uac_enabled = k.get_value::<u32, _>("EnableLUA").ok().map(|v| v != 0);
    }

    // 3. Controlled Folder Access (Ransomware Protection) из реестра
    if let Ok(k) = hklm.open_subkey(
        "SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access",
    ) {
        raw.cfa_mode = k.get_value::<u32, _>("EnableControlledFolderAccess").ok();
    } else {
        raw.cfa_mode = Some(0);
    }

    // 4. Брандмауэр Windows по 3 профилям (GPO → локальный реестр)
    let read_fw = |prof: &str| -> Option<bool> {
        let gpo = format!("SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\{prof}");
        if let Ok(k) = hklm.open_subkey(&gpo)
            && let Ok(v) = k.get_value::<u32, _>("EnableFirewall")
        {
            return Some(v != 0);
        }
        let loc = format!(
            "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\{prof}"
        );
        hklm.open_subkey(&loc)
            .ok()
            .and_then(|k| k.get_value::<u32, _>("EnableFirewall").ok())
            .map(|v| v != 0)
    };
    raw.fw_domain = read_fw("DomainProfile");
    raw.fw_private = read_fw("StandardProfile");
    raw.fw_public = read_fw("PublicProfile");

    // 5. Microsoft Defender из реестра (мгновенный резерв без админа), с проверкой политик, службы WinDefend и MsMpEng.exe
    raw.defender_policy_disabled = hklm
        .open_subkey("SOFTWARE\\Policies\\Microsoft\\Windows Defender")
        .ok()
        .is_some_and(|k| {
            k.get_value::<u32, _>("DisableAntiSpyware").unwrap_or(0) != 0
                || k.get_value::<u32, _>("DisableAntiVirus").unwrap_or(0) != 0
                || k.open_subkey("Real-Time Protection")
                    .ok()
                    .and_then(|rk| rk.get_value::<u32, _>("DisableRealtimeMonitoring").ok())
                    .unwrap_or(0)
                    != 0
        });
    raw.defender_service_running =
        match hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services\\WinDefend") {
            Ok(k) if k.get_value::<u32, _>("Start").unwrap_or(2) == 4 => Some(false),
            Err(_) => Some(false),
            Ok(_) => None,
        };
    let procs_now = crate::vpn::processes();
    raw.defender_process_running = Some(
        procs_now
            .iter()
            .any(|p| p.eq_ignore_ascii_case("msmpeng.exe")),
    );
    let mut def = DefenderDetails {
        running_mode: None,
        realtime: None,
        behavior: None,
        tamper: None,
        cloud: None,
        product_version: None,
        sig_version: None,
        sig_age_hours: None,
        last_quick_scan_days: None,
        last_full_scan_days: None,
    };
    let now_filetime = |ft_bytes: &[u8]| -> Option<u32> {
        if ft_bytes.len() < 8 {
            return None;
        }
        let ft = u64::from_le_bytes(ft_bytes[..8].try_into().ok()?);
        // FILETIME: 100-ns тики с 1601-01-01; разница с UNIX epoch = 11644473600 с
        const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
        let secs = ft / 10_000_000;
        if secs <= EPOCH_DIFF_SECS {
            return None;
        }
        let unix_ms = (secs - EPOCH_DIFF_SECS) as i64 * 1000;
        let age_ms = (crate::metrics::now_ms() - unix_ms).max(0);
        Some((age_ms / 3_600_000) as u32)
    };
    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates") {
        def.sig_version = k.get_value::<String, _>("AVSignatureVersion").ok();
        if let Ok(v) = k.get_raw_value("SignaturesLastUpdated") {
            def.sig_age_hours = now_filetime(&v.bytes);
        }
    }
    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows Defender\\Scan")
        && let Ok(v) = k.get_raw_value("LastScanRun")
        && let Some(h) = now_filetime(&v.bytes)
    {
        def.last_quick_scan_days = Some(h / 24);
    }
    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows Defender\\Features")
        && let Ok(tp) = k.get_value::<u32, _>("TamperProtection")
    {
        def.tamper = Some(tp == 1 || tp == 5);
    }
    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection") {
        let dis_rt = k.get_value::<u32, _>("DisableRealtimeMonitoring").ok();
        let dis_bm = k.get_value::<u32, _>("DisableBehaviorMonitoring").ok();
        // Не считаем пустой «хвост» ветки реестра признаком работающего Defender, если служба/политика/процесс выключены
        let looks_dead = raw.defender_policy_disabled
            || raw.defender_service_running == Some(false)
            || raw.defender_process_running == Some(false);
        if looks_dead {
            def.realtime = Some(false);
            if let Some(v) = dis_bm {
                def.behavior = Some(v == 0);
            }
        } else {
            def.realtime = Some(dis_rt.unwrap_or(0) == 0);
            def.behavior = Some(dis_bm.unwrap_or(0) == 0);
        }
    }

    // 6. Единый скрытый запрос WMI SecurityCenter2 + MSFT_MpComputerStatus + WinDefend + Shell BitLockerProtection + WU (без прав админа)
    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @{ av = @(); fw = @(); def = $null; def_svc = $null; bl = @(); wu_days = $null; wu_date = $null; wu_kb = $null; wu_list = @(); svcs = @() }
try {
  foreach ($s in @(Get-Service | Where-Object { $_.Status -eq 'Running' } | Sort-Object Name)) {
    if ($s -and $s.Name) {
      $out.svcs += @{ n = [string]$s.Name; d = [string]$s.DisplayName }
    }
  }
} catch {}
try {
  $svc = Get-Service -Name WinDefend -ErrorAction Stop
  $out.def_svc = ($svc.Status -eq 'Running')
} catch {
  $out.def_svc = $false
}
try {
  $avs = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct
  foreach ($a in @($avs)) {
    if ($a -and $a.displayName) {
      $out.av += @{ n = [string]$a.displayName; s = [uint32]$a.productState; p = [string]$a.pathToSignedProductExe }
    }
  }
} catch {}
try {
  $fws = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName FirewallProduct
  foreach ($f in @($fws)) {
    if ($f -and $f.displayName -and (([uint32]$f.productState -band 0xF000) -eq 0x1000)) {
      $out.fw += [string]$f.displayName
    }
  }
} catch {}
try {
  $d = Get-CimInstance -Namespace root\Microsoft\Windows\Defender -ClassName MSFT_MpComputerStatus
  if ($d) {
    $now = Get-Date
    $sigH = if ($d.AntivirusSignatureLastUpdated) { [int][Math]::Max(0, ($now - $d.AntivirusSignatureLastUpdated).TotalHours) } else { $null }
    $qsD = if ($d.QuickScanEndTime) { [int][Math]::Max(0, ($now - $d.QuickScanEndTime).TotalDays) } else { $null }
    $fsD = if ($d.FullScanEndTime) { [int][Math]::Max(0, ($now - $d.FullScanEndTime).TotalDays) } else { $null }
    $out.def = @{
      mode = [string]$d.AMRunningMode
      rt = [bool]$d.RealTimeProtectionEnabled
      bm = [bool]$d.BehaviorMonitorEnabled
      tp = [bool]$d.IsTamperProtected
      prod_ver = [string]$d.AMProductVersion
      ver = [string]$d.AntivirusSignatureVersion
      sig_h = $sigH
      qs_d = $qsD
      fs_d = $fsD
    }
  }
} catch {}
try {
  $shell = New-Object -ComObject Shell.Application
  foreach ($dr in [System.IO.DriveInfo]::GetDrives()) {
    if ($dr.DriveType -eq 'Fixed' -and $dr.IsReady) {
      $root = $dr.Name
      $code = $shell.NameSpace($root).Self.ExtendedProperty('System.Volume.BitLockerProtection')
      $c = if ($null -ne $code) { [uint32]$code } else { 0 }
      $out.bl += @{ d = $root.TrimEnd('\'); c = $c }
    }
  }
} catch {}
$patches = @()
$seen = @{}
try {
  $sess = New-Object -ComObject Microsoft.Update.Session
  $hist = $sess.CreateUpdateSearcher().QueryHistory(0, 80)
  foreach ($u in $hist) {
    if ($u.ResultCode -eq 2 -and $u.Date -and $u.Title) {
      $t = [string]$u.Title
      if ($t -match 'KB2267602|Security Intelligence Update|Definition Update|Обновление аналитики безопасности|Обновление определений') { continue }
      $m = [regex]::Match($t, 'KB\d{6,8}')
      $kb = if ($m.Success) { $m.Value } else { '' }
      if (-not $kb -and ($t -notmatch 'Cumulative|Security Update|Update for Windows|Накопительное')) { continue }
      $key = if ($kb) { $kb } else { $t.Substring(0, [Math]::Min(48, $t.Length)) }
      if (-not $seen.ContainsKey($key)) {
        $seen[$key] = $true
        $short = if ($t.Length -gt 84) { $t.Substring(0, 81) + '...' } else { $t }
        $patches += [pscustomobject]@{ dt = [datetime]$u.Date; date = ([datetime]$u.Date).ToString('yyyy-MM-dd'); kb = $kb; title = $short }
      }
    }
  }
} catch {}
try {
  $qfe = Get-CimInstance -ClassName Win32_QuickFixEngineering
  foreach ($q in @($qfe)) {
    if ($q -and $q.HotFixID -and $q.InstalledOn) {
      $kb = [string]$q.HotFixID
      if (-not $seen.ContainsKey($kb)) {
        $seen[$kb] = $true
        $dt = [datetime]$q.InstalledOn
        $desc = if ($q.Description) { [string]$q.Description } else { 'Windows Update' }
        $patches += [pscustomobject]@{ dt = $dt; date = $dt.ToString('yyyy-MM-dd'); kb = $kb; title = "$desc ($kb)" }
      }
    }
  }
} catch {}
if ($patches.Count -gt 0) {
  $sorted = $patches | Sort-Object -Property dt -Descending
  $top = @($sorted | Select-Object -First 5)
  $newest = $top[0]
  $out.wu_days = [int][Math]::Max(0, ((Get-Date) - $newest.dt).TotalDays)
  $out.wu_date = $newest.date
  if ($newest.kb) { $out.wu_kb = $newest.kb }
  foreach ($p in $top) {
    $out.wu_list += @{ date = $p.date; kb = $p.kb; title = $p.title }
  }
}
$out | ConvertTo-Json -Depth 4 -Compress
"#;

    if let Ok(output) = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            ps_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim())
    {
        if let Some(arr) = v["av"].as_array() {
            for item in arr {
                if let (Some(n), Some(s)) = (item["n"].as_str(), item["s"].as_u64()) {
                    raw.av_raw.push((n.to_string(), s as u32));
                    if let Some(p) = item["p"].as_str().map(str::trim).filter(|p| !p.is_empty()) {
                        raw.av_paths.insert(n.to_string(), p.to_string());
                    }
                }
            }
        }
        if let Some(arr) = v["fw"].as_array() {
            for item in arr {
                if let Some(n) = item.as_str() {
                    raw.fw_third_party.push(n.to_string());
                }
            }
        }
        if let Some(b) = v["def_svc"].as_bool() {
            raw.defender_service_running = Some(b);
            if !b {
                def.realtime = Some(false);
            }
        }
        if v["def"].is_object() {
            let d = &v["def"];
            if let Some(m) = d["mode"].as_str().filter(|s| !s.is_empty()) {
                def.running_mode = Some(m.to_string());
            }
            if let Some(b) = d["rt"].as_bool() {
                def.realtime = Some(b);
            }
            if let Some(b) = d["bm"].as_bool() {
                def.behavior = Some(b);
            }
            if let Some(b) = d["tp"].as_bool() {
                def.tamper = Some(b);
            }
            if let Some(pv) = d["prod_ver"].as_str().filter(|s| !s.is_empty()) {
                def.product_version = Some(pv.to_string());
            }
            if let Some(ver) = d["ver"].as_str().filter(|s| !s.is_empty()) {
                def.sig_version = Some(ver.to_string());
            }
            if let Some(h) = d["sig_h"].as_u64() {
                def.sig_age_hours = Some(h as u32);
            }
            if let Some(qs) = d["qs_d"].as_u64() {
                def.last_quick_scan_days = Some(qs as u32);
            }
            if let Some(fs) = d["fs_d"].as_u64() {
                def.last_full_scan_days = Some(fs as u32);
            }
        }
        if let Some(arr) = v["bl"].as_array() {
            for item in arr {
                if let (Some(d), Some(c)) = (item["d"].as_str(), item["c"].as_u64()) {
                    raw.bitlocker_raw.push((d.to_string(), c as u32));
                }
            }
        }
        if let Some(d) = v["wu_days"].as_u64() {
            raw.last_update_days = Some(d as u32);
        }
        if let Some(s) = v["wu_date"].as_str().filter(|s| !s.is_empty()) {
            raw.last_update_date = Some(s.to_string());
        }
        if let Some(s) = v["wu_kb"].as_str().filter(|s| !s.is_empty()) {
            raw.last_update_kb = Some(s.to_string());
        }
        if let Some(arr) = v["wu_list"].as_array() {
            for item in arr {
                if let (Some(date), Some(title)) = (item["date"].as_str(), item["title"].as_str()) {
                    let kb = item["kb"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    raw.recent_updates.push(UpdateEntry {
                        date: date.to_string(),
                        kb,
                        title: title.to_string(),
                    });
                }
            }
        }
        if let Some(arr) = v["svcs"].as_array() {
            for item in arr {
                if let Some(name) = item["n"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let display_name = item["d"].as_str().map(str::trim).unwrap_or("").to_string();
                    raw.running_services.push(RunningService {
                        name: name.to_string(),
                        display_name,
                    });
                }
            }
        }
    }

    if def.sig_version.is_some() || def.realtime.is_some() || def.running_mode.is_some() {
        raw.defender = Some(def);
    }

    raw
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_raw() -> RawSecurity {
        RawSecurity {
            av_raw: vec![("Windows Defender".into(), 397568)],
            av_paths: std::collections::BTreeMap::new(),
            fw_third_party: vec![],
            defender: Some(DefenderDetails {
                running_mode: Some("Normal".into()),
                realtime: Some(true),
                behavior: Some(true),
                tamper: Some(true),
                cloud: Some(true),
                product_version: Some("4.18.26100.4".into()),
                sig_version: Some("1.463.546.0".into()),
                sig_age_hours: Some(4),
                last_quick_scan_days: Some(2),
                last_full_scan_days: Some(12),
            }),
            cfa_mode: Some(1),
            bitlocker_raw: vec![("C:".into(), 1)],
            fw_domain: Some(true),
            fw_private: Some(true),
            fw_public: Some(true),
            os_display: "Windows 11 Pro 24H2".into(),
            build: "26100".into(),
            ubr: Some(2605),
            last_update_days: Some(10),
            last_update_date: Some("2026-11-21".into()),
            last_update_kb: Some("KB5046633".into()),
            recent_updates: vec![UpdateEntry {
                date: "2026-11-21".into(),
                kb: Some("KB5046633".into()),
                title: "Cumulative Update for Windows 11 (KB5046633)".into(),
            }],
            reboot_pending: false,
            uptime_days: Some(2),
            uac_enabled: Some(true),
            defender_service_running: Some(true),
            defender_policy_disabled: false,
            defender_process_running: Some(true),
            running_services: vec![],
        }
    }

    #[test]
    fn parses_wsc_product_state_bitmask() {
        assert_eq!(parse_product_state(397568), (AvState::Enabled, true));
        assert_eq!(parse_product_state(393472), (AvState::Disabled, true));
        assert_eq!(parse_product_state(266240), (AvState::Enabled, true));
        assert_eq!(parse_product_state(266256), (AvState::Enabled, false));
        assert_eq!(parse_product_state(270336), (AvState::Snoozed, true));
        assert_eq!(parse_product_state(262144), (AvState::Disabled, true));
    }

    #[test]
    fn evaluates_healthy_defender_and_third_party_passive_mode() {
        let rep = evaluate(&healthy_raw(), 1_764_000_000_000);
        assert_eq!(rep.status, SecStatus::Good);
        assert_eq!(rep.code, "sec_ok");
        assert!(rep.issues.is_empty());
        assert!(rep.issues_detail.is_empty());
        assert!(rep.jira_line.contains("Защита ПК: норма"));
        assert!(rep.jira_line.contains("WU: 10 дн. (KB5046633)"));
        // Все 4 блока имеют кнопки настроек даже в норме!
        for b in &rep.blocks {
            assert!(
                !b.actions.is_empty(),
                "блок {} должен иметь кнопку настроек даже в норме",
                b.id
            );
        }
        assert_eq!(rep.blocks[3].actions.len(), 2);

        // Сторонний AV активен, Defender в Passive Mode, CFA=0 → всё равно Good!
        let mut third = healthy_raw();
        third.av_raw = vec![
            ("Kaspersky".into(), 266240),
            ("Windows Defender".into(), 393472),
        ];
        third.cfa_mode = Some(0);
        third.fw_third_party = vec!["Kaspersky Firewall".into()];
        third.fw_public = Some(false);
        let rep2 = evaluate(&third, 1_764_000_000_000);
        assert_eq!(rep2.status, SecStatus::Good);
        assert_eq!(rep2.ransomware_mode, "third_party");
    }

    #[test]
    fn bitlocker_off_is_warn_and_reboot_pending_warns_after_7_days() {
        // BitLocker C: не зашифрован → Warn (не Bad!)
        let mut bl = healthy_raw();
        bl.bitlocker_raw = vec![("C:".into(), 2)];
        let rep = evaluate(&bl, 1_764_000_000_000);
        assert_eq!(rep.status, SecStatus::Warn);
        assert_eq!(rep.code, "sec_warn");
        assert_eq!(rep.bitlocker[0].status, SecStatus::Warn);
        assert_eq!(rep.issues_detail.len(), 1);
        assert_eq!(rep.issues_detail[0].status, SecStatus::Warn);

        // Ожидается перезагрузка, но ПК работает только 3 дня → ещё Good (не тревожим)
        let mut rb_young = healthy_raw();
        rb_young.reboot_pending = true;
        rb_young.uptime_days = Some(3);
        let rep_y = evaluate(&rb_young, 1_764_000_000_000);
        assert_eq!(rep_y.status, SecStatus::Good);
        assert!(rep_y.issues.is_empty());

        // Ожидается перезагрузка и ПК не перезагружался 7 дней → Warn
        let mut rb_old = healthy_raw();
        rb_old.reboot_pending = true;
        rb_old.uptime_days = Some(7);
        let rep_o = evaluate(&rb_old, 1_764_000_000_000);
        assert_eq!(rep_o.status, SecStatus::Warn);
        assert!(rep_o.issues.iter().any(|x| x.contains("перезагрузка")));
    }

    #[test]
    fn detects_bad_risks_and_av_conflict() {
        let mut bad = healthy_raw();
        bad.av_raw = vec![("Windows Defender".into(), 393472)];
        bad.bitlocker_raw = vec![("C:".into(), 2)];
        let rep = evaluate(&bad, 1_764_000_000_000);
        assert_eq!(rep.status, SecStatus::Bad);
        assert_eq!(rep.code, "sec_bad");
        assert!(rep.issues.iter().any(|x| x.contains("выключен")));
        assert!(rep.issues.iter().any(|x| x.contains("C:")));
        assert!(
            rep.issues_detail
                .iter()
                .any(|x| x.status == SecStatus::Bad && x.text.contains("антивирус"))
        );
        assert!(
            rep.issues_detail
                .iter()
                .any(|x| x.status == SecStatus::Warn && x.text.contains("C:"))
        );

        // Конфликт двух активных AV
        let mut conf = healthy_raw();
        conf.av_raw = vec![
            ("Windows Defender".into(), 397568),
            ("ESET Security".into(), 266240),
        ];
        let rep_c = evaluate(&conf, 1_764_000_000_000);
        assert_eq!(rep_c.code, "sec_conflict");
        assert_eq!(rep_c.status, SecStatus::Warn);
    }

    #[test]
    fn action_resolution_uses_control_panel_for_bitlocker_on_pro() {
        assert_eq!(
            allowed_action_uri("threat"),
            Some("windowsdefender://threat/")
        );
        assert_eq!(
            resolve_action("bitlocker", false),
            Some(SecurityAction::Control(
                "Microsoft.BitLockerDriveEncryption"
            ))
        );
        assert_eq!(
            resolve_action("bitlocker", true),
            Some(SecurityAction::Uri("ms-settings:deviceencryption"))
        );
        assert_eq!(resolve_action("cmd.exe", false), None);
    }

    #[test]
    fn merges_wsc_defender_and_uninstall_antiviruses_excluding_vpn_apps() {
        let rep = evaluate(&healthy_raw(), 1_764_000_000_000);
        let uninstall = vec![
            crate::vpn::UninstallEntry {
                display_name: "Malwarebytes version 5.1.11".into(),
                display_version: Some("5.1.11".into()),
                install_location: Some("C:\\Program Files\\Malwarebytes\\Anti-Malware\\".into()),
                display_icon: Some(
                    "C:\\Program Files\\Malwarebytes\\Anti-Malware\\mbam.exe".into(),
                ),
            },
            // VPN-продукты от антивирусных вендоров не должны попадать в список антивирусов
            crate::vpn::UninstallEntry {
                display_name: "Kaspersky VPN Secure Connection".into(),
                display_version: Some("21.18.5".into()),
                install_location: None,
                display_icon: None,
            },
            crate::vpn::UninstallEntry {
                display_name: "Bitdefender VPN".into(),
                display_version: Some("26.0".into()),
                install_location: None,
                display_icon: None,
            },
            crate::vpn::UninstallEntry {
                display_name: "Domini VPN Monitor".into(),
                display_version: Some("0.16.0".into()),
                install_location: None,
                display_icon: None,
            },
        ];
        let avs = merge_installed_antiviruses(
            &rep.av_products,
            &std::collections::BTreeMap::new(),
            rep.defender.as_ref(),
            &uninstall,
            &["MsMpEng.exe".into(), "mbam.exe".into()],
        );
        assert_eq!(
            avs.len(),
            2,
            "должны быть Defender и Malwarebytes, без VPN-приложений"
        );
        assert_eq!(avs[0].vendor, "defender");
        assert!(avs[0].active && avs[0].running);
        assert_eq!(avs[0].version.as_deref(), Some("4.18.26100.4"));
        assert_eq!(avs[0].version_source.as_deref(), Some("defender_wmi"));
        assert_eq!(avs[1].vendor, "malwarebytes");
        assert!(!avs[1].active && avs[1].running);
        assert_eq!(avs[1].version.as_deref(), Some("5.1.11"));
        assert_eq!(avs[1].version_source.as_deref(), Some("uninstall"));
    }

    #[test]
    fn disabled_or_stripped_defender_with_registry_leftover_is_bad() {
        // Реальный кейс ITS-435: WSC пуст, MsMpEng.exe не запущен, служба WinDefend остановлена/отключена,
        // но в реестре остались старые ключи Defender — не должно рисоваться «Microsoft Defender (включён), базы ок».
        let mut raw = healthy_raw();
        raw.av_raw.clear();
        raw.defender = Some(DefenderDetails {
            running_mode: None,
            realtime: Some(true),
            behavior: Some(true),
            tamper: Some(false),
            cloud: None,
            product_version: None,
            sig_version: None,
            sig_age_hours: None,
            last_quick_scan_days: None,
            last_full_scan_days: None,
        });
        raw.defender_service_running = Some(false);
        raw.defender_process_running = Some(false);

        let rep = evaluate(&raw, 1_764_000_000_000);
        assert_eq!(rep.status, SecStatus::Bad);
        assert_eq!(rep.blocks[0].status, SecStatus::Bad);
        assert!(rep.issues.iter().any(|x| x.contains("антивирус выключен")));
        assert!(rep.jira_line.contains("AV выключен"));
        assert!(!rep.jira_line.contains("базы ок"));

        // Если вырезан SecHealthUI (`windowsdefender://` не зарегистрирован) — безопасный фолбэк
        assert_eq!(
            resolve_action_with_defender_ui("threat", false, false),
            Some(SecurityAction::Uri("ms-settings:windowsdefender"))
        );
        assert_eq!(
            resolve_action_with_defender_ui("firewall", false, false),
            Some(SecurityAction::Control("Microsoft.WindowsFirewall"))
        );
    }
}
