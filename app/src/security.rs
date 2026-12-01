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
    pub sig_version: Option<String>,
    pub sig_age_hours: Option<u32>,
    pub last_quick_scan_days: Option<u32>,
    pub last_full_scan_days: Option<u32>,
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
pub struct UpdatesDetails {
    pub os_display: String,
    pub build: String,
    pub ubr: Option<u32>,
    pub last_update_days: Option<u32>,
    pub reboot_pending: bool,
    pub uac_enabled: Option<bool>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub checked_at_ms: i64,
    pub status: SecStatus,
    pub code: String,
    pub title: String,
    pub subtitle: String,
    pub issues: Vec<String>,
    pub blocks: Vec<CheckBlock>,
    pub av_products: Vec<AvProduct>,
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
    pub reboot_pending: bool,
    pub uac_enabled: Option<bool>,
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
    } else if l.is_empty() {
        "none"
    } else {
        "other"
    }
}

fn bitlocker_info(drive: &str, code: u32) -> BitLockerDrive {
    let is_sys = drive.eq_ignore_ascii_case("C:");
    let (status, label) = match code {
        1 => (SecStatus::Good, "зашифрован и защищён"),
        6 => (SecStatus::Good, "зашифрован (заблокирован)"),
        3 => (SecStatus::Warn, "идёт шифрование"),
        5 => (SecStatus::Warn, "защита приостановлена"),
        8 => (SecStatus::Warn, "ожидает активации"),
        2 => (
            if is_sys {
                SecStatus::Bad
            } else {
                SecStatus::Warn
            },
            "не зашифрован",
        ),
        4 => (
            if is_sys {
                SecStatus::Bad
            } else {
                SecStatus::Warn
            },
            "расшифровывается",
        ),
        _ => (SecStatus::Idle, "нет данных"),
    };
    BitLockerDrive {
        drive: drive.to_string(),
        code,
        status,
        label: label.to_string(),
    }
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

    // Если WSC пуст, но Defender прочитался напрямую из реестра/WMI — синтезируем запись Defender
    if av_products.is_empty()
        && let Some(def) = &raw.defender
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

    // ---- Блок 1: Антивирус и базы ----
    let mut av_details: Vec<(String, String)> = vec![];
    let (av_status, av_summary, av_action_label, av_action_target) = if av_products.is_empty() {
        issues.push("антивирус не определён".into());
        (
            SecStatus::Idle,
            "Не удалось прочитать список антивирусов".into(),
            Some("Открыть Безопасность Windows".into()),
            Some("threat".into()),
        )
    } else if active_avs.is_empty() {
        let names: Vec<&str> = av_products.iter().map(|a| a.name.as_str()).collect();
        av_details.push(("Найдены (выключены)".into(), names.join(", ")));
        issues.push("антивирус выключен".into());
        (
            SecStatus::Bad,
            "Нет активного антивируса — защита в реальном времени выключена".into(),
            Some("Включить защиту".into()),
            Some("threat".into()),
        )
    } else if conflict {
        let names: Vec<&str> = active_avs.iter().map(|a| a.name.as_str()).collect();
        av_details.push(("Активны одновременно".into(), names.join(" + ")));
        issues.push("конфликт двух антивирусов".into());
        (
            SecStatus::Warn,
            format!(
                "Работают два антивируса одновременно ({})",
                names.join(" и ")
            ),
            Some("Открыть установленные программы".into()),
            Some("apps".into()),
        )
    } else {
        let primary = active_avs[0];
        let mut st = SecStatus::Good;
        let mut warn_reasons: Vec<String> = vec![];
        av_details.push((
            "Активный антивирус".into(),
            format!("{} ({})", primary.name, av_state_ru(primary.state)),
        ));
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
            issues.push("устарели антивирусные базы".into());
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
                    issues.push(format!("базам Defender {} дн.", h / 24));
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
                            issues.push(format!("нет сканирования {d} дн."));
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
                        issues.push("Tamper Protection выключен".into());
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
        let (al, at) = if st == SecStatus::Good {
            (None, None)
        } else {
            (
                Some("Открыть Безопасность Windows".into()),
                Some("threat".into()),
            )
        };
        (st, summary, al, at)
    };

    // ---- Блок 2: Защита от вымогателей (Ransomware / CFA) ----
    let (ransom_status, ransom_mode, ransom_summary, ransom_details, ransom_act) =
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
                None::<(String, String)>,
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
                    None,
                ),
                Some(2) => (
                    SecStatus::Good,
                    "audit".to_string(),
                    "Контролируемый доступ к папкам работает в режиме аудита".into(),
                    vec![(
                        "Режим CFA".into(),
                        "аудит (фиксирует попытки без блокировки IDE/ПО)".into(),
                    )],
                    Some(("Настроить защиту папок".into(), "cfa".into())),
                ),
                Some(0) => {
                    issues.push("выключена защита от вымогателей (CFA)".into());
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
                        Some(("Включить защиту папок".into(), "cfa".into())),
                    )
                }
                _ => (
                    SecStatus::Idle,
                    "unknown".to_string(),
                    "Не удалось проверить Controlled Folder Access".into(),
                    vec![("Режим CFA".into(), "нет данных".into())],
                    Some(("Открыть защиту папок".into(), "cfa".into())),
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
    let (bl_status, bl_summary, bl_act) = match sys_drive {
        Some(c) => {
            let worst = bitlocker
                .iter()
                .map(|d| d.status)
                .max_by_key(|s| s.rank())
                .unwrap_or(c.status);
            if c.status == SecStatus::Bad {
                issues.push(format!("диск {} {}", c.drive, c.label));
            } else if c.status == SecStatus::Warn {
                issues.push(format!("BitLocker {} {}", c.drive, c.label));
            }
            let summary = format!("Системный диск {} — {}", c.drive, c.label);
            let act: Option<(String, String)> = if worst == SecStatus::Good {
                None
            } else {
                Some(("Открыть шифрование диска".into(), "bitlocker".into()))
            };
            (worst, summary, act)
        }
        None => {
            bl_details.push(("Диск C:".into(), "нет данных (без прав админа)".into()));
            (
                SecStatus::Idle,
                "Статус шифрования дисков не определён".into(),
                Some(("Проверить шифрование".into(), "bitlocker".into())),
            )
        }
    };

    // ---- Блок 4: Сеть и обновления Windows ----
    let mut net_status = SecStatus::Good;
    let mut net_details: Vec<(String, String)> = vec![];
    let mut net_notes: Vec<String> = vec![];
    let mut net_act: Option<(String, String)> = None;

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
            net_notes.push("брандмауэр выключен для общих сетей".into());
            issues.push("выключен брандмауэр (общая сеть)".into());
            net_act = Some(("Открыть брандмауэр".into(), "firewall".into()));
        } else if raw.fw_private == Some(false) || raw.fw_domain == Some(false) {
            if net_status.rank() < SecStatus::Warn.rank() {
                net_status = SecStatus::Warn;
            }
            net_notes.push("часть профилей брандмауэра выключена".into());
            issues.push("отключён профиль брандмауэра".into());
            net_act = Some(("Открыть брандмауэр".into(), "firewall".into()));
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
            net_details.push((
                "Обновления Windows".into(),
                if d == 0 {
                    "сегодня".into()
                } else {
                    format!("{d} дн. назад")
                },
            ));
            if d > 90 {
                net_status = SecStatus::Bad;
                net_notes.push(format!("обновлений не было {d} дн."));
                issues.push(format!("Windows не обновлялась {d} дн."));
                net_act = net_act
                    .or_else(|| Some(("Открыть обновления Windows".into(), "updates".into())));
            } else if d > 45 {
                if net_status.rank() < SecStatus::Warn.rank() {
                    net_status = SecStatus::Warn;
                }
                net_notes.push(format!("обновления {d} дн. назад"));
                issues.push(format!("обновлениям Windows {d} дн."));
                net_act = net_act
                    .or_else(|| Some(("Открыть обновления Windows".into(), "updates".into())));
            }
        }
        None => net_details.push(("Обновления Windows".into(), "нет данных".into())),
    }

    if raw.reboot_pending {
        net_details.push((
            "Перезагрузка".into(),
            "требуется для завершения обновлений".into(),
        ));
        if net_status.rank() < SecStatus::Warn.rank() {
            net_status = SecStatus::Warn;
        }
        net_notes.push("нужна перезагрузка после обновлений".into());
        issues.push("ожидается перезагрузка Windows".into());
        net_act = net_act.or_else(|| Some(("Открыть обновления Windows".into(), "updates".into())));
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
            issues.push("UAC выключен".into());
        }
    }

    let net_summary = if net_notes.is_empty() {
        "Брандмауэр и обновления Windows в норме".into()
    } else {
        net_notes.join("; ")
    };

    let blocks = vec![
        CheckBlock {
            id: "av".into(),
            title: "Антивирус и базы".into(),
            status: av_status,
            summary: av_summary,
            details: av_details,
            action_label: av_action_label,
            action_target: av_action_target,
        },
        CheckBlock {
            id: "ransomware".into(),
            title: "Защита от вымогателей".into(),
            status: ransom_status,
            summary: ransom_summary,
            details: ransom_details,
            action_label: ransom_act.as_ref().map(|x| x.0.clone()),
            action_target: ransom_act.map(|x| x.1),
        },
        CheckBlock {
            id: "bitlocker".into(),
            title: "Шифрование дисков (BitLocker)".into(),
            status: bl_status,
            summary: bl_summary,
            details: bl_details,
            action_label: bl_act.as_ref().map(|x| x.0.clone()),
            action_target: bl_act.map(|x| x.1),
        },
        CheckBlock {
            id: "system".into(),
            title: "Сеть и обновления Windows".into(),
            status: net_status,
            summary: net_summary,
            details: net_details,
            action_label: net_act.as_ref().map(|x| x.0.clone()),
            action_target: net_act.map(|x| x.1),
        },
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
    let jira_line = format!(
        "Защита ПК: {} · {}, CFA: {}, {}, {}",
        overall.ru(),
        av_short,
        ransom_mode,
        bl_short,
        fw_short
    );

    SecurityReport {
        checked_at_ms: now_ms,
        status: overall,
        code,
        title,
        subtitle,
        issues,
        blocks,
        av_products,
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
            reboot_pending: raw.reboot_pending,
            uac_enabled: raw.uac_enabled,
        },
        jira_line,
    }
}

/// Белый список системных URI Windows для кнопок починки в 1 клик (работают без прав админа).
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

/// Собирает диагностику безопасности на текущем ПК (без прав администратора).
pub fn collect() -> SecurityReport {
    let raw = collect_raw();
    evaluate(&raw, crate::metrics::now_ms())
}

#[cfg(not(windows))]
fn collect_raw() -> RawSecurity {
    RawSecurity::default()
}

#[cfg(windows)]
fn collect_raw() -> RawSecurity {
    use std::os::windows::process::CommandExt;
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut raw = RawSecurity::default();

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

    // 5. Microsoft Defender из реестра (мгновенный резерв без админа)
    let mut def = DefenderDetails {
        running_mode: None,
        realtime: None,
        behavior: None,
        tamper: None,
        cloud: None,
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
        let dis_rt = k
            .get_value::<u32, _>("DisableRealtimeMonitoring")
            .unwrap_or(0);
        def.realtime = Some(dis_rt == 0);
        let dis_bm = k
            .get_value::<u32, _>("DisableBehaviorMonitoring")
            .unwrap_or(0);
        def.behavior = Some(dis_bm == 0);
    }

    // 6. Единый скрытый запрос WMI SecurityCenter2 + MSFT_MpComputerStatus + Shell BitLockerProtection + WU (без прав админа)
    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @{ av = @(); fw = @(); def = $null; bl = @(); wu_days = $null }
try {
  $avs = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct
  foreach ($a in @($avs)) {
    if ($a -and $a.displayName) {
      $out.av += @{ n = [string]$a.displayName; s = [uint32]$a.productState }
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
try {
  $sess = New-Object -ComObject Microsoft.Update.Session
  $hist = $sess.CreateUpdateSearcher().QueryHistory(0, 20)
  $best = $null
  foreach ($u in $hist) {
    if ($u.ResultCode -eq 2 -and $u.Date -and ($u.Title -match 'Cumulative|Security|Update for Windows|Накопительное')) {
      if ($null -eq $best -or $u.Date -gt $best) { $best = $u.Date }
    }
  }
  if ($best) { $out.wu_days = [int][Math]::Max(0, ((Get-Date) - $best).TotalDays) }
} catch {}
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
            fw_third_party: vec![],
            defender: Some(DefenderDetails {
                running_mode: Some("Normal".into()),
                realtime: Some(true),
                behavior: Some(true),
                tamper: Some(true),
                cloud: Some(true),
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
            reboot_pending: false,
            uac_enabled: Some(true),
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
        assert!(rep.jira_line.contains("Защита ПК: норма"));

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
    fn detects_bad_risks_and_av_conflict() {
        let mut bad = healthy_raw();
        bad.av_raw = vec![("Windows Defender".into(), 393472)];
        bad.bitlocker_raw = vec![("C:".into(), 2)];
        let rep = evaluate(&bad, 1_764_000_000_000);
        assert_eq!(rep.status, SecStatus::Bad);
        assert_eq!(rep.code, "sec_bad");
        assert!(rep.issues.iter().any(|x| x.contains("выключен")));
        assert!(rep.issues.iter().any(|x| x.contains("C:")));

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
    fn action_uri_allowlist_blocks_arbitrary_targets() {
        assert_eq!(
            allowed_action_uri("threat"),
            Some("windowsdefender://threat/")
        );
        assert_eq!(
            allowed_action_uri("bitlocker"),
            Some("ms-settings:deviceencryption")
        );
        assert_eq!(allowed_action_uri("cmd.exe"), None);
    }
}
