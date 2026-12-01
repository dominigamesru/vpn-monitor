//! Выбор сотрудника на этой машине (`user.json` в папке установки (до 0.5.3 — `prefs.json`)): вид меню, канал обновлений, пауза,
//! уведомления, последняя увиденная версия. JSON обратно совместим: все поля с умолчаниями.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn d_view() -> String {
    "route".into()
}
fn d_channel() -> String {
    "latest".into()
}
fn d_true() -> bool {
    true
}
fn d_tone() -> String {
    "ny".into()
}
fn d_world_role() -> String {
    "world".into()
}

/// 0.11.2: пользовательский сервис, добавленный вручную или утверждённый после предложения AI-агента.
/// Хранится в `user.json`, никогда не получает пароли AD (`auth: None`), попадает в историю и отчёты сисадминам.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CustomTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    /// `"office"` (корпоративный сервис) или `"world"` (внешний/мировой сервис).
    #[serde(default = "d_world_role")]
    pub role: String,
    /// Кто добавил: `"user"` или `"agent"`.
    #[serde(default)]
    pub added_by: String,
}

/// Предложение от AI-агента (парное к `vpn_probe_host`): ждёт подтверждения и короткого имени от сотрудника в UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PendingTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "d_world_role")]
    pub role: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub created_ms: i64,
}

pub const MAX_CUSTOM_TARGETS: usize = 10;

/// Проверяет и нормализует пользовательскую цель: запрещает loopback/link-local/userinfo и опасные схемы.
/// Возвращает `(id, name, normalized_url, role)`.
pub fn validate_custom_target(
    name: &str,
    raw_url: &str,
    role: &str,
) -> Result<(String, String, String, String), String> {
    let clean_name: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    if clean_name.is_empty() {
        return Err("Укажите короткое имя сервиса (1–32 символа).".into());
    }
    let raw = raw_url.trim();
    if raw.is_empty() || raw.len() > 240 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Некорректный адрес сервиса.".into());
    }
    let url = if raw.contains("://") {
        raw.to_string()
    } else if raw.contains(':') && !raw.contains('/') {
        // host:port → если 443 то https, 80 то http, иначе tcp
        let port: u16 = raw
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(0);
        match port {
            443 => format!("https://{raw}"),
            80 => format!("http://{raw}"),
            _ => format!("tcp://{raw}"),
        }
    } else {
        format!("https://{raw}")
    };
    let lower = url.to_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("tcp://") {
        r
    } else {
        return Err("Поддерживаются только адреса https://, http:// или tcp://host:port.".into());
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Адрес не должен содержать логин/пароль или быть пустым.".into());
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches(['[', ']']);
    if host.is_empty() || is_forbidden_host(host) {
        return Err(
            "Локальные и служебные адреса (localhost, 127.0.0.1, 169.254.x.x) добавлять нельзя."
                .into(),
        );
    }
    if lower.starts_with("tcp://") {
        let port: u16 = authority
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(0);
        if port == 0 {
            return Err(
                "Для tcp:// нужно указать порт (например, tcp://db.corp.dominigames.com:5432)."
                    .into(),
            );
        }
    }
    let norm_role = if role.eq_ignore_ascii_case("office") {
        "office".to_string()
    } else {
        "world".to_string()
    };
    let slug: String = format!("{clean_name}_{host}")
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_");
    let short_slug: String = slug.chars().take(28).collect();
    let id = if short_slug.is_empty() {
        format!("custom_{}", host.replace('.', "_"))
    } else {
        format!("custom_{short_slug}")
    };
    Ok((id, clean_name, url, norm_role))
}

/// Запрещённые для проб/добавления адреса (защита от SSRF на localhost и cloud metadata).
pub fn is_forbidden_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_lowercase();
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") || h == "::1" || h == "::" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
            }
        };
    }
    false
}

/// Переводит пользовательские цели из `user.json` в runtime-цели для `Monitor` и `diag::run` (всегда без паролей AD!).
pub fn custom_to_settings_targets(list: &[CustomTarget]) -> Vec<crate::settings::Target> {
    list.iter()
        .take(MAX_CUSTOM_TARGETS)
        .map(|c| {
            let role = if c.role == "office" {
                crate::settings::Role::Custom
            } else {
                crate::settings::Role::World
            };
            crate::settings::Target {
                id: c.id.clone(),
                name: c.name.clone(),
                role,
                role_kind: Some(role),
                url: c.url.clone(),
                url_env: None,
                full_url: None,
                full_url_env: None,
                auth: crate::settings::AuthKind::None,
                auth_kind: None,
                timeout_sec: 10,
                enabled: true,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notify {
    /// «VPN выключился» / «VPN снова работает».
    #[serde(default = "d_true")]
    pub vpn: bool,
    /// «Пароль AD не подошёл».
    #[serde(default = "d_true")]
    pub auth: bool,
    /// «Обновлено до X».
    #[serde(default = "d_true")]
    pub update: bool,
    /// «Медленнее обычного» — по желанию.
    #[serde(default)]
    pub slow: bool,
    /// «Заявка в поддержку сменила статус» (v0.8).
    #[serde(default = "d_true")]
    pub tickets: bool,
}

impl Default for Notify {
    fn default() -> Self {
        Self {
            vpn: true,
            auth: true,
            update: true,
            slow: false,
            tickets: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prefs {
    /// Вид меню трея: `route` (по умолчанию), `dash`, `strip` (до v0.6 — ещё `gauge`, `panel`).
    #[serde(default = "d_view")]
    pub view: String,
    /// Канал обновлений: `latest` (стабильный) или `beta`.
    #[serde(default = "d_channel")]
    pub channel: String,
    /// Пауза проверок до этого момента (мс UNIX).
    #[serde(default)]
    pub pause_until_ms: Option<i64>,
    #[serde(default)]
    pub notify: Notify,
    /// Версия, «что нового» которой сотрудник уже видел.
    #[serde(default)]
    pub last_seen_version: Option<String>,
    /// Тема меню у иконки и окна: `""` — как в системе, `light`, `dark` (v0.6).
    #[serde(default)]
    pub theme: String,
    /// Тема окна в браузере, отдельно от меню (v0.7.1): нет поля — как `theme` (до 0.7.1 тема была общей);
    /// `auto` — как в системе, `light`, `dark`.
    #[serde(default)]
    pub window_theme: Option<String>,
    /// Сообщения админов: что видел, что закрыл (v0.9).
    #[serde(default)]
    pub announce: crate::announce::Memory,
    /// Прошёл первый запуск («Всё готово» или «Пропустить»), v0.9.
    #[serde(default)]
    pub onboarded: bool,
    /// «Забыть сеть»: сеть → когда забыли (мс); её записи до этого не идут в норму (v0.9).
    #[serde(default)]
    pub forgot_nets: std::collections::BTreeMap<String, i64>,
    /// 0.9.8: свой сдвиг расписания проверок (минута часа и секунда) — выбирается случайно один раз.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<crate::schedule::Slot>,
    /// Режим «Мир только через Happ» (для сотрудников в РФ): `None` — автоопределение по стране (`RU`), `Some(bool)` — выбор сотрудника.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub world_requires_happ: Option<bool>,
    /// Кеш геолокации (город/страна), привязанный к отпечатку сети (`wifi:SSID|BSSID` или `cable:GW|MAC`), чтобы город не скакал.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub geo_cache: std::collections::BTreeMap<String, crate::net::GeoInfo>,
    /// Последняя подтверждённая реальная локация без VPN (показывается в шапке даже если приложение открыли с уже включённым VPN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_real_geo: Option<crate::net::GeoInfo>,
    /// Кеш локации выхода под VPN по ключу `(клиент|сервер/профиль)` — обновляется при смене сервера VPN.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub vpn_geo_cache: std::collections::BTreeMap<String, crate::net::GeoInfo>,
    /// 0.11.2: пользовательские сервисы для отслеживания (в истории, в UI и в запросах сисадминам).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_targets: Vec<CustomTarget>,
    /// 0.11.2: предложения от AI-агента (парно к `vpn_probe_host`), ждущие утверждения/имени в UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_targets: Vec<PendingTarget>,
    /// Тон статусных фраз и микро-анимаций: `ny` (предновогодний, по умолчанию), `fun` (с юмором), `strict` (деловой).
    #[serde(default = "d_tone")]
    pub tone: String,
    /// Новогодняя микро-анимация над панелью задач (у часов) при заметной смене качества VPN (работает при `tone == "ny"`).
    #[serde(default = "d_true")]
    pub taskbar_anim: bool,
    /// Показывать иконку щита безопасности ПК перед «Domini VPN» в шапке трея (по умолчанию выключено).
    #[serde(default)]
    pub security_tray_shield: bool,
    /// Показывать компактный блок «Защита ПК» (1Б) в меню трея (по умолчанию выключено).
    #[serde(default)]
    pub security_tray_block: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            view: d_view(),
            channel: d_channel(),
            pause_until_ms: None,
            notify: Notify::default(),
            last_seen_version: None,
            theme: String::new(),
            window_theme: None,
            announce: Default::default(),
            onboarded: false,
            forgot_nets: Default::default(),
            slot: None,
            world_requires_happ: None,
            geo_cache: Default::default(),
            last_real_geo: None,
            vpn_geo_cache: Default::default(),
            custom_targets: Vec::new(),
            pending_targets: Vec::new(),
            tone: d_tone(),
            taskbar_anim: true,
            security_tray_shield: false,
            security_tray_block: false,
        }
    }
}

/// Виды меню. v0.6: `route`, `dash` (приборная панель), `strip`; `gauge` и `panel` — старые, страница показывает
/// их как `dash` (файл может прийти от прошлой версии или откатиться к ней).
pub const VIEWS: &[&str] = &["route", "dash", "strip", "gauge", "panel"];
pub const THEMES: &[&str] = &["", "light", "dark"];
/// Темы окна: `auto` — как в системе (пустая строка занята смыслом «как у меню»).
pub const WINDOW_THEMES: &[&str] = &["auto", "light", "dark"];
pub const CHANNELS: &[&str] = &["latest", "beta"];
pub const TONES: &[&str] = &["ny", "fun", "strict"];

fn path(dir: &Path) -> PathBuf {
    dir.join("user.json")
}

/// Имя файла до 0.5.3: при первом запуске переименовываем в `user.json`, выбор сотрудника не теряется.
const LEGACY: &str = "prefs.json";

impl Prefs {
    pub fn load(dir: &Path) -> Self {
        let legacy = dir.join(LEGACY);
        if !path(dir).exists() && legacy.exists() {
            let _ = std::fs::rename(&legacy, path(dir));
        }
        std::fs::read_to_string(path(dir))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let p = path(dir);
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
    }

    /// Пауза действует сейчас.
    pub fn paused(&self, now_ms: i64) -> bool {
        self.pause_until_ms.is_some_and(|u| u > now_ms)
    }
}

/// Конец паузы: `minutes` от сейчас или до конца местного дня (`minutes` = 0).
pub fn pause_until(now_ms: i64, minutes: i64) -> i64 {
    if minutes > 0 {
        now_ms + minutes * 60_000
    } else {
        crate::metrics::local_day_start(now_ms) + 86_400_000 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_and_future_prefs_files_load() {
        let p: Prefs = serde_json::from_str("{}").unwrap();
        assert_eq!(p.view, "route");
        assert_eq!(p.window_theme, None); // до 0.7.1 — окно как меню
        let p: Prefs = serde_json::from_str(r#"{"theme":"dark","window_theme":"light"}"#).unwrap();
        assert_eq!(
            (p.theme.as_str(), p.window_theme.as_deref()),
            ("dark", Some("light"))
        );
        assert_eq!(p.channel, "latest");
        assert!(p.notify.vpn && !p.notify.slow);
        let p: Prefs =
            serde_json::from_str(r#"{"view":"gauge","future":1,"notify":{"vpn":false,"x":2}}"#)
                .unwrap();
        assert_eq!(p.view, "gauge");
        assert!(!p.notify.vpn && p.notify.auth);
    }

    #[test]
    fn pause_window() {
        let now = crate::metrics::now_ms();
        let p = Prefs {
            pause_until_ms: Some(pause_until(now, 30)),
            ..Prefs::default()
        };
        assert!(p.paused(now));
        assert!(!p.paused(now + 31 * 60_000));
        let eod = pause_until(now, 0);
        assert!(eod > now && eod - now <= 86_400_000);
    }

    #[test]
    fn legacy_prefs_json_becomes_user_json() {
        let dir = std::env::temp_dir().join(format!("vpnmon-prefs-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::remove_file(dir.join("user.json"));
        std::fs::write(
            dir.join("prefs.json"),
            r#"{"view":"strip","channel":"beta"}"#,
        )
        .unwrap();
        let p = Prefs::load(&dir);
        assert_eq!(p.view, "strip");
        assert_eq!(p.channel, "beta");
        assert!(dir.join("user.json").exists() && !dir.join("prefs.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_target_validation_blocks_ssrf() {
        let (id, name, url, role) =
            validate_custom_target("Nexus", "nexus.corp.dominigames.com", "office").unwrap();
        assert!(id.starts_with("custom_"));
        assert_eq!(name, "Nexus");
        assert_eq!(url, "https://nexus.corp.dominigames.com");
        assert_eq!(role, "office");

        let (_, _, tcp_url, _) =
            validate_custom_target("DB", "172.20.8.10:5432", "office").unwrap();
        assert_eq!(tcp_url, "tcp://172.20.8.10:5432");

        assert!(validate_custom_target("Local", "http://127.0.0.1:5151", "office").is_err());
        assert!(validate_custom_target("Meta", "http://169.254.169.254/latest", "world").is_err());
        assert!(validate_custom_target("Creds", "https://user:pass@example.com", "world").is_err());
        assert!(validate_custom_target("File", "file:///c:/windows/win.ini", "office").is_err());
    }
}
