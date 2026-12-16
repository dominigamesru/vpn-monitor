//! Настройки (`settings.json`): цели, интервалы, пороги. Едут в каждом релизе, секретов не содержат.
//!
//! Откуда берутся: `settings.json` в папке установки (скачан вместе с exe этой версии) → встроенные в exe
//! (`app/config/settings.json` на момент сборки).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Встроенные настройки — те же, что публикуются в релизе.
pub const EMBEDDED: &str = include_str!("../config/settings.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub schema: u32,
    pub release_base_url: String,
    pub install_dir: String,
    pub check_interval_green_sec: u64,
    pub check_interval_alert_sec: u64,
    pub full_probe_interval_min: u64,
    pub internet_interval_min: u64,
    pub update_interval_min: u64,
    pub thresholds: Thresholds,
    pub targets: Vec<Target>,
    pub internet: Internet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitlab_oauth: Option<GitlabOauth>,
    /// Куда писать в поддержку (портал Jira Service Desk), v0.6.2.
    #[serde(default = "d_support_url")]
    pub support_url: String,
    /// Клиенты VPN в офис и как их узнать (v0.4).
    #[serde(default)]
    pub vpn_clients: Vec<VpnClientRule>,
    /// Адаптеры-туннели, которые не VPN в офис (Tailscale, WSL…).
    #[serde(default)]
    pub ignore_adapters: Vec<String>,
    /// Пишет CI при релизе: контрольные суммы exe этой версии.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<ExeInfo>,
    /// 0.9.8: лёгкий пинг офиса (HEAD без входа) между полными проверками, пока статус не зелёный, с; 0 — выключен.
    /// Офис снова ответил — полная проверка сразу.
    #[serde(default = "d_light_ping")]
    pub light_ping_sec: u64,
    /// Аварийный режим (через `office.json`): отключить скачивание больших файлов у всех клиентов при инциденте.
    #[serde(default)]
    pub disable_downloads: bool,
    /// 0.14.0 (ADR 0022): адрес корпоративного AD LDAP для проверки прав администратора (`#admin`).
    #[serde(default = "d_admin_ldap_url")]
    pub admin_ldap_url: String,
    /// 0.14.0 (ADR 0022): DN группы AD, дающей доступ к `#admin` и разбору тикетов.
    #[serde(default = "d_admin_group_dn")]
    pub admin_group_dn: String,
    /// 0.17.0: базовый JQL-фильтр для вкладки «Тикеты» в `#admin` и MCP-инструмента `vpn_admin_tickets`.
    #[serde(default = "d_admin_jira_jql")]
    pub admin_jira_jql: String,
    /// 0.14.0: контрольный файл внутри VPN (например, вложение 1–2 МБ в Confluence) для различения
    /// «тупит сервер SVN» vs «VPN режет скорость». Если не задан — используется статика Confluence/Jira.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_speed_url: Option<String>,
    /// 0.14.0: ссылка на паспорт приложения в Confluence (показывается в Настройках и «Что нового»).
    #[serde(default = "d_passport_url")]
    pub passport_url: String,
    /// 0.14.0 (ADR 0023): страница релизов в публичном GitLab (для ссылки «Что нового» при обновлении).
    #[serde(default = "d_release_page_url")]
    pub release_page_url: String,
    /// 0.18.1 (#62): белый список доверенных `Origin` для публичного read-only `GET /api/public/status`.
    #[serde(default = "d_public_status_origins")]
    pub public_status_origins: Vec<String>,
    /// 0.19.0 (#65): URL установщика последней версии Domini CLI (`install.ps1`).
    #[serde(default = "d_domini_install_url")]
    pub domini_install_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thresholds {
    pub latency_good_ms: f64,
    pub latency_bad_ms: f64,
    pub speed_good_mbps: f64,
    pub speed_bad_mbps: f64,
    pub stability_window_min: u64,
    pub score_green: u32,
    pub score_yellow: u32,
    pub internet_weak_mbps: f64,
    // --- v0.4: оценка относительно своей нормы (медиана за `baseline_days`) ---
    #[serde(default = "d_baseline_days")]
    pub baseline_days: u64,
    #[serde(default = "d_baseline_min")]
    pub baseline_min_samples: usize,
    /// Задержка во столько раз выше нормы — ещё «хорошо» / уже «плохо».
    #[serde(default = "d_lat_ok")]
    pub latency_ratio_ok: f64,
    #[serde(default = "d_lat_bad")]
    pub latency_ratio_bad: f64,
    /// Скорость — такая доля нормы ещё «хорошо» / уже «плохо».
    #[serde(default = "d_spd_ok")]
    pub speed_ratio_ok: f64,
    #[serde(default = "d_spd_bad")]
    pub speed_ratio_bad: f64,
    /// Минимальная скорость пробы, КБ/с: файл, который качается медленнее, — замер обрывается (бюджет времени =
    /// размер / эта скорость; 1 МБ при 50 КБ/с — 20 с), v0.4.1.
    #[serde(default = "d_min_kbps")]
    pub min_probe_kbps: f64,
    // --- v0.5: туннель — надбавка VPN к задержке и доля канала ---
    /// Надбавка VPN, мс: до этого — хорошо в любом случае / от этого — плохо в любом случае.
    #[serde(default = "d_ovh_good")]
    pub overhead_good_ms: f64,
    #[serde(default = "d_ovh_bad")]
    pub overhead_bad_ms: f64,
    /// Доля канала: от этого — хорошо в любом случае / до этого — плохо в любом случае.
    #[serde(default = "d_share_good")]
    pub share_good: f64,
    #[serde(default = "d_share_bad")]
    pub share_bad: f64,
    /// Замер канала годится для доли канала, пока он не старше стольких минут.
    #[serde(default = "d_share_fresh")]
    pub share_fresh_min: u64,
    // --- v0.6: маршрут — статус звеньев по медиане трёх проверок (route.rs) ---
    /// Средняя скорость SVN, Мбит/с: от этого — норма / ниже этого — плохо.
    #[serde(default = "d_svn_good")]
    pub svn_good_mbps: f64,
    #[serde(default = "d_svn_bad")]
    pub svn_bad_mbps: f64,
    /// Скорость интернета, Мбит/с: медленнее нормы SVN физически не будет в норме.
    #[serde(default = "d_svn_good")]
    pub inet_good_mbps: f64,
    #[serde(default = "d_svn_bad")]
    pub inet_bad_mbps: f64,
    /// Задержка до интернета, мс: выше — «так себе» / выше — «плохо».
    #[serde(default = "d_ilat_warn")]
    pub inet_lat_warn_ms: f64,
    #[serde(default = "d_ilat_bad")]
    pub inet_lat_bad_ms: f64,
    /// Средняя задержка до офиса через VPN, мс.
    #[serde(default = "d_vpn_good")]
    pub vpn_good_ms: f64,
    #[serde(default = "d_vpn_bad")]
    pub vpn_bad_ms: f64,
}

fn d_light_ping() -> u64 {
    120
}
fn d_admin_ldap_url() -> String {
    "ldap://172.20.8.19:389".into()
}
fn d_admin_group_dn() -> String {
    "CN=AG_vpn-monitor-admins,OU=Groups,DC=corp,DC=dominigames,DC=com".into()
}
fn d_admin_jira_jql() -> String {
    r#"project = ITS AND (labels = "vpn-monitor" OR text ~ "Domini VPN Monitor" OR text ~ "vpn-monitor-bundle" OR text ~ "domini_vpn_" OR summary ~ "VPN Monitor")"#.into()
}
fn d_passport_url() -> String {
    "https://confluence.corp.dominigames.com/spaces/IT/pages/46499140/IT+%D0%A2%D1%80%D0%B5%D0%B9+%D0%BF%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D0%B5+Domini+VPN+Monitor".into()
}
fn d_release_page_url() -> String {
    "https://gitlab.dominigames.com/vpn-monitor-public/releases/-/releases".into()
}
fn d_public_status_origins() -> Vec<String> {
    vec![
        "https://*.corp.dominigames.com".into(),
        "https://*.dominigames.com".into(),
        "http://localhost:*".into(),
        "http://127.0.0.1:*".into(),
        "http://*.localhost:*".into(),
    ]
}
fn d_domini_install_url() -> String {
    crate::domini::DEFAULT_INSTALL_URL.into()
}
fn d_support_url() -> String {
    "https://jira.corp.dominigames.com/servicedesk/customer/portal/1/create/23".into()
}
fn d_svn_good() -> f64 {
    8.0
}
fn d_svn_bad() -> f64 {
    2.0
}
fn d_ilat_warn() -> f64 {
    1000.0
}
fn d_ilat_bad() -> f64 {
    3000.0
}
fn d_vpn_good() -> f64 {
    300.0
}
fn d_vpn_bad() -> f64 {
    1500.0
}

fn d_ovh_good() -> f64 {
    60.0
}
fn d_ovh_bad() -> f64 {
    400.0
}
fn d_share_good() -> f64 {
    0.6
}
fn d_share_bad() -> f64 {
    0.1
}
fn d_share_fresh() -> u64 {
    20
}

fn d_min_kbps() -> f64 {
    50.0
}
fn d_check_hosts() -> Vec<String> {
    vec!["1.1.1.1:443".into(), "8.8.8.8:443".into()]
}

fn d_baseline_days() -> u64 {
    7
}
fn d_baseline_min() -> usize {
    60
}
fn d_lat_ok() -> f64 {
    1.3
}
fn d_lat_bad() -> f64 {
    3.0
}
fn d_spd_ok() -> f64 {
    0.75
}
fn d_spd_bad() -> f64 {
    0.3
}
fn d_true() -> bool {
    true
}

/// Команда для получения версии клиента VPN (безопасный фолбэк, если нет FileVersionInfo и DisplayVersion).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionCmd {
    /// Путь к `.exe` с переменными `%VAR%` (выполняется напрямую без оболочки).
    pub exe: String,
    /// Только безопасные read-only флаги (`--version`, `-v`, `-V`, `version`).
    #[serde(default)]
    pub args: Vec<String>,
}

/// Правило «адаптер / процесс / пути / Uninstall → клиент VPN» (R3.6, v0.16).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnClientRule {
    pub name: String,
    /// Подстроки имени или описания адаптера (без учёта регистра).
    #[serde(default)]
    pub adapters: Vec<String>,
    /// Имена exe клиента.
    #[serde(default)]
    pub processes: Vec<String>,
    /// Пути установки (папки или `.exe`, с `%ProgramFiles%`, `%LOCALAPPDATA%` и т. д.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Подстроки `DisplayName` в «Установке и удалении программ» (реестр Uninstall Windows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninstall: Vec<String>,
    /// Подстроки `DisplayName`, которые нужно исключить (например, для OpenVPN GUI исключаем `Connect`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninstall_exclude: Vec<String>,
    /// Безопасный фолбэк CLI-команды для чтения версии (игнорируется из удалённого `office.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_cmd: Option<VersionCmd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// По цели считается светофор (доступность + задержка).
    Light,
    /// Цель для метрик скорости.
    Speed,
    /// Сервис в мире (ChatGPT, Claude, Luma): доступен ли и через VPN ли (v0.5). В `settings.json` — только в
    /// `role_kind`: старые версии значение `world` в `role` не поймут.
    World,
    /// Пользовательский корпоративный сервис (из `user.json → custom_targets`, только в памяти, в `settings.json` не пишется).
    Custom,
    /// Значение из будущих версий.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthKind {
    None,
    Confluence,
    Svn,
    Gitlab,
    Jira,
    /// Значение из будущих версий — читаем как «без входа», а не падаем (совместимость, ADR 0004).
    #[serde(other)]
    Unknown,
}

/// Значения `auth`, которые понимают все выпущенные версии (v0.1–v0.2). В `settings.json` поле `auth` — только из
/// этого списка; новые виды входа — в `auth_kind` (старые версии его не читают, но и не падают).
pub const LEGACY_AUTH: &[&str] = &["none", "confluence", "svn", "gitlab"];

/// OAuth-приложение GitLab для входа паролем AD (ADR 0006). Пусто — GitLab только по `GITLAB_TOKEN`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitlabOauth {
    /// Адрес GitLab, например `https://gitlab.dominigames.com`.
    pub url: String,
    /// Application ID (не секрет).
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub id: String,
    pub name: String,
    /// Роль, понятная и старым версиям (`light` / `speed`).
    pub role: Role,
    /// Роль для версий v0.5+; если задана — главнее `role` (подставляется при чтении настроек).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_kind: Option<Role>,
    pub url: String,
    /// Имя переменной (env или secrets.env), которая переопределяет `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_env: Option<String>,
    /// Большой файл для полной пробы (реже, см. `full_probe_interval_min`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_url_env: Option<String>,
    /// Вид входа, понятный и старым версиям (см. `LEGACY_AUTH`).
    pub auth: AuthKind,
    /// Вид входа для версий v0.3+; если задан — главнее `auth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_kind: Option<AuthKind>,
    pub timeout_sec: u64,
    /// `false` — цель на паузе: не проверяется (v0.4; старые версии поле не читают и проверяют).
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// 0.14.0: имена локальных процессов (`.exe`), по которым приложение отмечает запущенный клиент нейросети.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<String>,
}

impl Target {
    /// Действующий вид входа.
    pub fn kind(&self) -> AuthKind {
        self.auth_kind.unwrap_or(self.auth)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Internet {
    /// Куда стучаться TCP, чтобы понять «есть ли интернет вообще» (каждую проверку, без скачивания), v0.4.1.
    #[serde(default = "d_check_hosts")]
    pub check_hosts: Vec<String>,
    pub name: String,
    pub url: String,
    /// Адрес для замера отдачи (Upload) интернета; по умолчанию Cloudflare Speed API (`https://speed.cloudflare.com/__up`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_url: Option<String>,
    /// Дополнительные/предпочтительные адреса для многопоточного замера скачивания (Download).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub download_urls: Vec<String>,
    pub max_seconds: u64,
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExeInfo {
    pub version: String,
    pub sha256: String,
    #[serde(default)]
    pub crc32: String,
    #[serde(default)]
    pub size: u64,
    /// 0.10.0: имя exe в релизе (`domini-vpn-monitor-0.10.0-windows-x64.exe`); нет — старые имена.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub asset: String,
}

impl Settings {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut s: Settings =
            serde_json::from_str(text).map_err(|e| format!("settings.json: {e}"))?;
        for t in &mut s.targets {
            if let Some(r) = t.role_kind {
                t.role = r;
            }
        }
        s.validate()?;
        Ok(s)
    }

    pub fn embedded() -> Self {
        Self::parse(EMBEDDED).expect("встроенные настройки валидны (проверяет тест)")
    }

    fn validate(&self) -> Result<(), String> {
        if self.schema != 1 {
            return Err(format!("settings.json: неизвестная schema {}", self.schema));
        }
        if self.targets.is_empty() {
            return Err("settings.json: нет целей".into());
        }
        if !self.targets.iter().any(|t| t.role == Role::Light) {
            return Err(
                "settings.json: нет цели с role=light — светофор не по чему считать".into(),
            );
        }
        if self.check_interval_alert_sec < 10 || self.check_interval_green_sec < 10 {
            return Err("settings.json: интервал проверки меньше 10 с".into());
        }
        Ok(())
    }

    /// Загружает настройки из папки установки, иначе встроенные. Возвращает и источник для лога.
    pub fn load(dir: &Path) -> (Self, String) {
        let path = dir.join("settings.json");
        match std::fs::read_to_string(&path) {
            Ok(text) => match Self::parse(&text) {
                Ok(s) => (s, path.display().to_string()),
                Err(e) => (
                    Self::embedded(),
                    format!("встроенные (ошибка в {}: {e})", path.display()),
                ),
            },
            Err(_) => (Self::embedded(), "встроенные".into()),
        }
    }

    /// Папка установки с раскрытыми переменными `%VAR%`.
    pub fn install_dir(&self) -> PathBuf {
        PathBuf::from(expand_env(&self.install_dir))
    }
}

/// Раскрывает `%VAR%` из окружения; неизвестные остаются как есть.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_is_valid() {
        let s = Settings::embedded();
        assert!(
            s.targets
                .iter()
                .any(|t| t.id == "confluence" && t.role == Role::Light)
        );
        assert!(
            s.release_base_url
                .starts_with("https://gitlab.dominigames.com/")
        );
    }

    /// Контракт с установленными копиями (ADR 0004): старый обновлятель (v0.2) разбирает `settings.json` новой
    /// версии своей схемой. Поле `auth` — только из значений, которые он знает; роли — light/speed.
    #[test]
    fn settings_json_readable_by_v0_2() {
        let v: serde_json::Value = serde_json::from_str(EMBEDDED).unwrap();
        for t in v["targets"].as_array().unwrap() {
            let auth = t["auth"].as_str().unwrap();
            assert!(
                LEGACY_AUTH.contains(&auth),
                "auth={auth} не поймёт v0.2 — новый вид входа кладите в auth_kind"
            );
            assert!(matches!(t["role"].as_str(), Some("light" | "speed")));
        }
        assert_eq!(v["schema"], 1);
    }

    #[test]
    fn unknown_auth_kind_does_not_break_parsing() {
        let text = EMBEDDED.replace("\"auth_kind\": \"jira\"", "\"auth_kind\": \"kerberos\"");
        let s = Settings::parse(&text).unwrap();
        assert!(s.targets.iter().any(|t| t.kind() == AuthKind::Unknown));
    }

    #[test]
    fn rejects_unknown_schema() {
        let text = EMBEDDED.replace("\"schema\": 1", "\"schema\": 2");
        assert!(Settings::parse(&text).is_err());
    }

    #[test]
    fn expands_env() {
        unsafe { std::env::set_var("VPNMON_TEST_DIR", "C:\\Users\\x") };
        assert_eq!(expand_env("%VPNMON_TEST_DIR%\\A"), "C:\\Users\\x\\A");
        assert_eq!(expand_env("%NO_SUCH_VAR_123%\\A"), "%NO_SUCH_VAR_123%\\A");
        assert_eq!(expand_env("50%"), "50%");
    }
}
