//! Интеграция с Domini CLI (`domini`, #65):
//! - автоустановка последней версии `domini` без запуска интерактивного мастера `domini install`;
//! - загрузка корпоративной секции `corp` из `domini secrets` в контекст процесса (без `.env` и без вывода в логи);
//! - миграция/сохранение корпоративных секретов в `corp` с регистрацией потребителя `vpn-monitor`;
//! - вызов нативного системного окна ввода учётных данных (`domini ad login --prompt --json`).

use crate::info;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Имя потребителя в реестре `domini secrets consumer` для секции `corp`.
pub const CONSUMER: &str = "vpn-monitor";

/// URL установщика последней версии Domini CLI (вшит в инсталлер, переопределяется в `settings.json`).
pub const DEFAULT_INSTALL_URL: &str = "https://gitlab.dominigames.com/api/v4/projects/220/packages/generic/domini-cli/latest/install.ps1";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Найденный исполняемый файл Domini CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DominiBin {
    /// Прямой исполняемый файл (`domini.exe` или `domini` на Unix).
    Exe(PathBuf),
    /// Windows `.cmd` обёртка (`domini.cmd`), запускается через `cmd /C`.
    Cmd(PathBuf),
}

impl DominiBin {
    fn command(&self, args: &[&str]) -> Command {
        #[allow(unused_mut)]
        let mut cmd = match self {
            DominiBin::Exe(p) => {
                let mut c = Command::new(p);
                c.args(args);
                c
            }
            DominiBin::Cmd(p) => {
                let mut c = Command::new("cmd");
                c.arg("/C").arg(p).args(args);
                c
            }
        };
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd
    }
}

/// Ищет установленный `domini` (приоритет: нативный `venv\Scripts\domini.exe` → `bin\domini.exe` → `bin\domini.cmd` → `PATH`).
pub fn find_binary() -> Option<DominiBin> {
    #[cfg(windows)]
    {
        if let Ok(base) = std::env::var("DOMINI_HOME")
            && !base.trim().is_empty()
            && let Some(b) = find_in_home(Path::new(base.trim()))
        {
            return Some(b);
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
            && let Some(b) = find_in_home(&PathBuf::from(local.trim()).join("domini"))
        {
            return Some(b);
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let exe = dir.join("domini.exe");
                if exe.is_file() {
                    return Some(DominiBin::Exe(exe));
                }
                let cmd = dir.join("domini.cmd");
                if cmd.is_file() {
                    return Some(DominiBin::Cmd(cmd));
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let bin = dir.join("domini");
                if bin.is_file() {
                    return Some(DominiBin::Exe(bin));
                }
            }
        }
        None
    }
}

#[cfg(windows)]
fn find_in_home(home: &Path) -> Option<DominiBin> {
    let venv_exe = home.join("venv").join("Scripts").join("domini.exe");
    if venv_exe.is_file() {
        return Some(DominiBin::Exe(venv_exe));
    }
    let bin_exe = home.join("bin").join("domini.exe");
    if bin_exe.is_file() {
        return Some(DominiBin::Exe(bin_exe));
    }
    let bin_cmd = home.join("bin").join("domini.cmd");
    if bin_cmd.is_file() {
        return Some(DominiBin::Cmd(bin_cmd));
    }
    None
}

/// Установлен ли `domini` на этой машине.
pub fn is_installed() -> bool {
    find_binary().is_some()
}

/// Кэш загруженных `corp`-секретов (30 с) — чтобы не запускать подпроцесс на каждый запрос API.
static CORP_CACHE: Mutex<Option<(Instant, HashMap<String, String>)>> = Mutex::new(None);
const CORP_CACHE_TTL: Duration = Duration::from_secs(30);

/// Сбрасывает кэш `corp`-секретов (после входа, выхода или миграции).
pub fn reset_cache() {
    let mut g = CORP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, mut map)) = g.take() {
        for v in map.values_mut() {
            v.zeroize();
        }
    }
}

/// Разбирает JSON-вывод `domini secrets load --scope corp --format json` в карту непустых строковых значений.
pub fn parse_corp_load_json(raw: &str) -> Result<HashMap<String, String>, String> {
    let v: serde_json::Value =
        serde_json::from_str(raw.trim()).map_err(|e| format!("domini secrets json: {e}"))?;
    let obj = v
        .get("env")
        .and_then(|e| e.as_object())
        .or_else(|| v.as_object())
        .ok_or_else(|| "domini secrets: ожидали JSON-объект".to_string())?;
    let mut out = HashMap::new();
    for (k, val) in obj {
        if let Some(s) = val.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.insert(k.clone(), trimmed.to_string());
            }
        }
    }
    Ok(out)
}

/// Загружает корпоративные секреты секции `corp` через `domini secrets load --scope corp --consumer vpn-monitor --format json`
/// строго в память процесса (значения никогда не пишутся в лог).
pub fn load_corp_secrets() -> Option<HashMap<String, String>> {
    if std::env::var_os("VPN_MONITOR_DISABLE_DOMINI").is_some() {
        return None;
    }
    {
        let g = CORP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, map)) = g.as_ref()
            && at.elapsed() < CORP_CACHE_TTL
        {
            return Some(map.clone());
        }
    }
    let bin = find_binary()?;
    let out = bin
        .command(&[
            "secrets",
            "load",
            "--scope",
            "corp",
            "--consumer",
            CONSUMER,
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut stdout = String::from_utf8(out.stdout).ok()?;
    let parsed = parse_corp_load_json(&stdout).ok();
    stdout.zeroize();
    if let Some(map) = parsed {
        let mut g = CORP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some((Instant::now(), map.clone()));
        Some(map)
    } else {
        None
    }
}

/// Регистрирует `vpn-monitor` в реестре потребителей секции `corp` (`domini secrets consumer add corp vpn-monitor`).
pub fn register_consumer() -> Result<(), String> {
    let Some(bin) = find_binary() else {
        return Err("domini не установлен".into());
    };
    let out = bin
        .command(&["secrets", "consumer", "add", "corp", CONSUMER, "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("domini consumer add: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Убирает `vpn-monitor` из потребителей секции `corp` (вызывается при полном удалении VPN Monitor).
pub fn unregister_consumer() -> Result<(), String> {
    let Some(bin) = find_binary() else {
        return Ok(());
    };
    let out = bin
        .command(&["secrets", "consumer", "remove", "corp", CONSUMER, "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("domini consumer remove: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Сохраняет секрет в корпоративную секцию `corp` строго через `--value-stdin` (никогда через аргументы командной строки).
pub fn set_corp_secret(key: &str, value: &str, kind: &str, service: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Ok(());
    }
    let Some(bin) = find_binary() else {
        return Err("domini не установлен".into());
    };
    let mut child = bin
        .command(&[
            "secrets",
            "set",
            key,
            "--scope",
            "corp",
            "--consumer",
            CONSUMER,
            "--kind",
            kind,
            "--service",
            service,
            "--value-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("domini secrets set {key}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(value.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("domini secrets set {key}: {e}"))?;
    reset_cache();
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Тихо мигрирует существующие токены VPN Monitor (PAT/OAuth из Credential Manager и непустые ключи из `secrets.env`)
/// в секцию `corp` Domini CLI и регистрирует потребителя `vpn-monitor`.
pub fn migrate_secrets_to_corp(secrets_env_path: &Path) -> usize {
    if !is_installed() {
        return 0;
    }
    let _ = register_consumer();
    let existing = load_corp_secrets().unwrap_or_default();
    let mut migrated = 0usize;

    let mut try_push = |key: &str, val: Option<String>, kind: &str, service: &str| {
        if existing.contains_key(key) {
            return;
        }
        if let Some(mut v) = val
            && !v.trim().is_empty()
        {
            if set_corp_secret(key, v.trim(), kind, service).is_ok() {
                migrated += 1;
            }
            v.zeroize();
        }
    };

    try_push(
        "CONFLUENCE_TOKEN",
        crate::creds::load_confluence_pat(),
        "token",
        "confluence",
    );
    try_push("JIRA_TOKEN", crate::creds::load_jira_pat(), "token", "jira");
    try_push(
        "GITLAB_TOKEN",
        crate::creds::load_gitlab().map(|t| t.access_token.clone()),
        "oauth",
        "gitlab",
    );

    if let Ok(mut text) = std::fs::read_to_string(secrets_env_path) {
        let mut parsed = crate::secrets::parse_env_map(&text);
        text.zeroize();
        for (key, kind, service) in [
            ("CONFLUENCE_TOKEN", "token", "confluence"),
            ("JIRA_TOKEN", "token", "jira"),
            ("GITLAB_TOKEN", "token", "gitlab"),
        ] {
            try_push(key, parsed.remove(key), kind, service);
        }
        for v in parsed.values_mut() {
            v.zeroize();
        }
    }

    if migrated > 0 {
        info!(
            "domini",
            "перенесено секретов в domini secrets (corp): {migrated}"
        );
    }
    migrated
}

/// Результат вызова системного окна входа `domini ad login --prompt --json`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PromptLoginResult {
    pub saved: bool,
    pub cancelled: bool,
    pub login: String,
    pub message: String,
}

/// Разбирает JSON-ответ `domini ad login --prompt --json`.
pub fn parse_prompt_login_json(raw: &str, exit_ok: bool) -> PromptLoginResult {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
        let ok = v["ok"].as_bool().unwrap_or(exit_ok);
        let cancelled = v["cancelled"].as_bool().unwrap_or(false)
            || v["error"]
                .as_str()
                .is_some_and(|e| e.to_lowercase().contains("cancel") || e.contains("отмен"));
        let login = v["login"]
            .as_str()
            .or_else(|| v["username"].as_str())
            .or_else(|| v["user"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let message = v["message"]
            .as_str()
            .or_else(|| v["error"].as_str())
            .unwrap_or(if ok {
                "Вход через системное окно Windows выполнен."
            } else if cancelled {
                "Вход отменён пользователем."
            } else {
                "Не удалось выполнить вход через Domini CLI."
            })
            .to_string();
        return PromptLoginResult {
            saved: ok && !cancelled,
            cancelled,
            login,
            message,
        };
    }
    let trimmed = raw.trim();
    let cancelled =
        trimmed.to_lowercase().contains("cancel") || trimmed.to_lowercase().contains("отмен");
    let login = crate::creds::load_ad_login().unwrap_or_default();
    PromptLoginResult {
        saved: exit_ok && !login.is_empty(),
        cancelled,
        login,
        message: if exit_ok {
            "Вход через системное окно Windows выполнен.".into()
        } else if cancelled {
            "Вход отменён пользователем.".into()
        } else if !trimmed.is_empty() {
            trimmed.chars().take(240).collect()
        } else {
            "Не удалось выполнить вход через системное окно Windows.".into()
        },
    }
}

/// Открывает нативное системное окно входа ОС (`domini ad login --prompt --json`) и регистрирует `vpn-monitor` в `corp`.
pub fn prompt_ad_login() -> Result<PromptLoginResult, String> {
    let Some(bin) = find_binary() else {
        return Err("Domini CLI ещё не установлен на этом компьютере.".into());
    };
    let out = bin
        .command(&["ad", "login", "--prompt", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("не запустить domini ad login --prompt: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let raw = if !stdout.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    let mut res = parse_prompt_login_json(&raw, out.status.success());
    if res.saved {
        reset_cache();
        let _ = register_consumer();
        if res.login.is_empty()
            && let Some(l) = crate::creds::load_ad_login()
        {
            res.login = l;
        }
    }
    Ok(res)
}

/// Тихо устанавливает Domini CLI с URL последней версии (без запуска интерактивного `domini install`).
/// Возвращает `Ok(true)`, если установка выполнена сейчас, `Ok(false)` — если `domini` уже стоит.
pub fn install_silent(install_url: &str) -> Result<bool, String> {
    if is_installed() {
        let _ = register_consumer();
        return Ok(false);
    }
    if std::env::var_os("VPN_MONITOR_SKIP_DOMINI_INSTALL").is_some() {
        return Ok(false);
    }
    let url = install_url.trim();
    if !url.starts_with("https://") {
        return Err("domini_install_url должен начинаться с https://".into());
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Ok(false)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        info!("domini", "скачиваю установщик Domini CLI ({url})");
        let agent = crate::net::agent(Duration::from_secs(20));
        let mut resp = agent
            .get(url)
            .call()
            .map_err(|e| format!("не скачать install.ps1 Domini CLI: {e}"))?;
        let script = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("не прочитать install.ps1 Domini CLI: {e}"))?;
        if script.trim().is_empty() {
            return Err("пустой скрипт install.ps1 Domini CLI".into());
        }
        let tmp = std::env::temp_dir().join("domini-cli-install.ps1");
        std::fs::write(&tmp, &script).map_err(|e| format!("не записать {}: {e}", tmp.display()))?;
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &tmp.display().to_string(),
            ])
            .env("DOMINI_QUIET", "1")
            .env("DOMINI_NO_INTERACTIVE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("не запустить install.ps1 Domini CLI: {e}"))?;
        let _ = std::fs::remove_file(&tmp);
        if !out.status.success() {
            let err: String = String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(300)
                .collect();
            crate::warn!("domini", "установка Domini CLI не завершилась: {err}");
            return Err(format!("install.ps1 завершился с ошибкой: {err}"));
        }
        let _ = register_consumer();
        info!(
            "domini",
            "Domini CLI установлен и зарегистрирован потребитель {CONSUMER}"
        );
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flat_and_nested_corp_load_json() {
        let flat = r#"{"AD_USERNAME":"ivanov_ivan","AD_PASSWORD":"secret","EMPTY":"   "}"#;
        let m = parse_corp_load_json(flat).unwrap();
        assert_eq!(
            m.get("AD_USERNAME").map(String::as_str),
            Some("ivanov_ivan")
        );
        assert_eq!(m.get("AD_PASSWORD").map(String::as_str), Some("secret"));
        assert!(!m.contains_key("EMPTY"));

        let nested = r#"{"env":{"CONFLUENCE_TOKEN":"tok123","JIRA_TOKEN":"jtok"}}"#;
        let m2 = parse_corp_load_json(nested).unwrap();
        assert_eq!(
            m2.get("CONFLUENCE_TOKEN").map(String::as_str),
            Some("tok123")
        );
        assert_eq!(m2.get("JIRA_TOKEN").map(String::as_str), Some("jtok"));
    }

    #[test]
    fn parses_prompt_login_json_outcomes() {
        let ok = parse_prompt_login_json(r#"{"ok":true,"login":"rykov_sergey"}"#, true);
        assert!(ok.saved && !ok.cancelled);
        assert_eq!(ok.login, "rykov_sergey");

        let cancel = parse_prompt_login_json(
            r#"{"ok":false,"cancelled":true,"error":"cancelled by user"}"#,
            false,
        );
        assert!(!cancel.saved && cancel.cancelled);

        let fail = parse_prompt_login_json(r#"{"ok":false,"error":"invalid credentials"}"#, false);
        assert!(!fail.saved && !fail.cancelled);
        assert!(fail.message.contains("invalid"));
    }

    #[test]
    fn install_rejects_non_https_url() {
        let r = install_silent("http://example.com/install.ps1");
        if !is_installed() {
            assert!(r.is_err());
        }
    }
}
