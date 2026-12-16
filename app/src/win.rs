//! Windows: одна копия в трее, сигнал «закройся» для старой копии, автозапуск, сообщения, консоль.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, ResetEvent, SetEvent,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK,
    MB_SETFOREGROUND, MB_YESNO, MessageBoxW,
};

const MUTEX_NAME: &str = "Local\\DominiVPNMonitor.Tray";
/// Межсессионный мьютекс на уровне всей машины (виден между разными пользователями Windows, #70).
const GLOBAL_MUTEX_NAME: &str = "Global\\DominiVPNMonitor.Machine";
const QUIT_EVENT: &str = "Local\\DominiVPNMonitor.Quit";
const SHOW_TRAY_EVENT: &str = "Local\\DominiVPNMonitor.ShowTray";
const HIDE_TRAY_EVENT: &str = "Local\\DominiVPNMonitor.HideTray";
const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "DominiVPNMonitor";
const SERVICE_RUN_VALUE: &str = "DominiVPNMonitorService";
const SERVICE_TASK_NAME: &str = "DominiVPNMonitor\\Service";
const UNINSTALL_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DominiVPNMonitor";
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Владение «я — та самая копия в трее». Держится до конца процесса.
pub struct Instance(#[allow(dead_code)] usize);

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0 as HANDLE) };
    }
}

/// Пытается стать единственной копией. None — уже есть другая.
pub fn try_single_instance() -> Option<Instance> {
    try_named_mutex(MUTEX_NAME)
}

/// Захватывает межсессионный мьютекс машины (best-effort; нужен для детекции запуска под другим пользователем Windows, #70).
pub fn try_global_machine_lock() -> Option<Instance> {
    try_named_mutex(GLOBAL_MUTEX_NAME)
}

fn try_named_mutex(mutex_name: &str) -> Option<Instance> {
    unsafe {
        let name = wide(mutex_name);
        let h: HANDLE = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if h.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(h);
            return None;
        }
        Some(Instance(h as usize))
    }
}

/// Запущен ли VPN Monitor в любой сессии на этой машине (включая другого пользователя Windows).
pub fn is_running_on_machine() -> bool {
    unsafe {
        let name = wide(GLOBAL_MUTEX_NAME);
        let h: HANDLE = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if h.is_null() {
            // ERROR_ACCESS_DENIED на Global\ мьютексе означает, что он создан другим пользователем!
            return GetLastError() == 5;
        }
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        CloseHandle(h);
        exists
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct InstallOwner {
    user: String,
    #[serde(default)]
    install_dir: String,
    #[serde(default)]
    installed_at_ms: i64,
}

/// Результат проверки «можно ли устанавливать VPN Monitor под текущим пользователем Windows» (#70).
#[derive(Debug, Clone, serde::Serialize)]
pub struct InstallCheck {
    pub can_install: bool,
    pub error_code: &'static str,
    pub current_user: String,
    pub installed_by: Option<String>,
    pub message: String,
}

fn owner_file_path() -> std::path::PathBuf {
    let base = std::env::var("VPN_MONITOR_PROGRAMDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("PROGRAMDATA").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".into());
    std::path::PathBuf::from(base)
        .join("DominiVPNMonitor")
        .join("owner.json")
}

/// Проверяет, не установлен ли уже VPN Monitor на этом компьютере под другим пользователем Windows (#70).
pub fn check_install_allowed() -> InstallCheck {
    let current = std::env::var("USERNAME").unwrap_or_default();
    let owner_path = owner_file_path();
    if let Ok(text) = std::fs::read_to_string(&owner_path)
        && let Ok(owner) = serde_json::from_str::<InstallOwner>(&text)
        && !owner.user.trim().is_empty()
        && !owner.user.eq_ignore_ascii_case(&current)
    {
        // Если профиль/папка владельца не удалены (включая PermissionDenied на чужой папке) или процесс запущен на машине — блокируем.
        let dir_missing = !owner.install_dir.is_empty()
            && matches!(
                std::fs::metadata(&owner.install_dir),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            );
        if !dir_missing || is_running_on_machine() {
            let who = owner.user.trim().to_string();
            return InstallCheck {
                can_install: false,
                error_code: "already_installed_by_other_user",
                current_user: current,
                installed_by: Some(who.clone()),
                message: format!(
                    "Domini VPN Monitor уже установлен на этом компьютере под пользователем «{who}».\n\nНа одном компьютере может работать только одна установка. Удалите приложение из-под «{who}» или войдите под этой учётной записью."
                ),
            };
        }
    }
    // Если маркер ещё не был создан старой версией, но процесс уже запущен в сессии другого пользователя:
    if is_running_on_machine() && !is_running() {
        return InstallCheck {
            can_install: false,
            error_code: "already_installed_by_other_user",
            current_user: current,
            installed_by: Some("другой пользователь".into()),
            message: "Domini VPN Monitor уже запущен на этом компьютере под другим пользователем Windows.\n\nНа одном компьютере может работать только одна установка.".into(),
        };
    }
    InstallCheck {
        can_install: true,
        error_code: "",
        current_user: current,
        installed_by: None,
        message: "Можно устанавливать.".into(),
    }
}

/// Фиксирует текущего пользователя Windows как владельца установки на этом ПК (`%ProgramData%\DominiVPNMonitor\owner.json`).
pub fn write_install_owner(dir: &Path) {
    let current = std::env::var("USERNAME").unwrap_or_default();
    if current.is_empty() {
        return;
    }
    let path = owner_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let owner = InstallOwner {
        user: current,
        install_dir: dir.display().to_string(),
        installed_at_ms: vpn_monitor::metrics::now_ms(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&owner) {
        let _ = std::fs::write(&path, json);
    }
}

/// Убирает маркер владельца при удалении приложения (только если владелец — текущий пользователь).
pub fn remove_install_owner() {
    let current = std::env::var("USERNAME").unwrap_or_default();
    let path = owner_file_path();
    if let Ok(text) = std::fs::read_to_string(&path)
        && let Ok(owner) = serde_json::from_str::<InstallOwner>(&text)
        && !owner.user.eq_ignore_ascii_case(&current)
    {
        return;
    }
    let _ = std::fs::remove_file(&path);
}

/// Просит запущенную копию закрыться и ждёт, пока она освободит место (до `timeout`).
pub fn replace_running(timeout: Duration) -> Option<Instance> {
    signal_quit();
    let start = Instant::now();
    loop {
        if let Some(i) = try_single_instance() {
            return Some(i);
        }
        if start.elapsed() > timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Есть ли сейчас копия в трее.
pub fn is_running() -> bool {
    match try_single_instance() {
        Some(i) => {
            drop(i); // закрыли хэндл — мьютекс исчез, место свободно
            false
        }
        None => true,
    }
}

pub fn signal_quit() {
    unsafe {
        let name = wide(QUIT_EVENT);
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if !h.is_null() {
            SetEvent(h);
            CloseHandle(h);
        }
    }
}

/// Поток, который ждёт сигнала «закройся» и вызывает `on_quit`. Вызывать после того, как стали единственной копией.
pub fn watch_quit(on_quit: impl FnOnce() + Send + 'static) {
    let h = unsafe {
        let name = wide(QUIT_EVENT);
        let h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return;
        }
        ResetEvent(h); // сигнал, оставшийся с прошлого раза, нам не адресован
        h as usize
    };
    std::thread::spawn(move || {
        unsafe { WaitForSingleObject(h as HANDLE, INFINITE) };
        on_quit();
    });
}

fn signal_named_event(event_name: &str, retry_ms: u64) -> bool {
    let deadline = Instant::now() + Duration::from_millis(retry_ms);
    loop {
        let sent = unsafe {
            let name = wide(event_name);
            let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
            if !h.is_null() {
                SetEvent(h);
                CloseHandle(h);
                true
            } else {
                false
            }
        };
        if sent {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Просит работающий фоновый сервис показать иконку в трее.
pub fn signal_show_tray() -> bool {
    signal_named_event(SHOW_TRAY_EVENT, 2500)
}

/// Просит работающий процесс скрыть иконку в трее (фоновый сервис остаётся работать).
pub fn signal_hide_tray() -> bool {
    signal_named_event(HIDE_TRAY_EVENT, 500)
}

/// Поток, который в цикле ждёт сигнала «покажи иконку в трее» (можно вызывать многократно за сессию).
pub fn watch_show_tray(on_show: impl Fn() + Send + 'static) {
    let h = unsafe {
        let name = wide(SHOW_TRAY_EVENT);
        let h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return;
        }
        ResetEvent(h);
        h as usize
    };
    std::thread::spawn(move || {
        loop {
            unsafe { WaitForSingleObject(h as HANDLE, INFINITE) };
            on_show();
        }
    });
}

/// Поток, который в цикле ждёт сигнала «скрой иконку в трее» (без остановки фонового сервиса).
pub fn watch_hide_tray(on_hide: impl Fn() + Send + 'static) {
    let h = unsafe {
        let name = wide(HIDE_TRAY_EVENT);
        let h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return;
        }
        ResetEvent(h);
        h as usize
    };
    std::thread::spawn(move || {
        loop {
            unsafe { WaitForSingleObject(h as HANDLE, INFINITE) };
            on_hide();
        }
    });
}

pub fn autostart_get() -> Option<String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    hkcu.open_subkey(RUN_KEY)
        .ok()?
        .get_value::<String, _>(RUN_VALUE)
        .ok()
}

pub fn autostart_set(exe: &Path) -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("автозапуск: {e}"))?;
    key.set_value(RUN_VALUE, &format!("\"{}\" --tray", exe.display()))
        .map_err(|e| format!("автозапуск: {e}"))
}

pub fn autostart_remove() -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(RUN_KEY, winreg::enums::KEY_SET_VALUE)
        .map_err(|e| format!("автозапуск: {e}"))?;
    match key.delete_value(RUN_VALUE) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("автозапуск: {e}")),
    }
}

/// Проверяет, зарегистрирован ли автозапуск фонового сервиса (всегда включён до удаления приложения).
pub fn service_autostart_get() -> Option<String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    hkcu.open_subkey(RUN_KEY)
        .ok()?
        .get_value::<String, _>(SERVICE_RUN_VALUE)
        .ok()
}

/// Регистрирует фоновый user-mode сервис без прав администратора:
/// 1) `HKCU\...\Run\DominiVPNMonitorService` = `"<exe>" --service` (гарантированный старт при входе);
/// 2) best-effort watchdog-задача Планировщика заданий Windows `DominiVPNMonitor\Service` (каждые 15 мин).
pub fn service_autostart_set(exe: &Path) -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("автозапуск сервиса: {e}"))?;
    key.set_value(
        SERVICE_RUN_VALUE,
        &format!("\"{}\" --service", exe.display()),
    )
    .map_err(|e| format!("автозапуск сервиса: {e}"))?;
    let _ = register_service_watchdog_task(exe);
    Ok(())
}

/// Удаляет автозапуск фонового сервиса и watchdog-задачу Планировщика заданий (вызывается только при удалении).
pub fn service_autostart_remove() -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(RUN_KEY, winreg::enums::KEY_SET_VALUE) {
        match key.delete_value(SERVICE_RUN_VALUE) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("автозапуск сервиса: {e}")),
        }
    }
    let _ = std::process::Command::new("schtasks")
        .args(["/Delete", "/TN", SERVICE_TASK_NAME, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Регистрирует пользовательскую watchdog-задачу в Планировщике заданий Windows (без прав администратора):
/// проверяет и при необходимости перезапускает `--service` каждые 15 минут (работает и на батарее).
fn register_service_watchdog_task(exe: &Path) -> Result<(), String> {
    let exe_escaped = xml_escape(&exe.display().to_string());
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <Repetition>
        <Interval>PT15M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{exe_escaped}</Command>
      <Arguments>--service</Arguments>
    </Exec>
  </Actions>
</Task>"#
    );
    let tmp = std::env::temp_dir().join("domini-vpn-monitor-service-task.xml");
    // schtasks /XML ожидает UTF-16LE с BOM
    let mut bytes = vec![0xFFu8, 0xFEu8];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(&tmp, bytes).map_err(|e| format!("task xml: {e}"))?;
    let out = std::process::Command::new("schtasks")
        .args([
            "/Create",
            "/TN",
            SERVICE_TASK_NAME,
            "/XML",
            &tmp.display().to_string(),
            "/F",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("schtasks: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Регистрирует приложение в «Параметры → Приложения / Установка и удаление программ» (HKCU, без прав админа).
pub fn register_uninstall(exe: &Path, dir: &Path, version: &str) -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(UNINSTALL_KEY)
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    let exe_s = exe.display().to_string();
    let dir_s = dir.display().to_string();
    let kb = std::fs::metadata(exe)
        .map(|m| (m.len() / 1024) as u32)
        .unwrap_or(8192)
        .max(1024);
    key.set_value("DisplayName", &"Domini VPN Monitor")
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("DisplayVersion", &version)
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("Publisher", &"Domini Games")
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("DisplayIcon", &format!("{exe_s},0"))
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("InstallLocation", &dir_s)
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("UninstallString", &format!("\"{exe_s}\" --uninstall"))
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value(
        "QuietUninstallString",
        &format!("\"{exe_s}\" --uninstall --quiet"),
    )
    .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value(
        "URLInfoAbout",
        &"https://gitlab.dominigames.com/vpn-monitor-public/releases/-/releases",
    )
    .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("NoModify", &1u32)
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("NoRepair", &1u32)
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    key.set_value("EstimatedSize", &kb)
        .map_err(|e| format!("uninstall реестр: {e}"))?;
    Ok(())
}

/// Убирает запись из «Установка и удаление программ» (HKCU).
pub fn unregister_uninstall() -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    match hkcu.delete_subkey_all(UNINSTALL_KEY) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("uninstall реестр: {e}")),
    }
}

/// Убирает регистрацию AUMID уведомлений из HKCU при удалении приложения.
pub fn unregister_notifications() -> Result<(), String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    match hkcu.delete_subkey_all(format!("Software\\Classes\\AppUserModelId\\{AUMID}")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("уведомления реестр: {e}")),
    }
}

/// Подтверждение удаления при запуске из «Установка и удаление программ» (`--uninstall`).
pub fn confirm_uninstall() -> bool {
    let (t, c) = (
        wide(
            "Удалить Domini VPN Monitor с этого компьютера?\n\nБудут убраны автозапуск, ярлык на рабочем столе, вход AD и папка приложения.",
        ),
        wide("Удаление Domini VPN Monitor"),
    );
    let r = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND,
        )
    };
    r == IDYES
}

/// Помечает установку удалённой: сохраняет историю (`metrics_*.json`), заявки (`jira-tickets.json`) и логи,
/// но ставит `onboarded = false` и `uninstalled = true` в `user.json`, чтобы повторная установка снова
/// запустила мастер настройки. Кэш `WebView2` и временную иконку удаляем.
pub fn mark_uninstalled(dir: &Path) {
    let mut prefs = vpn_monitor::prefs::Prefs::load(dir);
    prefs.onboarded = false;
    prefs.uninstalled = true;
    let _ = prefs.save(dir);
    let _ = std::fs::remove_file(dir.join("notify-icon.ico"));
    let _ = std::fs::remove_dir_all(dir.join("WebView2"));
}

/// Запускает скрытый `cmd` с `cwd = %TEMP%`, который после выхода процесса удаляет только исполняемые файлы
/// (`domini-vpn-monitor.exe`, `domini-vpn-monitor.old.exe`) и остатки кэша `WebView2`, сохраняя историю,
/// тикеты и настройки с пометкой `uninstalled = true`.
pub fn schedule_exe_delete(dir: &Path) {
    let exe = dir.join("domini-vpn-monitor.exe").display().to_string();
    let old = dir.join("domini-vpn-monitor.old.exe").display().to_string();
    let wv = dir.join("WebView2").display().to_string();
    let script = format!(
        "for /l %i in (1,1,10) do (ping -n 2 127.0.0.1 >nul & del /f /q \"{exe}\" \"{old}\" 2>nul & rmdir /s /q \"{wv}\" 2>nul & if not exist \"{exe}\" exit /b 0)"
    );
    let _ = std::process::Command::new("cmd")
        .current_dir(std::env::temp_dir())
        .args(["/c", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

/// Запускает exe отдельным процессом без консоли.
pub fn spawn_detached(exe: &Path, args: &[&str]) -> Result<(), String> {
    std::process::Command::new(exe)
        .args(args)
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("запуск {}: {e}", exe.display()))
}

const SHORTCUT: &str = "Domini VPN Monitor.lnk";
/// Ярлык в меню Пуск Windows (Programs): индексируется поиском Windows по `domini`, `vpn`, `впн`, `монитор` (#68).
const START_MENU_SHORTCUT: &str = "Domini VPN Monitor (ВПН Монитор).lnk";

/// PowerShell-строка в одинарных кавычках.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn powershell(script: &str) -> Result<(), String> {
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("powershell: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(300)
            .collect())
    }
}

/// Ярлык «Domini VPN Monitor» на рабочем столе: открывает окно (`--open`), а если приложение не запущено —
/// запускает его. Рабочий стол — как его видит Windows (в т. ч. перенесённый в OneDrive).
pub fn desktop_shortcut(exe: &Path) -> Result<(), String> {
    let exe_s = exe.display().to_string();
    let dir = exe
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let script = format!(
        "$d=[Environment]::GetFolderPath('Desktop'); \
         $s=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $d {lnk})); \
         $s.TargetPath={exe}; $s.Arguments='--open'; $s.WorkingDirectory={dir}; \
         $s.IconLocation={icon}; $s.Description='Состояние VPN в офис и в мир'; $s.Save()",
        lnk = ps_quote(SHORTCUT),
        exe = ps_quote(&exe_s),
        dir = ps_quote(&dir),
        icon = ps_quote(&format!("{exe_s},0")),
    );
    powershell(&script)
}

pub fn desktop_shortcut_remove() -> Result<(), String> {
    powershell(&format!(
        "$p=Join-Path ([Environment]::GetFolderPath('Desktop')) {}; if (Test-Path $p) {{ Remove-Item $p }}",
        ps_quote(SHORTCUT)
    ))
}

/// Ярлык в меню Пуск (`%APPDATA%\Microsoft\Windows\Start Menu\Programs`), чтобы приложение находилось
/// в поиске Windows по `domini`, `vpn`, `monitor`, `впн`, `монитор` и `домини` (#68).
pub fn start_menu_shortcut(exe: &Path) -> Result<(), String> {
    let exe_s = exe.display().to_string();
    let dir = exe
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let script = format!(
        "$d=[Environment]::GetFolderPath('Programs'); \
         $s=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $d {lnk})); \
         $s.TargetPath={exe}; $s.Arguments='--open'; $s.WorkingDirectory={dir}; \
         $s.IconLocation={icon}; $s.Description='Domini VPN Monitor — ВПН Монитор Домини: состояние VPN в офис и в мир'; $s.Save()",
        lnk = ps_quote(START_MENU_SHORTCUT),
        exe = ps_quote(&exe_s),
        dir = ps_quote(&dir),
        icon = ps_quote(&format!("{exe_s},0")),
    );
    powershell(&script)
}

pub fn start_menu_shortcut_remove() -> Result<(), String> {
    powershell(&format!(
        "$p=Join-Path ([Environment]::GetFolderPath('Programs')) {}; if (Test-Path $p) {{ Remove-Item $p }}",
        ps_quote(START_MENU_SHORTCUT)
    ))
}

/// Ярлык и `--open`: если фоновый сервис уже работает — показать иконку в трее; если не запущен — запустить с иконкой в трее.
pub fn open_or_start(exe: &Path) {
    if is_running() {
        let _ = signal_show_tray();
        return;
    }
    let _ = spawn_detached(exe, &["--tray"]);
}

/// Открывает файл или папку программой по умолчанию.
pub fn open(path: &Path) {
    let _ = std::process::Command::new("explorer")
        .arg(path)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

/// Открывает адрес браузером по умолчанию.
pub fn open_url(url: &str) {
    let _ = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

pub fn open_in_notepad(path: &Path) {
    let _ = std::process::Command::new("notepad").arg(path).spawn();
}

pub fn message(title: &str, text: &str, warning: bool) {
    let (t, c) = (wide(text), wide(title));
    let icon = if warning {
        MB_ICONWARNING
    } else {
        MB_ICONINFORMATION
    };
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_OK | icon | MB_SETFOREGROUND,
        )
    };
}

pub fn attach_console() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_UNKNOWN, GetFileType};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE};
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        // Если stdout уже перенаправлен в pipe/файл (вызов из CLI-утилиты / subprocess / `|`),
        // AttachConsole вызывать нельзя — он перезапишет перенаправленный хэндл консолью.
        if !h.is_null() && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN {
            return;
        }
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

/// «Windows 11 Pro 24H2 (сборка 26100)» из реестра.
pub fn os_version() -> String {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion") else {
        return String::new();
    };
    let get = |n: &str| k.get_value::<String, _>(n).unwrap_or_default();
    let build = get("CurrentBuild");
    let mut product = get("ProductName");
    // в реестре Windows 11 до сих пор пишет «Windows 10»
    if build.parse::<u32>().unwrap_or(0) >= 22000 {
        product = product.replace("Windows 10", "Windows 11");
    }
    format!("{product} {} (сборка {build})", get("DisplayVersion"))
}

/// AppUserModelID для уведомлений Windows (без него непакетное приложение не может их показывать).
pub const AUMID: &str = "DominiGames.VPNMonitor";

/// Регистрирует приложение для уведомлений: имя «Domini VPN» и значок (так делает Windows App SDK для
/// непакетных приложений — ключ в HKCU\Software\Classes\AppUserModelId).
pub fn register_notifications(dir: &Path) -> Result<(), String> {
    let icon = dir.join("notify-icon.ico");
    let px = vpn_monitor::icon::render(
        vpn_monitor::score::Badge::Unknown,
        vpn_monitor::score::Color::Gray,
        false,
    );
    let img = ico::IconImage::from_rgba_data(vpn_monitor::icon::SIZE, vpn_monitor::icon::SIZE, px);
    let mut dir_ico = ico::IconDir::new(ico::ResourceType::Icon);
    dir_ico.add_entry(ico::IconDirEntry::encode(&img).map_err(|e| e.to_string())?);
    let f = std::fs::File::create(&icon).map_err(|e| format!("{}: {e}", icon.display()))?;
    dir_ico.write(f).map_err(|e| e.to_string())?;
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(format!("Software\\Classes\\AppUserModelId\\{AUMID}"))
        .map_err(|e| format!("уведомления: {e}"))?;
    key.set_value("DisplayName", &"Domini VPN")
        .map_err(|e| format!("уведомления: {e}"))?;
    key.set_value("IconUri", &icon.display().to_string())
        .map_err(|e| format!("уведомления: {e}"))?;
    Ok(())
}

/// Уведомление Windows со ссылкой (v0.9): кнопка «Открыть» и клик по уведомлению открывают ссылку (только https).
pub fn toast_link(title: &str, body: &str, link: Option<&str>) -> Result<(), String> {
    let Some(url) = link
        .filter(|u| u.starts_with("https://"))
        .map(str::to_string)
    else {
        return toast(title, body);
    };
    let u2 = url.clone();
    tauri_winrt_notification::Toast::new(AUMID)
        .title(title)
        .text1(body)
        .add_button("Открыть", &url)
        .on_activated(move |action| {
            let target = action
                .filter(|a| a.starts_with("https://"))
                .unwrap_or_else(|| u2.clone());
            open_url(&target);
            Ok(())
        })
        .duration(tauri_winrt_notification::Duration::Long)
        .show()
        .map_err(|e| format!("уведомление: {e:?}"))
}

/// Уведомления VPN Monitor в Windows (v0.9.1): `""` — включены; иначе почему выключены — для подсказки «включите».
/// «Не беспокоить» (Focus Assist) Windows приложениям не сообщает — о нём подсказка в окне после тестового уведомления.
pub fn notifications_blocked() -> &'static str {
    use windows::UI::Notifications::{NotificationSetting, ToastNotificationManager};
    let Ok(n) =
        ToastNotificationManager::CreateToastNotifierWithId(&windows::core::HSTRING::from(AUMID))
    else {
        return "";
    };
    match n.Setting() {
        Ok(NotificationSetting::DisabledForApplication) => "app",
        Ok(NotificationSetting::DisabledForUser) => "user",
        Ok(NotificationSetting::DisabledByGroupPolicy) => "policy",
        _ => "",
    }
}

/// Открыть настройки уведомлений Windows (Параметры → Система → Уведомления).
pub fn open_notification_settings() {
    let _ = std::process::Command::new("explorer")
        .arg("ms-settings:notifications")
        .spawn();
}

/// Показывает уведомление Windows.
pub fn toast(title: &str, body: &str) -> Result<(), String> {
    tauri_winrt_notification::Toast::new(AUMID)
        .title(title)
        .text1(body)
        .duration(tauri_winrt_notification::Duration::Short)
        .show()
        .map_err(|e| format!("уведомление: {e:?}"))
}
