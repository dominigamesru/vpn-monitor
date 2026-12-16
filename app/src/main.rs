//! VPN Monitor — точка входа.
//!
//! Режимы (R1.3–R1.4):
//! - без аргументов (двойной клик) — режим установки;
//! - `--quiet` — тихая установка без диалогов и без авто-раскрытия окна мастера;
//! - `--setup-schema` — JSON-схема всех параметров мастера (`schema: 1`) и текущих значений (без секретов);
//! - `--setup [--stdin | --config <file> | --login <user> --password-stdin ...]` — тихая установка/настройка мастера;
//! - `--service` — режим фонового сервиса без иконки в трее (`--replace`);
//! - `--tray` — режим трея (`--replace`, `--first-run`, `--quiet`);
//! - `--open` — ярлык на рабочем столе: показать иконку в трее (если сервис уже работает) или запустить трей;
//! - `--check` — одна проверка с выводом в консоль и в лог (для отладки);
//! - `--version`.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod api;
#[cfg(windows)]
mod app;
#[cfg(windows)]
mod flyout;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod win;

use vpn_monitor::{
    VERSION, error, info, log, monitor::Monitor, secrets::Secrets, settings::Settings,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |f: &str| args.iter().any(|a| a == f);

    if has("--version") || has("-V") {
        attach_console();
        println!("vpn-monitor {VERSION}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        return;
    }

    if has("--help") || has("-h") || has("/?") {
        attach_console();
        print_cli_help();
        let _ = std::io::Write::flush(&mut std::io::stdout());
        return;
    }

    if has("--setup-schema") {
        attach_console();
        let embedded = Settings::embedded();
        let dir = embedded.install_dir();
        let (settings, _) = Settings::load(&dir);
        let prefs = vpn_monitor::prefs::Prefs::load(&dir);
        let ad_login = vpn_monitor::creds::load_ad_login();
        let doc = vpn_monitor::setup::schema_doc(&settings, &prefs, ad_login.as_deref());
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        let _ = std::io::Write::flush(&mut std::io::stdout());
        return;
    }

    if has("--setup") {
        attach_console();
        let code = run_setup_cli(&args);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let _ = std::io::Write::flush(&mut std::io::stderr());
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }

    let embedded = Settings::embedded();
    let dir = embedded.install_dir();
    std::panic::set_hook(Box::new(|p| {
        let msg = p.to_string();
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        error!("panic", "{msg}\n{bt}");
        vpn_monitor::telemetry::capture_panic(&msg, &bt);
    }));

    if has("--check") {
        attach_console();
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or(dir);
        let (settings, src) = Settings::load(&dir);
        log::init(&dir.join("vpn-monitor.log"), true);
        log_start("check", &dir, &src);
        let mut m = Monitor::new(settings, secrets_path(&dir));
        let snap = m.run_check(true);
        match vpn_monitor::net::geo_direct() {
            Ok(g) => info!(
                "geo",
                "местоположение (физ. канал): {}, {} (IP={}, ASN={})",
                g.city,
                g.country_code,
                g.ip,
                g.asn
            ),
            Err(e) => vpn_monitor::warn!("geo", "город не определён: {e}"),
        }
        println!();
        println!(
            "Итог: {} {:?} — {}",
            snap.verdict.color.ru(),
            snap.verdict.badge,
            snap.verdict.explain
        );
        if let Some(p) = log::path() {
            println!("Лог: {}", p.display());
        }
        return;
    }

    #[cfg(windows)]
    {
        if has("--check-install") {
            attach_console();
            let chk = win::check_install_allowed();
            println!(
                "{}",
                serde_json::json!({
                    "ok": chk.can_install,
                    "can_install": chk.can_install,
                    "error_code": chk.error_code,
                    "current_user": chk.current_user,
                    "installed_by": chk.installed_by,
                    "message": chk.message,
                })
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if !chk.can_install {
                std::process::exit(3);
            }
            return;
        }
        let quiet = has("--quiet") || has("-q");
        if has("--uninstall") {
            install::uninstall_cli(quiet);
        } else if has("--service") || has("--daemon") {
            app::run(app::StartMode::Service, has("--replace"), false, true);
        } else if has("--tray") {
            app::run(
                app::StartMode::Tray,
                has("--replace"),
                has("--first-run"),
                quiet,
            );
        } else if has("--open") {
            // ярлык на рабочем столе: окно запущенного приложения или запуск
            if let Ok(me) = std::env::current_exe() {
                win::open_or_start(&me);
            }
        } else {
            if let Some(unknown) = args
                .iter()
                .find(|a| !matches!(a.as_str(), "--quiet" | "-q" | "--no-start"))
            {
                attach_console();
                eprintln!("Неизвестный аргумент: {unknown}. Запустите с --help для списка команд.");
                let _ = std::io::Write::flush(&mut std::io::stderr());
                std::process::exit(2);
            }
            let start_tray = !has("--no-start");
            if quiet {
                attach_console();
            }
            let chk = win::check_install_allowed();
            if !chk.can_install {
                if quiet {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "can_install": false,
                            "error_code": chk.error_code,
                            "installed_by": chk.installed_by,
                            "error": chk.message,
                        })
                    );
                    std::process::exit(3);
                } else {
                    win::message(
                        "Domini VPN Monitor — уже установлен на этом компьютере",
                        &chk.message,
                        true,
                    );
                    std::process::exit(3);
                }
            }
            match install::run(quiet, start_tray) {
                Ok(exe) => {
                    let _ = vpn_monitor::creds::load_or_create_api_token(&dir);
                    if quiet {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "installed": true,
                                "install_dir": dir.display().to_string(),
                                "exe": exe.display().to_string(),
                                "api_token_file": dir.join(vpn_monitor::creds::API_TOKEN_FILE).display().to_string(),
                                "started": start_tray,
                                "quiet": true
                            })
                        );
                    }
                }
                Err(e) => {
                    if quiet {
                        eprintln!("{}", serde_json::json!({"ok": false, "error": e}));
                        std::process::exit(1);
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "Трей и установка — только Windows. Здесь доступны --setup-schema, --setup, --check и --version."
        );
        std::process::exit(2);
    }
}

fn print_cli_help() {
    println!(
        "Domini VPN Monitor {VERSION}

Использование:
  domini-vpn-monitor.exe                         Установить и запустить трей с мастером
  domini-vpn-monitor.exe --check-install         Проверить, можно ли установить под текущим пользователем (JSON, код 0/3)
  domini-vpn-monitor.exe --quiet [--no-start]    Тихая установка без окон и без всплывающего мастера
  domini-vpn-monitor.exe --setup-schema          JSON-схема всех параметров мастера (schema: 1) и текущие значения
  domini-vpn-monitor.exe --setup [ОПЦИИ]         Программная настройка мастера (установит, если нужно)
  domini-vpn-monitor.exe --service [--replace]   Запуск фонового сервиса без иконки в трее (с автообновлением)
  domini-vpn-monitor.exe --tray [--quiet]        Показать иконку в трее поверх сервиса (или запустить сервис с треем)
  domini-vpn-monitor.exe --check                 Разовая проверка с выводом в консоль и лог
  domini-vpn-monitor.exe --uninstall [--quiet]   Удаление приложения
  domini-vpn-monitor.exe --version               Показать версию
  domini-vpn-monitor.exe --help                  Показать эту справку

Опции --setup:
  --stdin                  Прочитать JSON-конфиг из stdin (включая поле password)
  --config <путь>          Прочитать JSON-конфиг из файла
  --login <user>           Логин AD (пароль передавать строго через --password-stdin или JSON --stdin)
  --password-stdin         Прочитать пароль AD из stdin (как docker login --password-stdin)
  --skip-login-check       Сохранить логин/пароль AD без сетевой проверки
  --no-start               Не запускать трей после установки/настройки
  --quiet                  Подавить диалоги и авто-открытие окна мастера

Токен локального API и MCP: %LOCALAPPDATA%\\DominiVPNMonitor\\api.token (Authorization: Bearer <token>)"
    );
}

/// CLI-режим `--setup`: тихая установка (если запущен не из папки установки), применение настроек мастера,
/// вход AD (с проверкой и сохранением при недоступном офисе + предупреждение) и запуск трея без окна мастера.
fn run_setup_cli(args: &[String]) -> i32 {
    use std::io::Read;
    use zeroize::Zeroize;

    let read_file = |p: &str| {
        std::fs::read_to_string(p).map_err(|e| format!("не прочитать файл конфигурации {p}: {e}"))
    };
    let read_stdin = || {
        let mut s = String::new();
        std::io::stdin()
            .take(256 * 1024)
            .read_to_string(&mut s)
            .map_err(|e| format!("не прочитать stdin: {e}"))?;
        Ok(s)
    };

    let mut parsed = match vpn_monitor::setup::parse_cli_args_with(args, &read_file, &read_stdin) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", serde_json::json!({"ok": false, "error": e}));
            return 1;
        }
    };

    let embedded = Settings::embedded();
    let dir = embedded.install_dir();
    let _ = std::fs::create_dir_all(&dir);
    log::init(&dir.join("vpn-monitor.log"), false);
    log_start("setup", &dir, "cli");

    #[cfg(windows)]
    {
        let chk = win::check_install_allowed();
        if !chk.can_install {
            eprintln!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "can_install": false,
                    "error_code": chk.error_code,
                    "installed_by": chk.installed_by,
                    "error": chk.message,
                })
            );
            return 3;
        }
    }

    #[cfg(windows)]
    let (installed_now, target_exe) = if !install::is_running_from_install_dir(&dir) {
        match install::install_files_only(&dir) {
            Ok(exe) => (true, exe),
            Err(e) => {
                error!("setup", "ошибка установки: {e}");
                eprintln!("{}", serde_json::json!({"ok": false, "error": e}));
                return 1;
            }
        }
    } else {
        (false, dir.join(install::STABLE_EXE))
    };
    #[cfg(not(windows))]
    let (installed_now, target_exe) = (false, dir.join("domini-vpn-monitor"));

    let (settings, _) = Settings::load(&dir);
    let world_catalog_ids: Vec<String> = settings
        .targets
        .iter()
        .filter(|t| {
            t.enabled
                && t.role == vpn_monitor::settings::Role::World
                && !t.id.starts_with("custom_")
        })
        .map(|t| t.id.clone())
        .collect();

    let mut prefs = vpn_monitor::prefs::Prefs::load(&dir);
    let apply_rep =
        vpn_monitor::setup::apply_to_prefs(&mut prefs, &parsed.input, &world_catalog_ids);
    if let Err(e) = prefs.save(&dir) {
        error!("setup", "не сохранить user.json: {e}");
        eprintln!("{}", serde_json::json!({"ok": false, "error": e}));
        return 1;
    }

    let mut warnings = apply_rep.warnings;
    let mut login_report: Option<vpn_monitor::login::SetupLoginResult> = None;
    if let Some(ref user) = parsed.input.login {
        let user_clean = user.trim();
        if !user_clean.is_empty() {
            if let Some(mut pass) = parsed.input.password.take() {
                let lr = vpn_monitor::login::login_for_setup(
                    &settings,
                    user_clean,
                    &pass,
                    parsed.skip_login_check,
                );
                pass.zeroize();
                if let Some(w) = &lr.warning {
                    warnings.push(w.clone());
                }
                login_report = Some(lr);
            } else {
                warnings.push(
                    "Передан login без пароля — вход AD не менялся (передайте пароль через --password-stdin или в JSON через --stdin)."
                        .into(),
                );
            }
        }
    }

    #[cfg(windows)]
    let started = if parsed.no_start {
        false
    } else {
        match win::spawn_detached(&target_exe, &["--tray", "--replace", "--quiet"]) {
            Ok(()) => true,
            Err(e) => {
                warnings.push(format!("Не удалось запустить трей после настройки: {e}"));
                false
            }
        }
    };
    #[cfg(not(windows))]
    let started = {
        let _ = &target_exe;
        false
    };

    info!(
        "setup",
        "настройка завершена (schema={}, installed={}, onboarded={}, applied={}, warnings={})",
        apply_rep.schema_used,
        installed_now,
        prefs.onboarded,
        apply_rep.applied.join(","),
        warnings.len()
    );

    let _ = vpn_monitor::creds::load_or_create_api_token(&dir);
    let out = serde_json::json!({
        "ok": true,
        "schema": apply_rep.schema_used,
        "app_version": VERSION,
        "installed": installed_now,
        "install_dir": dir.display().to_string(),
        "api_token_file": dir.join(vpn_monitor::creds::API_TOKEN_FILE).display().to_string(),
        "started": started,
        "onboarded": prefs.onboarded,
        "applied": apply_rep.applied,
        "warnings": warnings,
        "login": login_report,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    0
}

pub fn secrets_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("secrets.env")
}

/// Шапка лога при старте: всё, что нужно, чтобы по логу понять окружение. Без секретов.
pub fn log_start(mode: &str, dir: &std::path::Path, settings_src: &str) {
    info!("start", "==== VPN Monitor {VERSION}, режим {mode} ====");
    info!(
        "start",
        "exe: {}",
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    );
    info!(
        "start",
        "аргументы: {:?}",
        std::env::args().skip(1).collect::<Vec<_>>()
    );
    info!(
        "start",
        "ОС: {} {} · компьютер: {} · пользователь: {}",
        std::env::consts::OS,
        os_version(),
        std::env::var("COMPUTERNAME").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    info!("start", "папка: {}", dir.display());
    info!("start", "настройки: {settings_src}");
    info!(
        "start",
        "секреты ({}): {}",
        secrets_path(dir).display(),
        Secrets::load(&secrets_path(dir)).describe()
    );
    let proxies: Vec<String> = [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
    ]
    .iter()
    .filter_map(|k| {
        std::env::var(k)
            .ok()
            .map(|v| format!("{k}={}", vpn_monitor::net::sanitize_url(&v)))
    })
    .collect();
    info!(
        "start",
        "прокси из окружения: {}",
        if proxies.is_empty() {
            "нет".into()
        } else {
            proxies.join(" ")
        }
    );
}

#[cfg(windows)]
fn os_version() -> String {
    win::os_version()
}
#[cfg(not(windows))]
fn os_version() -> String {
    String::new()
}

fn attach_console() {
    #[cfg(windows)]
    win::attach_console();
}
