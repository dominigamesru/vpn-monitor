//! VPN Monitor — точка входа.
//!
//! Режимы (R1.3–R1.4):
//! - без аргументов (двойной клик) — режим установки;
//! - `--tray` — режим трея; `--tray --replace` — то же, предварительно закрыв запущенную копию (после обновления);
//!   `--tray --first-run` — после установки: если нет входа, открыть окно на вкладке входа;
//! - `--open` — ярлык на рабочем столе: открыть окно (не запущено — запустить трей и открыть);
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
        if has("--uninstall") {
            install::uninstall_cli(has("--quiet"));
        } else if has("--tray") {
            app::run(has("--replace"), has("--first-run"));
        } else if has("--open") {
            // ярлык на рабочем столе: окно запущенного приложения или запуск
            if let Ok(me) = std::env::current_exe() {
                win::open_or_start(&me);
            }
        } else {
            install::run();
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("Трей и установка — только Windows. Здесь доступны --check и --version.");
        std::process::exit(2);
    }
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
