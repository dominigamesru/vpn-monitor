//! Режим трея: иконка-светофор, меню со срезом, проверки по расписанию и по левому клику, обновление,
//! запись метрик, локальный API и окно в браузере (`api.rs`).

use crate::win;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use vpn_monitor::metrics::{Meta, Record, Store};
use vpn_monitor::monitor::{Monitor, Snapshot};
use vpn_monitor::probe::{Fail, ProbeResult};
use vpn_monitor::score::{Badge, Color};
use vpn_monitor::settings::{Role, Settings};
use vpn_monitor::{VERSION, error, icon, info, log, update, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    /// Фоновый user-mode сервис без иконки в трее (всегда работает и автообновляется).
    Service,
    /// Запуск с иконкой в трее (или показ иконки поверх уже работающего сервиса).
    Tray,
}

enum UserEvent {
    Tray(TrayIconEvent),
    Menu(MenuEvent),
    Checking,
    Snapshot(Box<Snapshot>),
    LatestVersion(String),
    UpdateError(String),
    RestartInto(PathBuf),
    /// Показать иконку в трее (при сигнале от `--open` или `--tray` поверх работающего сервиса).
    ShowTray,
    /// Скрыть только иконку в трее (фоновый сервис продолжает работать).
    HideTray,
    /// Полное завершение процесса (обновление `--replace`, переустановка, `--uninstall`).
    Quit,
    /// Сообщение страницы меню (`h:520`, `hide`, `history`, `quit`), v0.5.
    FlyoutIpc(String),
}

pub enum Cmd {
    CheckNow,
    /// 0.9.9: микроджоба — офис или интернет вернулся: полная проверка (не «по клику»).
    Recheck,
    /// 0.9.9: микроджоба — цель снова отвечает: перепроверить только её.
    CheckTargets(Vec<String>),
}

/// Статус проверки членства пользователя AD в группе администраторов (`AG_vpn-monitor-admins`) через LDAP.
/// Хранится только в памяти процесса (не в `user.json`, ADR 0022).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AdminStatus {
    pub is_admin: bool,
    pub checked_at_ms: Option<i64>,
    pub login: Option<String>,
    pub error: Option<String>,
}

/// Состояние, общее для трея, проверок, обновления и API.
pub struct Shared {
    pub settings: Settings,
    pub dir: PathBuf,
    pub snapshot: Option<Snapshot>,
    pub checking: bool,
    pub latest: Option<String>,
    pub update_error: Option<String>,
    pub store: Store,
    /// 0.15.6: журнал критичных проблем (`issues.json`, до 90 дней, ADR 0024).
    pub issues: vpn_monitor::issues::IssueStore,
    pub api_url: Option<String>,
    pub api_error: Option<String>,
    pub diag: Option<serde_json::Value>,
    pub diag_running: bool,
    /// Выбор сотрудника: вид меню, канал, пауза, уведомления (user.json; до 0.5.3 — prefs.json), v0.5.
    pub prefs: vpn_monitor::prefs::Prefs,
    /// Реальный город и страна (ISO-2) без VPN (по физическому каналу / последней проверке без VPN).
    pub city: Option<String>,
    pub country_code: Option<String>,
    pub geo_net_fp: String,
    /// Текущий город и страна выхода под VPN (пусто, когда VPN выключен).
    pub vpn_city: Option<String>,
    pub vpn_country_code: Option<String>,
    pub vpn_geo_key: String,
    pub vpn_geo_at: Option<std::time::Instant>,
    /// Удалённые настройки (v0.7): номер версии настроек (растёт при каждом применении office.json), какие ключи
    /// пришли из office.json и когда применены.
    pub settings_rev: u64,
    pub office_keys: Option<Vec<String>>,
    pub office_at: Option<i64>,
    pub city_at: Option<std::time::Instant>,
    /// Сообщения админов к показу (v0.9) и последний разобранный файл (для пересчёта после «Закрыть»).
    pub announce: Vec<vpn_monitor::announce::Shown>,
    pub announce_file: vpn_monitor::announce::File,
    /// 0.9.8: когда следующая проверка по расписанию (мс UNIX).
    pub next_check_ms: Option<i64>,
    /// 0.9.8: «Поставить сейчас» — ставить, даже если проверки на паузе; идёт установка (для плашки).
    pub install_now: bool,
    /// 0.9.9: микроджобы — лёгкие проверки частей, которые не ответили.
    pub jobs: vpn_monitor::jobs::Jobs,
    /// 0.9.9: следующая проверка — по «Обновить» в «Подключении по сервисам»: не ответившим — уведомляющие джобы.
    pub watch_next: bool,
    /// Диагностика безопасности ПК (антивирус, CFA, BitLocker, брандмауэр, обновления Windows), проверяется раз в сутки.
    pub security: Option<vpn_monitor::security::SecurityReport>,
    pub security_checking: bool,
    /// 0.13.0: быстрая диагностика «что изменилось» (работало → перестало) по локальной истории.
    pub what_changed: Option<vpn_monitor::advice::ChangeDiff>,
    /// 0.14.0: сколько минут подряд длится текущая не-зелёная просадка (для порога 30 мин перед советом звать поддержку).
    pub degraded_for_min: u64,
    /// 0.14.0: статус прав администратора (только в памяти, проверяется через LDAP).
    pub admin: AdminStatus,
    /// 0.14.0: разобранные пакеты диагностики в текущей сессии `#admin` (только в памяти, до 20 штук).
    pub admin_bundles: Vec<vpn_monitor::bundle::ParsedBundle>,
    /// Активна ли сейчас иконка в системном трее (`false` в headless `--service` режиме).
    pub tray_visible: bool,
}

pub type SharedRef = Arc<Mutex<Shared>>;

pub fn lock(s: &SharedRef) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// Подмешивает пользовательские цели (`user.json → custom_targets`) в runtime `settings.targets` без изменения
/// встроенного `settings.json` и поднимает `settings_rev`, чтобы поток проверок подхватил их автоматически.
pub fn sync_custom_targets(sh: &mut Shared) {
    sh.settings.targets.retain(|t| !t.id.starts_with("custom_"));
    sh.settings
        .targets
        .extend(vpn_monitor::prefs::custom_to_settings_targets(
            &sh.prefs.custom_targets,
        ));
    sh.settings_rev += 1;
}

struct Ui {
    tray: TrayIcon,
    title: MenuItem,
    status: MenuItem,
    targets: Vec<(String, MenuItem)>,
    internet: MenuItem,
    stability: MenuItem,
    updated: MenuItem,
    check_now: MenuItem,
    open_window: MenuItem,
    open_log: MenuItem,
    open_dir: MenuItem,
    autostart: CheckMenuItem,
    version: MenuItem,
    quit: MenuItem,
    checking: bool,
    paused: bool,
    /// Режим мастера настройки (до завершения показываем логотип Domini в трее).
    wizard: bool,
    last: Option<Snapshot>,
    latest: Option<String>,
    update_error: Option<String>,
}

pub fn run(mode: StartMode, replace: bool, first_run: bool, quiet: bool) {
    let embedded = Settings::embedded();
    let dir = embedded.install_dir();
    log::init(&dir.join("vpn-monitor.log"), false);
    let (base_settings, src) = Settings::load(&dir);
    crate::log_start(
        if mode == StartMode::Service {
            "сервис"
        } else {
            "трей"
        },
        &dir,
        &src,
    );
    // удалённые настройки (v0.7): последняя скачанная копия office.json — сразу, до сети
    let (settings, office_keys) = match std::fs::read_to_string(dir.join(vpn_monitor::office::FILE))
    {
        Ok(text) => match vpn_monitor::office::apply(&base_settings, &text) {
            Ok((s, keys)) => {
                info!(
                    "office",
                    "удалённые настройки из копии: {}",
                    keys.join(", ")
                );
                (s, Some(keys))
            }
            Err(e) => {
                warn!("office", "копия удалённых настроек не применена: {e}");
                (base_settings.clone(), None)
            }
        },
        Err(_) => (base_settings.clone(), None),
    };

    let instance = if replace {
        win::replace_running(Duration::from_secs(15))
    } else {
        win::try_single_instance()
    };
    let Some(_instance) = instance else {
        if mode == StartMode::Tray {
            let shown = win::signal_show_tray();
            info!(
                "tray",
                "фоновый сервис уже запущен — сигнал показать иконку в трее ({shown})"
            );
        } else {
            info!("service", "фоновый сервис уже запущен — выхожу");
        }
        return;
    };
    let _global_machine_lock = win::try_global_machine_lock();
    win::write_install_owner(&dir);
    // Переход на постоянный путь: версии до 0.5.4 ставят обновление в `vpn-monitor-X.Y.Z.exe`. Запущены из папки
    // установки под таким именем — копируем себя в `vpn-monitor.exe`, переносим автозапуск и перезапускаемся оттуда
    // (иконка в трее у Windows привязана к пути exe).
    if let Ok(me) = std::env::current_exe() {
        let name = me
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let in_install = me.parent().is_some_and(|p| p == dir.as_path());
        if in_install && name != crate::install::STABLE_EXE {
            match crate::install::place_exe(&me, &dir, crate::install::Place::Copy) {
                Ok(stable) => {
                    info!("tray", "перехожу на постоянный путь {}", stable.display());
                    if let Err(e) = win::autostart_set(&stable) {
                        error!("tray", "автозапуск: {e}");
                    }
                    if let Err(e) = win::desktop_shortcut(&stable) {
                        warn!("tray", "ярлык на рабочем столе: {e}");
                    }
                    match win::spawn_detached(&stable, &["--tray", "--replace"]) {
                        Ok(()) => return,
                        Err(e) => error!(
                            "tray",
                            "не запустить {}: {e} — работаю отсюда",
                            stable.display()
                        ),
                    }
                }
                Err(e) => error!("tray", "{e} — работаю из {name}"),
            }
        }
        crate::install::cleanup_old_exes(&dir, &me);
        // Поддерживаем автозапуск фонового сервиса (и после автообновления со старых версий ≤ 0.18.1).
        if let Err(e) = win::service_autostart_set(&me) {
            warn!("service", "автозапуск фонового сервиса: {e}");
        }
        // Поддерживаем ярлык в меню Пуск для поиска Windows (в т. ч. после автообновления, #68).
        if let Err(e) = win::start_menu_shortcut(&me) {
            warn!("tray", "ярлык в меню Пуск: {e}");
        }
        // Поддерживаем актуальную запись в «Установка и удаление программ» (и после автообновления тоже).
        if let Err(e) = win::register_uninstall(&me, &dir, VERSION) {
            warn!("tray", "запись в «Установка и удаление программ»: {e}");
        }
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    {
        let p = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Tray(e));
        }));
        let p = proxy.clone();
        MenuEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Menu(e));
        }));
        let p = proxy.clone();
        win::watch_quit(move || {
            let _ = p.send_event(UserEvent::Quit);
        });
        let p = proxy.clone();
        win::watch_show_tray(move || {
            let _ = p.send_event(UserEvent::ShowTray);
        });
        let p = proxy.clone();
        win::watch_hide_tray(move || {
            let _ = p.send_event(UserEvent::HideTray);
        });
    }

    let meta = Meta {
        computer: std::env::var("COMPUTERNAME").unwrap_or_default(),
        user: std::env::var("USERNAME").unwrap_or_default(),
        version: VERSION.into(),
        login: vpn_monitor::creds::load_ad_login().unwrap_or_default(),
        period: String::new(),
    };
    let store = Store::open(&dir, meta);
    if let Err(e) = win::register_notifications(&dir) {
        warn!("notify", "уведомления не зарегистрированы: {e}");
    }
    info!(
        "metrics",
        "история: {} проверок из metrics_7d.json",
        store.records.len()
    );
    let mut prefs = vpn_monitor::prefs::Prefs::load(&dir);
    let secrets_init = vpn_monitor::secrets::Secrets::load(&crate::secrets_path(&dir));
    let has_creds_init =
        secrets_init.ad_login().is_some() || secrets_init.get("CONFLUENCE_TOKEN").is_some();
    let has_history_init = !store.records.is_empty();
    // Миграция существующих копий (автообновление): если вход AD или история уже есть — мастер не включаем,
    // КРОМЕ случая явного удаления (`prefs.uninstalled == true`), когда история сохранена, но мастер нужен заново.
    if !prefs.onboarded && !prefs.uninstalled && (has_creds_init || has_history_init) {
        prefs.onboarded = true;
        let _ = prefs.save(&dir);
        info!("tray", "существующая установка — мастер настройки пропущен");
    }
    let wizard_initial = !prefs.onboarded;
    let mut auto_show_pending = wizard_initial && !quiet;
    if wizard_initial && quiet {
        info!(
            "tray",
            "тихий запуск (--quiet): окно мастера не раскрываю автоматически"
        );
    }
    let mut settings = settings;
    settings.targets.retain(|t| !t.id.starts_with("custom_"));
    settings
        .targets
        .extend(vpn_monitor::prefs::custom_to_settings_targets(
            &prefs.custom_targets,
        ));
    let issues = vpn_monitor::issues::IssueStore::open(
        &dir,
        &store.records,
        &settings.thresholds,
        vpn_monitor::metrics::now_ms(),
    );
    info!(
        "issues",
        "журнал критичных проблем: {} эпизодов ({})",
        issues.issues.len(),
        vpn_monitor::issues::ISSUES_FILE
    );
    let init_fp = vpn_monitor::netctx::current().fingerprint;
    let cached_geo = (!init_fp.is_empty())
        .then(|| prefs.geo_cache.get(&init_fp).cloned())
        .flatten()
        .or_else(|| prefs.last_real_geo.clone());
    let shared: SharedRef = Arc::new(Mutex::new(Shared {
        settings: settings.clone(),
        dir: dir.clone(),
        snapshot: None,
        city: cached_geo.as_ref().map(|g| g.city.clone()),
        country_code: cached_geo
            .as_ref()
            .filter(|g| !g.country_code.is_empty())
            .map(|g| g.country_code.clone()),
        geo_net_fp: init_fp,
        vpn_city: None,
        vpn_country_code: None,
        vpn_geo_key: String::new(),
        vpn_geo_at: None,
        city_at: None,
        announce: vec![],
        announce_file: Default::default(),
        next_check_ms: None,
        install_now: false,
        jobs: Default::default(),
        watch_next: false,
        checking: false,
        latest: None,
        update_error: None,
        store,
        issues,
        api_url: None,
        api_error: None,
        diag: None,
        diag_running: false,
        prefs,
        settings_rev: 0,
        office_keys,
        office_at: None,
        security: None,
        security_checking: false,
        what_changed: None,
        degraded_for_min: 0,
        admin: AdminStatus::default(),
        admin_bundles: Vec::new(),
        tray_visible: false,
    }));

    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
    let (upd_tx, upd_rx) = mpsc::channel::<()>();
    match crate::api::start(shared.clone(), cmd_tx.clone(), upd_tx) {
        Ok(url) => {
            info!("api", "окно и API: {url}");
            // Первый запуск больше не уводит в браузер: мастер открывается сразу в окне трея.
            lock(&shared).api_url = Some(url);
        }
        Err(e) => {
            error!("api", "окно и API не запустились: {e}");
            lock(&shared).api_error = Some(e);
        }
    }
    spawn_jobs(cmd_tx.clone(), shared.clone());
    spawn_checker(
        settings.clone(),
        crate::secrets_path(&dir),
        cmd_rx,
        proxy.clone(),
        shared.clone(),
    );
    let settings_base_url = base_settings.release_base_url.clone();
    spawn_office(base_settings, dir.clone(), shared.clone());
    spawn_tickets(dir.clone(), shared.clone());
    spawn_announce(settings_base_url.clone(), dir.clone(), shared.clone());
    spawn_updater(
        settings.clone(),
        dir.clone(),
        proxy.clone(),
        upd_rx,
        shared.clone(),
    );
    spawn_security(shared.clone());
    spawn_admin_check(shared.clone());
    spawn_deep_diag(dir.clone(), shared.clone());
    spawn_domini_sync(
        settings.domini_install_url.clone(),
        crate::secrets_path(&dir),
    );
    let api_url = lock(&shared).api_url.clone();
    // Для WebView2 всегда используем 127.0.0.1 (надежнее без DNS); браузер пользователя открывает красивый domini-vpn.localhost
    let flyout_url = api_url
        .as_ref()
        .map(|u| format!("{}flyout", u.replace("domini-vpn.localhost", "127.0.0.1")));

    const FLYOUT_IDLE_UNLOAD: Duration = Duration::from_secs(30);
    let ci_show_flyout = std::env::var_os("VPN_MONITOR_SHOW_FLYOUT").is_some();
    let mut ui: Option<Ui> = None;
    let mut last_snapshot: Option<Snapshot> = None;
    let mut last_checking = false;
    let mut last_latest: Option<String> = None;
    let mut last_update_error: Option<String> = None;
    let mut flyout: Option<crate::flyout::Flyout> = None;
    let mut flyout_supported = api_url.is_some();
    let mut pending_click_rect: Option<tray_icon::Rect> = None;
    let fly_proxy = proxy.clone();
    // меню на WebView2 может не создаться при запуске (после обновления старая копия ещё держит папку WebView2) —
    // тогда пробуем снова каждые 10 с, а пока работает системное меню (v0.9.2)
    let mut fly_retry: Option<std::time::Instant> = None;
    let mut fly_tries = 0u32;
    let mut fly_last_err = String::new();
    event_loop.run(move |event, target, flow| {
        if flyout.is_none()
            && let (Some(u), Some(url), Some(at)) = (ui.as_ref(), flyout_url.as_ref(), fly_retry)
            && at.elapsed() >= Duration::from_secs(10)
            && fly_tries < 60
        {
            fly_tries += 1;
            match crate::flyout::Flyout::new(
                target,
                url,
                dir.join("WebView2"),
                fly_proxy.clone(),
                UserEvent::FlyoutIpc,
            ) {
                Ok(f) => {
                    info!("tray", "меню у иконки — WebView2 (с попытки {})", fly_tries + 1);
                    u.tray.set_show_menu_on_right_click(false);
                    flyout = Some(f);
                    flyout_supported = true;
                    fly_retry = None;
                }
                Err(e) => {
                    if e != fly_last_err {
                        warn!("tray", "меню на WebView2 снова не создано ({e}) — пробую через 10 с");
                        fly_last_err = e.clone();
                    }
                    fly_retry = Some(std::time::Instant::now());
                }
            }
        }
        // меню открыто — 4 раза в секунду смотрим, не ушёл ли человек в другое окно; иначе — раз в 5 с (пауза / выгрузка WebView2)
        let open = flyout.as_ref().is_some_and(|f| f.is_visible());
        *flow = ControlFlow::WaitUntil(
            std::time::Instant::now()
                + Duration::from_millis(if open { 250 } else if fly_retry.is_some() { 2000 } else { 5000 }),
        );
        if let Some(f) = flyout.as_mut()
            && f.lost_to_other_window()
        {
            f.hide();
        }
        match event {
            Event::NewEvents(StartCause::Init) => {
                if mode == StartMode::Service && !ci_show_flyout {
                    info!(
                        "service",
                        "фоновый сервис запущен без иконки в трее (автообновление включено)"
                    );
                } else {
                    match build_ui(&settings, api_url.is_some(), wizard_initial) {
                        Ok(u) => {
                            // 0.13.0: в обычном режиме не держим 6 процессов WebView2 (~115 МБ) в памяти со старта —
                            // поднимаем меню лениво по клику и выгружаем через 30 с после закрытия.
                            // Для мастера первого запуска и CI (VPN_MONITOR_SHOW_FLYOUT) создаём сразу.
                            if let Some(url) = &flyout_url {
                                if (wizard_initial && !quiet) || ci_show_flyout {
                                    match crate::flyout::Flyout::new(
                                        target,
                                        url,
                                        dir.join("WebView2"),
                                        fly_proxy.clone(),
                                        UserEvent::FlyoutIpc,
                                    ) {
                                        Ok(mut f) => {
                                            info!("tray", "меню у иконки — WebView2");
                                            u.tray.set_show_menu_on_right_click(false);
                                            if ci_show_flyout {
                                                info!(
                                                    "flyout",
                                                    "VPN_MONITOR_SHOW_FLYOUT — открываю меню"
                                                );
                                                auto_show_pending = false;
                                                f.toggle(tray_icon::Rect {
                                                    position: tao::dpi::PhysicalPosition::new(
                                                        1200.0, 1040.0,
                                                    ),
                                                    size: tao::dpi::PhysicalSize::new(24, 24),
                                                });
                                            }
                                            flyout = Some(f);
                                        }
                                        Err(e) => {
                                            warn!(
                                                "tray",
                                                "меню на WebView2 не создано ({e}) — системное меню, повторю через 10 с"
                                            );
                                            flyout_supported = false;
                                            fly_last_err = e.to_string();
                                            fly_retry = Some(std::time::Instant::now());
                                            if first_run && wizard_initial && !quiet {
                                                win::open_url(&format!("{url}#welcome"));
                                            }
                                        }
                                    }
                                } else {
                                    u.tray.set_show_menu_on_right_click(false);
                                    info!(
                                        "tray",
                                        "меню у иконки — WebView2 по клику (в фоне 0 процессов WebView2)"
                                    );
                                }
                            }
                            ui = Some(u);
                            lock(&shared).tray_visible = true;
                        }
                        Err(e) => {
                            error!("tray", "не создать иконку в трее: {e}");
                            *flow = ControlFlow::Exit;
                        }
                    }
                }
            }
            Event::UserEvent(ev) => match ev {
                UserEvent::Checking => {
                    last_checking = true;
                    if let Some(u) = ui.as_mut() {
                        u.checking = true;
                        u.wizard = !lock(&shared).prefs.onboarded;
                        refresh(u);
                    }
                }
                UserEvent::Snapshot(s) => {
                    last_checking = false;
                    last_snapshot = Some(*s);
                    if let Some(u) = ui.as_mut() {
                        u.checking = false;
                        u.wizard = !lock(&shared).prefs.onboarded;
                        u.last = last_snapshot.clone();
                        refresh(u);
                    }
                }
                UserEvent::LatestVersion(v) => {
                    last_latest = Some(v);
                    last_update_error = None;
                    if let Some(u) = ui.as_mut() {
                        u.latest = last_latest.clone();
                        u.update_error = None;
                        refresh(u);
                    }
                }
                UserEvent::UpdateError(e) => {
                    last_update_error = Some(e);
                    if let Some(u) = ui.as_mut() {
                        u.update_error = last_update_error.clone();
                        refresh(u);
                    }
                }
                UserEvent::ShowTray => {
                    if ui.is_none() {
                        let (paused, wizard) = {
                            let sh = lock(&shared);
                            (
                                sh.prefs.paused(vpn_monitor::metrics::now_ms()),
                                !sh.prefs.onboarded,
                            )
                        };
                        match build_ui(&settings, api_url.is_some(), wizard) {
                            Ok(mut u) => {
                                u.checking = last_checking;
                                u.paused = paused;
                                u.wizard = wizard;
                                u.last = last_snapshot.clone();
                                u.latest = last_latest.clone();
                                u.update_error = last_update_error.clone();
                                if flyout_supported {
                                    u.tray.set_show_menu_on_right_click(false);
                                }
                                refresh(&mut u);
                                ui = Some(u);
                                lock(&shared).tray_visible = true;
                                info!("tray", "иконка в трее показана по запросу");
                            }
                            Err(e) => {
                                error!("tray", "не создать иконку в трее по запросу: {e}");
                            }
                        }
                    } else {
                        info!("tray", "иконка в трее уже показана");
                    }
                }
                UserEvent::HideTray => {
                    if ui.is_some() || flyout.is_some() {
                        info!(
                            "tray",
                            "иконка в трее скрыта (фоновый сервис продолжает работать)"
                        );
                        flyout = None;
                        ui = None;
                        lock(&shared).tray_visible = false;
                    }
                }
                UserEvent::RestartInto(exe) => {
                    info!("update", "перезапуск в {}", exe.display());
                    if let Err(e) = win::service_autostart_set(&exe) {
                        error!("update", "автозапуск сервиса: {e}");
                    }
                    if win::autostart_get().is_some()
                        && let Err(e) = win::autostart_set(&exe)
                    {
                        error!("update", "{e}");
                    }
                    let next_args: &[&str] = if ui.is_some() {
                        &["--tray", "--replace"]
                    } else {
                        &["--service", "--replace"]
                    };
                    match win::spawn_detached(&exe, next_args) {
                        Ok(()) => *flow = ControlFlow::Exit,
                        Err(e) => error!("update", "{e}"),
                    }
                }
                UserEvent::Quit => {
                    info!("service", "полная остановка процесса (обновление, переустановка или удаление)");
                    flyout = None;
                    ui = None;
                    lock(&shared).tray_visible = false;
                    *flow = ControlFlow::Exit;
                }
                other => {
                    let Some(u) = ui.as_mut() else { return };
                    match other {
                        UserEvent::Tray(TrayIconEvent::Click {
                            button,
                            button_state: MouseButtonState::Up,
                            rect,
                            ..
                        }) if flyout_supported
                            && matches!(button, MouseButton::Left | MouseButton::Right) =>
                        {
                            if let Some(f) = flyout.as_mut() {
                                pending_click_rect = None;
                                f.toggle(rect);
                            } else if let Some(url) = &flyout_url {
                                info!("flyout", "клик по иконке — поднимаю WebView2");
                                match crate::flyout::Flyout::new(
                                    target,
                                    url,
                                    dir.join("WebView2"),
                                    fly_proxy.clone(),
                                    UserEvent::FlyoutIpc,
                                ) {
                                    Ok(f) => {
                                        pending_click_rect = Some(rect);
                                        flyout = Some(f);
                                    }
                                    Err(e) => {
                                        warn!(
                                            "tray",
                                            "меню на WebView2 не создано по клику ({e}) — переключаюсь на системное меню"
                                        );
                                        flyout_supported = false;
                                        u.tray.set_show_menu_on_right_click(true);
                                        if let Some(browser_url) = &api_url {
                                            win::open_url(browser_url);
                                        }
                                    }
                                }
                            }
                        }
                        UserEvent::Tray(TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        }) => {
                            if u.checking {
                                info!("tray", "клик во время проверки — игнорирую");
                            } else {
                                info!("tray", "левый клик — проверка сейчас");
                                let _ = cmd_tx.send(Cmd::CheckNow);
                            }
                        }
                        UserEvent::Tray(TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }) if !flyout_supported => {
                            if let Some(url) = &api_url {
                                info!("tray", "двойной клик — открываю окно");
                                win::open_url(url);
                            }
                        }
                        UserEvent::Tray(_) => {}
                        UserEvent::Menu(m) => {
                            if m.id == *u.check_now.id() && !u.checking {
                                let _ = cmd_tx.send(Cmd::CheckNow);
                            } else if m.id == *u.open_window.id() {
                                if let Some(url) = &api_url {
                                    win::open_url(url);
                                }
                            } else if m.id == *u.open_log.id() {
                                if let Some(p) = log::path() {
                                    win::open_in_notepad(&p);
                                }
                            } else if m.id == *u.open_dir.id() {
                                win::open(&dir);
                            } else if m.id == *u.autostart.id() {
                                toggle_autostart(u);
                            } else if m.id == *u.quit.id() {
                                info!(
                                    "tray",
                                    "скрываю иконку в трее по меню (фоновый сервис продолжает работать)"
                                );
                                flyout = None;
                                ui = None;
                                lock(&shared).tray_visible = false;
                            }
                        }
                        UserEvent::FlyoutIpc(msg) => {
                            static FIRST: std::sync::Once = std::sync::Once::new();
                            if msg != "loaded" && msg != "probe" {
                                FIRST.call_once(|| {
                                    let m: String = msg.chars().take(40).collect();
                                    info!(
                                        "flyout",
                                        "страница меню на связи (первое сообщение: {m})"
                                    );
                                });
                            }
                            if let Some(h) =
                                msg.strip_prefix("h:").and_then(|v| v.parse::<f64>().ok())
                            {
                                static DRAWN: std::sync::Once = std::sync::Once::new();
                                DRAWN.call_once(|| {
                                    info!("flyout", "страница меню нарисована: высота {h}");
                                });
                                if let Some(f) = flyout.as_mut() {
                                    f.resize(h);
                                }
                            } else if msg == "ready" {
                                if let Some(rect) = pending_click_rect.take() {
                                    if let Some(f) = flyout.as_mut() {
                                        f.show_at(rect);
                                    }
                                } else if auto_show_pending {
                                    auto_show_pending = false;
                                    if let Some(f) = flyout.as_mut() {
                                        info!("flyout", "автопоказ окна трея после запуска");
                                        f.show_near_tray();
                                    }
                                }
                            } else if msg == "wizard:done" {
                                info!(
                                    "tray",
                                    "мастер настройки завершён — переключаю иконку на светофор"
                                );
                                u.wizard = false;
                                refresh(u);
                            } else if msg == "loaded" {
                                if let Some(rect) = pending_click_rect.take() {
                                    if let Some(f) = flyout.as_mut() {
                                        f.show_at(rect);
                                    }
                                } else if auto_show_pending {
                                    auto_show_pending = false;
                                    if let Some(f) = flyout.as_mut() {
                                        info!("flyout", "автопоказ окна трея после загрузки");
                                        f.show_near_tray();
                                    }
                                }
                                // страница загрузилась — через 0 с и ещё раз, когда скрипт точно отработал
                                if let Some(f) = flyout.as_ref() {
                                    f.probe();
                                }
                                let p = fly_proxy.clone();
                                std::thread::spawn(move || {
                                    std::thread::sleep(Duration::from_secs(5));
                                    let _ = p.send_event(UserEvent::FlyoutIpc("probe".into()));
                                });
                            } else if msg == "probe" {
                                if let Some(f) = flyout.as_ref() {
                                    f.probe();
                                }
                            } else if let Some(e) = msg.strip_prefix("err:") {
                                let e: String = e.chars().take(300).collect();
                                warn!("flyout", "ошибка на странице меню: {e}");
                                vpn_monitor::telemetry::capture_error("flyout", "js", "error", &e);
                            } else if msg == "hide" {
                                if let Some(f) = flyout.as_mut() {
                                    f.hide();
                                }
                            } else if let Some(u) = msg.strip_prefix("url:") {
                                // ссылка из сообщения админов (v0.9) — только https
                                if u.starts_with("https://") {
                                    if let Some(f) = flyout.as_mut() {
                                        f.hide();
                                    }
                                    win::open_url(u);
                                }
                            } else if let Some(tab) = msg.strip_prefix("open:") {
                                // окно в браузере на нужной вкладке и разделе: history, settings, settings/diagnostics
                                if let Some(f) = flyout.as_mut() {
                                    f.hide();
                                }
                                if let Some(url) = &api_url {
                                    let tab: String = tab
                                        .chars()
                                        .filter(|c| {
                                            c.is_ascii_alphanumeric() || *c == '/' || *c == '-'
                                        })
                                        .collect();
                                    win::open_url(&format!("{url}#{tab}"));
                                }
                            } else if msg == "quit" {
                                info!(
                                    "tray",
                                    "скрываю иконку в трее из меню (фоновый сервис продолжает работать)"
                                );
                                flyout = None;
                                ui = None;
                                lock(&shared).tray_visible = false;
                            }
                        }
                        _ => {}
                    }
                }
            },
            // Focused(false) приходит и когда фокус уходит внутрь WebView2 — по нему не прячем (см. lost_to_other_window)
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                let (paused, wizard) = {
                    let sh = lock(&shared);
                    (
                        sh.prefs.paused(vpn_monitor::metrics::now_ms()),
                        !sh.prefs.onboarded,
                    )
                };
                if let Some(u) = ui.as_mut()
                    && (paused != u.paused || wizard != u.wizard)
                {
                    u.paused = paused;
                    u.wizard = wizard;
                    refresh(u);
                }
                // 0.13.0: выгружаем WebView2 после 30 с простоя в скрытом состоянии → 0 процессов msedgewebview2.exe в фоне!
                if !wizard
                    && !ci_show_flyout
                    && !auto_show_pending
                    && pending_click_rect.is_none()
                    && flyout
                        .as_ref()
                        .is_some_and(|f| !f.is_visible() && f.hidden_for() >= FLYOUT_IDLE_UNLOAD)
                {
                    info!("flyout", "меню скрыто 30 с — выгружаю WebView2 из памяти");
                    flyout = None;
                }
            }
            Event::LoopDestroyed => {
                info!("tray", "==== выход ====");
            }
            _ => {}
        }
    });
}

/// Автоустановка Domini CLI (без интерактивного `domini install`) и перенос секретов в `domini secrets` (`corp`, #65).
fn spawn_domini_sync(install_url: String, secrets_env: PathBuf) {
    std::thread::spawn(move || {
        // Не мешаем старту сервиса/трея — ждём 10 с, затем проверяем/ставим domini и мигрируем секреты в corp.
        std::thread::sleep(Duration::from_secs(10));
        loop {
            if vpn_monitor::domini::is_installed() {
                let _ = vpn_monitor::domini::migrate_secrets_to_corp(&secrets_env);
                if let Err(e) = vpn_monitor::domini::ensure_mcp_installed() {
                    warn!("domini", "автоподключение domini mcp: {e}");
                }
                break;
            }
            match vpn_monitor::domini::install_silent(&install_url) {
                Ok(true) => {
                    let _ = vpn_monitor::domini::migrate_secrets_to_corp(&secrets_env);
                    if let Err(e) = vpn_monitor::domini::ensure_mcp_installed() {
                        warn!("domini", "автоподключение domini mcp: {e}");
                    }
                    break;
                }
                Ok(false) => {
                    // Пропущено (например, VPN_MONITOR_SKIP_DOMINI_INSTALL)
                    break;
                }
                Err(e) => {
                    warn!(
                        "domini",
                        "отложенная установка Domini CLI ({e}) — повторю через 1 ч"
                    );
                }
            }
            std::thread::sleep(Duration::from_secs(3600));
        }
    });
}

/// Фоновая диагностика безопасности ПК: асинхронно через 5 минут после запуска (не нагружает старт), далее раз в сутки.
fn spawn_security(shared: SharedRef) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(5 * 60));
        loop {
            {
                let mut sh = lock(&shared);
                if sh.security_checking {
                    drop(sh);
                    std::thread::sleep(Duration::from_secs(24 * 3600));
                    continue;
                }
                sh.security_checking = true;
            }
            let rep = vpn_monitor::security::collect();
            info!("security", "{}", rep.jira_line);
            {
                let mut sh = lock(&shared);
                sh.security = Some(rep);
                sh.security_checking = false;
            }
            std::thread::sleep(Duration::from_secs(24 * 3600));
        }
    });
}

fn spawn_checker(
    settings: Settings,
    secrets: PathBuf,
    rx: mpsc::Receiver<Cmd>,
    proxy: EventLoopProxy<UserEvent>,
    shared: SharedRef,
) {
    std::thread::spawn(move || {
        let (green, alert) = (
            settings.check_interval_green_sec,
            settings.check_interval_alert_sec,
        );
        let mut m = Monitor::new(settings, secrets);
        // Прогреваем окно медианы трёх проверок последними свежими записями из metrics_7d.json (до 45 мин),
        // чтобы автообновление/перезапуск не сбрасывали защиту от одиночных скачков задержки/скорости.
        {
            let now_ms = vpn_monitor::metrics::now_ms();
            let recent = lock(&shared).store.since(now_ms - 45 * 60 * 1000);
            let seeded = m.seed_recent_window(&recent, now_ms);
            if seeded > 0 {
                info!(
                    "check",
                    "окно сглаживания прогрето по {seeded} недавним проверкам (до рестарта)"
                );
            }
        }
        // свой сдвиг расписания (0.9.8): выбрать один раз и запомнить в user.json
        let slot = {
            let mut sh = lock(&shared);
            match sh.prefs.slot.filter(|s| s.valid()) {
                Some(s) => s,
                None => {
                    let s = vpn_monitor::schedule::Slot::random();
                    sh.prefs.slot = Some(s);
                    if let Err(e) = sh.prefs.save(&sh.dir) {
                        warn!("check", "сдвиг расписания не сохранён: {e}");
                    }
                    s
                }
            }
        };
        info!(
            "check",
            "расписание: всё хорошо — раз в {} мин (минута {}), иначе — раз в {} мин (минута {}), секунда {}",
            green / 60,
            slot.minute_for(green / 60),
            alert / 60,
            slot.minute_for(alert / 60),
            slot.sec
        );
        let mut rev = 0u64;
        let mut notifier = vpn_monitor::notify::Notifier::default();
        let mut anim_tracker = vpn_monitor::taskbar_anim::AnimTracker::new();
        m.retry_jitter_sec = slot.sec as u64;
        let mut wait = Duration::from_secs(2); // первая проверка — сразу после старта
        let mut manual = false;
        let mut last_check = std::time::SystemTime::now();
        // ожидание до полной проверки — по нему «ноутбук спал»
        let mut full_wait = wait;
        loop {
            let mut only: Option<Vec<String>> = None;
            match rx.recv_timeout(wait) {
                Ok(Cmd::CheckNow) => manual = true,
                Ok(Cmd::Recheck) => {}
                Ok(Cmd::CheckTargets(ids)) => only = Some(ids),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            // удалённые настройки поменялись — проверка берёт новые (пороги, цели) без перезапуска
            {
                let sh = lock(&shared);
                if sh.settings_rev != rev {
                    rev = sh.settings_rev;
                    m.settings = sh.settings.clone();
                }
            }
            // пауза: проверки по расписанию не идут (по кнопке «Проверить» — идут)
            let now_ms = vpn_monitor::metrics::now_ms();
            if !manual
                && let Some(until) = lock(&shared).prefs.pause_until_ms.filter(|u| *u > now_ms)
            {
                wait = Duration::from_millis(((until - now_ms) as u64).min(60_000));
                continue;
            }
            // сон: между проверками прошло намного больше интервала — первые 2 минуты провалы не считаем
            let gap = std::time::SystemTime::now()
                .duration_since(last_check)
                .unwrap_or_default();
            if gap > full_wait + Duration::from_secs(90) {
                info!(
                    "check",
                    "перерыв {} с — похоже, ноутбук спал: 2 минуты провалы не считаю",
                    gap.as_secs()
                );
                m.grace_until = Some(std::time::Instant::now() + Duration::from_secs(120));
            }
            let _ = proxy.send_event(UserEvent::Checking);
            // своя норма — для текущей сети (v0.9): дома, в отеле и через телефон нормы разные
            let net_ctx = vpn_monitor::netctx::current();
            let net_now = net_ctx.name.clone();
            let net_fp = net_ctx.fingerprint.clone();
            {
                let mut sh = lock(&shared);
                sh.checking = true;
                // При смене сети сразу подтягиваем город/страну из локального кеша, если эту сеть уже видели
                if !net_fp.is_empty() && sh.geo_net_fp != net_fp {
                    sh.geo_net_fp = net_fp.clone();
                    if let Some(g) = sh.prefs.geo_cache.get(&net_fp).cloned() {
                        sh.city = Some(g.city);
                        sh.country_code = (!g.country_code.is_empty()).then_some(g.country_code);
                    }
                    sh.city_at = None;
                }
                m.skip_auth_targets =
                    !sh.prefs.onboarded && vpn_monitor::creds::load_ad_login().is_none();
                m.require_world_vpn = sh
                    .prefs
                    .world_requires_happ
                    .unwrap_or_else(|| sh.country_code.as_deref() == Some("RU"));
                m.world_visible = sh.prefs.world_visible.clone();
                m.baseline = sh.store.baseline_for(
                    &sh.settings.thresholds,
                    m.last_client.as_deref(),
                    (!net_now.is_empty()).then_some(net_now.as_str()),
                    &sh.prefs.forgot_nets,
                );
            }
            let snap = m.run_check_for(manual, only.as_deref());
            let was_manual = manual;
            manual = false;
            last_check = std::time::SystemTime::now();
            {
                let mut sh = lock(&shared);
                sh.checking = false;
                vpn_monitor::progress::end();
                let now_ms = vpn_monitor::metrics::now_ms();
                let vpn_active = snap.client.is_some()
                    && !matches!(
                        snap.verdict.badge,
                        vpn_monitor::score::Badge::NoVpn
                            | vpn_monitor::score::Badge::NoInternet
                            | vpn_monitor::score::Badge::Captive
                    );
                // Обновляем кеш VPN-локации синхронно до записи в историю (если уже знаем этот сервер/профиль)
                let vpn_key = if vpn_active {
                    snap.client
                        .as_ref()
                        .map(|c| {
                            format!(
                                "{}|{}",
                                c.name,
                                c.server.as_deref().or(c.profile.as_deref()).unwrap_or("")
                            )
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                if !vpn_active {
                    sh.vpn_city = None;
                    sh.vpn_country_code = None;
                    sh.vpn_geo_key.clear();
                } else if vpn_key != sh.vpn_geo_key {
                    sh.vpn_geo_key = vpn_key.clone();
                    sh.vpn_geo_at = None;
                    if let Some(g) = sh
                        .prefs
                        .vpn_geo_cache
                        .get(&vpn_key)
                        .filter(|g| g.is_valid() && now_ms - g.updated_ms < 24 * 3_600_000)
                        .cloned()
                    {
                        sh.vpn_city = Some(g.city);
                        sh.vpn_country_code =
                            (!g.country_code.is_empty()).then_some(g.country_code);
                    } else {
                        sh.vpn_city = None;
                        sh.vpn_country_code = None;
                    }
                }
                // Быстрая диагностика «что изменилось» (работало → перестало) по истории за 7 дней (до записи новой точки)
                let week_recs = sh.store.since(now_ms - 7 * 86_400_000);
                let is_svn_slow = snap
                    .route
                    .as_ref()
                    .is_some_and(|r| r.cause == Some("office") && r.why == Some("svn_slow"));
                let now_bad = (snap.verdict.color == vpn_monitor::score::Color::Red
                    && !is_svn_slow)
                    || matches!(snap.verdict.badge, vpn_monitor::score::Badge::NoVpn);
                // Сравниваем клиента VPN без версии (как в `rec_vpn_name`), чтобы не было ложных «переключились на v3.9.0»
                let now_vpn_lbl = snap.client.as_ref().map(|c| match c.place() {
                    Some(p) if !p.is_empty() => format!("{} · {p}", c.name),
                    _ => c.name.clone(),
                });
                let now_net_name = snap.net.as_ref().map_or("", |n| n.name.as_str());
                let fake_broken = snap.targets.iter().any(|t| t.fake_ip && !t.ok);
                let now_degraded = snap.verdict.color != vpn_monitor::score::Color::Green
                    && !matches!(
                        snap.verdict.badge,
                        vpn_monitor::score::Badge::NoInternet
                            | vpn_monitor::score::Badge::Captive
                            | vpn_monitor::score::Badge::Unknown
                    );
                sh.degraded_for_min =
                    vpn_monitor::advice::degraded_minutes(&week_recs, now_ms, now_degraded);
                sh.what_changed = vpn_monitor::advice::what_changed(
                    &week_recs,
                    now_net_name,
                    now_vpn_lbl.as_deref(),
                    now_bad,
                    fake_broken,
                );
                // 0.15.3: собираем сработавшие правила и выданные советы → в лог и структурированно в метрики (для пост-анализа)
                let world_catalog_ids: Vec<String> = sh
                    .settings
                    .targets
                    .iter()
                    .filter(|t| {
                        t.enabled
                            && t.role == vpn_monitor::settings::Role::World
                            && !t.id.starts_with("custom_")
                    })
                    .map(|t| t.id.clone())
                    .collect();
                let running_ai = vpn_monitor::prefs::detect_local_ai_apps_with_targets(
                    &vpn_monitor::vpn::processes(),
                    &sh.settings.targets,
                );
                let world_visible_effective = vpn_monitor::prefs::effective_world_visible(
                    sh.prefs.world_visible.as_deref(),
                    &running_ai,
                    &world_catalog_ids,
                );
                let adv_items = vpn_monitor::advice::advice_detailed_with_context(
                    snap.route.as_ref(),
                    &snap.targets,
                    snap.client
                        .as_ref()
                        .map(|c| c.name.as_str())
                        .unwrap_or("клиент VPN"),
                    matches!(snap.verdict.badge, vpn_monitor::score::Badge::Captive),
                    snap.net.as_ref().map(|n| n.kind.as_str()),
                    Some(&world_visible_effective),
                    sh.degraded_for_min,
                );
                let mut rules: Vec<String> = Vec::new();
                let mut advices: Vec<String> = Vec::new();
                if let Some(r) = &snap.route
                    && let Some(c) = r.cause
                {
                    rules.push(match r.why {
                        Some(w) => format!("cause:{c}/{w}"),
                        None => format!("cause:{c}"),
                    });
                }
                if let Some(d) = &sh.what_changed {
                    rules.push(format!("what_changed:{}", d.kind));
                    if d.kind != "same_env_drop" {
                        advices.push(format!("{} {}", d.summary, d.action));
                    }
                }
                for item in adv_items {
                    rules.push(format!("advice:{}", item.rule));
                    if !advices.iter().any(|x| x == &item.text) {
                        advices.push(item.text);
                    }
                }
                if !rules.is_empty() || !advices.is_empty() {
                    info!(
                        "advice",
                        "правила: [{}]; советы ({}): {}",
                        rules.join(", "),
                        advices.len(),
                        if advices.is_empty() {
                            "нет".to_string()
                        } else {
                            advices.join(" | ")
                        }
                    );
                }
                // «после сна» и во время мастера настройки в историю не пишем — это не данные о VPN
                if !snap.waking && sh.prefs.onboarded {
                    let rec = Record::from_snapshot(&snap, snap.internet_fresh)
                        .with_geo(
                            sh.country_code.clone(),
                            sh.city.clone(),
                            sh.vpn_country_code.clone(),
                            sh.vpn_city.clone(),
                        )
                        .with_advice(rules, advices);
                    let th = sh.settings.thresholds.clone();
                    if let Err(e) = sh.issues.observe(&rec, &th) {
                        error!("issues", "не записать issues.json: {e}");
                    }
                    if let Err(e) = sh.store.push(rec) {
                        error!("metrics", "не записать метрики: {e}");
                    }
                }
                sh.snapshot = Some(snap.clone());
                // 1) Реальная локация (без VPN / по подтверждённому физическому каналу):
                //    при включённом VPN обновляем только если физ. привязка сработала (иначе держим последнюю реальную страну, чтобы не скакала!).
                let cache_fresh =
                    !net_fp.is_empty()
                        && sh.prefs.geo_cache.get(&net_fp).is_some_and(|g| {
                            g.is_valid() && now_ms - g.updated_ms < 7 * 86_400_000
                        });
                let real_due = !cache_fresh
                    && sh
                        .city_at
                        .is_none_or(|t| t.elapsed() > Duration::from_secs(10 * 60));
                if real_due && snap.route.is_some() {
                    sh.city_at = Some(std::time::Instant::now());
                    let sh2 = shared.clone();
                    let fp2 = net_fp.clone();
                    std::thread::spawn(move || match vpn_monitor::net::geo_direct_checked() {
                        Ok((g, bound)) => {
                            if vpn_active && !bound {
                                info!(
                                    "geo",
                                    "физ. привязка недоступна при активном VPN — реальную локацию не перезаписываю"
                                );
                                return;
                            }
                            let mut sh = lock(&sh2);
                            // Защита от скачков CGNAT: если для той же сети уже есть город в том же ASN или /24,
                            // обновляем только timestamp и не даём городу «прыгать»
                            let mut final_g = g.clone();
                            if !fp2.is_empty()
                                && let Some(prev) = sh.prefs.geo_cache.get(&fp2)
                                && prev.is_valid()
                                && ((!prev.asn.is_empty() && prev.asn == g.asn)
                                    || vpn_monitor::net::same_ipv4_24(&prev.ip, &g.ip))
                            {
                                final_g.city = prev.city.clone();
                                if !prev.country_code.is_empty() {
                                    final_g.country_code = prev.country_code.clone();
                                }
                            }
                            info!(
                                "geo",
                                "реальная локация (без VPN): {}, {} (сеть: {})",
                                final_g.city,
                                final_g.country_code,
                                if fp2.is_empty() { "—" } else { fp2.as_str() }
                            );
                            let rc = (!final_g.country_code.is_empty())
                                .then_some(final_g.country_code.clone());
                            let rci = Some(final_g.city.clone());
                            sh.city = rci.clone();
                            sh.country_code = rc.clone();
                            sh.store
                                .backfill_latest_geo(rc.as_deref(), rci.as_deref(), None, None);
                            sh.prefs.last_real_geo = Some(final_g.clone());
                            if !fp2.is_empty() {
                                sh.prefs.geo_cache.insert(fp2, final_g);
                            }
                            let dir = sh.dir.clone();
                            let _ = sh.prefs.save(&dir);
                        }
                        Err(e) => warn!("geo", "реальный город не определён (повторим позже): {e}"),
                    });
                }
                // 2) Локация выхода под VPN (через системный маршрут/туннель): обновляем при включении или смене сервера VPN
                let vpn_due = vpn_active
                    && sh.vpn_country_code.is_none()
                    && sh
                        .vpn_geo_at
                        .is_none_or(|t| t.elapsed() > Duration::from_secs(2 * 60));
                if vpn_due && snap.route.is_some() {
                    sh.vpn_geo_at = Some(std::time::Instant::now());
                    let sh2 = shared.clone();
                    let vk2 = vpn_key.clone();
                    std::thread::spawn(move || match vpn_monitor::net::geo_via_vpn() {
                        Ok(g) => {
                            let mut sh = lock(&sh2);
                            if sh.vpn_geo_key != vk2 {
                                return; // VPN уже переключился или выключился
                            }
                            info!(
                                "geo",
                                "локация с VPN ({vk2}): {}, {}", g.city, g.country_code
                            );
                            let vc = (!g.country_code.is_empty()).then_some(g.country_code.clone());
                            let vci = Some(g.city.clone());
                            sh.vpn_city = vci.clone();
                            sh.vpn_country_code = vc.clone();
                            sh.store
                                .backfill_latest_geo(None, None, vc.as_deref(), vci.as_deref());
                            if !vk2.is_empty() {
                                sh.prefs.vpn_geo_cache.insert(vk2, g);
                                let dir = sh.dir.clone();
                                let _ = sh.prefs.save(&dir);
                            }
                        }
                        Err(e) => warn!("geo", "локация с VPN не определена: {e}"),
                    });
                }
            }
            // 0.9.8: зелёный — раз в 15 минут, иначе — раз в 10, в свою минуту часа и секунду (разнести сотрудников)
            let interval = if snap.verdict.color == Color::Green {
                green
            } else {
                alert
            };
            let now_s = vpn_monitor::metrics::now_ms() as u64 / 1000;
            let at = vpn_monitor::schedule::next_at(now_s, interval, &slot, 60);
            wait = Duration::from_secs(at.saturating_sub(now_s).max(1));
            lock(&shared).next_check_ms = Some(at as i64 * 1000);
            full_wait = wait;
            // 0.9.9: микроджобы после полной проверки — что не ответило по сети, сторожить лёгкой проверкой
            if only.is_none() {
                plan_jobs(&m, &snap, &shared, was_manual);
            }
            // 0.9.10: проверка увидела зелёным то, что сторожилось с уведомлением, — снять и сообщить сразу
            settle_watches(&snap, &shared);
            // 0.18.0: кольцевой снимок момента обрыва VPN (Уровень 1 — всегда без UAC)
            if matches!(
                snap.verdict.badge,
                vpn_monitor::score::Badge::NoVpn | vpn_monitor::score::Badge::Score(_)
            ) && (matches!(snap.verdict.badge, vpn_monitor::score::Badge::NoVpn)
                || snap.verdict.color == Color::Red)
                && !snap.waking
            {
                let d_dir = lock(&shared).dir.clone();
                let reason = snap
                    .route
                    .as_ref()
                    .and_then(|r| r.why)
                    .unwrap_or("vpn_drop")
                    .to_string();
                let badge = if matches!(snap.verdict.badge, vpn_monitor::score::Badge::NoVpn) {
                    "novpn".to_string()
                } else {
                    "red".to_string()
                };
                let cl = snap.client.as_ref().map(|c| c.name.clone());
                std::thread::spawn(move || {
                    let net_stack = vpn_monitor::deep_diag::collect_network_stack();
                    vpn_monitor::deep_diag::record_incident_snapshot(
                        &d_dir,
                        &reason,
                        &badge,
                        cl,
                        net_stack,
                        vec![],
                    );
                });
            }
            // уведомления: только о подтверждённой смене состояния и с лимитами (notify.rs)
            let (prefs, paused, tone, taskbar_anim_on, onboarded, visible_world_ids) = {
                let sh = lock(&shared);
                let cat_ids: Vec<String> = sh
                    .settings
                    .targets
                    .iter()
                    .filter(|t| t.enabled && t.role == Role::World && !t.id.starts_with("custom_"))
                    .map(|t| t.id.clone())
                    .collect();
                let running_ai = vpn_monitor::prefs::detect_local_ai_apps_with_targets(
                    &vpn_monitor::vpn::processes(),
                    &sh.settings.targets,
                );
                let vis = vpn_monitor::prefs::effective_world_visible(
                    sh.prefs.world_visible.as_deref(),
                    &running_ai,
                    &cat_ids,
                );
                (
                    sh.prefs.notify.clone(),
                    sh.prefs.paused(vpn_monitor::metrics::now_ms()),
                    sh.prefs.tone.clone(),
                    sh.prefs.taskbar_anim,
                    sh.prefs.onboarded,
                    vis,
                )
            };
            if !paused && onboarded {
                for n in notifier.observe(
                    &observation(&snap, &visible_world_ids),
                    &prefs,
                    std::time::Instant::now(),
                ) {
                    info!("notify", "{}: {}", n.title, n.body);
                    if let Err(e) = win::toast(&n.title, &n.body) {
                        warn!("notify", "{e}");
                    }
                }
                // Новогодняя сценка прямо над таскбаром у часов: сразу при обрыве/подключении VPN или сети,
                // и после 2 проверок подряд при смене качества/стабильности (чтобы не дёргать по единичному выпаду).
                if let Some(state) = vpn_monitor::taskbar_anim::scene_of(&snap)
                    && let Some(kind) = anim_tracker.observe(state, std::time::Instant::now())
                    && tone == "ny"
                    && taskbar_anim_on
                {
                    info!("anim", "новогодняя сценка над таскбаром: {kind:?}");
                    vpn_monitor::taskbar_anim::play(kind, false);
                }
            }
            if proxy
                .send_event(UserEvent::Snapshot(Box::new(snap)))
                .is_err()
            {
                return;
            }
            while rx.try_recv().is_ok() {} // клики, пришедшие во время проверки, не копим
        }
    });
}

/// Микроджобы после полной проверки (0.9.9): фоновые — заново по итогам; после «Обновить» — ещё и уведомляющие по
/// целям, не ответившим по сети.
fn plan_jobs(m: &Monitor, snap: &Snapshot, shared: &SharedRef, manual: bool) {
    use vpn_monitor::jobs;
    let now = vpn_monitor::metrics::now_ms() as u64 / 1000;
    let urls = m.target_urls();
    let url_of = |id: &str| urls.iter().find(|u| u.0 == id).map(|u| u.3.clone());
    let failed: Vec<(String, String, String)> = snap
        .targets
        .iter()
        .filter(|r| {
            !r.full
                && (matches!(r.role, Some(Role::Light) | Some(Role::Speed))
                    || (m.require_world_vpn && r.role == Some(Role::World)))
                && jobs::network_fail(r.fail)
        })
        .filter_map(|r| url_of(&r.target_id).map(|u| (r.target_id.clone(), r.name.clone(), u)))
        .collect();
    let light: Vec<String> = urls
        .iter()
        .filter(|u| u.2 == Role::Light)
        .map(|u| u.3.clone())
        .collect();
    let jitter_s = lock(shared).prefs.slot.map_or(0, |s| s.sec as u64);
    let plan = jobs::plan_jitter(
        matches!(snap.verdict.badge, Badge::NoInternet),
        matches!(snap.verdict.badge, Badge::NoVpn),
        &m.settings.internet.check_hosts,
        &light,
        &failed,
        m.settings.light_ping_sec,
        now,
        jitter_s,
    );
    let mut sh = lock(shared);
    sh.jobs.clear_background();
    for j in plan {
        info!(
            "jobs",
            "сторожу «{}» раз в {} с (без уведомления)", j.name, j.period_s
        );
        sh.jobs.upsert(j);
    }
    if manual && std::mem::take(&mut sh.watch_next) {
        let sec = sh.prefs.slot.map_or(0, |s| s.sec);
        for (id, name, url) in &failed {
            info!(
                "jobs",
                "сторожу «{name}» раз в минуту — сообщу, когда ответит"
            );
            sh.jobs.upsert(jobs::watch(id, name, url, now, sec));
        }
    }
}

/// Уведомляющие джобы, чью цель проверка увидела зелёной: убрать и сообщить (сотрудник видел красное).
fn settle_watches(snap: &Snapshot, shared: &SharedRef) {
    let (done, notify_on, paused) = {
        let mut sh = lock(shared);
        let done: Vec<(String, String)> = sh
            .jobs
            .list()
            .iter()
            .filter(|j| j.notify)
            .filter_map(|j| {
                let id = j.key.strip_prefix("watch:")?;
                snap.targets
                    .iter()
                    .any(|r| r.target_id == id && !r.full && r.ok)
                    .then(|| (j.key.clone(), j.name.clone()))
            })
            .collect();
        for (k, _) in &done {
            sh.jobs.remove(k);
        }
        (
            done,
            sh.prefs.notify.vpn,
            sh.prefs.paused(vpn_monitor::metrics::now_ms()),
        )
    };
    for (_, name) in done {
        info!(
            "jobs",
            "«{name}» снова отвечает (по проверке) — снимаю мониторинг"
        );
        if notify_on && !paused {
            let body = format!("Вы проверяли — {name} не отвечал. Теперь отвечает.");
            if let Err(e) = win::toast(&format!("{name} снова отвечает"), &body) {
                warn!("notify", "{e}");
            }
        }
    }
}

/// Микроджобы (0.9.9): раз в 5 с смотрим, чей срок подошёл; лёгкая проверка; ответила — убрать, уведомить (если
/// надо) и запустить проверку пошире.
pub fn spawn_jobs(cmd: mpsc::Sender<Cmd>, shared: SharedRef) {
    use vpn_monitor::jobs::{Probe, Then};
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let now = vpn_monitor::metrics::now_ms() as u64 / 1000;
            let (due, paused, notify_on) = {
                let mut sh = lock(&shared);
                (
                    sh.jobs.due(now),
                    sh.prefs.paused(vpn_monitor::metrics::now_ms()),
                    sh.prefs.notify.vpn,
                )
            };
            if paused {
                continue;
            }
            for j in due {
                let ok = match &j.probe {
                    Probe::Ping { urls } => {
                        let mut why = vec![];
                        let ok = urls.iter().any(|u| {
                            match vpn_monitor::probe::light_ping_why(u, Duration::from_secs(5)) {
                                Ok(_) => true,
                                Err(e) => {
                                    why.push(e);
                                    false
                                }
                            }
                        });
                        if !ok {
                            info!("jobs", "«{}»: {}", j.name, why.join("; "));
                        }
                        ok
                    }
                    Probe::Internet { hosts } => hosts.iter().any(|h| {
                        use std::net::ToSocketAddrs;
                        h.to_socket_addrs()
                            .ok()
                            .and_then(|mut a| a.next())
                            .is_some_and(|a| {
                                std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3))
                                    .is_ok()
                            })
                    }),
                };
                if !ok {
                    info!(
                        "jobs",
                        "«{}» пока не отвечает — следующая попытка через {} с", j.name, j.period_s
                    );
                    lock(&shared).jobs.again(&j.key, now);
                    continue;
                }
                lock(&shared).jobs.remove(&j.key);
                info!("jobs", "«{}» снова отвечает", j.name);
                if j.notify && notify_on {
                    let body = format!("Вы проверяли — {} не отвечал. Теперь отвечает.", j.name);
                    if let Err(e) = win::toast(&format!("{} снова отвечает", j.name), &body)
                    {
                        warn!("notify", "{e}");
                    }
                }
                let _ = match j.then {
                    Then::Nothing => Ok(()),
                    Then::Targets(ids) => cmd.send(Cmd::CheckTargets(ids)),
                    Then::Full => cmd.send(Cmd::Recheck),
                };
            }
        }
    });
}

/// Что видно в проверке — для решения об уведомлениях. Нет интернета, Wi‑Fi со входом, после сна — «неизвестно».
fn observation(s: &Snapshot, visible_world_ids: &[String]) -> vpn_monitor::notify::Observation {
    use vpn_monitor::probe::Fail;
    let unknown = s.waking
        || matches!(
            s.verdict.badge,
            Badge::NoInternet | Badge::Captive | Badge::Unknown
        );
    let light: Vec<&ProbeResult> = s
        .targets
        .iter()
        .filter(|r| r.role == Some(Role::Light))
        .collect();
    let world: Vec<&ProbeResult> = s
        .targets
        .iter()
        .filter(|r| {
            r.role == Some(Role::World)
                && (r.target_id.starts_with("custom_")
                    || visible_world_ids.iter().any(|id| id == &r.target_id))
        })
        .collect();
    vpn_monitor::notify::Observation {
        office_up: (!unknown && !light.is_empty()).then(|| light.iter().any(|r| r.reachable)),
        world_up: (!unknown && !world.is_empty()).then(|| world.iter().any(|r| r.ok)),
        world_down_names: world
            .iter()
            .filter(|r| !r.ok)
            .map(|r| r.name.clone())
            .collect(),
        auth_failed: !unknown
            && s.route.as_ref().map_or_else(
                || {
                    s.targets
                        .iter()
                        .any(|r| r.fail == Some(Fail::Auth) && r.auth_used.contains("AD"))
                },
                |r| !r.auth_failed.is_empty(),
            ),
        slow: s.verdict.color == Color::Yellow,
        client: s.client.as_ref().map(|c| c.name.clone()),
    }
}

/// Явная (или фоновая) проверка членства пользователя AD в группе администраторов (`AG_vpn-monitor-admins`)
/// через корпоративный LDAP (`settings.admin_ldap_url`). Результат хранится только в RAM (ADR 0022).
pub fn run_admin_ldap_check(shared: &SharedRef) -> AdminStatus {
    let (ldap_url, group_dn) = {
        let sh = lock(shared);
        (
            sh.settings.admin_ldap_url.clone(),
            sh.settings.admin_group_dn.clone(),
        )
    };
    let now_ms = vpn_monitor::metrics::now_ms();
    let Some(ad) = vpn_monitor::creds::load_ad() else {
        let st = AdminStatus {
            is_admin: false,
            checked_at_ms: Some(now_ms),
            login: None,
            error: Some("войдите с учётной записью AD для проверки прав администратора".into()),
        };
        lock(shared).admin = st.clone();
        return st;
    };
    let res = vpn_monitor::ldap::check_group_member(&ldap_url, &group_dn, &ad.login, &ad.password);
    let st = match res {
        Ok(member) => {
            info!(
                "admin",
                "LDAP проверка админ-группы для «{}»: {}",
                ad.login,
                if member {
                    "администратор"
                } else {
                    "обычный пользователь"
                }
            );
            AdminStatus {
                is_admin: member,
                checked_at_ms: Some(now_ms),
                login: Some(ad.login.clone()),
                error: None,
            }
        }
        Err(e) => {
            // При временной недоступности LDAP (например, без VPN) логируем, но не выдаём админ-права
            info!("admin", "LDAP проверка админ-группы отложена: {e}");
            let prev_admin = {
                let sh = lock(shared);
                // Сохраняем ранее подтверждённый в этой сессии статус того же логина при сетевом сбое
                sh.admin.is_admin && sh.admin.login.as_deref() == Some(ad.login.as_str())
            };
            AdminStatus {
                is_admin: prev_admin,
                checked_at_ms: Some(now_ms),
                login: Some(ad.login.clone()),
                error: Some(e),
            }
        }
    };
    lock(shared).admin = st.clone();
    st
}

/// Сохраняет разобранный пакет диагностики в память `#admin` (до 20 последних, самый свежий сверху).
pub fn store_admin_bundle(shared: &SharedRef, b: vpn_monitor::bundle::ParsedBundle) {
    let mut sh = lock(shared);
    sh.admin_bundles.retain(|x| {
        x.id != b.id
            && !(b.source == "jira" && b.ticket_key.is_some() && x.ticket_key == b.ticket_key)
    });
    sh.admin_bundles.insert(0, b);
    sh.admin_bundles.truncate(20);
}

/// Фоновая проверка прав администратора (ADR 0022): через 2 минуты после старта, далее раз в сутки.
fn spawn_admin_check(shared: SharedRef) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(120));
        loop {
            let st = run_admin_ldap_check(&shared);
            // Если LDAP был недоступен (например, ещё не был включён VPN при старте) и статус ещё не подтверждён —
            // повторим через 15 минут; когда проверка прошла успешно — ждём сутки (24 ч).
            let wait = if st.error.is_some() && !st.is_admin {
                Duration::from_secs(15 * 60)
            } else {
                Duration::from_secs(24 * 3600)
            };
            std::thread::sleep(wait);
        }
    });
}

/// Удалённые настройки (v0.7): раз в 5 минут — office.json из релиза `latest`; поменялся — наложить на свои
/// настройки, сохранить копию, отдать проверке и окну. Файла нет — свои настройки.
/// Сообщения админов (v0.9, ADR 0014): `announce.json` из релиза `latest` раз в 5 минут; копия — в папке установки
/// (показать сразу после запуска без сети). Новое и «решено» — уведомление Windows всем.
fn spawn_announce(base_url: String, dir: PathBuf, shared: SharedRef) {
    std::thread::spawn(move || {
        let path = dir.join(vpn_monitor::announce::FILE);
        let mut last_err = String::new();
        let mut text = std::fs::read_to_string(&path).ok();
        loop {
            match vpn_monitor::announce::fetch(&base_url) {
                Ok(Some(t)) => {
                    if text.as_deref() != Some(t.as_str()) {
                        let _ = std::fs::write(&path, &t);
                    }
                    text = Some(t);
                    last_err.clear();
                }
                Ok(None) => {
                    let _ = std::fs::remove_file(&path);
                    text = None;
                    last_err.clear();
                }
                Err(e) => {
                    if e != last_err {
                        warn!("announce", "сообщения админов не скачать: {e}");
                        last_err = e;
                    }
                }
            }
            let file = match text.as_deref().map(vpn_monitor::announce::parse) {
                Some(Ok(f)) => f,
                Some(Err(e)) => {
                    warn!("announce", "{e}");
                    Default::default()
                }
                None => Default::default(),
            };
            let toasts = {
                let mut sh = lock(&shared);
                let before = sh.prefs.announce.clone();
                let (shown, toasts) = vpn_monitor::announce::select(
                    &file,
                    &mut sh.prefs.announce,
                    vpn_monitor::metrics::now_ms(),
                );
                if sh.prefs.announce != before {
                    let d = sh.dir.clone();
                    let _ = sh.prefs.save(&d);
                }
                sh.announce = shown;
                sh.announce_file = file;
                toasts
            };
            for t in toasts {
                info!("announce", "сообщение админов: {}", t.title);
                if let Err(e) = win::toast(&t.title, &t.body) {
                    warn!("announce", "{e}");
                }
            }
            std::thread::sleep(vpn_monitor::announce::PERIOD);
        }
    });
}

/// Фоновый цикл «Расширенной диагностики» (v0.18.0):
/// - раз в 5 с при активном режиме снимает лёгкий Win32-снимок (PID VPN, адаптеры, маршрут 1.2.3.4, NRPT)
///   и дописывает только дельты в `deep-trace.jsonl`;
/// - по истечении срока (3 ч / 24 ч) автоматически выключает режим, откатывает настройки клиентов,
///   отправляет пакет в Jira Service Desk (если включено) и показывает уведомление-бабл пользователю.
fn spawn_deep_diag(dir: PathBuf, shared: SharedRef) {
    std::thread::spawn(move || {
        let mut prev_state: Option<vpn_monitor::deep_diag::NetworkStackSnapshot> = None;
        loop {
            let now = vpn_monitor::metrics::now_ms();
            let (enabled, until_ms, auto_send, dur_h) = {
                let sh = lock(&shared);
                (
                    sh.prefs.deep_diag.enabled,
                    sh.prefs.deep_diag.until_ms,
                    sh.prefs.deep_diag.auto_send_ticket,
                    sh.prefs.deep_diag.duration_hours,
                )
            };
            if !enabled {
                prev_state = None;
                vpn_monitor::deep_diag::prune_old_trace(&dir, now);
                std::thread::sleep(Duration::from_secs(15));
                continue;
            }
            if let Some(until) = until_ms
                && now >= until
            {
                info!(
                    "deep-diag",
                    "срок расширенной диагностики истёк — останавливаю и откатываю"
                );
                let _ = crate::api::stop_deep_diag(&shared, false);
                prev_state = None;
                if auto_send {
                    match crate::api::auto_send_deep_diag_ticket(&shared, dur_h) {
                        Ok(created) => {
                            {
                                let mut sh = lock(&shared);
                                sh.prefs.deep_diag.last_auto_ticket_key = Some(created.key.clone());
                                sh.prefs.deep_diag.last_auto_ticket_url = Some(created.url.clone());
                                let _ = sh.prefs.save(&dir);
                            }
                            let _ = win::toast(
                                "Расширенная диагностика завершена",
                                &format!(
                                    "Отчёт автоматически отправлен в поддержку ({}). Ссылка на тикет появилась в меню трея.",
                                    created.key
                                ),
                            );
                        }
                        Err(e) => {
                            warn!("deep-diag", "авто-отправка тикета не удалась: {e}");
                            let _ = win::toast(
                                "Расширенная диагностика завершена",
                                &format!(
                                    "Запись остановлена, настройки откачены. Авто-отправка не прошла ({e}) — отправьте пакет из «Настроек»."
                                ),
                            );
                        }
                    }
                } else {
                    let _ = win::toast(
                        "Расширенная диагностика завершена",
                        "Запись остановлена, настройки VPN-клиентов возвращены в исходное состояние.",
                    );
                }
                std::thread::sleep(Duration::from_secs(15));
                continue;
            }

            let cur = vpn_monitor::deep_diag::collect_network_stack();
            if let Some(prev) = &prev_state {
                let deltas = vpn_monitor::deep_diag::diff_network_stacks(prev, &cur, now);
                if !deltas.is_empty() {
                    vpn_monitor::deep_diag::append_trace_deltas(&dir, &deltas);
                }
            }
            prev_state = Some(cur);
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

/// Статусы заявок в поддержку (v0.8): раз в 15 минут спрашиваем Jira о нерешённых, смена — уведомление.
/// Заявок нет или все решены — сеть не трогаем.
fn spawn_tickets(dir: PathBuf, shared: SharedRef) {
    std::thread::spawn(move || {
        let mut last_err = String::new();
        std::thread::sleep(Duration::from_secs(90));
        loop {
            let open = vpn_monitor::jsm::open_tickets(&vpn_monitor::jsm::load_tickets(&dir));
            let (url, notify) = {
                let sh = lock(&shared);
                (sh.settings.support_url.clone(), sh.prefs.notify.tickets)
            };
            if !open.is_empty()
                && let (Some(p), Some(ad)) = (
                    vpn_monitor::jsm::parse_portal(&url),
                    vpn_monitor::creds::load_ad(),
                )
            {
                let (toasts, err) =
                    vpn_monitor::jsm::refresh_statuses(&dir, &p, &ad.login, &ad.password);
                for (title, body) in toasts {
                    info!("support", "{title}");
                    if notify && let Err(e) = win::toast(&title, &body) {
                        warn!("support", "{e}");
                    }
                }
                // ошибку (нет VPN, сменился пароль) пишем один раз, пока она та же
                let e = err.unwrap_or_default();
                if !e.is_empty() && e != last_err {
                    warn!("support", "статусы заявок не узнать: {e}");
                }
                last_err = e;
            }
            std::thread::sleep(vpn_monitor::jsm::STATUS_PERIOD);
        }
    });
}

fn spawn_office(base: Settings, dir: PathBuf, shared: SharedRef) {
    std::thread::spawn(move || {
        let path = dir.join(vpn_monitor::office::FILE);
        let mut last: Option<String> = std::fs::read_to_string(&path).ok();
        let mut last_err = String::new();
        std::thread::sleep(Duration::from_secs(20));
        loop {
            match vpn_monitor::office::fetch(&base.release_base_url) {
                Ok(text) if text == last => {}
                Ok(Some(text)) => match vpn_monitor::office::apply(&base, &text) {
                    Ok((s, keys)) => {
                        info!(
                            "office",
                            "применены удалённые настройки: {}",
                            keys.join(", ")
                        );
                        let _ = std::fs::write(&path, &text);
                        let mut sh = lock(&shared);
                        sh.settings = s;
                        sync_custom_targets(&mut sh);
                        sh.office_keys = Some(keys);
                        sh.office_at = Some(vpn_monitor::metrics::now_ms());
                        last = Some(text);
                    }
                    Err(e) => warn!("office", "удалённые настройки не применены: {e}"),
                },
                Ok(None) => {
                    if last.is_some() {
                        info!("office", "удалённых настроек больше нет — возвращаю свои");
                        let _ = std::fs::remove_file(&path);
                        let mut sh = lock(&shared);
                        sh.settings = base.clone();
                        sync_custom_targets(&mut sh);
                        sh.office_keys = None;
                        sh.office_at = Some(vpn_monitor::metrics::now_ms());
                        last = None;
                    }
                }
                // без сети это раз в 5 минут — пишем, только когда ошибка поменялась
                Err(e) if e != last_err => {
                    warn!("office", "не проверить удалённые настройки: {e}");
                    last_err = e;
                }
                Err(_) => {}
            }
            std::thread::sleep(vpn_monitor::office::PERIOD);
        }
    });
}

fn spawn_updater(
    settings: Settings,
    dir: PathBuf,
    proxy: EventLoopProxy<UserEvent>,
    now_rx: mpsc::Receiver<()>,
    shared: SharedRef,
) {
    std::thread::spawn(move || {
        let base = settings.release_base_url.clone();
        let period = Duration::from_secs(settings.update_interval_min.max(1) * 60);
        let mut failed: Option<(String, u32)> = None;
        std::thread::sleep(Duration::from_secs(10));
        loop {
            let (channel, paused, force) = {
                let sh = lock(&shared);
                (
                    sh.prefs.channel.clone(),
                    sh.prefs.paused(vpn_monitor::metrics::now_ms()),
                    sh.install_now,
                )
            };
            match update::fetch_channel_version(&base, &channel) {
                Ok(latest) => {
                    info!("update", "последняя версия {latest}, своя {VERSION}");
                    let _ = proxy.send_event(UserEvent::LatestVersion(latest.clone()));
                    {
                        let mut sh = lock(&shared);
                        sh.latest = Some(latest.clone());
                        sh.update_error = None;
                    }
                    let tries = failed
                        .as_ref()
                        .filter(|(v, _)| *v == latest)
                        .map_or(0, |(_, n)| *n);
                    // во время паузы не обновляемся: сотрудник, скорее всего, на звонке
                    // «Поставить сейчас» из окна — и на паузе, и после неудачных попыток
                    if update::needs_update_safe(VERSION, &latest, update::MIN_SAFE_VERSION)
                        && (force || (tries < 3 && !paused))
                    {
                        match apply_update(&base, &latest, &dir) {
                            Ok(exe) => {
                                let _ = proxy.send_event(UserEvent::RestartInto(exe));
                                return;
                            }
                            Err(e) => {
                                error!(
                                    "update",
                                    "обновление до {latest} не удалось (попытка {}): {e}",
                                    tries + 1
                                );
                                {
                                    let mut sh = lock(&shared);
                                    sh.update_error = Some(e.clone());
                                    sh.install_now = false;
                                }
                                let _ = proxy.send_event(UserEvent::UpdateError(e));
                                failed = Some((latest, tries + 1));
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!("update", "не узнать последнюю версию: {e}");
                    lock(&shared).update_error = Some(e.clone());
                    let _ = proxy.send_event(UserEvent::UpdateError(e));
                }
            }
            // ждём период или запрос «обновить сейчас» из окна (R7.3)
            match now_rx.recv_timeout(period) {
                Ok(()) => info!("update", "проверка обновления по запросу из окна"),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(period),
            }
        }
    });
}

fn apply_update(base: &str, ver: &str, dir: &std::path::Path) -> Result<PathBuf, String> {
    info!("update", "ставлю версию {ver}: качаю настройки");
    let (raw, exe_info) = update::fetch_settings(base, ver)?;
    if exe_info.version.trim_start_matches('v') != ver {
        return Err(format!(
            "settings.json релиза {ver} описывает exe версии {}",
            exe_info.version
        ));
    }
    let dest = dir.join(update::exe_name(ver));
    info!("update", "качаю exe → {}", dest.display());
    let size = update::download_exe(base, ver, &exe_info.sha256, &exe_info.asset, &dest)?;
    info!("update", "exe скачан ({size} байт), SHA-256 совпал");
    std::fs::write(dir.join("settings.json"), raw).map_err(|e| format!("settings.json: {e}"))?;
    // на постоянное место `vpn-monitor.exe` (запущенный — в `vpn-monitor.old.exe`)
    crate::install::place_exe(&dest, dir, crate::install::Place::Move)
}

fn toggle_autostart(u: &mut Ui) {
    let on = u.autostart.is_checked();
    let res = if on {
        std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|p| win::autostart_set(&p))
    } else {
        win::autostart_remove()
    };
    match res {
        Ok(()) => info!(
            "tray",
            "автозапуск {}",
            if on {
                "включён"
            } else {
                "выключен"
            }
        ),
        Err(e) => {
            error!("tray", "{e}");
            u.autostart.set_checked(!on);
        }
    }
}

fn build_ui(settings: &Settings, api_ok: bool, wizard: bool) -> Result<Ui, String> {
    let menu = Menu::new();
    let item = |t: &str| MenuItem::new(t, false, None);
    let title = item("Domini VPN");
    let status = item("Первая проверка…");
    let targets: Vec<(String, MenuItem)> = settings
        .targets
        .iter()
        .filter(|t| t.enabled)
        .map(|t| (t.id.clone(), item(&format!("{}: —", t.name))))
        .collect();
    let internet = item(&format!("{}: —", settings.internet.name));
    let stability = item("Стабильность: —");
    let updated = item("Обновлено: —");
    let check_now = MenuItem::new("Проверить сейчас", true, None);
    let open_window = MenuItem::new(
        if api_ok {
            "Открыть окно — графики и диагностика"
        } else {
            "Окно недоступно — см. лог"
        },
        api_ok,
        None,
    );
    let open_log = MenuItem::new("Открыть лог", true, None);
    let open_dir = MenuItem::new("Открыть папку (секреты, настройки)", true, None);
    let autostart = CheckMenuItem::new(
        "Значок в трее при входе",
        true,
        win::autostart_get().is_some(),
        None,
    );
    let version = item(&format!("Версия {VERSION}"));
    let quit = MenuItem::new("Закрыть", true, None);

    let sep = PredefinedMenuItem::separator;
    let add = |m: &dyn tray_icon::menu::IsMenuItem| menu.append(m).map_err(|e| e.to_string());
    add(&title)?;
    add(&status)?;
    add(&sep())?;
    for (_, i) in &targets {
        add(i)?;
    }
    add(&internet)?;
    add(&stability)?;
    add(&updated)?;
    add(&sep())?;
    add(&check_now)?;
    add(&open_window)?;
    add(&open_log)?;
    add(&open_dir)?;
    add(&sep())?;
    add(&autostart)?;
    add(&version)?;
    add(&quit)?;

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip(if wizard {
            "Domini VPN Monitor — завершите настройку"
        } else {
            "Domini VPN — первая проверка…"
        })
        .with_icon(if wizard {
            make_logo_icon()
        } else {
            make_icon(Badge::Unknown, Color::Red, false, false)
        })
        .build()
        .map_err(|e| e.to_string())?;
    info!("tray", "иконка в трее создана");
    Ok(Ui {
        tray,
        title,
        status,
        targets,
        internet,
        stability,
        updated,
        check_now,
        open_window,
        open_log,
        open_dir,
        autostart,
        version,
        quit,
        checking: false,
        paused: false,
        wizard,
        last: None,
        latest: None,
        update_error: None,
    })
}

fn make_logo_icon() -> Icon {
    let sz = icon::native_tray_size();
    Icon::from_rgba(icon::render_logo_sized(sz), sz, sz).expect("иконка логотипа RGBA")
}

fn make_icon(b: Badge, c: Color, checking: bool, world_warn: bool) -> Icon {
    let sz = icon::native_tray_size();
    Icon::from_rgba(icon::render_sized(b, c, checking, world_warn, sz), sz, sz)
        .expect("иконка трея RGBA")
}

/// Сервисы офиса проверялись без входа AD (проба пишет «нет входа…» в `note`).
fn need_login(s: &vpn_monitor::monitor::Snapshot) -> bool {
    s.targets.iter().any(|t| {
        t.note
            .as_deref()
            .is_some_and(|n| n.starts_with("нет входа"))
    })
}

fn refresh(u: &mut Ui) {
    if u.wizard {
        let _ = u.tray.set_icon(Some(make_logo_icon()));
        let _ = u
            .tray
            .set_tooltip(Some("Domini VPN Monitor — завершите настройку"));
        return;
    }
    let (badge, color) = u.last.as_ref().map_or((Badge::Unknown, Color::Red), |s| {
        (s.verdict.badge, s.verdict.color)
    });
    // нет входа AD (вышли в «Настройках» или ещё не входили) — жёлтый «!» на иконке, пока не войдут
    let need_login = u.last.as_ref().is_some_and(need_login);
    let (badge, color) = if u.paused {
        (Badge::Paused, Color::Gray)
    } else if need_login && !matches!(badge, Badge::NoInternet | Badge::Captive) {
        (Badge::NoVpn, Color::Yellow)
    } else {
        (badge, color)
    };
    let world_warn = u.last.as_ref().is_some_and(|s| s.world_warning.is_some());
    let _ = u
        .tray
        .set_icon(Some(make_icon(badge, color, u.checking, world_warn)));
    u.check_now.set_enabled(!u.checking);

    let mut ver = format!("Версия {VERSION}");
    match (&u.latest, &u.update_error) {
        (Some(l), _) if l == VERSION => ver += " · последняя",
        (Some(l), None) => ver += &format!(" · ставится {l}…"),
        (Some(l), Some(_)) => ver += &format!(" · не удалось обновить до {l}, см. лог"),
        (None, Some(_)) => ver += " · обновления недоступны, см. лог",
        (None, None) => {}
    }
    u.version.set_text(ver);

    let Some(s) = &u.last else {
        if u.checking {
            u.status.set_text("Идёт проверка…");
        }
        return;
    };
    let v = &s.verdict;
    let status = if u.checking {
        "Идёт проверка…".to_string()
    } else {
        match v.badge {
            Badge::NoVpn => "VPN не включён".to_string(),
            Badge::WeakInternet(_) => {
                format!("Слабый интернет · оценка VPN {:02}", v.score.unwrap_or(0))
            }
            Badge::Score(n) => format!("Оценка VPN {n:02} · {}", v.color.ru()),
            Badge::Unknown => "Нет данных".to_string(),
            Badge::NoInternet => "Нет интернета — VPN не оценивается".to_string(),
            Badge::Captive => "Wi‑Fi требует входа — откройте браузер".to_string(),
            Badge::Paused => "Проверки на паузе".to_string(),
        }
    };
    u.status.set_text(&status);
    // «Domini VPN · Happ / профиль» — клиент и профиль VPN (R4.3)
    u.title.set_text(match &s.client {
        Some(c) => format!(
            "Domini VPN · {}{}",
            c.name,
            c.profile
                .as_deref()
                .map(|p| format!(" / {p}"))
                .unwrap_or_default()
        ),
        None => "Domini VPN".into(),
    });
    for (id, item) in &u.targets {
        if let Some(r) = s.targets.iter().find(|r| &r.target_id == id) {
            item.set_text(target_line(r));
        }
    }
    u.internet.set_text(match &s.internet {
        Some(r) if r.mbps.is_some() => format!(
            "{}: {:.1} Мбит/с · {}",
            r.name,
            r.mbps.unwrap_or(0.0),
            log::hhmm(r.at)
        ),
        Some(r) => format!("{}: {}", r.name, fail_text(r)),
        None => "Интернет: ещё не мерился".to_string(),
    });
    u.stability.set_text(match v.stability {
        Some(st) => format!("Стабильность: {:.0}%", st * 100.0),
        None => "Стабильность: —".into(),
    });
    u.updated
        .set_text(format!("Обновлено: {}", log::hhmm(s.at)));

    // подсказка иконки — несколько строк: оценка, вывод, цифры звеньев, время (v0.6)
    let title = match v.score {
        _ if need_login && !u.paused => "⚠️ Требуется вход — Domini VPN Monitor".to_string(),
        Some(n) if matches!(v.badge, Badge::Score(_) | Badge::WeakInternet(_)) => {
            format!("Domini VPN Monitor — {n}/99")
        }
        _ => "Domini VPN Monitor".to_string(),
    };
    let client = s.client.as_ref().map(|c| c.name.as_str()).unwrap_or("VPN");
    let (line, nums) = if u.paused {
        ("Проверки на паузе".to_string(), String::new())
    } else {
        match (&v.badge, &s.route) {
            (Badge::NoInternet, _) => (
                "Нет интернета — VPN проверим, когда сеть вернётся".into(),
                String::new(),
            ),
            (Badge::Captive, _) => (
                "Wi‑Fi требует входа на своей странице".into(),
                String::new(),
            ),
            (Badge::Unknown, _) if s.waking => ("Проверяю после сна…".into(), String::new()),
            (_, Some(r)) => (
                vpn_monitor::route::headline(r, client),
                vpn_monitor::route::numbers(r),
            ),
            _ => (status.clone(), String::new()),
        }
    };
    let tip = vpn_monitor::route::tooltip(&[
        title,
        line,
        nums,
        format!("Проверено в {}", log::hhmm(s.at)),
    ]);
    let _ = u.tray.set_tooltip(Some(tip));
}

fn target_line(r: &ProbeResult) -> String {
    let mut s = format!("{}: ", r.name);
    if !r.reachable {
        return s + &fail_text(r);
    }
    if r.role == Some(Role::Speed) {
        match r.mbps {
            Some(m) if r.ok => s += &format!("{m:.1} Мбит/с · "),
            _ => {}
        }
    }
    if let Some(l) = r.latency_ms {
        s += &format!("{l:.0} мс");
    }
    if r.via_vpn == Some(false) {
        s += " · без ВПН";
    }
    if !r.ok {
        s += &format!(" · ⚠ {}", fail_text(r));
    } else if r.note.is_some() {
        s += " · ⚠ без кредов";
    }
    s
}

fn fail_text(r: &ProbeResult) -> String {
    match r.fail {
        Some(Fail::Dns) => "недоступен (DNS)".into(),
        Some(Fail::Connect) => "недоступен (нет соединения)".into(),
        Some(Fail::Timeout) => "таймаут".into(),
        Some(Fail::Auth) if r.http_status == Some(403) => "нет прав доступа (HTTP 403)".into(),
        Some(Fail::Auth) => "вход AD не принят — войдите заново".into(),
        Some(Fail::Http) => format!(
            "ошибка HTTP {}",
            r.http_status.map(|c| c.to_string()).unwrap_or_default()
        ),
        Some(Fail::Config) => "ошибка настроек".into(),
        None if r.note.is_some() => "требуется вход AD".into(),
        None => "ошибка".into(),
    }
}
