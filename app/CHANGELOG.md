# Что нового

Паспорт приложения в Confluence: https://confluence.corp.dominigames.com/spaces/IT/pages/46499140/IT+%D0%A2%D1%80%D0%B5%D0%B9+%D0%BF%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D0%B5+Domini+VPN+Monitor

## 0.22.1 (2026-12-16) — Точная диагностика состояния иконки в трее (`tray_visible`)
- **Точное определение иконки в трее для `domini-cli`.** Локальный API `GET /api/state` теперь явно отдаёт флаг `tray_visible` (`true`, когда иконка в трее активна, и `false`, когда работает только фоновый сервис), благодаря чему `domini doctor` и `domini vpn status` безошибочно отличают скрытый трей от активного ([#74 — Добавить поле tray_visible в GET /api/state](https://github.com/dominigamesru/vpn-monitor/issues/74)).

### Технически
- `app.rs` / `api.rs` / `web/api-help.md` / `.github/scripts/cli_setup_test.py` ([#74](https://github.com/dominigamesru/vpn-monitor/issues/74)): добавлено поле `Shared.tray_visible`, синхронизируемое при старте (`StartCause::Init`), показе (`UserEvent::ShowTray`) и всех путях скрытия/выхода (`UserEvent::HideTray`, `UserEvent::Quit`, системное меню и flyout IPC); отдаётся в `GET /api/state` и `diagnostics.app.tray_visible`; добавлены unit-тест `state_endpoint_exposes_tray_visible_toggle` и E2E-проверка в Windows CI.

## 0.22.0 (2026-12-16) — Состояние «Из офиса» с баблом в трее и более точная диагностика
- **Состояние «Из офиса» и бабл в трее.** Когда вы работаете из офисной сети напрямую без VPN, приложение теперь явно показывает заголовок «Из офиса» и зелёный бабл «Из офиса» в меню трея (а также «(Из офиса)» в шапке окна), чтобы сразу отличать работу из офиса от работы через VPN ([#72 — Состояние «Из офиса» с баблом в трее и исправление 4 багов диагностики](https://github.com/dominigamesru/vpn-monitor/issues/72)).
- **Нет ложной тревоги по SVN без прав доступа.** Если у сотрудника нет прав на репозитории SVN (`HTTP 403`), но Confluence и Jira работают, приложение больше не снижает оценку и не просит перевводить пароль AD ([#72 — Состояние «Из офиса» с баблом в трее и исправление 4 багов диагностики](https://github.com/dominigamesru/vpn-monitor/issues/72)).
- **Без ложных конфликтов VPN и точные подсказки.** Спящие фоновые службы Windows других VPN-клиентов больше не вызывают ложное предупреждение о конфликте нескольких VPN, предупреждение по сервисам «мира» называет реальный активный клиент вместо «Happ», а внешний адаптер Hyper-V `vEthernet (External)` корректно определяется как кабельная сеть ([#72 — Состояние «Из офиса» с баблом в трее и исправление 4 багов диагностики](https://github.com/dominigamesru/vpn-monitor/issues/72)).

### Технически
- `monitor.rs` / `route.rs` / `netctx.rs` / `api.rs` / `flyout.html` / `index.html` ([#72](https://github.com/dominigamesru/vpn-monitor/issues/72)): флаг `in_office` (`#[serde(default)]`) в `Snapshot`, `Route`, `/api/state` и `/api/public/status`, заголовок «Из офиса», бабл `«Из офиса»` в `ctxRow()` и `netctx::bubbles()`.
- `probe.rs` / `route.rs` / `monitor.rs` / `advice.rs` / `app.rs` ([#72](https://github.com/dominigamesru/vpn-monitor/issues/72)): `Svc::NoAccess` для `SVN HTTP 403` при работающих офисных сервисах, разделение текстов `HTTP 401` и `HTTP 403` без упоминания `secrets.env`.
- `deep_diag.rs` / `config/settings.json` / `diag.rs` ([#72](https://github.com/dominigamesru/vpn-monitor/issues/72)): исключение фоновых служб (`AmneziaVPN-service.exe`, `agent_ovpnconnect.exe`, `ovpnhelper_service.exe`, `happd.exe`) из конфликта семейств VPN-процессов, динамическое имя VPN в `world_warning`, разрешение `vEthernet (External)` в `diag::is_virtual_switch`.

## 0.21.0 (2026-12-16) — Защита от установки вторым пользователем, скорость VPN в трее и автоподключение domini mcp
- **Один компьютер — одна установка.** При попытке установить VPN Monitor под вторым пользователем Windows приложение аккуратно предупреждает, кем оно уже установлено (модальным окном при явном запуске exe и JSON-ответом для `domini` через `--check-install` / `--quiet`) ([#70 — Запрет установки от второго пользователя, скорость VPN в трее и автоподключение domini mcp](https://github.com/dominigamesru/vpn-monitor/issues/70)).
- **Лучшая скорость внутри VPN прямо перед пингом.** В меню трея у строки «VPN» теперь сразу показана лучшая скорость до корпоративных ресурсов через туннель вместе с задержкой (`↓120 Мбит/с · 42 мс`) ([#70 — Запрет установки от второго пользователя, скорость VPN в трее и автоподключение domini mcp](https://github.com/dominigamesru/vpn-monitor/issues/70)).
- **Автоподключение `domini mcp` и чистая вкладка промптов.** `domini mcp install` теперь выполняется автоматически в фоне, а вкладка «AI-агент» показывает только актуальные готовые промпты для единого `domini mcp` (блок установки появляется только если `domini mcp` не установлен) ([#70 — Запрет установки от второго пользователя, скорость VPN в трее и автоподключение domini mcp](https://github.com/dominigamesru/vpn-monitor/issues/70)).

### Технически
- `win.rs` / `install.rs` / `main.rs` / `app.rs` / `api.rs` ([#70](https://github.com/dominigamesru/vpn-monitor/issues/70)): маркер владельца `%ProgramData%\DominiVPNMonitor\owner.json` + глобальный мьютекс `Global\DominiVPNMonitor.Machine`, CLI-флаг `--check-install` (JSON, код `0`/`3`, `error_code: "already_installed_by_other_user"`), очистка маркера при удалении.
- `domini.rs` / `app.rs` / `api.rs` ([#70](https://github.com/dominigamesru/vpn-monitor/issues/70)): `mcp_status()` (`domini mcp status --json`), `ensure_mcp_installed()` (`domini mcp install --json` в `spawn_domini_sync`), кэшированное поле `domini_mcp_installed` в `/api/state`.
- `flyout.html` / `index.html` / `docs/screens.html` ([#70](https://github.com/dominigamesru/vpn-monitor/issues/70)): `vpnVal` (`↓скорость · пинг`) в строке VPN `viewRoute()`, условный показ `#agInstallCard` при `!domini_installed || !domini_mcp_installed`, обновлённые 6 промптов `AG_EXAMPLES` под единый `domini mcp` и `servicedesk_*`.

## 0.20.1 (2026-12-16) — Поиск в меню Пуск, вход только через системное окно Windows и понятный статус без AD
- **Поиск в меню Пуск Windows.** Приложение теперь создаёт ярлык в меню Пуск (`Domini VPN Monitor (ВПН Монитор)`), поэтому после нажатия «Закрыть» его легко найти через кнопку Windows по `domini`, `vpn`, `впн` или `монитор` ([#68 — Ярлык в меню Пуск, кнопка «Закрыть», только системное окно входа и статус без AD в трее](https://github.com/dominigamesru/vpn-monitor/issues/68)).
- **Вход только через системное окно Windows.** Убраны веб-формы логина и пароля из мастера настройки и «Настроек» — кнопка «Войти» везде (в трее, мастере и Настройках) сразу открывает нативный системный диалог Windows ([#68 — Ярлык в меню Пуск, кнопка «Закрыть», только системное окно входа и статус без AD в трее](https://github.com/dominigamesru/vpn-monitor/issues/68)).
- **Понятный статус без входа AD, кнопка «Закрыть» и вкладка «AI-агент» под `domini mcp`.** Если пользователь разлогинен, в трее вместо ошибки «Офис» явно показывается «Требуется учётная запись AD» с кнопкой быстрого входа; кнопка закрытия трея переименована в «Закрыть»; вкладка «AI-агент» переведена на единый корпоративный `domini mcp` (`domini mcp install`) и локальный HTTP API ([#68 — Ярлык в меню Пуск, кнопка «Закрыть», только системное окно входа, статус без AD и domini mcp](https://github.com/dominigamesru/vpn-monitor/issues/68)).

### Технически
- `win.rs` / `install.rs` / `app.rs` / `api.rs` ([#68](https://github.com/dominigamesru/vpn-monitor/issues/68)): `win::start_menu_shortcut` / `start_menu_shortcut_remove` (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Domini VPN Monitor (ВПН Монитор).lnk`, `--open`), пункт системного меню «Закрыть».
- `flyout.html` / `index.html` / `docs/screens.html` ([#68](https://github.com/dominigamesru/vpn-monitor/issues/68)): удалены HTML-формы логина/пароля, `triggerPromptLogin()` / `runOsPromptLogin()` подключены ко всем кнопкам «Войти» и «Сменить», исправлен вердикт и строка «Офис» при `!S.login`, переименована кнопка «Закрыть», вкладка `#agent` переведена на `domini mcp install` / `domini mcp serve` + HTTP API (`/api/public/status`, `/api/state`).

## 0.20.0 (2026-12-16) — Автоустановка Domini CLI, единые секреты corp и системное окно входа Windows
- **Автоустановка Domini CLI.** При установке VPN Monitor теперь автоматически и тихо устанавливает Domini CLI (без лишних интерактивных окон и без запуска мастера ролей), а если на момент установки нет VPN — доустанавливает позже в фоне ([#65 — Автоустановка Domini CLI, перенос секретов в corp-секцию и системное окно входа](https://github.com/dominigamesru/vpn-monitor/issues/65)).
- **Единые корпоративные секреты (`domini secrets` / `corp`).** Секреты VPN Monitor автоматически переносятся в корпоративную секцию `corp` с регистрацией потребителя `vpn-monitor` и читаются напрямую в память процесса без `.env`. При попытке очистить секреты без `--force` Domini CLI предупреждает, что ими пользуется VPN Monitor ([#65 — Автоустановка Domini CLI, перенос секретов в corp-секцию и системное окно входа](https://github.com/dominigamesru/vpn-monitor/issues/65)).
- **Системное окно входа Windows в мастере.** В шаге входа мастера настройки и в «Настройках» появилась кнопка «Окно входа Windows», которая открывает нативный системный диалог Windows (`domini ad login --prompt`) ([#65 — Автоустановка Domini CLI, перенос секретов в corp-секцию и системное окно входа](https://github.com/dominigamesru/vpn-monitor/issues/65)).

### Технически
- `domini.rs` / `secrets.rs` / `login.rs` / `settings.rs` / `config/settings.json` / `app.rs` / `install.rs` ([#65](https://github.com/dominigamesru/vpn-monitor/issues/65)): поле `domini_install_url` (вшито в инсталлер, `#[serde(default)]`), фоновый `spawn_domini_sync` (`install_silent` + `migrate_secrets_to_corp`), загрузка `domini secrets load --scope corp --consumer vpn-monitor --format json` в память процесса (`Secrets::domini_corp` с `zeroize` и 30-с кэшем), сохранение PAT через `--value-stdin`, снятие потребителя `unregister_consumer` при удалении.
- `api.rs` / `flyout.html` / `index.html` / `web/api-help.md` / `docs/screens.html` / `docs/ux/scenarios.md` ([#65](https://github.com/dominigamesru/vpn-monitor/issues/65)): `POST /api/credentials/prompt` (`domini ad login --prompt --json`), поле `domini_installed` в `/api/state`, кнопка «Окно входа Windows» в мастере и Настройках.

## 0.19.0 (2026-12-16) — Фоновый сервис с автообновлением и отдельная иконка в трее
- **История и диагностика больше не пропадают, если скрыть значок.** Domini VPN Monitor теперь работает как фоновая служба пользователя без прав администратора и стартует всегда с включённым автообновлением. Кнопка «Скрыть значок в трее» убирает только иконку из трея — фоновый мониторинг, локальный API и сбор истории продолжают работать ([#64 — Фоновый сервис с автообновлением, отделённый от иконки в трее](https://github.com/dominigamesru/vpn-monitor/issues/64)).
- **Гибкое управление значком в трее.** Запуск с ярлыка на рабочем столе возвращает значок в трей с актуальным статусом. Если выключить «Запускать при входе в Windows», при входе запустится только фоновая служба без иконки в трее ([#64 — Фоновый сервис с автообновлением, отделённый от иконки в трее](https://github.com/dominigamesru/vpn-monitor/issues/64)).

### Технически
- `main.rs` / `app.rs` / `win.rs` / `install.rs` / `api.rs` / `docs/adr/0028-background-service-and-tray-split.md` ([#64](https://github.com/dominigamesru/vpn-monitor/issues/64)): режим `--service` (`StartMode::Service` vs `StartMode::Tray`), динамическое создание/уничтожение `TrayIcon` внутри единого фонового процесса через Win32 Events (`Local\DominiVPNMonitor.ShowTray`, `Local\DominiVPNMonitor.HideTray`, `Local\DominiVPNMonitor.Quit`), автозапуск сервиса `HKCU\...\Run\DominiVPNMonitorService` + watchdog-задача Планировщика заданий `DominiVPNMonitor\Service` без прав админа, сохранение видимости трея при автообновлении (`RestartInto`), поле `service_enabled` в `/api/state`, `POST /api/quit` скрывает только трей, полное удаление через `--uninstall` / `POST /api/uninstall` останавливает сервис и убирает все задачи.
- `flyout.html` / `index.html` / `docs/screens.html` / `docs/ux/scenarios.md` / `.github/scripts/cli_setup_test.py` ([#64](https://github.com/dominigamesru/vpn-monitor/issues/64)): обновлённые подписи «Скрыть значок в трее» и «Запускать при входе в Windows», E2E-проверка `--service` и живучести фонового сервиса после `POST /api/quit`.

## 0.18.1 (2026-12-16) — Статус VPN для внутренних веб-приложений
- **Внутренние веб-сервисы теперь видят реальный статус VPN.** Корпоративные веб-приложения (например, Playground) могут запрашивать у локального VPN Monitor короткую безопасную сводку (`color`, `badge`, `score`, задержка, скорость, причина обрыва) и показывать в тулбаре, работает ли туннель — без раскрытия логинов, IP-адресов, имён сетей, хостов и логов ([#62 — Публичный read-only GET /api/public/status с CORS для доверенных веб-приложений](https://github.com/dominigamesru/vpn-monitor/issues/62)).
- **Доступ только доверенным доменам.** Сторонние сайты в интернете не получают CORS-разрешений и не могут прочитать статус, а все защищённые маршруты `/api/*` и `/mcp` по-прежнему требуют Bearer-токен ([#62 — Публичный read-only GET /api/public/status с CORS для доверенных веб-приложений](https://github.com/dominigamesru/vpn-monitor/issues/62)).

### Технически
- `api.rs` / `settings.rs` / `config/settings.json` / `web/api-help.md` ([#62](https://github.com/dominigamesru/vpn-monitor/issues/62)): добавлен публичный read-only эндпоинт `GET /api/public/status` и preflight `OPTIONS /api/public/status` с проверкой `Origin` по настраиваемому белому списку `public_status_origins` (`https://*.corp.dominigames.com`, `https://*.dominigames.com`, `http://localhost:*`, `http://127.0.0.1:*`, `http://*.localhost:*`), заголовками `Access-Control-Allow-Origin`, `Vary: Origin`, `Cache-Control: no-store` и `Access-Control-Allow-Private-Network: true` (Chrome PNA); добавлены юнит- и HTTP-тесты (`public_status_origin_whitelist`, `public_status_endpoint_cors_pna_and_auth_regression`).

## 0.18.0 (2026-12-07) — Глубокая диагностика Happ и OpenVPN, «чёрный ящик» с авто-отправкой и тикет в трее
- **Глубокий сисадминский пакет диагностики без прав администратора.** В каждый пакет поддержки `domini_vpn_*.zip` теперь автоматически попадают снимок сетевого стека (маршруты, DNS, правила NRPT, процессы VPN с PID), события Windows (сон, краши, сеть за 48 ч), кольцевой снимок 5 последних обрывов и санитизированные хвосты логов Happ, OpenVPN Connect и OpenVPN GUI — секреты, ключи и внешние домены (`[ext-domain]`) вырезаются ([#57 — Глубокая диагностика Happ, OpenVPN GUI, OpenVPN Connect и системного слоя Windows](https://github.com/dominigamesru/vpn-monitor/issues/57)).
- **Режим «Расширенная диагностика» на 3 ч / 24 ч с автооткатом и авто-отправкой.** В «Настройках» появилась карточка включения локального «чёрного ящика» (записывает только моменты изменений раз в 5 с, без нагрузки на сеть) и опциональных подробных логов OpenVPN GUI / Happ. По истечении таймера режим сам выключается, откатывает настройки клиентов по резервной копии, отправляет отчёт в поддержку и показывает уведомление с номером тикета ([#57 — Глубокая диагностика VPN-клиентов](https://github.com/dominigamesru/vpn-monitor/issues/57)).
- **Открытый тикет в меню трея и запущенные службы в «Защите ПК».** Если у сотрудника есть открытая заявка в поддержку, её номер (например `ITS-134`) отображается кликабельной ссылкой слева от иконки `?` в трее и пропадает после закрытия. В «Защите ПК» и пакетах диагностики теперь прикладывается список реально запущенных служб Windows, а в `#admin` появились вкладка **«Сеть и клиенты»** и кнопка **«Сисадминский снимок (UAC)»** для проверки WFP-фильтров и `happ-diag` ([#57 — Глубокая диагностика VPN-клиентов](https://github.com/dominigamesru/vpn-monitor/issues/57)).
- **Точнее определение Happ 4.8+.** Добавлен адаптер `happ-xray` (`Happ Tunnel`) и дочерние процессы `xray.exe`/`sing-box.exe`, а техническая обёртка `proxy` больше не подменяет имя профиля Happ ([#57 — Глубокая диагностика VPN-клиентов](https://github.com/dominigamesru/vpn-monitor/issues/57)).

### Технически
- `deep_diag.rs` / `prefs.rs` / `docs/adr/0027-deep-vpn-diagnostics.md` ([#57](https://github.com/dominigamesru/vpn-monitor/issues/57)): нативный сбор без UAC (`GetIpForwardTable`, `GetAdaptersAddresses` с DNS, `GetIfTable`, `HKLM\...\DnsPolicyConfig` NRPT, `CreateToolhelp32Snapshot` + `GetProcessTimes`), Event Log (`System`, `Application`, `NetworkProfile`, `WLAN-AutoConfig`, `NCSI`, `DNS-Client`), санитайзер `sanitize_client_log` (вырезает прокси-URI, PEM, токены и маскирует внешние домены `[ext-domain]`), кольцевой буфер `incidents_ring.json`, «чёрный ящик» `deep-trace.jsonl`, SHA-256 бэкап и атомарный откат `OpenVPN GUI` (`log_append`/`verb 4`) и `Happ` (`log.level`), разовый `POST /api/admin/uac-snapshot` через `ShellExecuteW("runas")`.
- `security.rs` / `bundle.rs` / `api.rs` / `app.rs` ([#57](https://github.com/dominigamesru/vpn-monitor/issues/57)): `SecurityReport.running_services`, расширение ZIP-пакета v2 (`network_stack.json`, `windows_events.json`, `incidents_ring.json`, `clients_meta.json`, `uac_snapshot.json`, `deep-trace.jsonl`, `logs/clients/*`), новые красные флаги `analyze_deep_diag_flags` (NRPT/WFP, краш-дампы Happ, Event ID 1000/7031/7034, `KEEPALIVE_TIMEOUT`), `GET /api/deep-diag`, `POST /api/deep-diag/{start,stop}`, фоновый поток `spawn_deep_diag` с авто-отправкой `auto_send_deep_diag_ticket`, поле `open_ticket` в `/api/state`.
- `vpn.rs` / `settings.json` / `flyout.html` / `index.html` / `docs/screens.html` ([#57](https://github.com/dominigamesru/vpn-monitor/issues/57)): `happ-xray` и `Happ Tunnel` в правиле `Happ`, фильтрация локального outbound `proxy` (`127.0.0.1`), гиперссылка `.ft-ticket` слева от `?` в трее, Вариант A карточки «Расширенная диагностика» в «Настройках», таблица запущенных служб в «Защите», вкладка «Сеть и клиенты» и кнопка UAC в `#admin`.

## 0.17.1 (2026-12-07) — Точная проверка Defender, ровные графики, шапка в одну строку и фиксы по 4 тикетам
- **Честная проверка отключённого или вырезанного Windows Defender.** Приложение больше не принимает остаточные ключи реестра за включённый антивирус: теперь проверяются служба `WinDefend`, политики и процесс `MsMpEng.exe`, а кнопка «Открыть Безопасность Windows» безопасно откатывается на «Параметры» или классический брандмауэр, если компонент `SecHealthUI` удалён.
- **Шапка окна в одну строку и сплошная полоса «Где было плохо» без ложных пробелов.** Вкладки в шапке окна (включая «Админ» и длинные названия городов) больше не съезжают на вторую строку, а шаг суточных полос истории выровнен под 15-минутный интервал проверок — исчез ритмичный узор «зел-зел-пробел».
- **Меньше ложных тревог по VPN и мировым сервисам.** Выключенный на ночь или выходные Happ с остаточным `1.2.3.4` в DNS-кэше больше не записывается в критичную проблему «VPN включён, но не пропускает трафик», `HTTP 403` от WAF у DeepSeek через рабочий VPN не выдаётся за геоблокировку, а чужой адаптер `tun_incy` не приписывается к `OpenVPN Connect`.
- **Подсказки про конфликт нескольких VPN и полная диагностика в тикетах.** Если на ПК запущено ≥ 2 VPN-клиентов и есть сбой VPN или мира, приложение прямо советует закрыть лишний клиент; в модалке `#admin` добавлены красные флаги по статусу «Защита ПК» и нескольким запущенным VPN, а форма заявки дожидается данных защиты даже сразу после включения ПК.

### Технически
- `security.rs`: проверка `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, `Services\WinDefend` (`Start != 4` и `Get-Service WinDefend`), процесса `MsMpEng.exe`; не синтезировать `Enabled` и «базы ок» из остаточного `Real-Time Protection`; `running = proc_running` для Defender; `has_windowsdefender_uri()` / `resolve_action_with_defender_ui()` с фолбэком на `ms-settings:windowsdefender` и `Microsoft.WindowsFirewall`.
- `issues.rs`: `advice:fake_dns` при `vpn_client == None` и `cause:vpn/off` не открывает `critical vpn_stall`; при `IssueStore::open` вычищаются старые ложные эпизоды такого типа.
- `probe.rs` / `diag.rs` / `monitor.rs`: распознавание CloudFront/WAF `403` (`x-amz-cf-id`, `Server: CloudFront`, `via_vpn == Some(true)` без геоблок-редиректа) в `world_is_ok`; согласование единственного/множественного числа в `world_warning`.
- `vpn.rs` / `advice.rs` / `bundle.rs` / `api.rs` / `scripts/fetch_ticket.py`: `generic_wintun` без процесса соответствующего правила больше не подменяется на `OpenVPN Connect`; чтение `activeRoutingName` и `subConfigs[].selectedProfile` для Happ v4.8.3; нормализация `\\` в `install_path`; `advice::multi_vpn_advice()` и флаги в `bundle.rs` / `fetch_ticket.py` для ≥ 2 запущенных VPN и `security.status`.
- `index.html` / `docs/screens.html`: компактная однострочная шапка (`max-width: 1180px`, `v0.17.1`, `hdr-loc` с ellipsis), суточный шаг полос `900000 мс` (15 мин), запуск `/api/security/check` в `gatherSupport()` при отсутствии данных защиты.

## 0.17.0 (2026-12-04) — Вкладка «Тикеты» в админке, понятные имена пакетов и разбор тикетов через MCP
- **Вкладка «Тикеты» в разделе `#admin`.** Подтверждённые администраторы теперь видят в `#admin` список всех открытых тикетов VPN Monitor из корпоративной Jira (с фильтром «Показать закрытые») и могут одной кнопкой «Открыть диагностику» загрузить пакет и открыть окно разбора. Если у учётной записи нет прав на чтение проекта в Jira — показывается понятное сообщение об отсутствии прав.
- **Фиксированная максимальная высота окна диагностики пакетов.** Модалка разбора пакета (`#admDlg`) теперь всегда раскрывается на максимальную высоту экрана с внутренней прокруткой и не скачет при переключении вкладок («Обзор», «Окружение», «История», «Защита», «Лог», «Файлы пакета»).
- **Понятное имя файла пакета диагностики.** Вместо общего `vpn-monitor-bundle.zip` пакеты теперь называются `domini_vpn_<логин>_<YYYYMMDD>_<HHMM>.zip` (например `domini_vpn_rykov_sergey_20261204_1345.zip`) — и при отправке в Jira, и при ручном скачивании; парсер по-прежнему понимает старые архивы `vpn-monitor-bundle.zip` и `vpn-monitor-support.zip`.
- **Метка `vpn-monitor` в Jira и админские инструменты MCP.** При создании заявки приложение старается автоматически добавить label `vpn-monitor` (если у учётной записи есть право на редактирование — иначе создание заявки проходит как обычно). В MCP для админов добавлены `vpn_admin_tickets` (список тикетов Jira с корректным сообщением при отсутствии прав) и `vpn_admin_inspect_ticket` (мгновенный разбор тикета по его ключу, например `ITS-423`).

### Технически
- `bundle.rs` / `api.rs`: `make_bundle_filename()` (`domini_vpn_<login>_<YYYYMMDD>_<HHMM>.zip` по местному времени), `is_bundle_zip_name()` и `parse_files()` (обратная совместимость с `vpn-monitor-bundle.zip`, `vpn-monitor-support.zip` и россыпью вложений v0.13); `Content-Disposition` с актуальным именем на `GET`/`POST /api/support/bundle.zip`.
- `jsm.rs` / `settings.rs` / `settings.json`: best-effort `PUT /rest/api/2/issue/{key}` для label `vpn-monitor`; настраиваемый `admin_jira_jql`; `search_vpn_tickets()` и `fetch_ticket_bundle()` (единый ZIP или россыпь вложений + `issue.json`, SSRF-защита по базовому хосту Jira, классификация HTTP 401/403/404 и Jira DC 400 «project does not exist» в `no_permission: true`).
- `api.rs` / `mcp.rs`: `GET /api/admin/tickets`, `POST /api/admin/tickets/inspect` (в отдельных потоках), MCP `vpn_admin_tickets` и `vpn_admin_inspect_ticket` (с дублированием данных в `content` и `structuredContent`), обновление `/llms.txt`.
- `index.html` / `docs/screens.html` / `docs/ux/scenarios.md`: подтабы «Тикеты» и «Пакеты диагностики» в `#admBody`, фиксированная высота `dialog#admDlg[open]` (`height: calc(100vh - 36px)` с flex-раскладкой).

## 0.16.6 (2026-12-03) — Простая вкладка «AI-агент»: подключение одним промптом и готовые примеры
- **Подключение ИИ за 10 секунд без терминала и JSON.** Вкладка «AI-агент» разделена на два подтаба: на главном **«Быстрый старт и промпты»** лежит короткий универсальный промпт (со ссылкой на `/llms.txt` и `api.token`, опциональной подстановкой токена), а все команды CLI, JSON/TOML-конфиги и HTTP API аккуратно вынесены на второй подтаб **«Технические детали (MCP / API)»**.
- **Поддержка обычных веб-чатов и 6 готовых примеров промптов.** Если у сотрудника просто чат в браузере (ChatGPT, Claude, Gemini), переключатель за один клик копирует промпт со свежей сводкой состояния ПК; ниже — 6 готовых карточек-примеров («Почему тормозит?», «Что ломалось за месяц?», «Сравни Happ и OpenVPN», «Проверь хост», «Защита ПК», «Текст заявки сисадминам»).

### Технически
- `mcp.rs`: в `/llms.txt` добавлены точные рецепты подключения MCP для Claude Code, Gemini CLI (`--scope user`), Google Antigravity IDE (`mcp_config.json`), Claude Desktop/Cursor и Codex (`config.toml`).
- `index.html` / `docs/screens.html` / `docs/ux/scenarios.md` / `docs/prototypes/agent-tab-v017.html`: подтабы `#agTabSimple` и `#agTabTech`, живая подстановка `/api/summary` в режиме веб-чата, `ag-` префиксы классов.

## 0.16.5 (2026-12-03) — Меньше ложных красных тревог по задержке VPN и точный фильтр закрытых заявок
- **Повышенная задержка VPN больше не пугает красным, когда сервисы и SVN работают быстро.** Порог красной задержки VPN поднят с 700 до 1500 мс, а если все офисные сервисы отвечают `200 OK` и скорость SVN в норме (≥ 8 Мбит/с), задержка до 2,25 с даёт спокойный жёлтый статус вместо красной тревоги.
- **Сглаживание медианы сохраняется после автообновления и перезапуска.** При старте приложение прогревает окно медианы трёх проверок последними свежими замерами (до 45 мин, той же сети и клиента VPN), чтобы одиночный скачок задержки на первой проверке не пробивал ложный красный статус.
- **Закрытые заявки Jira (`Done`, `Closed`, `Решено`) больше не считаются открытыми.** В рекомендациях `vpn_issues` / `/api/issues` закрытые тикеты больше не мешают предложить создать новую заявку.

### Технически
- `settings.json` / `settings.rs` / `route.rs` / `admin-heuristics.html`: `vpn_bad_ms` = `1500.0`, мягкое ограничение `st_vpn_lat` до `Warn` при `st_svc == Good && st_svn == Good && vpn <= 1.5 * vpn_bad_ms`, тест-кейс на реальном логе (`tcp=736 мс, svn=13.38 Мбит/с`).
- `monitor.rs` / `app.rs`: `Monitor::seed_recent_window()` подгружает до 2 свежих записей (`≤ 45 мин`, того же `(vc, net)`) из `metrics_7d.json` при старте `spawn_checker`.
- `jsm.rs` / `issues.rs`: единая функция `jsm::is_ticket_closed()` для проверки категории (`DONE`/`COMPLETE`/`CLOSED`) и названия статуса (`Done`, `Closed`, `Resolved`, `Решено`, `Закрыто`, `Готово`, `Выполнено`).

## 0.16.4 (2026-12-03) — Безопасный `--help` в CLI и подключение MCP для Gemini CLI и Antigravity
- **Флаг `--help` и неизвестные аргументы больше не закрывают приложение в трее.** Добавлена полноценная справка `-h`/`--help` (печатает список флагов и выходит без установки), а любые неизвестные аргументы командной строки отклоняются с ошибкой вместо запуска установки поверх работающей копии.
- **Обновлена вкладка «AI-агент» для Gemini и Claude Code.** Добавлены готовые блоки подключения с Bearer-токеном для **Gemini CLI** (`gemini mcp add ... --scope user`) и **Google Antigravity IDE** (`mcp_config.json`), а в команде `claude mcp add` исправлен порядок флагов (`--header` после имени и URL).

### Технически
- `main.rs`: обработка `--help` / `-h` / `/?` и строгая проверка допустимых флагов перед запуском `install::run`; добавлена E2E-проверка `--help` и неизвестных флагов в `.github/scripts/cli_setup_test.py`.
- `index.html` / `docs/app.md` / `docs/screens.html`: отдельные карточки `#cmdGeminiCli` и `#cmdAntigravity`, исправленный `#cmdCode`.

## 0.16.3 (2026-12-03) — Bearer-токен для всего локального API и MCP (`api.token`)
- **Весь локальный API и MCP защищены Bearer-токеном.** Все эндпоинты `/api/*` (кроме публичной справки `/api/help` и `/llms.txt`) и `POST /mcp` теперь требуют заголовок `Authorization: Bearer <token>`. Токен хранится в пользовательском файле `%LOCALAPPDATA%\DominiVPNMonitor\api.token` и сохраняется между перезапусками и обновлениями, чтобы подключённые AI-агенты не отваливались.
- **Обновлена вкладка «AI-агент» и документация API.** Команды подключения для Claude Code, Codex, Antigravity / Claude Desktop и `curl` автоматически подставляют Bearer-токен, а `/api/help` и `/llms.txt` объясняют внешним утилитам и LLM, откуда читать `api.token`.

### Технически
- `creds.rs` / `api.rs` / `install.rs` / `main.rs` / `setup.rs` (ADR 0026): постоянный 256-битный `api.token` (через `RtlGenRandom` на Windows / `/dev/urandom` на Unix), `ct_eq`, `401 Unauthorized` + `WWW-Authenticate: Bearer` при отсутствии токена, поле `api_token_file` в `--setup-schema` / `--setup` / `--quiet`.
- `update.rs`: `MIN_SAFE_VERSION` поднята с `0.10.0` до `0.11.0` (версия с патчами безопасности ADR 0019).
- `.github/scripts/cli_setup_test.py` / `upgrade_test.py` / `ci.yml`: добавлен Windows E2E-тест CLI-контракта (`--quiet`, `--setup`, `--setup-schema`) и проверки Bearer-авторизации `/api/*` и `/mcp`.

## 0.16.2 (2026-12-03) — Тихая установка (`--quiet`) и CLI-настройка мастера (`--setup`)
- **Тихая установка без всплывающего мастера.** Флаг `--quiet` устанавливает VPN Monitor без диалогов и запускает его в трее без авто-раскрытия окна мастера настройки.
- **Программная настройка мастера из CLI-утилиты.** Команда `--setup-schema` отдаёт версионированную JSON-схему всех параметров мастера (`schema: 1`), а `--setup` принимает их через JSON из `stdin` (`--stdin` / `--config`) или флагами с передачей пароля AD строго через pipe (`--password-stdin`). Если при установке VPN ещё выключен и офис недоступен, логин и пароль сохраняются в Диспетчер учётных данных с предупреждением, а настройка доводится до конца.

### Технически
- `setup.rs` / `login.rs` / `main.rs` / `install.rs` / `app.rs` (ADR 0025): версионированный `SetupInput` (`schema: 1`, обратная и прямая совместимость), жёсткий запрет `--password` в аргументах CLI, обнуление пароля через `zeroize`, `login_for_setup`, режимы `--quiet`, `--setup`, `--setup-schema`, `--no-start`, `--skip-login-check`.
- `win.rs`: `attach_console()` проверяет `GetStdHandle` + `GetFileType`, чтобы не перезаписывать перенаправленный `stdout`-pipe при вызове из внешней утилиты.

## 0.16.1 (2026-12-03) — Статус защиты ПК и установленные антивирусы в API
- **Статус защиты ПК и список антивирусов доступны через локальный API.** Добавлены эндпоинты `/api/security` и `/api/antiviruses`, а в `/api/state` появились компактный статус защиты и список установленных антивирусов — по аналогии с клиентами VPN.
- **Установленные антивирусы определяются с версией и статусом запуска.** Объединяются данные SecurityCenter2, версия платформы Microsoft Defender, «Установка и удаление программ» Windows и запущенные процессы; VPN-продукты от антивирусных вендоров в список антивирусов не попадают.

### Технически
- `security.rs` / `vpn.rs`: добавлена структура `InstalledAv` и `merge_installed_antiviruses` (SecurityCenter2 `pathToSignedProductExe`, `MSFT_MpComputerStatus.AMProductVersion`, системный скан `Uninstall`, процессы, фильтр VPN-приложений), поле `antiviruses` добавлено в `SecurityReport`.
- `api.rs` / `mcp.rs` / `api-help.md`: новые `GET /api/security?fresh=true|false` и `GET /api/antiviruses?fresh=true|false`, поля `security_status` и `antiviruses` в `GET /api/state`.

## 0.16.0 (2026-12-03) — Журнал критичных проблем и автоопределение 25 клиентов VPN
- **Сбор критичных и типичных проблем за 90 дней.** Приложение в фоне фиксирует реальные сбои (красные деградации, зависания туннеля, падения сервисов офиса, сбои входа AD и затяжные жёлтые просадки от 2 проверок / 20 минут), отсеивая шум вроде выключенного VPN и ночного отсутствия интернета.
- **Типичные проблемы одной строкой и рекомендация тикета в MCP и API.** Новый инструмент `vpn_issues` и эндпоинт `/api/issues` сразу показывают регулярные проблемы за неделю, месяц или 90 дней, а если корпоративная проблема идёт прямо сейчас — подсказывают, стоит ли создать заявку в Jira (с учётом объявлений админов и уже открытых заявок).
- **Установленные клиенты VPN, их версии и статус запуска — в API и диагностике.** Добавлены правила для 25 популярных VPN-клиентов (пути установки, процессы, «Установка и удаление программ» Windows и безопасный фолбэк команд версии), плюс автообнаружение сторонних VPN из системного списка программ Windows и новый эндпоинт `/api/vpn-clients`.

### Технически
- `issues.rs` / `app.rs` (ADR 0024): обратно совместимый журнал `issues.json` (90 дней) с первичным импортом из `metrics_30d.json`, классификацией старых записей без `rules` и агрегацией `TypicalIssue` + `TicketRecommendation`.
- `mcp.rs` / `api.rs`: инструмент `vpn_issues(range?, include_local?)`, поля `active_issue` / `ticket_recommendation` / `issues_7d_count` / `top_typical_issue` / `vpn_clients` в `GET /api/state` и `vpn_status`, новые `GET /api/issues` и `GET /api/vpn-clients`, срез `issues_30d` в `diagnostics.json`.
- `settings.json` / `settings.rs` / `vpn.rs` / `office.rs`: расширена схема `VpnClientRule` (`paths`, `uninstall`, `uninstall_exclude`, `version_cmd`), добавлены 25 клиентов, системный скан веток реестра `Uninstall` (с исключением самого приложения и драйверов), чтение `FileVersionInfo` с диска и защита от подмены `version_cmd` через `office.json`.

## 0.15.5 (2026-12-02) — Чистая история без фантомного «кабеля», точный офлайн и ровный замер SVN
- **Виртуальные адаптеры Hyper-V и WSL больше не создают фантомную сеть «кабель».** Когда Wi‑Fi отключён, ночные офлайн-проверки больше не записываются в историю и таблицу «Сети за неделю» под именем «кабель» из-за поднятых `vEthernet (Default Switch)` и `WSL`.
- **Обрыв интернета больше не путается с выключенным VPN.** Если интернет пропал и внешние сервисы ушли в таймаут, но SVN успел принять заголовки до обрыва скачивания, приложение честно показывает «Нет интернета» вместо противоречивых «VPN не включён» и ошибки офисных сервисов.
- **Лёгкий замер SVN выровнен до 1 МБ (как у Confluence и GitLab).** Убирает ~10–15% недоразгона TCP на длинных маршрутах (120+ мс) и ставит все три корпоративных замера скорости в равные условия.
- **Меньше шума в логах и точнее сводка по VPN за неделю.** В офлайне и на скрытых нейросетях провалы не забивают лог сотнями `WARN`, а в недельной сводке OpenVPN больше не выводится случайный локальный UDP-порт вместо адреса сервера.

### Технически
- `diag.rs` / `netctx.rs`: вынесена общая `is_virtual_switch` (Hyper-V, vEthernet, WSL, VMware, VirtualBox, Loopback), применена в `physical_default` и `netctx::has_physical_cable` + unit-тест.
- `monitor.rs`: добавлена `is_online` (отсекает оборванный по таймауту SVN при мёртвом интернете) + unit-тест; в офлайне и для скрытых `Role::World` целей провалы логируются на уровне `INFO`.
- `probe.rs` / `metrics.rs` / `scripts/fetch_ticket.py`: лёгкий лимит SVN увеличен с `512 КБ` до `1 МБ`; `vpn_clients_summary` игнорирует эфемерные `UDP:<port>` в `server`; в `fetch_ticket.py` уточнены флаги PAT и значимых `WARN/ERROR`.

## 0.15.4 (2026-12-02) — Точнее порог «VPN vs сервер SVN» и явная подпись «режет скорость»
- **Точнее разделение «тормозит VPN» и «тормозит сервер SVN».** При скорости SVN около 6–7 Мбит/с и быстром Confluence/GitLab через тот же VPN (`≥ 12–13 Мбит/с`) приложение больше не винит VPN — теперь достаточно уверенной разницы от `1,5×` (при норме `≥ 8 Мбит/с`), а не жёстких `2,0×`.
- **Понятная подпись на звене VPN при просадке скорости.** Когда задержка VPN в норме (например, 130 мс), но именно VPN режет скорость скачивания, под цифрой задержки теперь пишется «режет скорость» вместо «норма до 300 мс» — сразу ясно, почему на VPN висит метка «причина».

### Технически
- `route.rs`: порог `is_vpn_service_outlier` скорректирован на `alt >= svn * 1.5 || (alt >= good_mbps * 1.25 && alt >= svn * 1.4)` с тестом на реальном замере `6,65` vs `13,28 Мбит/с`.
- `flyout.html` / `index.html`: подпись `режет скорость` на звене `VPN` и пояснение в подсказке `VPN` при `cause === "vpn" && why === "speed"`.

## 0.15.3 (2026-12-02) — Единые правила скорости, стабильные подсказки и автообновление окна
- **Одинаковые правила скорости для SVN, Confluence и GitLab.** Если под VPN просели сразу несколько сервисов с похожей скоростью (например, SVN и Confluence), виновником считается сам VPN и все просевшие чипы честно окрашиваются по единым порогам (`≥ 8` зелёный, `2..8` жёлтый, `< 2` красный). Сервер SVN считается виновником, только когда другой сервис через тот же VPN держит норму и минимум вдвое быстрее.
- **Без ложных советов про «переключение VPN» и длительность просадки.** Сравнение клиента VPN в «что изменилось» больше не реагирует на версию клиента (например, `OpenVPN Connect` и `OpenVPN Connect · v3.9.0`), а в совете при просадке VPN убрано число минут.
- **Подсказки в трее больше не моргают при обновлении.** При наведённой мышке на элемент в меню трея фоновый опрос не пересоздаёт DOM, пока подсказка открыта. Если VPN выключен, лишняя строка «клиент VPN не определён» больше не показывается.
- **Окно в браузере само обновляется после установки новой версии.** После автообновления и перезапуска приложения открытая вкладка подхватывает новую версию страницы автоматически.

### Технически
- `route.rs` / `monitor.rs`: добавлена `is_vpn_service_outlier` (норма `>= svn_good_mbps` и `>= 2×` скорости SVN); в `extra_speeds` передаются все офисные цели с замером скорости (включая Confluence).
- `advice.rs` / `metrics.rs` / `app.rs`: `strip_vpn_version` в `what_changed`, `advice_detailed_with_context` с кодами правил, запись сработавших правил и советов в лог (`[advice]`) и структурированно в `Record` (`rules`, `adv`) для пост-анализа.
- `flyout.html` / `index.html`: кэширование сигнатуры перерисовки + отложенный рендер при открытом Tippy (`anyTipOpen`), автоперезагрузка окна браузера при смене `S.version`.

## 0.15.2 (2026-12-01) — Честный замер скорости GitLab (1 МБ вместо 128 КБ)
- **GitLab больше не занижает скорость из-за короткого замера.** Пробное скачивание с GitLab увеличено со 128 КБ до 1 МБ (столько же, сколько качает контрольный файл Confluence) — на 128 КБ соединение не успевало разогнаться после TCP slow-start и показывало искусственные ~2,7 Мбит/с вместо реальных 11–13 Мбит/с.
- **GitLab через VPN теперь реально подтверждает скорость туннеля.** При работе через full-tunnel VPN (например, Happ) быстрый GitLab сразу подтверждает, что туннель в порядке, без ложного жёлтого статуса на чипе GitLab.

### Технически
- `probe.rs`: для цели `gitlab` лимит скачивания и заголовок `Range` увеличены со `128 КБ` (`bytes=0-131071`) до `1 МБ` (`bytes=0-1048575`).

## 0.15.1 (2026-12-01) — Отклик кнопок в «Настройках», скорость Confluence и честный маршрут GitLab
- **Кнопки и переключатели в «Настройках» больше не «глотают» клики.** Кнопки разделов «Меню у иконки», «Обновления», «Уведомления» и выбора нейросетей больше не пересоздаются заново при каждом фоновом опросе (каждые 1–4 с) — теперь обновляется только их состояние `aria-pressed` / `checked`, и переключение происходит мгновенно с первого нажатия.
- **Кнопки не «ломаются» после автообновления открытой вкладки.** Если приложение обновилось и перезапустилось, пока окно было открыто в браузере, страница сама тихо обновляет сессионный токен при `HTTP 403` и повторяет действие — перезагружать страницу вручную больше не нужно.
- **Скорость Confluence видна в меню и объясняет зелёный VPN при медленном SVN.** Контрольный замер скорости внутри VPN (`Confluence`) теперь отображается прямо в подсказке Confluence, в подсказках звеньев VPN и SVN, а также в заголовке при просадке сервера SVN — сразу видно, почему туннель в порядке, даже если SVN медленный.
- **Честный статус и маршрут GitLab (`напрямую` / `VPN`).** На чипе GitLab теперь отображается пометка маршрута (`напрямую` или `VPN`, как у нейросетей в «Мире»), а цвет точки отражает его реальную скорость скачивания. Если GitLab идёт напрямую без VPN, его медленная скорость красит только его чип и не портит оценку VPN; если GitLab идёт через VPN — участвует в трассировке скорости туннеля.

### Технически
- `monitor.rs` / `route.rs`: `probe_corp_alt_speed` возвращает `(target_id, mbps)`, сохраняет замер в `last_corp_alt` (до 60 мин, сбрасывается при обрыве VPN) и записывает в `Confluence.mbps`; в `route::Input` добавлено `extra_speeds` для честной окраски чипа GitLab без влияния прямого GitLab на `st_vpn`/`st_office`/`score`.
- `index.html`: добавлен `syncChoice` (повторное использование DOM-узлов кнопок по `data-sig` + оптимистичное обновление `aria-pressed`), однократная сборка `#notifyOpts`, `#worldVisChoice` и `#loginState`; бейдж маршрута на чипе GitLab, скорость Confluence в подсказках `VPN`/`SVN`/`Confluence`.
- `flyout.html`: автообновление `API_TOKEN` из свежего `<meta name="vpnmon-token">` при `403`; бейдж `напрямую`/`VPN` на GitLab, исправлена противоречивая подсказка `tipSvn()` при `why === "svn_slow"`, скорость Confluence в `svcChip`/`officeRow`/`tipVpn`/`tipSvn`.

## 0.15.0 (2026-12-01) — Полные «История» и «Защита» в диагностике `#admin` и рабочая ссылка Sentry Discover
- **Полная копия «Истории» и «Защиты ПК» в модалке диагностики пакетов (`#admin`).** При разборе тикета или ZIP-пакета администратор теперь видит те же самые экраны, что и сотрудник: полную «Историю» с переключением `Сутки / 7 дней / 30 дней`, полосами «Где было плохо», флагами-вехами стран, графиками «Как менялось» и таблицами инцидентов/клиентов/сетей, а также новую вкладку «Защита» со щитом, всеми 4 карточками гигиены ПК и списком последних обновлений Windows (KB).
- **Рабочая ссылка на ошибки пользователя в Sentry.** Шаблон ссылки обновлён на Sentry Discover (`organizations/sentry/explore/discover/homepage/?...&query=user.display:...&statsPeriod=14d`); старые ссылки из пакетов `v0.13`–`v0.14` автоматически конвертируются при открытии в `#admin`.

### Технически
- `telemetry.rs` / `bundle.rs` / `scripts/fetch_ticket.py`: `user_discover_url` и `upgrade_sentry_url` с фильтром `user.display:<ad_login>` за 14 дней (`dataset=errors`, `queryDataset=error-events`).
- `index.html`: переиспользованы `renderLanes`, `lineChart`, `renderCharts` и `renderSecurityInto` для вкладок `История` и `Защита` в `#admDlg` (старая упрощённая `renderAdminHistorySvg` удалена; тултипы `tippy` при открытом `<dialog>` крепятся в Top Layer).

## 0.14.1 (2026-12-01) — Спокойный совет при просадке и явная вкладка «Админ» для администраторов
- **Без рекомендации писать в поддержку при просадке VPN.** Если просадка скорости или задержки держится от 30 минут, приложение спокойно советует переподключить VPN или выбрать другой сервер — без призыва заводить заявку в поддержку.
- **Явная вкладка «Админ» для администраторов.** Участникам группы `AG_vpn-monitor-admins` вкладка «Админ» теперь видна прямо в шапке окна рядом с «AI-агент»; для остальных сотрудников она по-прежнему полностью скрыта. На страницах `/admin/architecture` и `/admin/heuristics` убрана лишняя кнопка переключения темы — тема автоматически подтягивается из настроек окна.

### Технически
- `advice.rs` / `admin-heuristics.html`: убрана рекомендация «создать запрос в поддержку» из совета при `vpn (speed|lat)` и обновлены юнит-тест и симулятор эвристик.
- `index.html` / `docs/architecture.html` / `admin-heuristics.html` / `scripts/fetch_ticket.py`: добавлена вкладка `#adminTabLink` в `<nav class="tabs">` (видима только при `S.is_admin === true`); синхронизация темы с `/api/state` без дублирующей кнопки; убран ложный красный флаг «phone» на хотспотах смартфонов с маркой в SSID (POCO и др.).

## 0.14.0 (2026-12-01) — Меньше ложных тревог, единый пакет в Jira, красивый адрес и раздел `#admin`
- **Без ложных тревог по звонкам и кратковременным лагам.** Качество звонка теперь меряется 8 замерами напрямую в интернет (мимо VPN) и по медиане разностей — единичный всплеск на мобильной сети больше не вешает красное «связь рвётся» при 0% потерь. Хотспоты смартфонов POCO, OnePlus, Realme, Oppo, Vivo и Samsung определяются корректно, а совет «выберите другой сервер или обратитесь в поддержку» при просадке скорости/задержки VPN появляется только если ухудшение держится от 30 минут.
- **Точнее отличаем «тупит SVN» от «режет VPN».** При просадке скорости SVN приложение делает контрольный замер по несжимаемому файлу в Confluence внутри того же VPN-туннеля — теперь сразу видно, виноват сам сервер SVN или туннель.
- **Чистый трей, правильный пароль в мастере и детектор Gemini/Antigravity.** В поле пароля мастера скрыт нативный глаз Edge — кнопка «Показать» больше не наслаивается. В трее убран отдельный бабл «новая сеть» (значок сети рядом с «Интернет» стал компактным бейджем с тем же тултипом), у скорости SVN появилась стрелка `↓`, а нейросети «Мира» выстраиваются компактно в строку с переносом. Списки процессов нейросетей вынесены в настройки (`Antigravity IDE.exe`, `agy.exe`, `cloudcode_cli.exe`, `Codex.exe`, `ZCode.exe` и др.).
- **Единый пакет `vpn-monitor-bundle.zip` для Jira и фолбэка, ссылка на паспорт и `domini-vpn.localhost`.** И в тикет Jira, и на скачивание при ошибке теперь уходит один аккуратный пакет с корневыми `summary.txt`/`manifest.json` и подпапками `diagnostics/`, `logs/`, `metrics/`. Окно открывается по красивому локальному адресу `http://domini-vpn.localhost:5151/` (без прав администратора), а в «Настройках» и «Что нового» появилась ссылка на паспорт приложения в Confluence.
- **Скрытый раздел `#admin` для администраторов (по группе AD через LDAP).** Для участников `AG_vpn-monitor-admins` открывается локальная диагностика пакетов в модалке (красные флаги, сводка, графики истории, фильтры лога, ссылка в Sentry), интеграция с MCP (`vpn_admin_check`, `vpn_inspect_bundle` + автооткрытие при разборе тикета) и отдельные наглядные страницы «Эвристики и советы» и «Архитектура опросов».
- **Обновления переведены на публичный GitLab Domini.** Приложение теперь проверяет и скачивает новые версии напрямую с `gitlab.dominigames.com` (без VPN и без обращений к GitHub).

### Технически
- `ldap.rs` / `settings.rs` / `app.rs` / `api.rs` / `mcp.rs` (ADR 0022): чистый LDAPv3-клиент (`ldap://172.20.8.19:389`, Simple Bind + `LDAP_MATCHING_RULE_IN_CHAIN` по `CN=AG_vpn-monitor-admins,OU=Groups,DC=corp,DC=dominigames,DC=com`), проверка через 2 мин после старта, раз в сутки и явно по MCP `vpn_admin_check`; статус `is_admin` только в RAM; гейт на `/#admin`, `/admin/heuristics`, `/admin/architecture`, `/api/admin/*` и `vpn_inspect_bundle`.
- `bundle.rs` / `zipfile.rs` / `api.rs` / `scripts/fetch_ticket.py`: единый формат `vpn-monitor-bundle.zip` (`format_version: 2`, STORE-запись + STORE/Deflate-чтение через `flate2`), обратная совместимость с `0.13.0` и папками тикетов; автооткрытие тикетов в `#admin?bundle=<id>`.
- `netctx.rs` / `monitor.rs` / `advice.rs` / `notify.rs` / `prefs.rs` / `settings.json`: `call_pings` (8× `connect_physical_tcp` к `check_hosts[0]`, медианный джиттер, `Call::samples_ms`); `probe_corp_alt_speed` с `vpn_speed_url` (Confluence `46499140/vpn-speed-2mb.bin` + AD-авторизация) и фолбэком на статику; `advice::degraded_minutes` (порог `SUPPORT_ADVICE_MIN_MINUTES = 30`); `targets[].processes` в `settings.json`; `passport_url` и цель `confluence` на странице `46499140`.
- `api.rs` / `mcp.rs`: локальный хост `http://domini-vpn.localhost:5151/` (RFC 6761) с сохранением `127.0.0.1` и `localhost`; полный JSON в текстовом `content` для `vpn_status` и паритет `vpn_report` с `diagnostics.json`.
- `flyout.html` / `index.html` / `admin-heuristics.html` / `docs/architecture.html`: фикс `::-ms-reveal` в мастере, компактный значок сети без отдельного бабла «новая сеть», стрелка `↓` у SVN, чипы «Мира» в строку с переносом, секция `#admin` + модалка `#admDlg` + страницы эвристик и архитектуры опросов.
- `.github/workflows/release.yml` / `promote.yml` / `scripts/gitlab_release.py` / `scripts/update_passport_token_note.py` (ADR 0023): автоматическое зеркалирование релизов (только бинари, `settings.json`, заметки и каналы `latest`/`beta`, без исходников) в публичный GitLab (`GITLAB_RELEASE_REPO_URL`), диагностика истёкшего токена со ссылкой на якорь в паспорте Confluence.

## 0.13.0 (2026-12-01) — 0 процессов WebView2 в фоне, выбор нейросетей, работа в офисе без VPN и фолбэк Jira
- **Ноль процессов WebView2 в фоне.** Меню трея теперь поднимается лениво по клику и автоматически выгружается из памяти через 30 секунд после закрытия — вместо 6 фоновых процессов `msedgewebview2.exe` (~115 МБ) в системе остаётся только сам `domini-vpn-monitor.exe` (~19 МБ).
- **Выбор нейросетей («Мир») и индикатор запущенных приложений.** Добавлены Gemini, GLM, DeepSeek, Kimi, Grok, Midjourney, Kling AI и Leonardo AI (всего 11 сервисов): в фоне проверяются все, а в трее и на вкладке «Сейчас» показываются выбранные вами (в «Настройках» и на новом шаге мастера). Если нейросеть запущена локально (`ChatGPT.exe`, `Claude.exe`, `Antigravity.exe` и др.), её чип помечается мини-иконкой «работает».
- **Корректная работа внутри офисной сети без VPN.** В корпоративной сети офиса (подтверждается валидным TLS к офисным HTTPS-сервисам на приватном IP) HTTP-проверка SVN больше не блокируется; офисный Wi‑Fi `172.20.8.0/21` больше не определяется как телефон, а сторонние Wintun-адаптеры честно называются по имени адаптера (`VPN (tun_incy)`) вместо «OpenVPN GUI». В диагностике «Интернет» переведён на `speed.cloudflare.com`, а 403 для мировых сервисов больше не ссылается на `secrets.env`.
- **Быстрая диагностика «Что изменилось» (работало → сломалось).** При сбое приложение сравнивает текущую ситуацию с последней рабочей проверкой из истории и прямо в совете трея, в «Диагностике» и в сводке Jira называет причину — например, что в этой сети раньше работало без VPN, а после включения туннеля связь пропала, и предлагает его проверить.
- **Понятные ошибки и надёжный фолбэк при отправке в Jira.** Вместо сырого `io: unexpected end of file` показывается понятная причина на русском, а если заявка не ушла — появляется 3-шаговая панель: скопировать текст, скачать один ZIP-архив (`vpn-monitor-support.zip`) и открыть портал Jira.
- **Удаление сохраняет историю и тикеты, иконка щита по умолчанию, даты в «Что нового» и Sentry.** При удалении приложения история проверок и список заявок сохраняются, но ставится пометка для повторного прохождения мастера при следующей установке. Иконка щита защиты ПК в шапке трея теперь включена по умолчанию (можно выключить в «Настройках»). В «Что нового» появились ненавязчивые даты всех версий, а паники и ошибки окна/трея отправляются в корпоративный Sentry (без секретов, со ссылкой на события пользователя в отчёте).
- **Спасибо Виктору Прасолову за помощь в тестировании** и подробный отчёт из офисной сети — благодаря ему поймали и исправили сразу несколько тонких кейсов.

### Технически
- `flyout.rs` / `app.rs`: ленивое создание `Flyout` по клику (`show_at`) и автовыгрузка через `FLYOUT_IDLE_UNLOAD = 30s` (`flyout = None`, `hidden_for`); `VPN_MONITOR_SHOW_FLYOUT=1` и режим мастера по-прежнему открывают меню сразу.
- `settings.json` / `prefs.rs` / `probe.rs` / `monitor.rs` / `api.rs` / `flyout.html` / `index.html`: 8 новых world-целей (`gemini`, `glm`, `deepseek`, `kimi`, `grok`, `midjourney`, `kling`, `leonardo`), `LOCAL_AI_PROCESSES` + `detect_local_ai_apps`, поле `world_visible` в `user.json`, `world_catalog` и `world_visible_effective` в `/api/state`, 4-шаговый мастер (шаг 2 «Нейросети»).
- `net.rs` / `diag.rs` / `netctx.rs` / `vpn.rs` (ADR 0021): криптографическое подтверждение офисной LAN (`verify_office_lan_tls`, кэш 20 мин) для `check_credential_transport`; `phone_hotspot_with_gw` (проверка iPhone `/28` и шлюза `172.20.10.1`); `generic_wintun` в `vpn::detect`; `download_urls[0]` и единый `world_is_ok` в `diag.rs`.
- `advice.rs` / `jsm.rs` / `api.rs` / `win.rs` / `install.rs`: `advice::what_changed` (дифф по `metrics_7d`); `jsm::explain_transport` + повтор загрузки временного вложения; `GET /api/support/bundle.zip`; `prefs.uninstalled` + `win::mark_uninstalled` / `schedule_exe_delete`.
- `telemetry.rs` / `release.yml` / `CHANGELOG.md` / `release_notes.py` / `scripts/fetch_ticket.py` / `.claude/skills/triage-ticket/SKILL.md`: нативный клиент Sentry Envelope v7 (`option_env!("SENTRY_DSN")` из GitHub Secret, скраббер секретов, `user_issues_url`), даты `(YYYY-MM-DD)` в заголовках CHANGELOG, скилл и скрипт разбора тикетов Jira с Experience Loop.

## 0.12.2 (2026-12-01) — Чистое удаление настроек и выравнивание флага в шапке трея
- **Исправлено удаление папки данных при удалении приложения.** Ранее при удалении через «Установка и удаление программ» `cmd.exe` запускался с рабочей папкой внутри `%LOCALAPPDATA%\DominiVPNMonitor`, из-за чего Windows не давала удалить папку и при повторной установке подхватывались старые настройки и история без показа мастера. Теперь все файлы настроек, истории и секретов удаляются синхронно сразу при удалении, а сама папка гарантированно вычищается из `%TEMP%` с повторными попытками — повторная установка всегда запускает чистый мастер с нуля.
- **Выровнен флаг страны в шапке трея.** При включённой иконке щита перед «Domini VPN» левый край флага теперь выровнен ровно по букве «D» в слове Domini.

### Технически
- `win.rs` / `install.rs` / `api.rs`: добавлена `win::wipe_install_data(&dir)` (синхронное удаление `user.json`, `metrics_*.json`, `secrets.env`, `settings.json`, `announce.json`, `office.json`, `tickets.json`, логов и `WebView2`); в `win::schedule_dir_delete` задан `.current_dir(std::env::temp_dir())` и цикл из 10 попыток `rmdir /s /q` с паузой 1 с; `uninstall_cli` больше не открывает `vpn-monitor.log` внутри удаляемой папки.

## 0.12.1 (2026-12-01) — Удаление через Windows, выход и автозапуск в трее, меньше памяти WebView2
- **Приложение теперь видно в «Установка и удаление программ» (Windows).** Domini VPN Monitor регистрируется в Параметрах Windows (без прав администратора) и корректно удаляется штатной кнопкой «Удалить» — вместе с автозапуском, ярлыком, учёткой AD и папкой настроек. У уже установленных копий запись появится сама после автообновления.
- **Кнопка выхода и автозапуска прямо в меню трея и в «Настройках».** Справа внизу меню трея появилась кнопка питания: в один клик можно выключить/включить «Запускать при входе в Windows» или закрыть приложение (а также закрыть мастер настройки, если запустили установщик не вовремя). Кнопка «Закрыть приложение» добавлена и в веб-окне «Настройки».
- **Значительно меньше потребление памяти и CPU в фоне.** Для окна трея WebView2 отключён тяжёлый GPU-процесс (~85 МБ), а когда меню свернуто в трей, страница полностью останавливает фоновый опрос и замораживает CSS-анимации до следующего открытия.

### Технически
- `win.rs` / `install.rs` / `app.rs` / `main.rs` / `api.rs`: регистрация `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\DominiVPNMonitor` (`DisplayName`, `DisplayVersion`, `Publisher`, `DisplayIcon`, `InstallLocation`, `UninstallString`, `QuietUninstallString`, `EstimatedSize`) при установке и при каждом старте трея; режим `--uninstall` (и `--quiet`) с подтверждением `MessageBoxW`, чисткой `Run`, `Uninstall`, `AppUserModelId`, ярлыка, AD и скрытым `cmd /c` (`CREATE_NO_WINDOW`) удаления папки; `POST /api/quit` (с `X-Domini-Token`).
- `flyout.rs` / `flyout.html` / `index.html`: флаги Chromium `--disable-gpu --disable-gpu-compositing --disable-extensions --disable-background-networking --renderer-process-limit=1` в `WebViewBuilderExtWindows::with_additional_browser_args`; пауза таймера `refresh()` и `animation-play-state: paused` в `window.vpnmon.hidden()`; кнопка питания (`powerItems`: автозапуск + «Закрыть приложение») в футере `flyout.html`, «Выйти» в футере мастера и `#quitBtn` в `#settings`.

## 0.12.0 (2026-12-01) — Мастер первого запуска в трее, чёткие иконки и доработка защиты ПК
- **Приятный первый запуск без системного модального окна.** Установщик больше не показывает громоздкое окно «установка завершена» и не открывает браузер — вместо этого сразу у часов раскрывается 3-шаговый мастер настройки прямо в трее (вход AD с проверкой кредов → выбор уведомлений → стиль общения), а в трее на время настройки горит официальный логотип Domini Games. В фоне сразу проверяются интернет, VPN и мир, а офисные сервисы с кредами — после входа AD. Существующих пользователей обновление не тревожит.
- **Чёткие цифры на иконке в трее.** Иконка теперь рисуется векторными сглаженными глифами точно в системном размере трея Windows (16/24/32 px под текущий масштаб экрана), без мыла и «лесенки» на 150% DPI.
- **Доработанная диагностика защиты ПК и свежесть обновлений Windows.** Появились дата последнего обновления ОС, номер KB и сворачиваемый список последних установленных патчей; кнопки «Открыть настройки» теперь видны всегда (даже когда всё в норме), а кнопка BitLocker на Windows Pro открывает настоящую панель BitLocker вместо главной страницы «Параметров». BitLocker «не зашифрован» переведён из критичного риска в предупреждение, ожидаемая перезагрузка становится предупреждением через 7 дней без перезагрузки, а в тултипе щита предупреждения выделены оранжевым списком с буллетами. Блок защиты в трее переехал сразу под «Совет», проверка запускается через 5 минут после старта и далее раз в сутки.
- **Защита ПК всегда доступна AI-агенту по MCP.** Добавлен инструмент `vpn_security(fresh?)`, а `vpn_status` всегда отдаёт актуальный статус защиты независимо от настроек показа щита и блока в трее.

### Технически
- `install.rs` / `flyout.rs` / `app.rs` / `monitor.rs` / `icon.rs` / `api.rs`: убран `MessageBoxW` при успешной установке; добавлены `Flyout::show_near_tray()` (`SPI_GETWORKAREA`), автопоказ по `ready`/`loaded`, `render_logo_sized()` + `GET /domini-logo.ico` (из `app/assets/favicon.ico` через `cfg(has_favicon)` с билинейным рескейлом и fallback), `Monitor::skip_auth_targets` и определение VPN-клиента по поднятому адаптеру до входа AD, миграция `onboarded = true` для существующих установок с логином AD или историей, `wizard` в `/api/state` и 3-шаговый мастер в `flyout.html` с сохранением состояния между опросами.
- `icon.rs` / `app.rs`: аналитический SDF-рендер векторных глифов с тенью, `native_tray_size()` (`SM_CXSMICON`), `render_sized()`.
- `security.rs` / `mcp.rs` / `api.rs` / `app.rs` / `flyout.html` / `index.html`: `UpdateEntry`, `SecIssue`, `actions` на всех 4 блоках `CheckBlock`, `uptime_days` (`GetTickCount64`), порог 7 дней для `reboot_pending`, BitLocker `Warn`, `resolve_action` (`control.exe /name Microsoft.BitLockerDriveEncryption` на Windows Pro/Enterprise, `ms-settings:deviceencryption` на Home), сбор последних 5 KB-патчей (`Microsoft.Update.Session` + `Win32_QuickFixEngineering` с фильтром сигнатур Defender и драйверов), расписание `spawn_security` (5 мин / 24 ч), `vpn_security(fresh?)` + `ensure_security()` в MCP.

## 0.11.6 (2026-12-01) — Диагностика защиты ПК и новая вкладка «Защита»
- **Новая вкладка «Защита» в окне приложения.** Проверяет безопасность компьютера без прав администратора: антивирус и актуальность баз (Microsoft Defender и сторонние антивирусы из Windows Security Center, с учётом пассивного режима и конфликта двух антивирусов), защиту от программ-вымогателей (Controlled Folder Access), шифрование дисков BitLocker, брандмауэр, обновления Windows и UAC. Для каждой проблемы есть кнопка перехода прямо в нужный раздел настроек Windows.
- **Опциональный статус защиты в меню трея.** В «Настройках» появился переключатель «Статус защиты ПК в меню трея»: можно включить иконку щита перед «Domini VPN» (с подробным тултипом), компактный блок в меню, оба сразу или оставить выключенным (по умолчанию выключено — привычный вид трея не меняется).
- **Прозрачность и отчёт для поддержки.** Во вкладке «Защита» видно ровно те сводные данные, которые попадают в отчёт для Jira и диагностику — никаких путей файлов и ключей восстановления BitLocker.

### Технически
- `security.rs` / `app.rs` / `prefs.rs` / `api.rs`: модуль `security` (`evaluate` + unit-тесты, `collect` раз в 6 ч через 15 с после старта и по `POST /api/security/check`, чтение реестра через `winreg` + скрытый запрос `SecurityCenter2`, `MSFT_MpComputerStatus`, `System.Volume.BitLockerProtection` и `Microsoft.Update.Session`); allowlist системных URI в `POST /api/security/open`; поля `security_tray_shield` и `security_tray_block` (`false` по умолчанию) в `user.json`; строка `jira_line` в сводке Jira, `security` в `/api/state`, `diagnostics.json` и MCP `vpn_status`.
- `flyout.html` / `index.html`: щит перед «Domini VPN» с Tippy-тултипом и сворачиваемый блок 1Б в меню трея; 4-позиционный выбор `#secTrayChoice` в `#settings`; новая вкладка `#security` с 4 блоками диагностики и раскрываемым блоком прозрачности.

## 0.11.5 (2026-12-01) — Две страны в шапке, флаги-вехи в истории и компактное меню трея
- **В шапке явно видны обе локации — реальная (без VPN) и текущая под VPN.** Реальная страна больше не скачет при включении VPN: она запоминается по физическому каналу и обновляется при смене сети или в поездке, а рядом при включённом VPN отображается страна выхода туннеля. Из шапки убраны лишние точки.
- **Меню у иконки стало шире на 20%.** Чипы сервисов и строки реже переносятся, окно стало заметно компактнее по высоте.
- **Обновлён график «Где было плохо» в истории.** Убрана отдельная 5-я строка «Клиент VPN» (список клиентов за период перенесён под таблицу); над полосой «VPN включён» появились флаги-вехи стран в точках включения, переключения и отключения VPN, а в тултипе теперь видны клиент VPN, локация без VPN и локация с VPN.
- **Расширенная 7-дневная сводка для Jira.** В отчёт для поддержки добавлена сводка за 7 дней: реальные страны (с датами при переездах), страны выхода через VPN и использованные клиенты VPN.

### Технически
- `net.rs` / `prefs.rs` / `app.rs` / `metrics.rs` / `api.rs`: разделены `geo_direct_checked` (обновляет `last_real_geo` / `geo_cache` только без VPN или при подтверждённом `IP_UNICAST_IF`) и `geo_via_vpn` (кеш `vpn_geo_cache` на 24 ч); в `Record` добавлены обратно совместимые поля `rc`, `rci`, `vc_cc`, `vc_ci` с дозаполнением свежей записи (`backfill_latest_geo`); добавлены `geo_summary` и `geo_and_vpn_text` в сводку Jira и `geo_week` в `diagnostics.json`; `/api/state` и `environment` отдают `vpn_city` и `vpn_country_code`.
- `flyout.rs` / `flyout.html` / `index.html`: ширина окна трея увеличена `372 → 446 px`; шапка трея переведена на двухстрочный формат без точек (`#locSub` с обеими локациями и тултипом); в `#history` вехи флагов над `VPN включён`, обновлённые тултипы и `#vpnLegend` под таблицей.

## 0.11.4 (2026-11-29) — Крупные и точные анимации у часов и аккуратные сценки в меню
- **Анимация над панелью задач стала в 2 раза крупнее и показывает все 5 ситуаций.** К саням, ёлке и ремонту саней добавились гирлянда (когда не отвечает сервис в офисе или не подошёл пароль AD) и метель с фонариком (когда нет интернета или слабый Wi-Fi). Все 5 сценок можно посмотреть кнопками в «Настройках».
- **Уведомления-сценки работают без лишнего шума.** При обрыве или подключении VPN и интернета сценка выезжает сразу, а при смене скорости или стабильности — только когда новый статус продержался две проверки подряд (одиночный выпад не беспокоит).
- **Сценки в меню у иконки больше не вылезают за границы.** Исправлены координаты саней, оленя, Деда Мороза, гаечного ключа и ёлки во всех 6 сценках; сани теперь плавно пролетают внутри своей области.

### Технически
- `taskbar_anim.rs` / `app.rs`: размер оверлея удвоен до `560×128` с нативной 2× антиалиасной растеризацией и мягким затуханием у краёв; добавлены сценки `Bulb` и `Storm` (всего 5: `Ride`, `Tree`, `Fix`, `Bulb`, `Storm`); `scene_of` + `AnimTracker` (сразу на обрыв/восстановление `disconnected`, 2 проверки подряд на смену качества/стабильности, кулдаун 15 мин на ту же сценку и лимит 6/час); `accepts_overlay` допускает `QUNS_APP` и `QUNS_QUIET_TIME` в Windows 11.
- `flyout.html` / `index.html`: разнесены SVG `transform="translate(...)"` (внешний `<g>`) и CSS-анимации `transform` (внутренний `<g>`) во всех 6 сценках, включён `overflow: hidden` на `.ny-dock svg`, добавлены кнопки предпросмотра «Гирлянда» и «Метель» в `#settings`.

## 0.11.3 (2026-11-29) — Новогоднее настроение, анимации у часов и релиз 0.11
- **Выбор тона фраз и новогодние микро-сценки в меню трея.** В «Настройках» появился переключатель «Тон фраз и анимация» (`Новогодний` по умолчанию, `С юмором` или `Обычный`). В новогоднем режиме статус в трее и окне показывает тёплые предновогодние и добрые шуточные фразы, а справа внизу меню трея оживает сценка под текущий статус (сани с оленем, Дед Мороз с ёлкой, ремонт саней с гаечным ключом, гирлянда, метель или сон под ёлкой).
- **Живая сценка прямо над панелью задач (у часов) при заметной смене качества VPN.** Когда VPN восстановился, упал или резко просел, по самой кромке таскбара на 5 секунд проезжает мини-анимация — фокус не забирает, клики пропускает сквозь себя и не мешает в полноэкранных окнах. В «Настройках» её можно проверить кнопками «Сани / Ёлка / Ремонт саней» или выключить.
- **Все улучшения серии 0.11 теперь в стабильном канале:** честная скорость интернета (скачивание и отдача) в обход Happ, стабильный город с флагом, режим РФ/Happ для «мира», крупные иконки трея, обмен AD на PAT для Confluence/Jira, защита HTTP SVN вне VPN, история за 30 дней, клиент VPN (название, версия, профиль) в истории и отчётах, блок «Окружение», свои сервисы для проверки и обновлённый MCP + `/llms.txt`.

### Технически
- `taskbar_anim.rs`: Win32 прозрачное окно-оверлей без фокуса (`WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT`, `UpdateLayeredWindow`, 32-bit premultiplied BGRA DIBSection, 30 FPS ~5,5 с, `SPI_GETWORKAREA`, проверка полноэкранного режима через `SHQueryUserNotificationState`). Триггеры в `app.rs` с кулдауном 10 мин; `POST /api/taskbar-anim/test`.
- `prefs.rs` / `api.rs` / `flyout.html` / `index.html`: поля `tone` (`"ny"` по умолчанию / `"fun"` / `"strict"`) и `taskbar_anim` (`true` по умолчанию) в `user.json`; SVG-сценки в `#nyDock` меню трея (`prefers-reduced-motion` поддерживается); деловые тексты в сводках и заявках Jira без изменений.

## 0.11.2-beta.1 (2026-11-29) — История за 30 дней, свои сервисы и мощная диагностика для AI-агента
- **История теперь хранится 30 дней.** На вкладке «История» появился период «30 дней» (наряду с сутками и неделей), а архив для поддержки включает историю за сутки, неделю и месяц.
- **Свои сервисы для проверки.** В «Настройках» можно добавить нужный корпоративный или внешний сервис (например, Nexus, Figma или TCP-порт) — он сразу виден на вкладке «Сейчас», в меню у иконки, в истории и в запросах сисадминам. Пароли AD туда никогда не отправляются.
- **AI-агент проверяет любой хост и предлагает добавить его в мониторинг.** Через MCP агент может проверить произвольный домен или порт (DNS, маршрут, адаптер, TCP/HTTP) и отправить в окно VPN Monitor предложение добавить сервис — вы сами правите короткое имя и нажимаете «Добавить» или «Отклонить».
- **Быстрая диагностика корп. сети через агента и `/llms.txt`.** В MCP добавлены фильтрация логов, автообновление диагностики, точечная проверка одного сервиса, готовые сценарии диагностики и сравнение клиентов VPN за 30 дней; для агентов без MCP появилась карта `/llms.txt`.

### Технически
- `metrics.rs`: хранение 30 полных дней в `metrics_30d.json` (миграция из `metrics_7d.json`, сохранение `metrics_1d.json` и `metrics_7d.json`, все три в `metrics.zip`); `range=month` в `/api/history` и `vpn_history`.
- `prefs.rs` / `probe.rs` / `app.rs`: `custom_targets` (до 10, `https://`, `http://`, `tcp://host:port`, `AuthKind::None`, SSRF-валидация с запретом `localhost`/`127.0.0.0/8`/`169.254.0.0/16`) и `pending_targets` в `user.json`; runtime-роль `Role::Custom` без изменения `settings.json`; маршруты `POST`/`DELETE /api/custom-targets` и `POST /api/pending-targets/dismiss` с `X-Domini-Token`.
- `diag.rs` / `mcp.rs` / `api.rs` (ADR 0012): `vpn_probe_host` (системный DNS vs физический UDP DNS, `GetBestInterfaceEx` + `via_vpn`, TCP/`fake-ip`, TLS/`HTTP HEAD`), парный `vpn_suggest_target`, `vpn_log`, `vpn_diagnostics(fresh?)` с автообновлением старше 5 мин, `vpn_check(target?)`, обогащённые `vpn_status` и `vpn_history` (`by_client`, `by_network`, `by_custom_target`), MCP `prompts/list` + `prompts/get`, ресурсы `vpn://environment.json` и `vpn://llms.txt`, HTTP `GET /llms.txt`.
- `index.html` / `flyout.html`: период «30 дней», полоса «Мои сервисы» в «Где было плохо», баннер утверждения предложений агента `#pendingBox`, карточка «Мои сервисы для проверки» в `#settings`, обновлённая вкладка `#agent`.

## 0.11.1-beta.1 (2026-11-29) — Клиент VPN в истории, отдача в «Сейчас» и окружение в отчёте
- **Отдача интернета видна сразу в «Сейчас».** В карточке «Каналы» и в маршруте у «Интернета» рядом со скачиванием показывается и скорость отдачи (`↓ / ↑`), а в истории — отдельной серией на графике интернета.
- **В истории видно, какой клиент VPN работал.** В «Где было плохо» появилась отдельная полоса «Клиент VPN» (название, версия и профиль) со своими цветами, не пересекающимися со светофором; в «Когда было плохо» и подсказках на графиках также указан клиент VPN.
- **Отчёт для поддержки стал полнее.** В сводку и `diagnostics.json` добавлены версия и профиль клиента VPN, статистика клиентов за 7 дней и блок «Окружение» (ОС, часовой пояс, локация и ASN, параметры Wi‑Fi/кабеля, активные адаптеры, прокси и статус токенов без секретов).
- **Аккуратная шапка и чистый релиз.** Страна и город вынесены из ссылки версии в отдельную подпись рядом; из релизов убран лишний переходный файл `domini-vpn-monitor-beta.exe`.

### Технически
- `vpn.rs`: добавлено поле `version` для `Client` и `Installed` (читается из `FileVersionInfo` запущенного exe процесса с фолбэком в `DisplayVersion` реестра `Uninstall`).
- `metrics.rs`: обратно совместимые поля `vv` (версия клиента VPN) и `ul` (отдача интернета, Мбит/с) в `Record`; `vpn_clients_summary` и `vpn_clients_text` для отчётов.
- `api.rs`: `environment_json` и расширенная `summary` / `diagnostics.json` (`environment`, `vpn_clients_week`); `diag::system_proxy` и `diag::env_proxy` переиспользуются без дублирования.
- `index.html` / `flyout.html`: раздельные `#ver` и `#loc` в шапке; отдача в `#norms` и приборной панели; 5-я полоса «Клиент VPN» с отдельной категориальной палитрой `--vc0..--vc7`, легендой `#vpnLegend` и колонкой «Клиент VPN» в таблице инцидентов.
- Релиз (ADR 0018): убран переходный `compat`-файл из `.github/workflows/release.yml` и `.github/scripts/upgrade_test.py` — в релизе только `domini-vpn-monitor-X.Y.Z-windows-x64.exe` и `settings.json`.

## 0.11.0-beta.1 (2026-11-29) — Честная скорость интернета, стабильный город и крупная иконка
- **Иконка в трее стала крупнее и читается издалека.** Оценка теперь на цветной плитке с крупными цифрами, а если в России «мир» идёт мимо Happ или недоступен, снизу появляется янтарная полоска.
- **Честная скорость интернета (скачивание и отдача) даже при включённом Happ.** Приложение меряет интернет напрямую через ваш Wi‑Fi или кабель в обход VPN, чтобы точно отличать слабый интернет от медленного VPN и медленного сервера SVN.
- **Город и страна больше не скачут.** Местоположение определяется по вашему физическому каналу, запоминается для каждой сети (Wi‑Fi по точке доступа, кабель по шлюзу) и отображается с флагом страны.
- **Режим работы из России для «мира».** Приложение автоматически замечает работу из РФ (можно переключить в настройках и при первом запуске) и предупреждает, если ChatGPT, Claude или Luma идут мимо Happ.
- **Усилена защита учётной записи AD.** При входе приложение само выпускает персональные токены (PAT) для Confluence и Jira вместо повторной отправки пароля, а для SVN никогда не отправляет логин и пароль по открытому HTTP мимо активного VPN.

### Технически
- Безопасность и токены (ADR 0019): `login.rs` / `creds.rs` выпускают Data Center PAT на 90 дней для Confluence и Jira (`DominiVPNMonitor/confluence-pat`, `DominiVPNMonitor/jira-pat`); `net::check_credential_transport` блокирует отправку HTTP-кред SVN без подтверждённого маршрута через VPN; `Zeroize` на `Drop`, `agent_no_redirect`, allowlist `office.json`, `MIN_SAFE_VERSION = "0.10.0"`, сессионный `X-Domini-Token` + CSP + лимит потоков в локальном API.
- Диагностика v2 и анти-штампид на 150+ пользователей (ADR 0020): физический `IP_UNICAST_IF` + физический UDP DNS в `net.rs` для `probe_internet_v2` (4 потока Cloudflare DL с P75 + 2 потока UL) и `geo_direct()`; кэш `geo_cache` по отпечатку сети в `user.json`; лёгкий `/rest/api/user/current` для Confluence и `server_ms` на keep-alive; отсечка объёма на SVN (512 КБ / 2 МБ) и GitLab (128 КБ); `svn_info` прогревает keep-alive `OPTIONS` перед `PROPFIND` для Xray `fake-ip`; `svn_slow` в `route.rs`; интервал интернета 60 мин, `office.json` 15 мин, рубильник `disable_downloads`, jitter на повторы и фоновые задачи.
- Иконки трея Вариант B (`icon.rs`), SVG-флаги и выбор режима РФ в `index.html` / `flyout.html`, спецификация агрегированной телеметрии Prometheus в `docs/specs/admin-monitoring.md`.

## 0.10.0 (2026-11-03) — Понятная страница релизов и имя сервера Happ
- **На странице репозитория — сразу последняя версия.** Видно «Domini VPN Monitor v0.10.0» с описанием и файлом, а не
  служебный релиз. Файл называется с версией и платформой: `domini-vpn-monitor-0.10.0-windows-x64.exe`.
- **Лишних файлов в релизе нет:** без `vpn-monitor.exe` и `sha256` — контрольная сумма видна у файла на странице.
  Установленные копии обновляются как обычно, иконка в трее остаётся на месте.
- **Имя сервера Happ находится надёжнее:** по адресу сервера, по его домену или, если сервер в настройках Happ один, —
  сразу по нему.

### Технически
- Релиз (ADR 0018): `domini-vpn-monitor-X.Y.Z-windows-x64.exe` + `domini-vpn-monitor.exe` (обновлятели до 0.10.0) +
  `settings.json` с `exe.asset`; стабильная — `--latest`, бета — пререлиз; служебные `latest`/`beta` — «Служебный: …»
  без «Latest»; `promote` ставит «Latest» той версии. Обновлятель — `update::exe_names` (имя из `exe.asset`, затем
  старые). Тест обновления качает exe прошлого релиза по `exe.asset` или старым именам.
- Happ: `tag_for_server` — совпадение по IP или по адресам домена из `outbounds[].server`; один прокси — его `tag`;
  раз за запуск — `Happ: серверы в config.json: тип · тег · адрес:порт`.

## 0.9.12 (2026-11-03) — Без ложного «связь рвётся» и с именем сервера Happ
- **«Связь рвётся» больше не врёт при Happ.** Проверка звонка меряла TCP до офиса, а у Happ он доходит только до
  туннеля на этом компьютере: задержка «1 мс», а одна неудачная попытка из восьми давала «потери 12,5%» при оценке
  99. Через Happ звонок теперь не меряется и бабл не вешается.
- **Имя сервера Happ.** Берётся из настроек Happ по адресу сервера, к которому он подключён, — как в самом Happ.
- **В логе видно, какие подсказки под вердиктом висят и почему:** «повесил «слабый Wi‑Fi 32%»: сигнал 32% < 40%»,
  «снял «связь рвётся»: звонок в норме — потери 0%».

### Технически
- `call_pings`: подставной адрес (`is_fake_ip`) — не меряем, строка в лог.
- `vpn::tag_for_server`: `outbounds[]` из `%LOCALAPPDATA%\Happ\config.json` — совпали `server` и `server_port` →
  `tag` (поля — из лога заказчика).
- `netctx::bubbles` — те же правила, что `ctxRow` в меню; `[bubble] повесил / снял «…»: причина` при изменении.

## 0.9.11 (2026-11-03) — Окно не зависает и не мигает
- **Окно и меню не ждут Windows.** Приложение при каждом обновлении окна спрашивало у Windows автозапуск, вход AD и
  настройку уведомлений — и держало при этом всё остальное. Если Windows отвечала долго (например, сразу после
  обновления), окно висело с «…», а проверки ждали. Теперь эти сведения читаются отдельно и не чаще раза в 15 секунд.
- **Перезагрузка без мигания.** По Ctrl+R окно сразу показывает последнее состояние и тихо заменяет его свежим —
  без мелькания формы входа и «нет данных».
- **Ошибка окна видна.** Раньше любая ошибка отрисовки выглядела как «Приложение не отвечает», а окно оставалось
  пустым. Теперь сверху — красная плашка с текстом ошибки, и та же строка пишется в лог приложения.

### Технически
- `/api/state`: автозапуск, логин AD, уведомления и время exe — `os_facts()` вне общей блокировки, кэш 15 с (сброс при
  входе, выходе, автозапуске); медленный ответ (> 1 с) и медленное чтение Windows (> 0,5 с) — строкой в лог.
- Окно: последнее состояние — `localStorage` (`vpnmon.state`), при загрузке рисуется сразу; форма входа скрыта до данных.
- `poll()`: запрос и отрисовка — в разных `try`; ошибка отрисовки → плашка `#jsErr` и `POST /api/client-log` →
  `[window]` в логе (текст ошибки и две строки стека, до 600 символов). Также `error` и `unhandledrejection`.

## 0.9.10 (2026-11-03) — «На мониторинге» и аккуратная приборная панель
- **«Обновить» срабатывает с первого нажатия.** Кнопка больше не пересоздаётся при каждом обновлении окна.
- **«На мониторинге».** Если сервис не ответил, рядом с ним — метка с крутилкой; подсказка: приложение само проверяет
  его раз в минуту и пришлёт уведомление, когда заработает. Как только любая проверка видит сервис зелёным, метка
  снимается и приходит уведомление — раньше «слежу» могло остаться висеть.
- **Приборная панель:** «Интернет» и «Сервисы в офисе» — заголовок слева, цифры справа (скорость и под ней задержка;
  «отвечают 3 из 3»), сервисы — списком с отступом, у каждого справа задержка или скорость.

### Технически
- `settle_watches`: уведомляющая джоба снимается, когда проверка (полная или частичная) видит цель `ok`; тост.
- Микроджобы пишут в лог причину неответа (`light_ping_why`).
- Классы окна с префиксом (`svc-now`, `svc-mon`): `.now` совпадал с раскладкой вкладки «Сейчас».

## 0.9.9 (2026-11-03) — Меньше ложной тревоги, понятный запрос в Jira
- **Сбой на секунду — не сбой.** Если сервис не ответил по сети, приложение через 3 секунды спрашивает ещё раз — в
  обычной проверке, по «Обновить» в учётной записи AD и в «Диагностике». Ответил — всё зелёное, без красного на
  экране и в истории.
- **«Сообщу, когда ответит».** Если после «Проверить подключение» или «Обновить» сервис так и не ответил, приложение
  раз в минуту коротко его проверяет и пришлёт уведомление «SVN снова отвечает».
- **Само замечает, что всё вернулось.** Пропал интернет или не отвечает один сервис — приложение тихо проверяет только
  эту часть и, как только она вернулась, перепроверяет.
- **Запрос в Jira — со свежими данными.** При открытии окна запроса приложение проверяет учётную запись AD и
  подключение (крутилка), потом прикладывает `diagnostics.json` (всё одним файлом), лог и `metrics.zip` (сутки и
  неделя). Описание начинается с «В чем суть запроса или проблемы:» — курсор уже там.
- Совет «туннель обрывался N раз» больше не показывается — короткие обрывы видны только в логе.

### Технически
- Повтор сетевых провалов (`Dns`/`Connect`/`Timeout`) через 3 с в `run_check` и `diag::run`; лог «повтор: … ответил».
- `jobs.rs`: микроджобы `Ping` (HEAD без входа) / `Internet` (TCP), `notify`, `then` = цели / всё; уведомляющие — раз
  в минуту до 2 ч (`/api/check {"watch":true}`, диагностика), фоновые — после каждой проверки, период
  `light_ping_sec`. `Cmd::CheckTargets` — проверка только этих целей. `/api/state` → `jobs`. ADR 0017.
- Запрос в Jira: `diagnostics.json` (`app`, `summary` строками, `state`, `diagnostics`, `networks_week`, `jobs`) вместо
  `svodka.txt` и `diagnostika.json`; `metrics.zip` — `metrics_1d.json` и `metrics_7d.json` (`zipfile::many`).

## 0.9.8 (2026-11-03) — GitLab в проверках, проверки реже и вразнобой
- **GitLab проверяется.** Задержка и скорость скачивания пробного файла из открытого проекта — вход не нужен.
- **Проверки — раз в 15 минут, при проблемах — раз в 10.** У каждого своя минута и секунда (например, :07, :22, :37,
  :52), чтобы сотрудники не проверяли офис все разом. «Проверить» по-прежнему проверяет сразу. В окне видно, когда
  следующая проверка.
- **VPN вернулся — видно через пару минут.** Пока офис не отвечает, приложение раз в 2 минуты коротко стучится к
  нему (без входа и скачивания) и, как только офис ответил, сразу проверяет всё.
- **Для Happ — имя сервера, а не адрес.** «Happ · AUTO VPN + ОФИС», как в самом Happ; адрес сервера — только в логе,
  отчёте для поддержки и метриках.
- **Диагностика говорит, что проверено.** Вместо «Всё в порядке» — «Доступен · 210 мс · Вход по учётке AD работает»,
  а внутри пунктами: сервис доступен (с задержкой), вход AD работает, путь через туннель; шаги — в две колонки.
  ChatGPT и Claude больше не «нет доступа»: им достаточно, что главная страница открывается. GitLab — «доступ по
  открытой ссылке, без логина».
- **Обновление можно поставить сразу.** Пришла новая версия — в окне плашка «Доступна версия … — Поставить сейчас»
  и ссылка «Что нового».

### Технически
- `schedule.rs`: `Slot` (`green_min` 1–15, `alert_min` 1–10, `sec`) — случайно один раз, `user.json` → `slot`;
  `next_at` — ближайший момент сетки не раньше чем через минуту. `check_interval_*_sec` — 900 / 600. ADR 0016.
- GitLab: `https://gitlab.dominigames.com/vpn-monitor-public/vpn-monitor-sample/-/raw/main/sample_1mb.bin`,
  `auth: none`, включён. Скорость в оценке — только SVN.
- `/api/state`: `next_check_ms`, `slot`, `installing`.
- Лёгкий пинг: `light_ping_sec` (120, 0 — выкл.), `HEAD` к корню серверов светофора без входа, только пока
  `NoVpn`; ответил — полная проверка. ADR 0016.
- Happ: имя выбранного сервера из `%LOCALAPPDATA%\Happ\*.json` по смыслу (`happ_server_name`); раз за запуск в
  лог — файлы и пути полей без значений. Адрес сервера сотруднику не показывается; метрики: `vp` — имя, `vs` — адрес.
- Диагностика: `targets[].passed` — пройденные проверки пунктами; мир — успех при HTTP < 400 или 403 (Cloudflare),
  451 / «unavailable» — «закрыт для страны»; цели без входа — шаг «Креды: не нужны».
- «Поставить сейчас»: `POST /api/update {install:true}` ставит и на паузе, и после неудачных попыток.

## 0.9.7 (2026-11-03) — Меньше ложной тревоги при обрывах туннеля
- **Короткий обрыв — не «VPN выключен».** Если офис не ответил целиком, приложение через 3 секунды спрашивает ещё
  раз. Ответил — это короткий обрыв туннеля, оценка не краснеет.
- **«Happ включён, но не пропускает трафик».** Если офис молчит и после повтора, а VPN включён, меню так и говорит —
  и советует переподключиться или сменить сервер, вместо «Включите Happ».
- **Туннель рвётся часто — видно, что это сервер VPN.** От двух обрывов за час в меню совет: «Туннель обрывался N
  раз за час — это сервер VPN, а не вы».
- **Скорость SVN мерится честно.** Ожидание ответа сервера больше не входит в скорость: маленький пробный файл
  показывал вдвое меньше большого, и оценка желтела без причины.

### Технически
- Проба: `ttfb_ms` (до первого байта, «ответ=…мс» в логе), скорость — по времени тела (`transfer_mbps`, тело
  < 0,2 с — по общему времени); `fake_ip` — подставной адрес туннеля, в логе «tcp=…мс(до туннеля)». ADR 0015.
- Повтор целей светофора через 3 с, если все молчат при живом интернете; прошёл — `drops_hour` (+1), лог «повтор
  прошёл — короткий обрыв туннеля». Не прошёл и клиент найден по маршруту — `route.why = "stall"`.
- `/api/state`: `targets[].ttfb_ms`, `targets[].fake_ip`, `snapshot.drops_hour`.

## 0.9.6 (2026-11-02) — Happ с сервером, понятное «Подключение по сервисам»
- **Для Happ виден сервер.** Как профиль у OpenVPN: «Happ · сервер 45.12.0.7:443» — в меню, окне и истории. Своя
  норма — для каждого сервера.
- **«Подключение по сервисам» говорит, что сейчас.** У каждого сервиса — «сейчас: отвечает», «вход не принят» или
  «не ответил — таймаут, это связь, не пароль». Красная точка больше не стоит рядом с непонятным «последний успех:
  только что». Кнопка «Обновить» проверяет сервисы сразу.
- **Вход принят, а сервис не отвечает** — под проверкой входа так и написано: дело в связи, а не в пароле.
- **Лог обновляется кнопкой** — последние 300 строк без перезагрузки страницы.

### Технически
- Сервер VPN: `GetExtendedTcpTable` (TCP, владелец — PID) по процессам клиента из правила и их дочерним (два
  поколения); сервер — самая частая пара адрес:порт среди внешних (без частных, CGNAT, fake-ip 198.18/15 и 1.2.3.x).
  Только если профиль не прочитан. `vpn::pick_server`, `Client.server`, `Client.place()`.
- Метрики: новые поля `vc` (клиент) и `vp` (профиль или сервер); `vpn` — как раньше, оба вместе.
- `/api/state` → `services[]`: новые поля `fail` (`auth`/`timeout`/`connect`/…), `error`, `at_ms`.

## 0.9.5 (2026-11-02) — Видно, что проверяется прямо сейчас
- **Проверка видна вживую.** Во время проверки в меню у иконки моргает звено, которое проверяется сейчас, а внизу
  бежит строка: «Проверяю: Мир → ChatGPT…», «✓ Офис → Jira · 180 мс».
- **Мир через VPN — ветка от VPN.** Маршрут больше не рисует «Офис → Мир» одной линией: мир через VPN ответвляется
  от VPN, напрямую — от «Интернета». Рабочие участки линии — зелёные.
- **Confluence принимает вход AD.** Страница Confluence не пускала по логину AD, хотя проверка входа проходила, —
  теперь страница скачивается тем путём, который вход AD принимает. Токен по-прежнему работает.
- **После входа видно, что статусы обновляются.** Справа в «Подключении по сервисам» — крутилки и «проверяю…»
  вместо старого «вход: не задан».
- **«Поддержка в Jira» в меню у иконки сразу открывает запрос.**
- **Wi‑Fi без «скорости связи».** Её Windows сообщает договорную, а не реальную — она только путала. Слабый Wi‑Fi
  теперь определяется по сигналу.
- **AI-агент: сервер называется `domini-vpn-monitor`**; страница — в две колонки: Claude и ChatGPT.

### Технически
- `progress.rs`: ход проверки в памяти (`begin/start/done/end`), в `/api/state` → `progress {active, steps, last}`,
  пока `checking`; меню опрашивает раз в 0,6 с, узлы из `active` получают класс `chk`.
- Confluence с Basic (AD): `/spaces/X/pages/ID` и `?pageId=ID` → `/rest/api/content/ID?expand=body.storage`
  (`probe::confluence_rest_url`, `auth_for_url`); подпись входа — «Basic (AD) · REST». Bearer — веб-страница.
- Заголовок меняющих запросов — `X-Domini-VPN-Monitor: 1`; старый `X-VPN-Monitor: 1` принимается (скрипты).
- `weak_wifi` — только сигнал < 40%; `link_mbps` в `net` остаётся (JSON совместим), но не показывается.
- Меню у иконки: «Поддержка в Jira» → `#settings/support` (окно открывает диалог и меняет адрес на диагностику).

## 0.9.4 (2026-11-02) — Маршрут читается с первого взгляда
- **Круги звеньев — на своей линии.** Ветка мира идёт своей полосой с отступом, как в git, и больше не проходит
  вплотную к кругам VPN и «Офиса»; основная линия — точно через центры кругов.

### Технически
- Разветвлённый маршрут — две полосы: колонка узлов 40 px в меню и 46 px в окне, узел «Мира» — на второй полосе;
  линия звеньев в меню сдвинута на центр круга.

## 0.9.3 (2026-11-02) — Видно, каким путём вы ходите в мир
- **Мир напрямую — отдельная ветка.** Если ChatGPT, Claude и Luma идут мимо VPN, «Мир» в маршруте ответвляется от
  «Интернета» второй линией, как ветка в git. Если через VPN — стоит на основной линии после «Офиса».
- **Статус мира честный.** Напрямую — не лучше интернета (задержка до 1 с, скорость от 8 Мбит/с): плохой интернет —
  «Мир» тоже красный, «из‑за интернета». Через VPN — не лучше VPN: VPN выключен — мир недоступен, «из‑за VPN».

### Технически
- `worldLink(route, world)` в меню и окне: напрямую — все цели мира `via_vpn === false`; статус — худшее из сервисов
  мира и звена (`st_inet` или `st_vpn`); ветка — SVG поверх маршрута (`drawBranch`).

## 0.9.2 (2026-11-02) — Меню у иконки возвращается само
- **Меню у иконки не теряется после запуска.** Если при старте оно не открылось (вместо него — старое системное меню
  по правой кнопке), приложение пробует снова каждые 10 секунд, и меню появляется без перезапуска.

### Технически
- Повтор `Flyout::new` каждые 10 с (до 60 попыток), пока работает системное меню; причина — в лог одной строкой
  (`[tray] меню на WebView2 … не создано (…)`). Вероятная причина отказа — папку `WebView2` ещё держит закрывающаяся
  старая копия после обновления.

## 0.9.1 (2026-11-02) — Уведомления не потеряются
- **Уведомления выключены — подскажем.** Если Windows не показывает уведомления VPN Monitor, окно скажет об этом и
  откроет нужные настройки одной кнопкой. Тестовое уведомление не видно — подсказка про «Не беспокоить» и исключения.
- **Wi‑Fi подписан честно.** В подсказке значка сети — «связь с роутером 574 Мбит/с — это не интернет» и рядом сама
  скорость интернета: раньше казалось, что интернет в 50 раз быстрее, чем на самом деле.

### Технически
- `ToastNotifier.Setting` (WinRT) → `/api/state` → `notify_blocked` (`app` / `user` / `policy`); `POST /api/open`
  `{what: "notifications"}` открывает `ms-settings:notifications`. «Не беспокоить» Windows приложениям не сообщает.

## 0.9.0 (2026-11-02) — Понятно, в чём причина: Wi‑Fi, сеть или админы уже чинят
- **Слабый Wi‑Fi — так и скажем.** Если интернет медленный из‑за сигнала, вывод — «Слабый Wi‑Fi — VPN не виноват» и
  что сделать: подойти к роутеру или переключиться на 5 ГГц. Значок сети у «Интернета» — сигнал и диапазон в подсказке.
- **Своя норма для каждой сети.** Дома, в отеле и через телефон нормы разные — «обычно X» считается для сети, где вы
  сейчас; в новой сети честно «здесь вы впервые». «Ваши сети» — в «Истории».
- **Админы знают — звонить не нужно.** Сообщения админов приходят плашкой в меню и окне и уведомлением Windows; когда
  починили — плашка сама становится зелёной «решено».
- **Перед созвоном и перед большим SVN.** Если связь скачет — «лучше без видео»; если SVN медленнее обычного —
  «1 ГБ ≈ 1 ч 10 мин». Видно, только когда что-то не так.
- **Через телефон — без лишнего трафика.** Хотспот и лимитная сеть: проверки без скачивания и совет отложить большие
  обновления.
- **Первый запуск — три шага** до «Всё готово». **Тестовое уведомление** — в «Настройках».
- **Агент может позвать вас:** уведомление Windows со ссылкой (`vpn_notify`). Для ChatGPT — команда для Codex на
  вкладке «AI-агент»; копирование — значком в углу блока.

### Технически
- Сообщения админов: `app/config/announce.json` → релиз `latest` (workflow `announce`), раз в 5 минут; модель
  `announce::select` (активное → `resolved`, кто не видел, крестик, `until`); `user.json` → `announce`; ADR 0014;
  инструкция — `docs/admin/announce.md`.
- Сеть: WlanAPI (сигнал, канал → диапазон, скорость Wi‑Fi), хотспот по адресам и имени, NetworkCost; `snapshot.net`,
  причина `inet/wifi` при сигнале < 40% или скорости Wi‑Fi < 2× интернета; `snapshot.call` — 8 TCP-соединений до
  офиса (разброс и потери).
- Записи истории получили `net`, `nk`, `sig`, `jit` (только добавлены); норма — `baseline_for` по сети и клиенту;
  «Забыть сеть» — `user.json` → `forgot_nets`; `GET /api/networks`, `POST /api/networks/forget`.
- Запрос в Jira: в описании — «Сети за неделю», вложение `metrics_7d.zip` (ZIP без сжатия, `zipfile.rs`).
- MCP: `vpn_notify` (заголовок, текст, ссылка https — кнопка «Открыть»); `POST /api/notify/test`; первый запуск —
  `#welcome`, `user.json` → `onboarded`.

## 0.8.1 (2026-11-01) — Запрос в Jira прямо из «Истории»
- **«Когда было плохо» → «Запрос в Jira».** У каждого отрезка своя кнопка: тема и начало описания уже про него —
  когда, сколько длилось и что было хуже всего.
- **Ваши запросы — в той же таблице.** Строки «Отправлен запрос в Jira» стоят по времени между отрезками, со
  статусом и номером; отрезок, про который запрос уже отправлен, показывает его номер вместо кнопки.
- **Номер запроса на графике нажимается** — открывает запрос в Jira.
- **Диагностика честнее про сеть.** «Маршрут» называет тип подключения (Wi‑Fi, кабель, туннель) и описание адаптера,
  а не только имя, которое мог задать кто угодно; туннель считается VPN по типу, даже без слова VPN в имени.
- **Подписи дат на узком окне не налезают** друг на друга.

### Технически
- `diag::Adapter` получил поле `kind` (по `IfType`: 71 — Wi‑Fi, 6 — Ethernet, 131 — туннель); `vpn_like` — ещё и
  при `IfType == 131`. Строка маршрута — `diag::route_line`, тест на случае заказчика («Type-C - Local Cable - Sergio»).

## 0.8.0 (2026-11-01) — Видно, что с вашим запросом в поддержку
- **Статус запроса — в «Настройках».** Рядом с каждым запросом: ждёт поддержку, в работе или решён; кнопка «Обновить
  статусы» спросит Jira сразу.
- **Поддержка ответила — вы узнаете.** Когда запрос сменил статус или решён, придёт уведомление Windows (выключается
  в «Уведомлениях»).
- **Номер запроса — одним кликом.** Значок рядом с номером копирует его — удобно вставить в чат.
- **Видно, что уходит в поддержку.** В окне запроса у каждого файла — «посмотреть»: начало сводки, последние строки лога.
- **Запросы на графиках.** В «Истории» пунктиром отмечено, когда вы отправили запрос, — видно, помогло ли.
- **«Все изменения» в блоке «Обновлено до…»** — ссылка на заметки всех версий.

### Технически
- Статусы: `GET /rest/servicedeskapi/request/{key}` раз в 15 минут для нерешённых (`statusCategory` не `DONE`);
  `jira-tickets.json` получил поля `status`, `status_category`, `status_ms` (только добавлены); `POST /api/tickets` —
  обновить сейчас. `user.json` → `notify.tickets` (по умолчанию включено).
- `GET /api/support` → у файлов поле `preview` (начало, у лога — последние 40 строк).
- Локальный API: обработка запросов вынесена в `serve_each`; тест `slow_request_does_not_block` (Windows) — быстрый
  запрос не ждёт медленный.
- CI на Windows собирает заметки релиза из `CHANGELOG.md` тем же скриптом, что выпуск, — ошибка 0.7.1 ловится в PR.
- Спеки: «плохо у многих» (`docs/specs/crowd-status.md`), подсказка сервера VPN (`vpn-server-hint.md`), агент чинит
  сам (`agent-actions.md`).

## 0.7.3 (2026-11-01) — Аккуратнее шапка окна
- **«Что нового» — в новой вкладке.** Клик по версии в шапке окна открывает все релизы рядом, текущая вкладка остаётся.
- **Версия без лишнего тире** в шапке окна.

## 0.7.2 (2026-11-01) — Запрос в поддержку в два клика
- **Запрос в Jira — из окна.** «Настройки» → «Отправить запрос в Jira»: тема и описание уже заполнены, сводка,
  диагностика и лог приложатся сами. Запрос уходит от вашего имени и сразу открывается в браузере.
- **Поддержка — прямо из меню у иконки.** Новая кнопка со знаком вопроса ведёт к диагностике и запросу в Jira.
- **Все ваши запросы — под рукой.** Список в «Настройках»: номер, тема и когда отправили; номер открывает запрос.

### Технически
- `POST /api/support` → Jira Service Desk REST API (`/rest/servicedeskapi/request`, вложения через
  `attachTemporaryFile`) под входом AD; портал и тип запроса — из `support_url` (ADR 0013). `GET /api/support` —
  черновик, `GET /api/tickets` — созданные заявки из `jira-tickets.json`.
- Адрес поддержки не портал или нет входа AD — кнопка копирует сводку и даёт ссылку на форму, как раньше.
- Окно понимает адрес раздела: `#settings/diagnostics` (меню у иконки открывает `open:settings/diagnostics`).

## 0.7.1 (2026-11-01) — Ваш AI-агент знает, что с VPN
- **Спросите агента «что с VPN?».** Claude Code и Claude Desktop подключаются к VPN Monitor на вашем компьютере
  и сами смотрят состояние, историю и советы — инструкция на вкладке «AI-агент».
- **Отчёт для поддержки — одной просьбой.** «Собери отчёт для поддержки» — и агент соберёт сводку, диагностику и
  лог без паролей.
- **Что нового — в одном месте.** Нажмите на версию в шапке окна — все релизы, коротко и по делу.
- **Своя тема у окна.** Иконка рядом с вкладками: как в системе, светлая или тёмная — меню у иконки не меняется.
- **Меню не прыгает.** Пауза открывается поверх меню, у неё есть заголовок и крестик — можно закрыть, не включая
  паузу. Во время проверки всё остаётся на месте, крутится только кнопка «Проверить».
- **«Выйти» — сразу видно.** После выхода из учётной записи иконка становится жёлтым «!», в подсказке и заголовке
  окна — «⚠️ Требуется вход».
- **Приборная панель:** ChatGPT, Claude и Luma — под «Интернетом», справа — «Сервисы в офисе».

### Технически
- Локальный MCP-сервер `POST /mcp` (Streamable HTTP, JSON-RPC 2.0): `vpn_status`, `vpn_history`, `vpn_check`,
  `vpn_report`, `vpn_diagnostics`, ресурсы `vpn://status` и `vpn://report.html`; только локальный `Origin` (ADR 0012).
- Страница `#release-notes` из `CHANGELOG.md`; заметки релизов на GitHub собираются из того же файла: «Что нового»
  и «Технически» под спойлером.
- `user.json` → `window_theme` (`auto`, `light`, `dark`); нет поля — окно берёт `theme` меню, как до 0.7.1.
- Баннер «Обновлено до…» больше не обрезает пункт, перенесённый на следующую строку `CHANGELOG.md`.
- Локальный API отвечает на каждый запрос в своём потоке: долгий запрос (проверка обновлений, сводка) больше не
  держит `/api/state` — окно не стоит пустым во время проверки.
- `DELETE /api/credentials` запускает проверку; нет входа — иконка «!» на жёлтом, без нового значения `badge`.
- `docs/architecture.html` переписана: схема с окнами «под капотом», пример «как называется причина».

## 0.7.0 (2026-11-01) — Настройки офиса без релиза и советы, что делать
- **Офис меняет пороги без новой версии.** Удалённые настройки приходят раз в 5 минут и применяются сразу —
  в «Настройках» видно, что и когда пришло.
- **Видно, что для вас нормально.** «VPN 240 мс — обычно 205», «SVN 1,9 — обычно 12,6» — по неделе для вашего клиента
  и профиля.
- **Советы до звонка в поддержку.** Подставной DNS, сменился пароль AD, VPN режет скорость, сервис в мире закрыт
  напрямую — меню скажет, что сделать.
- **Итог недели** в «Истории» и **запрос в поддержку**, который сам копирует сводку.

### Технически
- `office.json` в релизе `latest` (workflow `office`), наложение поверх своих настроек, `targets` — по `id`, без
  перезапуска (ADR 0011).
- `svn info` — PROPFIND Depth 0 к адресу SVN; `svn_info_ok`, `svn_info_ms` в API, логе и сводке.
- `advice.rs` — советы по узорам из логов; `snapshot.advice` в API.

## 0.6.3 (2026-11-01)
- Меню у иконки: строка уведомлений — над разделителем, на своём месте; вид меню переключается иконкой в шапке
  (между временем проверки и темой).
- Окно: адрес «Настроек» — `#settings` (старый `#conn` тоже открывается); учётная запись AD и подключение по
  сервисам — пополам.

## 0.6.2 (2026-11-01)
- Сводка для поддержки — полный контекст для админов: пользователь AD и Windows, компьютер и ОС, состояние и с какого
  времени, статус каждого сервиса (подключён или нет, задержка, вход, через какой адаптер), сервисы в мире,
  рабочий VPN и профиль, все установленные клиенты VPN и запущены ли они, город, канал обновлений.
- «Создать запрос в поддержку» рядом с «Скопировать сводку» — портал Jira Service Desk.

## 0.6.1 (2026-11-01)
- Оценка больше не падает до 1 при медленном SVN: каждое звено считается один раз (медленный SVN при нормальной
  задержке — около 47, красный).
- «Задержка VPN» красится по задержке, а не по скорости SVN.
- Окно: вкладка «Подключение» теперь «Настройки»; у учётной записи AD справа — по каждому сервису, каким входом
  проверяем и когда он последний раз ответил. «Звенья и нормы» — «Каналы», время проверки — под заголовком.
- Меню у иконки: строка уведомлений («У вас последняя версия…») — на своём месте над низом, меню больше не скачет.

## 0.6.0 (2026-11-01)
- Новое меню у иконки: шапка с городом, версией и временем проверки, вывод с виновником, маршрут «Интернет → VPN →
  Офис → Мир», у каждого сервиса — свой статус и подсказка. Внизу — учётная запись и иконки: проверить, пауза,
  история, настройки. Тема — кнопкой в шапке.
- VPN оценивается по средней скорости SVN (норма от 8 Мбит/с) и средней задержке до офиса; статус — по медиане трёх
  последних проверок, так что один выпад не меняет картину. Медленный интернет и задержка больше секунды — свой
  статус, VPN тогда не виноват.
- Иконка в трее: собачка, статус справа сверху, синяя точка во время проверки; подсказка в несколько строк.
- Окно: оценка в шапке и в заголовке вкладки, тот же маршрут, история по тем же звеньям; фавикон — как иконка в трее.
- Виды меню: маршрут, приборная панель, лента часа.

## 0.5.4 (2026-11-01)
- Иконка в трее больше не прячется под «^» после обновления: приложение живёт в постоянном `domini-vpn-monitor.exe`
  (раньше — новый файл на каждую версию, и Windows считала его новой программой). Один раз после этого
  обновления иконку, возможно, придётся вытащить из-под «^» — дальше Windows её запомнит.
- Ярлык «Domini VPN Monitor» на рабочем столе: открывает окно, а если приложение не запущено — запускает его.
- Релизы называются «Domini VPN Monitor vX.Y.Z», файл — `domini-vpn-monitor.exe`, контрольные суммы — `sha256`.
  Бета-версии — `vX.Y.Z-beta.N` с файлом `domini-vpn-monitor-beta.exe`.
- Профиль OpenVPN Connect — с названием, как в его меню («vpn.dominigames.com [DG_Rykov_Sergey_main]»), а не номером.

## 0.5.3 (2026-11-01)
- Одна папка WebView2 на все версии вместо новой на каждое обновление; старые папки удаляются.
- Выбор сотрудника — в `user.json` (был `prefs.json`, переименовывается сам).

## 0.5.2 (2026-11-01)
- Меню у иконки снова работает: его скрипт не запускался из-за конфликта имени с WebView2 — теперь меню
  показывает вывод, маршрут и отвечает на клики. Клик внутри меню не прячет его, уход в другое окно — прячет.

## 0.5.1 (2026-11-01)
- Меню у иконки снова открывается целиком и отвечает на клики; «Пауза» и «⋯» открываются внутри меню.
- Если меню не получило данные, оно говорит об этом, а ошибка попадает в лог.

## 0.5.0 (2026-11-01)
- Новое меню у иконки: открывается левым кликом, как панель Wi‑Fi. Вид — маршрут, прибор, лента или панель.
- VPN оценивается по тому, сколько скорости интернета доходит до офиса и сколько VPN добавляет к задержке.
- Проверяем сервисы в мире — ChatGPT, Claude, Luma: открываются ли и через VPN ли.
- Уведомления, когда VPN в офис или в мир упал и когда вернулся — не чаще четырёх в час.
- Пауза проверок на 30 минут, час или до конца дня; без скачиваний при экономии заряда и на лимитной сети.
- После сна ноутбука и в гостиничном Wi‑Fi со страницей входа — без ложных тревог.
- Канал обновлений «Бета» и кнопка «Проверить обновления».

## 0.4.1 (2026-11-01)
- Без интернета VPN больше не считается виноватым. Медленный замер обрывается через разумное время.

## 0.4.0 (2026-10-31)
- Оценка относительно вашей обычной скорости и задержки. Клиент и профиль VPN, пометка «без ВПН».

## 0.3.1 (2026-10-31)
- Обновление с 0.2.0 снова работает.

## 0.3.0 (2026-10-31)
- Вход с учётной записью AD во все сервисы, Jira в светофоре.

## 0.2.0 (2026-10-31)
- Окно в браузере: графики за сутки и неделю, инциденты, диагностика подключения.
