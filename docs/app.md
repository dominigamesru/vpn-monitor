# Приложение в трее (`app/`)

Rust, один exe без рантаймов ([ADR 0001](adr/0001-rust.md)). Требования — [requirements.md](requirements.md), поставка —
[ADR 0004](adr/0004-delivery-github-releases.md).

## Тихая установка и настройка из внешней CLI-утилиты (v0.16.2, [ADR 0025](adr/0025-cli-quiet-install-and-setup.md))

Приложение поддерживает тихую установку без всплывающего окна мастера и полную программную настройку всех 4 шагов мастера (вход AD, нейросети «Мир», уведомления, стиль) через версионированный JSON (`schema: 1`, обратно совместимо) или флаги CLI. Пароль AD **никогда** не принимается аргументом командной строки — только через `stdin` pipe.

> При запуске из PowerShell/cmd используйте пайп (`| Out-String`) или `subprocess` с перехватом `stdout`: у GUI-бинарника Windows без пайпа консоль не ждёт завершения процесса.

```powershell
# 1. Получить JSON-схему всех параметров мастера (schema: 1), каталог нейросетей и текущие значения (без секретов)
.\domini-vpn-monitor.exe --setup-schema | Out-String

# 2. Тихо установить без диалогов и без всплывающего окна мастера (если настраивать отдельным шагом)
.\domini-vpn-monitor.exe --quiet | Out-String

# 3a. Установить и настроить за один вызов — JSON целиком через stdin pipe
'{"schema":1,"login":"s.rykov","password":"...","world_visible":["chatgpt","claude","gemini"],"notify":{"slow":false},"tone":"strict"}' | .\domini-vpn-monitor.exe --quiet --setup --stdin | Out-String

# 3b. Или параметры флагами + пароль через stdin pipe (как docker login --password-stdin)
"MyPassword" | .\domini-vpn-monitor.exe --quiet --setup --login s.rykov --password-stdin --world chatgpt,claude --tone strict --channel latest | Out-String

# 3c. Или JSON-файл без пароля + пароль через stdin pipe
"MyPassword" | .\domini-vpn-monitor.exe --quiet --setup --config setup.json --password-stdin | Out-String
```

Пример вызова из Python-утилиты:
```python
import json, subprocess

cfg = {
    "schema": 1,
    "login": "s.rykov",
    "password": ad_password,  # идёт только в stdin pipe, не в args
    "world_visible": ["chatgpt", "claude", "gemini"],  # или None = авто
    "notify": {"vpn": True, "auth": True, "tickets": True, "update": True, "slow": False},
    "tone": "strict",
    "taskbar_anim": False,
}
res = subprocess.run(
    ["domini-vpn-monitor.exe", "--quiet", "--setup", "--stdin"],
    input=json.dumps(cfg),
    text=True,
    capture_output=True,
    check=True,
)
report = json.loads(res.stdout)
# report["ok"], report["warnings"], report["login"]["saved"], report["login"]["verified"]
```

Поведение входа AD при `--setup`:
- Офисные сервисы доступны и приняли пароль → сохраняет AD + обменивает на PAT/OAuth (`saved: true, verified: true`).
- Офис недоступен (VPN ещё выключен) → доводит настройку до конца, сохраняет логин/пароль в Диспетчер учётных данных Windows и возвращает предупреждение (`saved: true, verified: false, warnings: [...]`).
- Сервер явно ответил `401/403` → не сохраняет неверный пароль (защита от блокировки учётки AD), применяет остальные настройки и возвращает предупреждение (`saved: false, verified: false`).
- Дополнительные флаги: `--no-start` (не запускать трей после установки/настройки), `--skip-login-check` (сохранить креды без сетевой проверки).

## Авторизация локального HTTP API и MCP (`api.token`, v0.16.3+, [ADR 0026](adr/0026-local-api-and-mcp-bearer-token.md))

Локальный сервер слушает строго `127.0.0.1:5151` (по сети снаружи недоступен). Начиная с `v0.16.3`, **все** эндпоинты `/api/*` (кроме статической справки `GET /api/help`, публичного read-only статуса `GET/OPTIONS /api/public/status` с белым списком CORS и `GET /llms.txt`) и `POST /mcp` требуют заголовок `Authorization: Bearer <token>`.

Токен (64 hex-символа) создаётся автоматически при запуске, `--quiet` или `--setup` в файле `%LOCALAPPDATA%\DominiVPNMonitor\api.token` и **сохраняется между перезапусками и обновлениями** (MCP не нужно переподключать после обновлений).

```powershell
# PowerShell: обращение к локальному API из внешней утилиты
$tok = (Get-Content "$env:LOCALAPPDATA\DominiVPNMonitor\api.token").Trim()
$headers = @{ Authorization = "Bearer $tok" }
Invoke-RestMethod -Headers $headers http://127.0.0.1:5151/api/state
Invoke-RestMethod -Headers $headers http://127.0.0.1:5151/api/issues
Invoke-RestMethod -Method Post -Headers $headers http://127.0.0.1:5151/api/check
```

```python
# Python: обращение к локальному API
import json, os, pathlib, urllib.request

token = (pathlib.Path(os.environ["LOCALAPPDATA"]) / "DominiVPNMonitor" / "api.token").read_text(encoding="utf-8").strip()
req = urllib.request.Request(
    "http://127.0.0.1:5151/api/state",
    headers={"Authorization": f"Bearer {token}"},
)
with urllib.request.urlopen(req, timeout=10) as resp:
    state = json.loads(resp.read().decode("utf-8"))
```

Подключение MCP с Bearer-токеном (готовые команды с подставленным токеном также есть во вкладке «AI-агент» окна приложения):
- **Claude Code:** `claude mcp add --transport http domini-vpn-monitor http://127.0.0.1:5151/mcp --header "Authorization: Bearer <token>"`
- **Gemini CLI (`~/.gemini/settings.json`):** `gemini mcp add --transport http domini-vpn-monitor http://127.0.0.1:5151/mcp -H "Authorization: Bearer <token>" --scope user`
- **Google Antigravity IDE (`~/.gemini/config/mcp_config.json`):** в `mcpServers.domini-vpn-monitor` указать `"serverUrl": "http://127.0.0.1:5151/mcp"` и `"headers": { "Authorization": "Bearer <token>" }`.
- **Claude Desktop / Cursor:** добавить `"headers": { "Authorization": "Bearer <token>" }` в запись `domini-vpn-monitor`.
- **Codex (`~/.codex/config.toml`):** добавить `http_headers = { Authorization = "Bearer <token>" }` в `[mcp_servers.domini-vpn-monitor]`.

## v0.11.3
- **Тон фраз, новогодние микро-сценки и таскбар-оверлей:** `prefs.tone` (`ny`/`fun`/`strict`, по умолчанию `ny`), `prefs.taskbar_anim` (`true` по умолчанию), 6 SVG-сценок в `flyout.html`, прозрачный Win32 `UpdateLayeredWindow` оверлей над панелью задач у часов (`taskbar_anim.rs`, без второго WebView2, с проверкой `SHQueryUserNotificationState`) и тестовые кнопки в Настройках.

## v0.11.2-beta.1
- **История 30 дней, пользовательские сервисы и MCP v2** ([ADR 0012](adr/0012-local-mcp-server.md)): `metrics_30d.json` и период «30 дней» в UI/MCP; `custom_targets` и `pending_targets` в `user.json` (ручное добавление и утверждение предложений агента, без паролей AD, с SSRF-защитой); `vpn_probe_host`, `vpn_suggest_target`, `vpn_log`, `vpn_diagnostics(fresh?)`, `vpn_check(target?)`, MCP `prompts`, `vpn://environment.json`, `GET /llms.txt`.

## v0.11.1-beta.1
- **Версия клиента VPN, история и отчёт:** определение версии клиента VPN (`vpn.rs`: `FileVersionInfo` / реестр `Uninstall`), поля `vv` и `ul` в `metrics.rs`, полоса «Клиент VPN» с отдельной палитрой в «Где было плохо» и колонка в «Когда было плохо» (`index.html`), отдача в `#now`, блок `environment` и сводка клиентов за 7 дней в отчётах (`api.rs`). Из релизов убран переходный `compat`-exe (ADR 0018).

## v0.11.0-beta.1
- **Безопасность и PAT** ([ADR 0019](adr/0019-security-hardening-and-pat.md)): обмен AD → Data Center PAT для Confluence/Jira, префлайт-запрет HTTP SVN вне VPN (`check_credential_transport`), `Zeroize`, строгий allowlist `office.json`, `MIN_SAFE_VERSION`, сессионный `X-Domini-Token` и security headers в локальном API.
- **Диагностика v2 и анти-штампид** ([ADR 0020](adr/0020-diagnostics-v2-physical-geo-and-tray-b.md)): физический `IP_UNICAST_IF` + физический UDP DNS для интернета DL/UL и стабильного GeoIP (`geo_cache` в `user.json`), лёгкий Confluence REST + `server_ms`, клиентская отсечка байт SVN/GitLab, `OPTIONS`-прогрев `svn_info` для Happ `fake-ip`, `svn_slow`, гибридный режим РФ/Happ для «мира», иконки трея Вариант B.

## v0.9.0
- **Сообщения админов** ([ADR 0014](adr/0014-admin-announcements.md), `src/announce.rs`, `docs/admin/announce.md`).
- **Контекст сети** (`src/netctx.rs`): Wi‑Fi через WlanAPI, хотспот, лимит; причина «слабый Wi‑Fi»; звонок по серии
  TCP-соединений; норма по сети (`metrics::baseline_for`), «Ваши сети» в «Истории», сети и `metrics.zip` (сутки и неделя) в запросе
  в Jira.
- **Меню у иконки (вариант A+C из `docs/prototypes/v09.html`):** значок сети у «Интернета», плашки только при
  отклонениях (слабый Wi‑Fi, телефон, новая сеть, звонок, SVN медленнее обычного), сообщения админов с крестиком.
- **Окно:** строка сети и звонка в «Каналах», `#welcome` (три шага), тестовое уведомление, «AI-агент» — Codex и
  значки копирования. **MCP:** `vpn_notify`.

## v0.8.1
- Запрос в Jira из «Когда было плохо», запросы строками в таблице, кликабельный номер на графике, тип подключения
  в диагностике (`diag::route_line`).

## v0.8.0
- **Статус запросов в Jira** (`src/jsm.rs`: `parse_status`, `with_status`, `refresh_statuses`): поток раз в 15 минут
  (`spawn_tickets`), уведомление о смене (`notify.tickets`), плашки и «Обновить статусы» в «Настройках», отметки
  запросов на графиках «Истории», просмотр вложений в окне запроса.
- **Проверки:** `serve_each` и тест «медленный запрос не держит быстрый»; CI на Windows собирает заметки релиза.

## v0.7.2
- **Запрос в Jira Service Desk** ([ADR 0013](adr/0013-jira-service-desk-requests.md), `src/jsm.rs`): черновик
  (`GET /api/support`), отправка от имени сотрудника входом AD (`POST /api/support`, вложения — сводка, диагностика,
  лог), запрос открывается в браузере и пишется в `jira-tickets.json` (список «Мои запросы» в «Настройках»,
  `GET /api/tickets`). Кнопка «Поддержка в Jira» в меню у иконки → окно `#settings/diagnostics`.

## v0.7.1
- **Локальный MCP** ([ADR 0012](adr/0012-local-mcp-server.md), `src/mcp.rs`): `POST /mcp`, инструменты `vpn_status`,
  `vpn_history`, `vpn_check`, `vpn_report`, `vpn_diagnostics`, ресурсы `vpn://status`, `vpn://report.html`. Вкладка
  «AI-агент» (`#agent`) — команда для Claude Code и настройки для Claude Desktop с адресом этого компьютера.
- **Заметки релизов** — из `app/CHANGELOG.md` (формат — скилл `release`): страница `#release-notes` (клик по версии в
  шапке окна), баннер «Что нового» (только пункты для сотрудников), текст релиза на GitHub (технически — под спойлером).
- **Тема окна — своя:** иконка в шапке окна, `user.json` → `window_theme` (`auto` / `light` / `dark`); без поля — как
  `theme` меню у иконки.

## v0.7
- **Удалённые настройки** ([ADR 0011](adr/0011-remote-settings-office-json.md), `src/office.rs`): `office.json` в
  релизе `latest` (workflow `office` при изменении `app/config/office.json`), раз в 5 минут, наложение поверх своих
  настроек, применение без перезапуска (`settings_rev` в общем состоянии — проверка берёт новые настройки).
- **Своя норма** — `snapshot.baseline` (медианы за неделю по клиенту и профилю) рядом с порогами в меню и окне.
- **`svn info`** — PROPFIND Depth 0 к адресу SVN с тем же входом (только лёгкая проба); `svn_info_ok`,
  `svn_info_ms` в API, логе и сводке.
- **Советы** (`src/advice.rs`) — `snapshot.advice` в API, в меню (первый), окне (все) и сводке.
- **Итог недели** — в «Истории» при 7 днях: сколько раз и сколько всего было плохо, обычные цифры, худший час.

## v0.6
Прототип — [docs/prototypes/flyout-v06.html](prototypes/flyout-v06.html), все экраны — [docs/screens.html](screens.html).
- **Маршрут** (`src/route.rs`): звенья интернет → VPN → офис, статус каждого — по медиане трёх последних проверок
  (регрессия по трём точкам выпад в последней не гасит, а усиливает). Пороги — `thresholds` в `settings.json`:
  `svn_good_mbps` 8 / `svn_bad_mbps` 2, `inet_good_mbps` 8 / `inet_bad_mbps` 2, `inet_lat_warn_ms` 1000 /
  `inet_lat_bad_ms` 3000, `vpn_good_ms` 300 / `vpn_bad_ms` 700. Норма интернета = норма SVN: если интернет медленнее,
  SVN физически не в норме, и виновник — интернет. Виновник — первое звено не в норме; звенья ниже — «из‑за
  интернета» / «из‑за VPN». VPN режет скорость при нормальной задержке — звено VPN красится по скорости SVN.
- **Цвет и оценка иконки** — из маршрута (кроме «нет интернета», Wi‑Fi со входом, после сна); история пишет их же.
  Старые поля оценки (`parts`, `baseline`, доля канала) остаются в API для совместимости.
- **API:** `snapshot.route` (звенья, сервисы, виновник, `auth_failed`, `st_user`), `snapshot.full`, `took_ms`,
  `city` (по внешнему адресу, `ipapi.co`, раз в 6 часов), `updated_ms` (время файла exe), `prefs.theme`;
  `/favicon.ico` — иконка трея с текущим статусом; страницы и библиотеки — `Cache-Control: no-store` (папка данных
  WebView2 одна на все версии, кеш не должен показывать прошлую версию).
- **Виды меню:** `route`, `dash` (приборная панель), `strip`; старые `gauge` и `panel` показываются как `dash`.
- **Иконка в трее:** собачка без фона слева снизу, статус справа сверху, синяя точка — идёт проверка; подсказка —
  оценка, вывод, цифры звеньев, время (до 127 символов — предел Windows).
- **Галерея экранов** — `python scripts/screens.py`: настоящие страницы на моках, `window.ipc` как в wry.

## v0.5.4
- **Постоянный путь exe** — `domini-vpn-monitor.exe` в папке установки: Windows помнит «показывать иконку в трее» по пути
  exe. Обновление: скачать новый exe, переименовать запущенный в `domini-vpn-monitor.old.exe` (запущенный exe можно
  переименовать, но не перезаписать), положить новый на его место, перезапуститься. Версии до 0.5.4 ставят
  обновление в `vpn-monitor-X.Y.Z.exe` — новая версия, запущенная так, копирует себя в `domini-vpn-monitor.exe`, переносит
  автозапуск и перезапускается оттуда. CI (`upgrade_test.py`) проверяет, что новая версия работает из него.
- **Релиз** «Domini VPN Monitor vX.Y.Z» (ADR 0018): `domini-vpn-monitor-X.Y.Z-windows-x64.exe`, то же exe как
  `domini-vpn-monitor.exe` (обновлятели до 0.10.0 знают только это имя; убрать, когда все обновятся) и `settings.json`
  с SHA-256 и именем exe (`exe.asset`). Стабильная — «Latest» на стартовой странице репо.
- **Semver и каналы:** `0.6.0` — стабильная (тег `v0.6.0`, `latest.version` и бета-канал), `0.6.0-beta.1` — бета
  (тег `v0.6.0-beta.1`, pre-release, exe `domini-vpn-monitor-beta.exe`, только бета-канал); канал выводится из версии
  (файл `app/config/channel` больше не нужен). Версии до 0.5.4 бету в `latest.version` бета-канала не разберут и
  дождутся стабильной.
- **Ярлык на рабочем столе** «Domini VPN Monitor» ставят установка и переход на постоянный путь; он запускает
  `--open`: окно запущенного приложения, а если оно не запущено — запуск и окно. Удаление приложения убирает ярлык.
- **Профиль OpenVPN Connect** — название из JSON-файлов Connect (объект с id профиля), иначе `FRIENDLY_NAME` или
  сервер из `.ovpn`; внутренний номер не показывается. Откуда взято — в логе один раз.

## v0.5.3
- Данные WebView2 (меню у иконки) — в одной папке `WebView2` в папке установки; до 0.5.3 у каждой версии была своя
  `vpn-monitor-X.Y.Z.exe.WebView2` — их удаляет очистка вместе со старыми exe. Это локальный кеш, обновление его не
  скачивает: обновление — только exe и `settings.json`.
- Выбор сотрудника — `user.json` (до 0.5.3 — `prefs.json`; при первом запуске переименовывается).

## v0.5
Сценарии и состояния — [docs/ux/scenarios.md](ux/scenarios.md).
- **Оценка VPN по доле канала и надбавке VPN**, а не по абсолютной скорости: доля считается, только если замер канала
  свежий (`share_fresh_min`, 20 мин); норма — своя у каждой пары «клиент и профиль».
- **Меню у иконки** (`src/flyout.rs`, страница `/flyout`): окно WebView2 у иконки, прячется при потере фокуса; без
  WebView2 — старое системное меню. Подсказки — Tippy.js (`web/vendor/`).
- **Окно** — три вкладки: «Сейчас», «История», «Настройки» (`#now`, `#history`, `#settings`; старые `#conn` и `#log` ведут туда же).
- **Мир:** ChatGPT, Claude, Luma — открываются ли и через VPN ли; 403 с `cf-mitigated: challenge` — открывается.
- **Уведомления** (`src/notify.rs`): смена держится 2 проверки, первое наблюдение — не событие, «снова работает» —
  только после «упал», одно событие — раз в 30 мин, всего — до 4 в час.
- **Пауза, после сна, Wi‑Fi со входом, экономия заряда и лимитная сеть** — по таблице состояний.
- **Канал обновлений** — `user.json` → `channel`; бета без своего `latest.version` получает стабильную.
- Предпочтения сотрудника — `user.json` в папке установки (вид меню, канал, пауза, уведомления).

## v0.4.1
- **Бюджет на замер:** файл должен качаться не медленнее `min_probe_kbps` (50 КБ/с): бюджет = размер / 50 КБ/с
  (1 МБ — 20 с), иначе замер обрывается («медленнее 50 КБ/с»), скорость — сколько успело.
- **Нет интернета** — отдельное состояние (серый знак ×): не отвечают ни проверочные адреса (`internet.check_hosts`,
  TCP без скачивания), ни одна цель. VPN в такие минуты не оценивается — нет «плохо на VPN», не портятся
  стабильность, норма и инциденты VPN.

## v0.4
- **Оценка относительно своей нормы.** Норма — медианы задержки и скорости за 7 дней, когда VPN работал (не меньше
  60 проверок). Между абсолютными порогами «хорошо» и «плохо» оценка смотрит, во сколько раз хуже нормы: задержка до
  ×1,3 — хорошо, от ×3 — плохо; скорость от 75% нормы — хорошо, до 30% — плохо. Пока норма копится — общие пороги.
  В окне — «почему такая оценка»: вклад задержки, скорости и стабильности словами.
- **Клиент и профиль VPN, «Без ВПН».** Маршрут до каждой цели → сетевой адаптер → клиент по правилам `vpn_clients`
  из настроек (адаптер, при сомнении — запущенный процесс); Tailscale, WSL и т. п. — `ignore_adapters`. Цель, к
  которой трафик идёт мимо туннеля, помечена «без ВПН» и в оценку скорости VPN не входит. Профиль — имя файла
  профиля OpenVPN или подпись сервера Happ (ссылки с ключами не показываются никогда).
- **Цель на паузе** — `"enabled": false` в настройках (сейчас GitLab).
- **CI:** перед каждым релизом опубликованная версия ставится на Windows-runner и сама обновляется на новую сборку
  (`.github/scripts/upgrade_test.py`); версия Rust закреплена (`app/rust-toolchain.toml`).

## Вход логином AD (v0.3)
Окно → «Подключение» → «Вход логином AD»: логин и пароль, «Проверить и сохранить». Приложение пробует войти в Jira,
Confluence и SVN и показывает результат по каждому; хоть один принял — пароль уходит в Диспетчер учётных данных
Windows (`DominiVPNMonitor/ad`), и дальше все пробы идут с ним. «Выйти» удаляет его. Первый запуск после установки
сразу открывает эту вкладку. GitLab — токеном `read_api` по паролю AD, когда в настройках задан `gitlab_oauth`
(Application ID приложения GitLab); пока его нет — `GITLAB_TOKEN` в `secrets.env`. Решение — ADR 0006.

## Окно (v0.2)
Двойной клик по иконке или меню → «Открыть окно» открывает в браузере `http://127.0.0.1:5151/` (порт может быть до
5160). Вкладки:
- **Обзор** — оценка VPN и срез по целям; «24 часа / 7 дней»; полосы «где были проблемы» (VPN, задержка, скорость
  до офиса, интернет — окна по 10 минут, за неделю — по часам); графики оценки, задержки, скорости (SVN, GitLab) и
  интернета с порогами и полосами «VPN не включён»; инциденты — когда было «плохо».
- **Подключение** — диагностика подключения по кнопке, адаптеры, прокси, какие секреты заданы, автозапуск, пороги,
  «Проверить обновление».
- **Лог** — хвост лога.

Тот же API — для скриптов и агентов: `http://127.0.0.1:5151/api/help`.

## Что умеет v0.1
- **Режим установки** (двойной клик): закрывает запущенную копию, ставит себя в папку установки
  `%LOCALAPPDATA%\DominiVPNMonitor\vpn-monitor-<версия>.exe`, кладёт рядом `settings.json` и шаблон `secrets.env`,
  включает автозапуск (`HKCU\…\Run`), запускает режим трея. Если секретов нет — открывает `secrets.env` в Блокноте.
  Логин AD пока не спрашивается.
- **Режим трея** (`--tray`): светофор, проверки раз в 15 минут при зелёном и раз в 10 при жёлтом и красном, у каждого — в свою минуту и секунду (R3.4), левый
  клик — проверка сейчас (во время проверки клики игнорируются).
- **Цели**: Confluence и Jira (v0.3) — светофор; SVN (лёгкий файл каждую проверку, большой — раз в 30 минут) и GitLab
  (`probe/sample_1mb.bin`) — скорость; интернет (`proof.ovh.net`, до 8 с) — раз в 15 минут.
- **Оценка VPN** 01–99 — среднее геометрическое задержки, скорости и стабильности (плохой компонент роняет оценку);
  цвет — по порогам из настроек. Стабильность считается с момента включения VPN (см. `GLOSSARY.md`), поэтому
  выключенный VPN не портит оценку после включения. Задержка и скорость в оценке — медиана последних 5 проверок,
  поэтому один выброс не роняет светофор (в меню — последние значения). Неудачная полная проба повторяется в следующую проверку. «!» — Confluence не отвечает (VPN не включён). Полоски — слабый интернет.
- **Обновление**: при старте (через 10 с) и раз в 5 минут читает `latest.version`; не совпадает со своей версией —
  качает exe и настройки этой версии, сверяет SHA-256, переписывает автозапуск, перезапускается.
- **`--check`** — одна проверка с выводом в консоль и в лог, без трея.

Ещё нет (следующие этапы): «Без ВПН», клиент и профиль VPN, город, отправка метрик в
Prometheus и недельный архив, «Собрать контекст», переезд папки установки, подпись кода.

## Как тестировать
1. Скачать `domini-vpn-monitor-X.Y.Z-windows-x64.exe` из последнего релиза
   (<https://github.com/dominigamesru/vpn-monitor/releases>) или из артефактов прогона CI нужной ветки.
2. Двойной клик → сообщение «установлен», откроется `secrets.env`. Вписать креды (можно вставить свой `.env`
   целиком — имена ключей те же), сохранить.
3. Левый клик по иконке — проверка. Правый клик — меню со срезом.
4. Что-то не так — меню → «Открыть лог» и прислать `vpn-monitor.log` (секретов в нём нет).

Быстрая проверка без трея — из консоли в папке установки:
```text
cd %LOCALAPPDATA%\DominiVPNMonitor
vpn-monitor-0.1.0.exe --check
```

## Папка установки
| Файл | Что |
|---|---|
| `vpn-monitor-<версия>.exe` | сам exe; старые версии удаляются при старте |
| `settings.json` | настройки этой версии (из релиза; правка руками доживёт до следующего обновления) |
| `secrets.env` | для особых случаев (свои токены, отладка); обычно пуст — вход логином AD хранится в Диспетчере учётных данных |
| `vpn-monitor.log`, `.log.1` | лог, ротация на 5 МБ |
| `metrics_1d.json`, `metrics_7d.json` | метрики (v0.2): одна запись — одна проверка; сутки и сегодня + 7 полных дней (R5.3) |

## Лог
Строка: `время уровень [модуль] сообщение`. Модули: `start` (версия, ОС, папка, откуда настройки, какие секреты
заданы — без значений, прокси), `check` (начало проверки), `probe` (по пробе: хост, DNS→IP, задержка TCP, код HTTP,
скачано, скорость, причина ошибки), `score` (итог и компоненты оценки), `update` (каждый шаг обновления), `tray`,
`install`, `panic` (падение со стеком).

## Релиз
1. Поднять `version` в `app/Cargo.toml` в ветке, pull request, слить в `main` (сливает пользователь).
2. Workflow `release` видит новую версию: тесты, сборка, GitHub Release `vX.Y.Z` с тегом на этот коммит
   (exe с версией, `domini-vpn-monitor.exe` для обновлятелей до 0.10.0, `settings.json` с SHA-256 и именем exe), затем `latest.version := X.Y.Z`. Если `vX.Y.Z`
   уже есть — ничего не делает. Можно и вручную: Actions → `release` → Run workflow, или тег `vX.Y.Z`.
3. Откат — Actions → `promote` → старая версия. Установленные копии перейдут на неё за ~5 минут.

Настройки едут с релизом: поменять цели или пороги — значит выпустить новую версию.
