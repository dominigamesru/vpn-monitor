# ADR 0019: Усиление безопасности AD, обмен на PAT и белый список `office.json`

**Статус:** Принято (2026-11-29)

## Контекст
Перед выкаткой бета-версии на 150+ рабочих станций аудит безопасности выявил критические и высокие риски:
1. Пробы SVN используют открытый HTTP (`http://svn.corp.dominigames.com`) с Basic-авторизацией AD; при выключенном VPN
   или публичном Wi-Fi пароль AD мог отправляться в открытую сеть до проверки маршрута.
2. Удалённый конфиг `office.json` накладывался через неограниченный `deep_merge` поверх `Settings`, позволяя подменить
   `targets[].url` или `release_base_url`.
3. Локальный HTTP API (`127.0.0.1:5151`) не имел сессионного токена на критичных мутирующих маршрутах и HTML-заголовков
   защиты от clickjacking; форма входа в браузере имела `autocomplete="current-password"`; `os_facts()` расшифровывал
   пароль AD каждые 15 секунд ради чтения логина; `HTTP_PROXY` с паролями писался в лог и диагностику; тест `creds.rs`
   перезаписывал боевую запись `DominiVPNMonitor/ad`.

## Решение
1. **Защита транспорта секретов (`net::check_credential_transport`):**
   - Корпоративные креды (AD, PAT, OAuth) разрешено отправлять только на домены `*.dominigames.com` и без редиректов
     (`max_redirects(0)`).
   - Для `http://` (VisualSVN, пока не переведён на HTTPS) выполняется обязательная **предварительная проверка маршрута**
     до отправки запроса: если трафик не идёт через активный адаптер VPN (или `fake-ip` туннеля), запрос жёстко
     блокируется без отправки пароля AD в открытую сеть.
2. **Обмен пароля AD на токены (`login.rs`, `creds.rs`, `secrets.rs`):**
   - При входе приложение одноразово запрашивает Personal Access Token у Confluence и Jira Data Center
     (`POST /rest/pat/latest/tokens`, срок 90 дней) и сохраняет их в Диспетчере учётных данных Windows (DPAPI). Если
     сервер не поддерживает PAT API, приложение прозрачно продолжает работать по HTTPS с AD. Для SVN пароль AD
     сохраняется в Диспетчере учётных данных.
   - Все секреты в памяти (`AdCreds`, `GitlabToken`, `Secrets`) затираются через `zeroize` при освобождении; для чтения
     логина добавлена `creds::load_ad_login()` без копирования пароля; `Secrets` имеет ручной `Debug` без значений.
   - Тест `creds.rs` использует отдельный тестовый ключ `DominiVPNMonitor/ad-unit-test`.
3. **Белый список `office.json` (`office.rs`):**
   - `office.json` может менять только безопасные параметры (пороги, интервалы, `vpn_clients`, `ignore_adapters`,
     `disable_downloads`, и `enabled`/`timeout_sec`/`name` у существующих целей). Поля `release_base_url`,
     `install_dir`, `support_url`, `gitlab_oauth`, `targets[].url`/`full_url`/`auth` и добавление новых целей запрещены.
4. **Локальный API, MCP, прокси и обновления (`api.rs`, `mcp.rs`, `update.rs`, `main.rs`, `diag.rs`, `jsm.rs`):**
   - Добавлен сессионный токен на запуск (`X-Domini-Token`, передаётся в HTML через `<meta name="vpnmon-token">`) для
     критичных мутирующих эндпоинтов (`/api/credentials`, `/api/support`, `/api/uninstall`, `/api/open`, `/api/autostart`,
     `/api/update`), ограничение числа потоков (`MAX_INFLIGHT = 32`) и заголовки `X-Frame-Options: DENY`,
     `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
   - В `index.html` выключено сохранение пароля AD браузером (`autocomplete="off"` / `new-password`), поле пароля
     очищается всегда в `finally`, `localStorage` чистится при выходе и удалении.
   - В `mcp.rs` убран `Origin: null`, ссылки `vpn_notify` ограничены `*.dominigames.com` и `github.com/dominigamesru/`.
   - Все URL прокси и редиректов чистятся через `net::sanitize_url` (убираются `user:pass@` и `?query`).
   - В `update.rs` добавлены проверка HTTPS для `release_base_url` (с исключением `127.0.0.1`/`localhost` для
     `upgrade_test.py`) и нижний порог безопасности `MIN_SAFE_VERSION = "0.10.0"`.

## Последствия
- Пароль AD больше никогда не покинет машину по открытому HTTP при выключенном VPN.
- Существующие скрипты сотрудников для `POST /api/check` и `GET /api/state` продолжают работать без изменений.
- При желании усилить защиту обновлений дальше (следующий шаг): добавить Ed25519-подпись манифеста и Authenticode-подпись `.exe`.
