//! Локальный MCP-сервер (v0.7, `docs/specs/ai-agent-mcp.md`): AI-агент сотрудника (Claude Code, Claude Desktop)
//! спрашивает у VPN Monitor статус, историю, отчёт для поддержки. Транспорт — Streamable HTTP на `/mcp` того же
//! локального порта: POST с JSON-RPC 2.0, ответ — `application/json` (без SSE). Здесь — протокол; данные даёт
//! приложение через [`Data`]. Секретов в ответах нет — те же правила, что в логе и сводке.

use serde_json::{Value, json};

pub const PROTOCOL: &str = "2025-06-18";

/// Откуда MCP берёт данные (в приложении — общее состояние трея; в тестах — заглушка).
pub trait Data {
    /// Сводка для поддержки — несколько строк текста.
    fn summary(&self) -> String;
    /// Состояние для машины: вывод, маршрут, цифры звеньев, сервисы, окружение, аварии (JSON без секретов).
    fn status(&self) -> Value;
    /// Структурированное окружение машины (ОС, сеть, адаптеры, прокси, VPN-клиенты с версиями, статус токенов).
    fn environment(&self) -> Value;
    /// История: `hour` / `day` / `week` / `month` — сводка, отрезки «плохо», разбивка по клиентам VPN и сетям.
    fn history(&self, range: &str) -> Value;
    /// Критичные проблемы и повторяющиеся деградации (`week` / `month` / `all`) с однострочными описаниями и рекомендацией тикета.
    fn issues(&self, _range: &str, _include_local: bool) -> (String, Value) {
        (
            "Критичных проблем не зафиксировано.".into(),
            json!({"total_episodes": 0, "typical_issues": [], "recent_issues": []}),
        )
    }
    /// Проверить сейчас (всё или конкретную цель `target`) и вернуть итог.
    fn check(&self, target: Option<&str>) -> String;
    /// Диагностика подключения: шаги проверки каждого сервиса (`fresh=true` форсирует новый прогон).
    fn diagnostics(&self, fresh: bool) -> Value;
    /// Диагностика безопасности ПК (антивирус, CFA, BitLocker, брандмауэр, обновления Windows) — всегда доступна, независимо от настроек показа в трее.
    fn security(&self, fresh: bool) -> Value;
    /// Read-only проба произвольного хоста: системный DNS vs физический, маршрут Windows, TCP, HTTP(S) HEAD.
    fn probe_host(&self, host: &str, port: Option<u16>, scheme: Option<&str>) -> Value;
    /// Парное к `vpn_probe_host`: предложить сотруднику добавить сервис в мониторинг (утверждает в UI).
    fn suggest_target(
        &self,
        name: &str,
        url: &str,
        role: &str,
        reason: &str,
    ) -> Result<Value, String>;
    /// Хвост лога без секретов с фильтрацией по тегу, уровню и подстроке.
    fn log_tail(
        &self,
        lines: usize,
        tag: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
    ) -> String;
    /// Отчёт HTML (тёмная и светлая тема) — для показа агентом.
    fn report_html(&self) -> String;
    /// Карта возможностей и инструкция для LLM (`/llms.txt`).
    fn llms_txt(&self) -> String;
    fn version(&self) -> String;
    /// Уведомление Windows сотруднику (заголовок, текст, ссылка https) — агент привлекает внимание (v0.9).
    fn notify(&self, title: &str, text: &str, link: Option<&str>) -> String;
    /// Полный структурированный документ `diagnostics.json` (100% паритет с пакетом для Jira, v0.14).
    fn diagnostics_bundle_doc(&self) -> Value {
        self.diagnostics(false)
    }
    /// Явная проверка членства в AD-группе администраторов (`AG_vpn-monitor-admins`) через LDAP (v0.14).
    fn admin_check(&self) -> Value {
        json!({"is_admin": false, "error": "не поддерживается"})
    }
    /// Загрузка пакета диагностики (`.zip` или папка тикета) в `#admin` и открытие в браузере (только для админов, v0.14).
    fn inspect_bundle(
        &self,
        _path: &str,
        _ticket_key: Option<&str>,
        _ticket_url: Option<&str>,
        _title: Option<&str>,
        _open_browser: bool,
    ) -> Result<Value, String> {
        Err("Нет прав администратора — выполните vpn_admin_check.".into())
    }
    /// Список тикетов VPN Monitor в Jira (только для админов, v0.17).
    fn admin_tickets(&self, _include_closed: bool, _limit: usize) -> Value {
        json!({
            "ok": false,
            "no_permission": true,
            "error": "Нет прав администратора — сначала подтвердите членство в группе AD через vpn_admin_check."
        })
    }
    /// Загрузка и разбор тикета Jira по его ключу/ссылке (только для админов, v0.17).
    fn admin_inspect_ticket(&self, _ticket_key: &str, _open_browser: bool) -> Value {
        json!({
            "ok": false,
            "no_permission": true,
            "error": "Нет прав администратора — сначала подтвердите членство в группе AD через vpn_admin_check."
        })
    }
}

/// Единый документ `/llms.txt` для AI-агентов (отдаётся по `GET /llms.txt` и как MCP-ресурс `vpn://llms.txt`).
pub fn llms_txt(base_url: &str, version: &str) -> String {
    let base = base_url.trim_end_matches('/');
    format!(
        r#"# Domini VPN Monitor ({version}) — карта для AI-агентов

Локальный инструмент диагностики корпоративной сети и VPN (Happ, OpenVPN Connect, OpenVPN GUI) на Windows.
Работает только на `127.0.0.1`, пароли и токены никогда не возвращаются.

## Авторизация (Bearer-токен, v0.16.3+)
- Сервер слушает строго `127.0.0.1` (снаружи по сети недоступен).
- **Все запросы к `POST /mcp` и `/api/*`** (кроме публичной документации `GET /llms.txt` и `GET /api/help`) требуют заголовок:
  `Authorization: Bearer <token>`
- **Где взять токен:** одна строка (64 hex-символа) в пользовательском файле `%LOCALAPPDATA%\DominiVPNMonitor\api.token` (создаётся автоматически при первом запуске или `--setup`, переживает перезапуски и обновления).
- PowerShell: `$tok = (Get-Content "$env:LOCALAPPDATA\DominiVPNMonitor\api.token").Trim()`

## Подключение по MCP
- Имя сервера: `domini-vpn-monitor`
- Endpoint: `{base}/mcp` (Streamable HTTP, POST JSON-RPC 2.0, `Content-Type: application/json`, `Authorization: Bearer <token>`)
- Протокол: `{PROTOCOL}`
- Токен: одна строка (64 hex-символа) из `%LOCALAPPDATA%\DominiVPNMonitor\api.token`.

### Как подключить в популярных AI-клиентах (инструкция для агента)
- **Claude Code:** `claude mcp add --transport http domini-vpn-monitor {base}/mcp --header "Authorization: Bearer <token>"` (важно: `--header` строго после имени и URL).
- **Gemini CLI (`~/.gemini/settings.json`):** `gemini mcp add --transport http domini-vpn-monitor {base}/mcp -H "Authorization: Bearer <token>" --scope user` (или поле `"httpUrl": "{base}/mcp"` и `"headers": {{"Authorization": "Bearer <token>"}}`).
- **Google Antigravity IDE (`~/.gemini/config/mcp_config.json`):** в `mcpServers.domini-vpn-monitor` записать `{{"serverUrl": "{base}/mcp", "headers": {{"Authorization": "Bearer <token>"}}}}`.
- **Claude Desktop / Cursor и другие MCP-клиенты:** в `mcpServers.domini-vpn-monitor` записать `{{"type": "http", "url": "{base}/mcp", "headers": {{"Authorization": "Bearer <token>"}}}}`.
- **ChatGPT Codex (`~/.codex/config.toml`):** добавить секцию `[mcp_servers.domini-vpn-monitor]` с `url = "{base}/mcp"` и `http_headers = {{ Authorization = "Bearer <token>" }}`.
- После подключения сразу проверь работу вызовом `vpn_status` и ответь пользователю кратко, всё ли в порядке с VPN. Если агент не может править конфиг сам — дай пользователю 2 коротких шага, куда вставить настройки.

## Инструменты MCP
- `vpn_status` — текущее состояние, оценка 1–99, звенья маршрута (`интернет → VPN → офис → мир`), скорость скачивания и отдачи (`DL/UL`), клиент VPN (название, версия, профиль), окружение (`environment`), статус защиты ПК (`security`, всегда включён независимо от настроек показа в трее), активные объявления админов (`announce`), микроджобы (`jobs`), открытые заявки Jira (`tickets`), пользовательские сервисы (`custom_targets`).
- `vpn_security(fresh?)` — диагностика безопасности ПК (антивирус и базы, защита от вымогателей CFA, BitLocker, брандмауэр, свежесть обновлений Windows и последние патчи KB). Всегда возвращает актуальный статус (если ещё не проверялось или передан `fresh: true` — запускает проверку сразу).
- `vpn_probe_host(host, port?, scheme?)` — read-only проверка любого корпоративного или внешнего хоста: системный DNS vs физический UDP DNS, маршрут Windows (адаптер и `via_vpn`), TCP-коннект (`fake-ip` детектируется), TLS и `HTTP HEAD`.
- `vpn_suggest_target(name, url, role?, reason?)` — парный инструмент к `vpn_probe_host`: предлагает сотруднику добавить проверенный хост в постоянный мониторинг, историю (30 дней) и отчёты сисадминам. Сотрудник сам утверждает или правит короткое имя в окне приложения.
- `vpn_history(range?)` — история за `hour` | `day` | `week` | `month` (30 дней): отрезки «плохо» с клиентом VPN и сетью, разбивка `by_client` (Happ vs OpenVPN, версии и профили), `by_network` и `by_custom_target`, медианы `vpn_ms`, `svn_mbps`, `inet_mbps`, `inet_upload_mbps`.
- `vpn_issues(range?, include_local?)` — накопленные критичные проблемы (`issues.json`, до 90 дней): если проблема идёт прямо сейчас — однострочное описание и рекомендация создать тикет (с учётом объявлений админов и открытых заявок Jira); типичные повторяющиеся проблемы и последние эпизоды (каждая проблема — в одну строчку).
- `vpn_diagnostics(fresh?)` — пошаговая диагностика каждого сервиса (DNS → маршрут → TCP → HTTP → вход). Автоматически перепрогоняет, если отчёт старше 5 минут или передан `fresh: true`.
- `vpn_check(target?)` — немедленная проверка всех сервисов или одного конкретного (`svn`, `jira`, `confluence`, `gitlab`, `world` или `custom_*`).
- `vpn_log(lines?, tag?, level?, query?)` — чтение и фильтрация лога (`tag`: `probe`/`vpn`/`check`/`diag`/`update`/`office`; `level`: `warn`/`error`).
- `vpn_report` — полная сводка для поддержки + полный `diagnostics.json` (100% паритет с заявкой Jira: окружение, срез, звонок с сырыми мс, `what_changed`, защита ПК, недели клиентов/сетей) + хвост лога.
- `vpn_notify(title, text?, link?)` — уведомление Windows сотруднику (ссылки только `https://` на доверенные домены).
- `vpn_admin_check` — явная проверка членства в AD-группе администраторов (`AG_vpn-monitor-admins`) через корпоративный LDAP; открывает доступ к `#admin`, `vpn_admin_tickets`, `vpn_admin_inspect_ticket` и `vpn_inspect_bundle`.
- `vpn_admin_tickets(include_closed?, limit?)` — (только для подтверждённых админов) список открытых (или всех при `include_closed=true`) тикетов VPN Monitor в Jira с их статусами, авторами и наличием пакета диагностики. Если нет прав на чтение тикетов в Jira — возвращает понятное объяснение.
- `vpn_admin_inspect_ticket(ticket_key, open_browser?)` — (только для подтверждённых админов) по номеру задачи в Jira (например `ITS-423`) или ссылке скачивает тикет и пакет диагностики, разбирает красные флаги, подгружает в `#admin` и открывает окно диагностики в браузере.
- `vpn_inspect_bundle(path, ticket_key?, ticket_url?, title?, open_browser?)` — (только для подтверждённых админов) загружает локальный ZIP-пакет (`domini_vpn_*.zip` / `vpn-monitor-bundle.zip`) или папку тикета Jira в `#admin` и открывает модалку разбора в браузере.

## Готовые MCP-промпты (`prompts/list`)
- `diagnose-corp-network` — пошаговое расследование проблемы с корпоративной сетью.
- `compare-vpn-clients` — сравнение Happ и OpenVPN (версий и профилей) по истории.
- `prepare-support-ticket` — сбор фактов для заявки сисадминам в Jira.

## Ресурсы MCP
- `vpn://status` — текстовая сводка для поддержки
- `vpn://environment.json` — структурированное окружение машины
- `vpn://report.html` — HTML-отчёт (светлая и тёмная тема)
- `vpn://llms.txt` — этот документ

## HTTP API (если агент без MCP)
- `GET {base}/llms.txt` — этот документ (без токена)
- `GET {base}/api/help` — полная справка по HTTP API и авторизации (без токена)
- Все маршруты ниже требуют `Authorization: Bearer <token>` (токен из `%LOCALAPPDATA%\DominiVPNMonitor\api.token`):
- `GET {base}/api/state` — полное состояние JSON
- `GET {base}/api/history?range=day|week|month` — сырые записи истории (до 30 дней)
- `GET {base}/api/issues?range=week|month|all` — накопленные критичные и типичные проблемы (до 90 дней)
- `GET {base}/api/vpn-clients` — установленные клиенты VPN (топ-25 + реестр программ Windows), версии и статус `running`/`active`
- `GET {base}/api/security?fresh=false` — полный статус защиты ПК (антивирусы, CFA, BitLocker, брандмауэр, обновления Windows)
- `GET {base}/api/antiviruses` — установленные антивирусы (SecurityCenter2 + реестр программ Windows), версии и статус `active`/`running`
- `GET {base}/api/summary` — текстовая сводка + окружение + клиенты за 7 дней
- `GET {base}/api/diagnostics` — последний отчёт диагностики
- `GET {base}/api/log?lines=200` — хвост лога
- Изменяющие `POST`/`DELETE` работают по `Authorization: Bearer <token>` (для встроенного UI также поддерживается `X-Domini-Token` + `X-Domini-VPN-Monitor: 1`).

## Порядок диагностики проблем с корп. сетью
1. Вызови `vpn_status`: сначала проверь `announce` (нет ли уже объявленной аварии у админов), `world_warning` (в РФ «мир» должен идти через Happ) и `route.cause` (`inet` vs `vpn` vs `office`).
2. Помни про Happ `fake-ip` (`1.2.3.4` / `198.18.x.x`): `tcp=0мс` — это локальный TUN, реальную задержку смотри по `server_ms` и `ttfb_ms`.
3. Если проблема с конкретным сервисом, которого нет в списке целей — вызови `vpn_probe_host`, чтобы увидеть DNS (системный vs физический), адаптер маршрута и TCP/HTTP-ответ. Если сервис нужен сотруднику регулярно — предложи добавить его через `vpn_suggest_target`.
4. Для плавающих проблем вызови `vpn_history(range="week")` или `"month"` и сравни `by_client` и `by_network`, а при ошибках входа/обрыва — `vpn_log(level="warn")`.
"#
    )
}

fn tools() -> Value {
    let no_args = json!({"type": "object", "properties": {}, "additionalProperties": false});
    json!([
        {"name": "vpn_status", "title": "Состояние VPN и окружение",
         "description": "Можно ли сейчас работать и в чём причина: вывод, оценка 1–99, маршрут интернет (DL+UL) → VPN → офис → мир, клиент VPN (название, версия, профиль), окружение (ОС, сеть, прокси, адаптеры, токены без секретов), статус защиты ПК (security — всегда, независимо от настроек трея), объявления админов, микроджобы, заявки Jira и пользовательские сервисы.",
         "inputSchema": no_args, "annotations": {"readOnlyHint": true}},
        {"name": "vpn_security", "title": "Защита ПК (антивирус, BitLocker, обновления)",
         "description": "Диагностика безопасности ПК без прав админа: антивирус и свежесть баз, защита от вымогателей (CFA), BitLocker, брандмауэр, свежесть обновлений Windows и список последних KB. Всегда отдаёт текущий статус независимо от настроек показа в трее; если проверка ещё не шла или fresh=true — собирает сразу.",
         "inputSchema": {"type": "object", "properties": {"fresh": {"type": "boolean", "description": "true — запустить свежую проверку защиты сейчас, не брать кэш"}}, "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_history", "title": "История VPN (до 30 дней)",
         "description": "История за hour, day, week или month (30 дней): отрезки «плохо» с клиентом VPN и сетью, разбивка по клиентам (версии/профили), сетям и пользовательским сервисам, медианы задержки VPN, SVN и интернета (DL и UL).",
         "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "enum": ["hour", "day", "week", "month"], "description": "период: hour, day, week или month (30 дней); по умолчанию day"}}, "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_issues", "title": "Критичные и типичные проблемы (до 90 дней)",
         "description": "Показывает регулярные критичные проблемы за week, month (30 дн., по умолчанию) или all (90 дн.) с описанием каждой проблемы в одну строчку, а если проблема идёт прямо сейчас — рекомендует, стоит ли создавать тикет в Jira (с учётом аварий админов и уже открытых заявок).",
         "inputSchema": {"type": "object", "properties": {
             "range": {"type": "string", "enum": ["week", "month", "all"], "description": "период: week (7 дн.), month (30 дн., по умолчанию) или all (90 дн.)"},
             "include_local": {"type": "boolean", "description": "включать ли локальные проблемы интернета/Wi-Fi/входа AD (по умолчанию true; false — только корпоративные VPN/офис)"}},
           "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_check", "title": "Проверить VPN или сервис сейчас",
         "description": "Запускает свежую проверку (всё целиком или один конкретный сервис по target: svn, jira, confluence, gitlab, world или id пользовательского сервиса). Безопасно: только читает.",
         "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "description": "необязательно: id цели (svn, jira, confluence, gitlab, world или custom_...) для быстрой точечной проверки"}}, "additionalProperties": false},
         "annotations": {"readOnlyHint": false, "idempotentHint": true}},
        {"name": "vpn_probe_host", "title": "Проверить произвольный хост/порт",
         "description": "Read-only диагностика любого корп. или внешнего хоста: системный DNS vs физический UDP DNS, маршрут Windows (адаптер и via_vpn), TCP handshake (детектирует fake-ip), TLS и HTTP HEAD. Пароли не шлёт, localhost/link-local запрещены. Парный к vpn_suggest_target.",
         "inputSchema": {"type": "object", "properties": {
             "host": {"type": "string", "description": "имя хоста, host:port или URL (например nexus.corp.dominigames.com или 172.20.8.10:5432)"},
             "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "порт (по умолчанию 443 для https, 80 для http)"},
             "scheme": {"type": "string", "enum": ["https", "http", "tcp"], "description": "режим проверки: https, http или только tcp"}},
           "required": ["host"], "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_suggest_target", "title": "Предложить добавить сервис в мониторинг",
         "description": "Парный к vpn_probe_host: отправляет в UI VPN Monitor предложение добавить сервис в постоянный мониторинг, историю (30 дней) и отчёты сисадминам. Сотрудник сам утвердит или поправит короткое имя в окне приложения (без его подтверждения ничего не добавляется).",
         "inputSchema": {"type": "object", "properties": {
             "name": {"type": "string", "description": "короткое имя сервиса (например Nexus, Figma, Perplexity; 1–32 символа)"},
             "url": {"type": "string", "description": "адрес https://..., http://... или tcp://host:port"},
             "role": {"type": "string", "enum": ["office", "world"], "description": "office — корп. сервис (внутри офиса/VPN), world — внешний/мировой сервис"},
             "reason": {"type": "string", "description": "коротко зачем добавить (покажется сотруднику в баннере)"}},
           "required": ["name", "url"], "additionalProperties": false},
         "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false}},
        {"name": "vpn_diagnostics", "title": "Пошаговая диагностика сервисов",
         "description": "Шаги проверки каждого сервиса (DNS, маршрут, TCP, HTTP, вход) и окружение. Автоматически перепрогоняет, если прошлый отчёт старше 5 мин или передан fresh=true.",
         "inputSchema": {"type": "object", "properties": {"fresh": {"type": "boolean", "description": "true — запустить свежую диагностику сейчас, не брать кэш"}}, "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_log", "title": "Лог VPN Monitor с фильтром",
         "description": "Читает последние строки лога без секретов; можно фильтровать по тегу (probe, vpn, check, diag, update, office), уровню (warn, error) и подстроке.",
         "inputSchema": {"type": "object", "properties": {
             "lines": {"type": "integer", "minimum": 1, "maximum": 500, "description": "сколько строк вернуть (по умолчанию 100, до 500)"},
             "tag": {"type": "string", "description": "фильтр по тегу в квадратных скобках, например probe, vpn, check, diag, update"},
             "level": {"type": "string", "enum": ["all", "warn", "error"], "description": "all (по умолчанию), warn (WARN+ERROR) или error"},
             "query": {"type": "string", "description": "подстрока для поиска без учёта регистра"}},
           "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_report", "title": "Отчёт для поддержки",
         "description": "Полный отчёт для запроса в поддержку: сводка (пользователь, состояние, сервисы, клиенты VPN с версиями, окружение), диагностика и хвост лога. Без паролей и токенов.",
         "inputSchema": no_args, "annotations": {"readOnlyHint": true}},
        {"name": "vpn_notify", "title": "Уведомить сотрудника",
         "description": "Показывает уведомление Windows на компьютере сотрудника: заголовок, текст и необязательная доверенная ссылка (https) — кнопка «Открыть».",
         "inputSchema": {"type": "object", "properties": {
             "title": {"type": "string", "description": "заголовок, до 80 символов"},
             "text": {"type": "string", "description": "текст, до 300 символов"},
             "link": {"type": "string", "description": "ссылка https:// на доверенный домен"}},
           "required": ["title"], "additionalProperties": false},
         "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": false}},
        {"name": "vpn_admin_check", "title": "Проверить права администратора (AD LDAP)",
         "description": "Явно проверяет через корпоративный LDAP, входит ли текущий пользователь AD в группу администраторов VPN Monitor. Если да — открывается доступ к разделу #admin и админским инструментам (vpn_admin_tickets, vpn_admin_inspect_ticket, vpn_inspect_bundle).",
         "inputSchema": no_args, "annotations": {"readOnlyHint": true}},
        {"name": "vpn_admin_tickets", "title": "Список тикетов VPN Monitor в Jira (админ)",
         "description": "Доступно только подтверждённым администраторам (сначала vpn_admin_check). Возвращает открытые (или все при include_closed=true) тикеты VPN Monitor в Jira со статусом, автором, датой и наличием пакета диагностики. Если у администратора нет прав на просмотр тикетов в Jira — возвращает явное сообщение об отсутствии прав.",
         "inputSchema": {"type": "object", "properties": {
             "include_closed": {"type": "boolean", "description": "включать ли закрытые/решённые тикеты (по умолчанию false — только открытые)"},
             "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "максимум тикетов в ответе (по умолчанию 30, до 100)"}},
           "additionalProperties": false},
         "annotations": {"readOnlyHint": true}},
        {"name": "vpn_admin_inspect_ticket", "title": "Разобрать тикет Jira по номеру (админ)",
         "description": "Доступно только подтверждённым администраторам (сначала vpn_admin_check). Принимает номер тикета Jira (например ITS-423) или ссылку на него, скачивает тикет и пакет диагностики из Jira, разбирает красные флаги и окружение, подгружает в локальный #admin и открывает окно диагностики в браузере.",
         "inputSchema": {"type": "object", "properties": {
             "ticket_key": {"type": "string", "description": "номер тикета в Jira (например ITS-423) или полная ссылка на тикет"},
             "open_browser": {"type": "boolean", "description": "открыть окно диагностики в браузере на #admin?bundle=... (по умолчанию true)"}},
           "required": ["ticket_key"], "additionalProperties": false},
         "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false}},
        {"name": "vpn_inspect_bundle", "title": "Открыть пакет диагностики в #admin",
         "description": "Доступно только подтверждённым администраторам (сначала vpn_admin_check). Принимает локальный путь к ZIP-пакету (domini_vpn_*.zip / vpn-monitor-bundle.zip / support.zip) или распакованной папке тикета Jira, подгружает данные в локальный #admin и открывает модалку диагностики в браузере.",
         "inputSchema": {"type": "object", "properties": {
             "path": {"type": "string", "description": "абсолютный или локальный путь к .zip файлу или папке тикета (например reports/tickets/ITS-423)"},
             "ticket_key": {"type": "string", "description": "необязательно: ключ заявки Jira (например ITS-423)"},
             "ticket_url": {"type": "string", "description": "необязательно: ссылка на заявку в Jira"},
             "title": {"type": "string", "description": "необязательно: заголовок для отображения в модалке"},
             "open_browser": {"type": "boolean", "description": "открыть браузер на #admin?bundle=... (по умолчанию true)"}},
           "required": ["path"], "additionalProperties": false},
         "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false}},
    ])
}

fn resources() -> Value {
    json!([
        {"uri": "vpn://status", "name": "status", "title": "Состояние VPN — текст", "mimeType": "text/plain"},
        {"uri": "vpn://environment.json", "name": "environment", "title": "Окружение машины — JSON", "mimeType": "application/json"},
        {"uri": "vpn://report.html", "name": "report", "title": "Отчёт VPN — HTML", "mimeType": "text/html"},
        {"uri": "vpn://llms.txt", "name": "llms", "title": "Инструкция для AI-агентов (llms.txt)", "mimeType": "text/markdown"},
    ])
}

fn prompts() -> Value {
    json!([
        {
            "name": "diagnose-corp-network",
            "title": "Диагностика проблем с корп. сетью и VPN",
            "description": "Пошаговый разбор, почему не работает или тормозит корпоративный ресурс: аварии админов → маршрут → DNS/fake-ip → конкретный хост → сравнение клиентов.",
            "arguments": [{"name": "symptom", "description": "на что жалуется сотрудник (например, «не открывается SVN» или «тормозит Jenkins»)", "required": false}]
        },
        {
            "name": "compare-vpn-clients",
            "title": "Сравнить клиенты VPN (Happ vs OpenVPN)",
            "description": "Сравнить стабильность, задержку и скорость SVN по клиентам, версиям, профилям и сетям за неделю или 30 дней.",
            "arguments": [{"name": "range", "description": "week или month (по умолчанию week)", "required": false}]
        },
        {
            "name": "prepare-support-ticket",
            "title": "Подготовить отчёт для сисадминов",
            "description": "Собрать факты, окружение, логи и проблемные сервисы (включая пользовательские) для заявки в Jira без секретов.",
            "arguments": [{"name": "problem", "description": "суть проблемы одной фразой", "required": false}]
        }
    ])
}

fn prompt_messages(name: &str, args: &Value) -> Option<Value> {
    let text = match name {
        "diagnose-corp-network" => {
            let sym = args
                .get("symptom")
                .and_then(|v| v.as_str())
                .unwrap_or("проблема с корпоративной сетью");
            format!(
                "Разбери проблему сотрудника: «{sym}».\n\
                 Действуй строго по шагам:\n\
                 1. Вызови `vpn_status`. Первым делом проверь `announce` (не объявлена ли уже общая авария), `route.cause` (интернет / VPN / офис) и `world_warning`.\n\
                 2. Проверь `environment`: тип сети (Wi-Fi сигнал / кабель / лимит), активные прокси, клиент VPN (название, версия, профиль) и `fake_ip_detected` (при fake-ip `tcp=0мс` — это локальный TUN, реальную задержку смотри по `server_ms` / `ttfb_ms`).\n\
                 3. Если сотрудник назвал конкретный сервис/домен — вызови `vpn_probe_host` по нему: сравни системный и физический DNS, адаптер маршрута (`via_vpn`) и TCP/HTTP-ответ. Если сервис нужен регулярно — предложи добавить его в мониторинг через `vpn_suggest_target`.\n\
                 4. При ошибках входа или обрывах посмотри `vpn_log(level=\"warn\")` и `vpn_diagnostics(fresh=true)`.\n\
                 5. Ответь по-русски: сначала короткий вывод (кто виноват), затем факты и конкретное действие."
            )
        }
        "compare-vpn-clients" => {
            let r = args.get("range").and_then(|v| v.as_str()).unwrap_or("week");
            format!(
                "Вызови `vpn_history(range=\"{r}\")` и `vpn_status`.\n\
                 Сравни в таблице: клиенты VPN (`by_client`: название, версия, профиль — задержка, SVN Мбит/с, % плохих) и сети (`by_network`).\n\
                 Ответь по-русски: на каком клиенте/версии/профиле работа стабильнее и на что переключиться."
            )
        }
        "prepare-support-ticket" => {
            let p = args
                .get("problem")
                .and_then(|v| v.as_str())
                .unwrap_or("проблема с VPN / корпоративными сервисами");
            format!(
                "Подготовь короткое, фактологическое описание заявки в Jira для сисадминов по проблеме: «{p}».\n\
                 1. Вызови `vpn_status`, `vpn_history(range=\"week\")` и `vpn_log(level=\"warn\", lines=60)`.\n\
                 2. Если затронут нестандартный хост — вызови `vpn_probe_host` по нему.\n\
                 3. Сформируй текст: суть проблемы, когда началось, виновное звено, клиент VPN (название, версия, профиль), сеть и локация, ключевые строки диагностики (без паролей и токенов)."
            )
        }
        _ => return None,
    };
    Some(json!({
        "description": name,
        "messages": [{"role": "user", "content": {"type": "text", "text": text}}]
    }))
}

fn text(t: String) -> Value {
    json!({"content": [{"type": "text", "text": t}]})
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

fn ok(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn err(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Один JSON-RPC запрос. `None` — уведомление (ответа нет, HTTP 202).
pub fn handle(req: &Value, data: &dyn Data) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let id = id?; // без id — уведомление (notifications/initialized и др.)
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    Some(match method {
        "initialize" => ok(
            &id,
            json!({
                "protocolVersion": PROTOCOL,
                "capabilities": {
                    "tools": {"listChanged": false},
                    "resources": {"listChanged": false},
                    "prompts": {"listChanged": false}
                },
                "serverInfo": {"name": "domini-vpn-monitor", "title": "Domini VPN Monitor", "version": data.version()},
                "instructions": "Диагностика VPN и корп. сети сотрудника: сначала проверь vpn_status (в т.ч. announce, route.cause, active_issue, ticket_recommendation, environment и fake-ip); чтобы быстро увидеть повторяющиеся критичные проблемы и понять, пора ли заводить тикет — вызови vpn_issues; для нестандартного домена/порта вызови vpn_probe_host и при необходимости предложи добавить его в мониторинг через vpn_suggest_target (утверждает человек в UI); для динамики и сравнения Happ/OpenVPN — vpn_history (до 30 дней: month); для ошибок — vpn_log(level='warn'). Отвечай по-русски, начинай с вывода и причины.",
            }),
        ),
        "ping" => ok(&id, json!({})),
        "tools/list" => ok(&id, json!({"tools": tools()})),
        "resources/list" => ok(&id, json!({"resources": resources()})),
        "prompts/list" => ok(&id, json!({"prompts": prompts()})),
        "prompts/get" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            match prompt_messages(name, &args) {
                Some(v) => ok(&id, v),
                None => err(&id, -32602, &format!("неизвестный промпт: {name}")),
            }
        }
        "resources/read" => match params.get("uri").and_then(|u| u.as_str()) {
            Some("vpn://status") => ok(
                &id,
                json!({"contents": [{"uri": "vpn://status", "mimeType": "text/plain", "text": data.summary()}]}),
            ),
            Some("vpn://environment.json") => ok(
                &id,
                json!({"contents": [{"uri": "vpn://environment.json", "mimeType": "application/json", "text": pretty(&data.environment())}]}),
            ),
            Some("vpn://report.html") => ok(
                &id,
                json!({"contents": [{"uri": "vpn://report.html", "mimeType": "text/html", "text": data.report_html()}]}),
            ),
            Some("vpn://llms.txt") => ok(
                &id,
                json!({"contents": [{"uri": "vpn://llms.txt", "mimeType": "text/markdown", "text": data.llms_txt()}]}),
            ),
            _ => err(&id, -32602, "неизвестный ресурс"),
        },
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            match name {
                "vpn_status" => {
                    let st = data.status();
                    let mut extra = String::new();
                    if let Some(line) = st["active_issue"]["one_line"].as_str() {
                        extra.push_str(&format!("\nАктивная критичная проблема: {line}"));
                    }
                    if let Some(rec) = st["ticket_recommendation"]["one_line"].as_str()
                        && st["active_issue"].is_object()
                    {
                        extra.push_str(&format!("\nТикет: {rec}"));
                    }
                    let body =
                        format!("{}{extra}\n\n```json\n{}\n```", data.summary(), pretty(&st));
                    let mut r = text(body);
                    r["structuredContent"] = st;
                    ok(&id, r)
                }
                "vpn_security" => {
                    let fresh = args.get("fresh").and_then(|v| v.as_bool()).unwrap_or(false);
                    let s = data.security(fresh);
                    let mut r = text(pretty(&s));
                    r["structuredContent"] = s;
                    ok(&id, r)
                }
                "vpn_history" => {
                    let range = args.get("range").and_then(|r| r.as_str()).unwrap_or("day");
                    let range = if ["hour", "day", "week", "month"].contains(&range) {
                        range
                    } else if range == "30d" {
                        "month"
                    } else {
                        "day"
                    };
                    let h = data.history(range);
                    let mut r = text(pretty(&h));
                    r["structuredContent"] = h;
                    ok(&id, r)
                }
                "vpn_issues" => {
                    let range = args
                        .get("range")
                        .and_then(|r| r.as_str())
                        .unwrap_or("month");
                    let range = match range {
                        "week" | "7d" => "week",
                        "all" | "90d" => "all",
                        _ => "month",
                    };
                    let include_local = args
                        .get("include_local")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let (summary_txt, structured) = data.issues(range, include_local);
                    let mut r = text(summary_txt);
                    r["structuredContent"] = structured;
                    ok(&id, r)
                }
                "vpn_check" => {
                    let target = args
                        .get("target")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    ok(&id, text(data.check(target)))
                }
                "vpn_probe_host" => {
                    let host = args
                        .get("host")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if host.is_empty() {
                        return Some(err(&id, -32602, "нужен host"));
                    }
                    let port = args
                        .get("port")
                        .and_then(|v| v.as_u64())
                        .and_then(|p| u16::try_from(p).ok())
                        .filter(|p| *p > 0);
                    let scheme = args
                        .get("scheme")
                        .and_then(|v| v.as_str())
                        .filter(|s| ["https", "http", "tcp"].contains(s));
                    let res = data.probe_host(host, port, scheme);
                    let mut r = text(pretty(&res));
                    r["structuredContent"] = res;
                    ok(&id, r)
                }
                "vpn_suggest_target" => {
                    let tname = args
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let url = args
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if tname.is_empty() || url.is_empty() {
                        return Some(err(&id, -32602, "нужны name и url"));
                    }
                    let role = args.get("role").and_then(|v| v.as_str()).unwrap_or("world");
                    let reason = args.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                    match data.suggest_target(tname, url, role, reason) {
                        Ok(res) => {
                            let mut r = text(pretty(&res));
                            r["structuredContent"] = res;
                            ok(&id, r)
                        }
                        Err(e) => err(&id, -32602, &e),
                    }
                }
                "vpn_diagnostics" => {
                    let fresh = args.get("fresh").and_then(|v| v.as_bool()).unwrap_or(false);
                    let d = data.diagnostics(fresh);
                    let mut r = text(pretty(&d));
                    r["structuredContent"] = d;
                    ok(&id, r)
                }
                "vpn_log" => {
                    let lines = args
                        .get("lines")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(100)
                        .clamp(1, 500) as usize;
                    let tag = args
                        .get("tag")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let level = args
                        .get("level")
                        .and_then(|v| v.as_str())
                        .filter(|s| ["all", "warn", "error"].contains(s));
                    let query = args
                        .get("query")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    ok(&id, text(data.log_tail(lines, tag, level, query)))
                }
                "vpn_report" => {
                    let doc = data.diagnostics_bundle_doc();
                    let mut r = text(format!(
                        "{}\n\nПолная диагностика (diagnostics.json):\n{}\n\nЛог (последние строки):\n{}",
                        data.summary(),
                        pretty(&doc),
                        data.log_tail(120, None, None, None)
                    ));
                    r["structuredContent"] = doc;
                    ok(&id, r)
                }
                "vpn_notify" => {
                    let title: String = args["title"]
                        .as_str()
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .take(80)
                        .collect();
                    if title.is_empty() {
                        return Some(err(&id, -32602, "нужен title"));
                    }
                    let body: String = args["text"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .take(300)
                        .collect();
                    let link = args["link"]
                        .as_str()
                        .filter(|l| crate::net::is_trusted_notify_link(l));
                    ok(&id, text(data.notify(&title, &body, link)))
                }
                "vpn_admin_check" => {
                    let res = data.admin_check();
                    let mut r = text(pretty(&res));
                    r["structuredContent"] = res;
                    ok(&id, r)
                }
                "vpn_admin_tickets" => {
                    let include_closed = args
                        .get("include_closed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(30)
                        .clamp(1, 100) as usize;
                    let res = data.admin_tickets(include_closed, limit);
                    let is_ok = res["ok"].as_bool().unwrap_or(false);
                    let body = if is_ok {
                        let list = res["tickets"].as_array();
                        let count = list.map(|a| a.len()).unwrap_or(0);
                        let mut lines = vec![format!(
                            "Тикеты VPN Monitor в Jira ({}): найдено {count} (всего в Jira: {}).",
                            if include_closed {
                                "включая закрытые"
                            } else {
                                "только открытые"
                            },
                            res["total"].as_u64().unwrap_or(count as u64)
                        )];
                        for t in list.into_iter().flatten() {
                            let k = t["key"].as_str().unwrap_or("?");
                            let st = t["status"].as_str().unwrap_or("—");
                            let rep = t["reporter"].as_str().unwrap_or("—");
                            let sum = t["summary"].as_str().unwrap_or("");
                            let pkg = if t["has_bundle"].as_bool().unwrap_or(false) {
                                format!("пакет: {}", t["bundle_filename"].as_str().unwrap_or("да"))
                            } else {
                                "без пакета".into()
                            };
                            lines.push(format!("- {k} [{st}] {rep} — {sum} ({pkg})"));
                        }
                        if count > 0 {
                            lines.push(
                                "Чтобы разобрать любой тикет, вызови vpn_admin_inspect_ticket(ticket_key=\"...\")."
                                    .into(),
                            );
                        }
                        format!("{}\n\n```json\n{}\n```", lines.join("\n"), pretty(&res))
                    } else {
                        let msg = res["error"]
                            .as_str()
                            .unwrap_or("Не удалось получить список тикетов.");
                        format!("{msg}\n\n```json\n{}\n```", pretty(&res))
                    };
                    let mut r = text(body);
                    if !is_ok {
                        r["isError"] = json!(true);
                    }
                    r["structuredContent"] = res;
                    ok(&id, r)
                }
                "vpn_admin_inspect_ticket" => {
                    let key = args["ticket_key"].as_str().unwrap_or("").trim();
                    if key.is_empty() {
                        return Some(err(&id, -32602, "нужен ticket_key (например ITS-423)"));
                    }
                    let open = args["open_browser"].as_bool().unwrap_or(true);
                    let res = data.admin_inspect_ticket(key, open);
                    let is_ok = res["ok"].as_bool().unwrap_or(false);
                    let body = if is_ok {
                        let tk = res["ticket_key"].as_str().unwrap_or(key);
                        let title = res["bundle"]["title"].as_str().unwrap_or(tk);
                        let url = res["url"].as_str().unwrap_or("");
                        let mut lines = vec![format!("Разобран тикет {tk}: {title}")];
                        if !url.is_empty() {
                            lines.push(format!("Окно диагностики: {url}"));
                        }
                        if let Some(flags) = res["red_flags"].as_array()
                            && !flags.is_empty()
                        {
                            lines.push("Красные флаги:".into());
                            for fl in flags {
                                let lvl = fl["level"].as_str().unwrap_or("info");
                                let ft = fl["title"].as_str().unwrap_or("");
                                let fd = fl["detail"].as_str().unwrap_or("");
                                lines.push(format!("- [{lvl}] {ft}: {fd}"));
                            }
                        }
                        format!("{}\n\n```json\n{}\n```", lines.join("\n"), pretty(&res))
                    } else {
                        let msg = res["error"]
                            .as_str()
                            .unwrap_or("Не удалось загрузить тикет из Jira.");
                        format!("{msg}\n\n```json\n{}\n```", pretty(&res))
                    };
                    let mut r = text(body);
                    if !is_ok {
                        r["isError"] = json!(true);
                    }
                    r["structuredContent"] = res;
                    ok(&id, r)
                }
                "vpn_inspect_bundle" => {
                    let path = args["path"].as_str().unwrap_or("").trim();
                    if path.is_empty() {
                        return Some(err(&id, -32602, "нужен path"));
                    }
                    let tk = args["ticket_key"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let tu = args["ticket_url"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let ti = args["title"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let open = args["open_browser"].as_bool().unwrap_or(true);
                    match data.inspect_bundle(path, tk, tu, ti, open) {
                        Ok(res) => {
                            let mut r = text(pretty(&res));
                            r["structuredContent"] = res;
                            ok(&id, r)
                        }
                        Err(e) => err(&id, -32001, &e),
                    }
                }
                _ => err(&id, -32602, &format!("неизвестный инструмент: {name}")),
            }
        }
        _ => err(&id, -32601, &format!("метод не поддерживается: {method}")),
    })
}

/// Тело POST /mcp: один запрос или пакет. `None` — только уведомления (HTTP 202 без тела).
pub fn handle_body(body: &str, data: &dyn Data) -> Result<Option<Value>, Value> {
    let v: Value = serde_json::from_str(body)
        .map_err(|e| err(&Value::Null, -32700, &format!("не JSON: {e}")))?;
    match v {
        Value::Array(items) => {
            let out: Vec<Value> = items.iter().filter_map(|r| handle(r, data)).collect();
            Ok((!out.is_empty()).then_some(Value::Array(out)))
        }
        one => Ok(handle(&one, data)),
    }
}

/// Запрос с чужой страницы в браузере не пускаем: `Origin` — только локальный (защита от DNS rebinding / CSRF).
pub fn origin_allowed(origin: Option<&str>) -> bool {
    match origin {
        None => true,
        Some(o) => {
            let o = o.trim_end_matches('/');
            o.starts_with("http://127.0.0.1:")
                || o.starts_with("http://localhost:")
                || o.starts_with("http://domini-vpn.localhost:")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl Data for Fake {
        fn summary(&self) -> String {
            "Состояние: SVN качает медленно".into()
        }
        fn status(&self) -> Value {
            json!({"score": 47, "cause": "vpn"})
        }
        fn environment(&self) -> Value {
            json!({"os": {"version": "Windows 11"}})
        }
        fn history(&self, range: &str) -> Value {
            json!({"range": range, "checks": 3})
        }
        fn issues(&self, range: &str, include_local: bool) -> (String, Value) {
            (
                format!(
                    "Типичные проблемы ({range}):\n1. [корп] VPN режет скорость (OpenVPN Connect): 3 раза за 30 дн."
                ),
                json!({
                    "range": range,
                    "include_local": include_local,
                    "total_episodes": 3,
                    "ticket_recommendation": {"should_create": false, "status": "no_active_issue"},
                    "typical_issues": [{"kind": "vpn_speed", "one_line": "VPN режет скорость (OpenVPN Connect): 3 раза за 30 дн."}]
                }),
            )
        }
        fn check(&self, target: Option<&str>) -> String {
            format!("проверено: {}", target.unwrap_or("всё"))
        }
        fn diagnostics(&self, fresh: bool) -> Value {
            json!({"targets": [], "fresh": fresh})
        }
        fn security(&self, fresh: bool) -> Value {
            json!({"status": "good", "code": "sec_ok", "fresh": fresh})
        }
        fn probe_host(&self, host: &str, port: Option<u16>, scheme: Option<&str>) -> Value {
            json!({"ok": true, "host": host, "port": port.unwrap_or(443), "scheme": scheme.unwrap_or("https")})
        }
        fn suggest_target(
            &self,
            name: &str,
            url: &str,
            role: &str,
            _reason: &str,
        ) -> Result<Value, String> {
            Ok(json!({"pending": true, "name": name, "url": url, "role": role}))
        }
        fn log_tail(
            &self,
            lines: usize,
            tag: Option<&str>,
            level: Option<&str>,
            _query: Option<&str>,
        ) -> String {
            format!("лог({lines},{:?},{:?})", tag, level)
        }
        fn report_html(&self) -> String {
            "<!doctype html>".into()
        }
        fn llms_txt(&self) -> String {
            llms_txt("http://127.0.0.1:5151", "0.11.2")
        }
        fn version(&self) -> String {
            "0.11.2".into()
        }
        fn notify(&self, title: &str, _: &str, link: Option<&str>) -> String {
            format!(
                "показано: {title}{}",
                link.map(|l| format!(" ({l})")).unwrap_or_default()
            )
        }
    }

    fn call(body: Value) -> Value {
        handle_body(&body.to_string(), &Fake).unwrap().unwrap()
    }

    #[test]
    fn initialize_and_list() {
        let r = call(
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": PROTOCOL}}),
        );
        assert_eq!(r["result"]["serverInfo"]["name"], "domini-vpn-monitor");
        assert_eq!(r["result"]["protocolVersion"], PROTOCOL);
        assert!(r["result"]["capabilities"]["prompts"].is_object());
        let r = call(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
        let names: Vec<&str> = r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "vpn_status",
                "vpn_security",
                "vpn_history",
                "vpn_issues",
                "vpn_check",
                "vpn_probe_host",
                "vpn_suggest_target",
                "vpn_diagnostics",
                "vpn_log",
                "vpn_report",
                "vpn_notify",
                "vpn_admin_check",
                "vpn_admin_tickets",
                "vpn_admin_inspect_ticket",
                "vpn_inspect_bundle"
            ]
        );
        let p = call(json!({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"}));
        assert_eq!(p["result"]["prompts"].as_array().unwrap().len(), 3);
        let pg = call(
            json!({"jsonrpc": "2.0", "id": 11, "method": "prompts/get", "params": {"name": "diagnose-corp-network", "arguments": {"symptom": "SVN висит"}}}),
        );
        assert!(
            pg["result"]["messages"][0]["content"]["text"]
                .as_str()
                .unwrap()
                .contains("SVN висит")
        );
        // уведомление — без ответа
        assert!(
            handle_body(
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
                &Fake
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn tools_call_and_errors() {
        let r = call(
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vpn_status", "arguments": {}}}),
        );
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("SVN")
        );
        assert_eq!(r["result"]["structuredContent"]["score"], 47);
        let r = call(
            json!({"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "vpn_security", "arguments": {"fresh": true}}}),
        );
        assert_eq!(r["result"]["structuredContent"]["status"], "good");
        assert_eq!(r["result"]["structuredContent"]["fresh"], true);
        let r = call(
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "vpn_history", "arguments": {"range": "month"}}}),
        );
        assert_eq!(r["result"]["structuredContent"]["range"], "month");
        let r = call(
            json!({"jsonrpc": "2.0", "id": 44, "method": "tools/call", "params": {"name": "vpn_issues", "arguments": {"range": "week", "include_local": false}}}),
        );
        assert_eq!(r["result"]["structuredContent"]["range"], "week");
        assert_eq!(r["result"]["structuredContent"]["include_local"], false);
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("VPN режет скорость")
        );
        let r = call(
            json!({"jsonrpc": "2.0", "id": 40, "method": "tools/call", "params": {"name": "vpn_probe_host", "arguments": {"host": "nexus.corp.dominigames.com"}}}),
        );
        assert_eq!(r["result"]["structuredContent"]["ok"], true);
        let r = call(
            json!({"jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": {"name": "vpn_suggest_target", "arguments": {"name": "Nexus", "url": "https://nexus.corp.dominigames.com", "role": "office"}}}),
        );
        assert_eq!(r["result"]["structuredContent"]["pending"], true);
        let r = call(
            json!({"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "vpn_log", "arguments": {"lines": 50, "level": "warn", "tag": "vpn"}}}),
        );
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("50")
        );
        let r = call(
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope"}}),
        );
        assert_eq!(r["error"]["code"], -32602);
        assert!(handle_body("{", &Fake).is_err());
        let r = call(
            json!({"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "vpn://llms.txt"}}),
        );
        assert_eq!(r["result"]["contents"][0]["mimeType"], "text/markdown");
        let r = call(
            json!({"jsonrpc": "2.0", "id": 60, "method": "resources/read", "params": {"uri": "vpn://environment.json"}}),
        );
        assert_eq!(r["result"]["contents"][0]["mimeType"], "application/json");
        let r = call(
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "vpn_notify", "arguments": {"title": "Сборка готова", "link": "http://bad"}}}),
        );
        assert_eq!(r["result"]["content"][0]["text"], "показано: Сборка готова"); // не https — без ссылки
        let r = call(
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "vpn_notify", "arguments": {}}}),
        );
        assert_eq!(r["error"]["code"], -32602);
        // Админские тикеты без прав администратора возвращают явное isError + no_permission
        let r = call(
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "vpn_admin_tickets", "arguments": {}}}),
        );
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(r["result"]["structuredContent"]["no_permission"], true);
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Нет прав администратора")
        );
        let r = call(
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "vpn_admin_inspect_ticket", "arguments": {"ticket_key": "ITS-423"}}}),
        );
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(r["result"]["structuredContent"]["no_permission"], true);
    }

    #[test]
    fn origin_check() {
        assert!(origin_allowed(None));
        assert!(origin_allowed(Some("http://127.0.0.1:5151")));
        assert!(origin_allowed(Some("http://domini-vpn.localhost:5151")));
        assert!(!origin_allowed(Some("https://evil.example")));
    }
}
