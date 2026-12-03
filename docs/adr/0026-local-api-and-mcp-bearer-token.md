# ADR 0026: Авторизация всего локального HTTP API и MCP постоянным Bearer-токеном (`api.token`)

Status: accepted

## Контекст
Локальный сервер (`app/src/api.rs`) слушает строго loopback (`127.0.0.1:5151..5160`), поэтому по офисной сети снаружи он недоступен. Однако до `v0.16.3` все `GET /api/*` и `POST /mcp` отвечали без токена любому процессу на той же машине (включая другие пользовательские сессии/RDS и локальные скрипты), а критичные `POST` использовали эфемерный per-launch `X-Domini-Token`, который менялся при каждом перезапуске и был доступен только через парсинг HTML.

## Решение
1. **Постоянный пользовательский Bearer-токен в `%LOCALAPPDATA%\DominiVPNMonitor\api.token`:**
   - При первом запуске (а также при `--quiet` и `--setup`) генерируется криптостойкий 256-битный hex-токен (64 символа через `RtlGenRandom` на Windows / `/dev/urandom` на Unix) и сохраняется в `%LOCALAPPDATA%\DominiVPNMonitor\api.token` (папка профиля пользователя защищена NTFS ACL текущего пользователя).
   - Токен **переживает перезапуски и автообновления**, чтобы подключённые MCP-клиенты (Antigravity, Claude Code, Claude Desktop, Codex) не ломались после каждого релиза или перезагрузки Windows. При `--uninstall` файл `api.token` удаляется.
2. **Все `/api/*` (кроме публичной справки `GET /api/help`) и `POST /mcp` закрыты Bearer-авторизацией:**
   - Принимается стандартный заголовок `Authorization: Bearer <token>` (и для совместимости встроенного UI — `X-Domini-Token: <token>`), сравнение за постоянное время (`ct_eq`).
   - При передаче валидного `Authorization: Bearer <token>` дополнительный CSRF-заголовок `X-Domini-VPN-Monitor: 1` для `POST`/`DELETE` не обязателен — внешним локальным сервисам достаточно одного стандартного заголовка `Authorization`.
   - При отсутствии или неверном токене сервер отвечает `401 Unauthorized` (`WWW-Authenticate: Bearer`) и JSON-подсказкой со ссылкой на `%LOCALAPPDATA%\DominiVPNMonitor\api.token`, `/api/help` и `/llms.txt`.
3. **Публичные (без токена, строго `127.0.0.1`, без пользовательских данных):**
   - `GET /llms.txt` и `GET /api/help` — статическая документация, из которой LLM и внешние сервисы сразу узнают, откуда читать `api.token`.
   - `GET /`, `/flyout`, `/admin/heuristics`, `/admin/architecture`, `/vendor/*`, иконки — статический UI, в который подставляется `<meta name="vpnmon-token">` (защищён Same-Origin Policy в браузере).

## Последствия
- Вкладка «AI-агент» (`index.html`) автоматически подставляет `Authorization: Bearer <token>` в готовые команды подключения Claude Code, Codex, Claude Desktop / Antigravity и `curl`.
- После обновления до `v0.16.3` существующие локальные подключения MCP и скрипты к `127.0.0.1:5151` нужно однократно перерегистрировать с заголовком `Authorization: Bearer <token>` из `%LOCALAPPDATA%\DominiVPNMonitor\api.token`.
