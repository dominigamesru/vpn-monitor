# VPN Monitor — локальный API (для скриптов и ИИ-агентов)

Адрес: `http://127.0.0.1:{port}` — сервер слушает **строго loopback (`127.0.0.1`)**, по сети снаружи недоступен.
Ответы — JSON (UTF-8), обратно совместимы: поля только добавляются. Секретов (паролей AD, токенов) в ответах нет.

## Авторизация (Bearer-токен, v0.16.3+)

Все маршруты `/api/*` (кроме публичной справки `GET /api/help`, публичного read-only статуса `GET/OPTIONS /api/public/status` и `GET /llms.txt`) и `POST /mcp` требуют
постоянный пользовательский **Bearer-токен** в заголовке:

```http
Authorization: Bearer <token>
```

**Откуда взять токен (для локальных сервисов, скриптов и LLM):**
- Файл: `%LOCALAPPDATA%\DominiVPNMonitor\api.token` (1 строка, 64 hex-символа; создаётся автоматически при запуске или `--setup` и сохраняется между перезапусками и обновлениями).
- PowerShell:
  ```powershell
  $tok = (Get-Content "$env:LOCALAPPDATA\DominiVPNMonitor\api.token").Trim()
  Invoke-RestMethod -Headers @{ Authorization = "Bearer $tok" } http://127.0.0.1:{port}/api/state
  ```
- Python:
  ```python
  import os, pathlib, urllib.request
  tok = (pathlib.Path(os.environ["LOCALAPPDATA"]) / "DominiVPNMonitor" / "api.token").read_text().strip()
  req = urllib.request.Request("http://127.0.0.1:{port}/api/state", headers={"Authorization": f"Bearer {tok}"})
  ```
- При передаче `Authorization: Bearer <token>` дополнительный заголовок `X-Domini-VPN-Monitor: 1` для `POST`/`DELETE` не обязателен (для UI также поддерживается `X-Domini-Token` + `X-Domini-VPN-Monitor: 1`).
- Без токена сервер отвечает `401 Unauthorized` с подсказкой пути к `api.token`.

## Эндпоинты

| Метод | Адрес | Что делает |
|---|---|---|
| GET | `/api/state` | текущее состояние: светофор, оценка VPN, задержка, скорость, стабильность, срез по целям, установленные клиенты VPN (`vpn_clients`), статус защиты ПК (`security_status`, `security`) и антивирусы (`antiviruses`), активная критичная проблема (`active_issue`, `ticket_recommendation`), режим сервиса и трея (`service_enabled`, `tray_visible`), версия, пороги |
| GET | `/api/vpn-clients` | установленные на ПК клиенты VPN (топ-25 из настроек + автопоиск в «Установке и удалении программ» Windows), их версии, пути установки и статус `running` / `active` |
| GET | `/api/security` | полная диагностика защиты ПК (антивирусы, CFA, BitLocker, брандмауэр, обновления Windows); `?fresh=true` — перепроверить сейчас |
| GET | `/api/antiviruses` | установленные на ПК антивирусы (SecurityCenter2 + реестр программ Windows + процессы), их версии, пути установки и статус `active` / `running` |
| GET | `/api/history?range=day` | проверки за последние 24 часа (`range=week` — сегодня и 7 полных дней) |
| GET | `/api/issues?range=month` | накопленные критичные и типичные проблемы (`range=week\|month\|all`, до 90 дней) и рекомендация тикета |
| POST | `/api/check` | запустить проверку сейчас (если уже идёт — `started: false`) |
| POST | `/api/update` | проверить обновление сейчас (последняя версия — в `latest.version` релиза `latest`) |
| GET | `/api/support` | черновик заявки в поддержку: можно ли создать из приложения, тема, описание, файлы |
| POST | `/api/support` | создать заявку в Jira Service Desk от имени сотрудника: `{summary, description, priority, attach: [имена файлов]}` → `{created: {key, url, attach_failed}}` или `{error}`; заявка открывается в браузере |
| GET | `/api/tickets` | созданные из приложения заявки (`jira-tickets.json`), новые первыми; со статусом (`status`, `status_category`, `status_ms`) |
| POST | `/api/tickets` | спросить статусы нерешённых заявок в Jira сейчас → `{tickets, error}` |
| POST | `/api/announce/dismiss` | закрыть сообщение админов: `{key}` (`id` или `id:resolved`) → `{announce}` |
| GET | `/api/networks` | сети за неделю: проверок, медианы интернета, VPN, SVN, сигнал, доля «плохо»; `forgot` — забытые |
| POST | `/api/networks/forget` | «Забыть сеть»: `{name}` — её прошлые записи не идут в норму |
| POST | `/api/notify/test` | показать тестовое уведомление Windows |
| POST | `/api/diagnostics` | запустить диагностику подключения; результат — `GET /api/diagnostics` (`running`, `report`) |
| GET | `/api/log?lines=300` | хвост лога |
| GET | `/api/credentials` | кто вошёл логином AD (без пароля) |
| POST | `/api/credentials` | войти: `{"login": "...", "password": "..."}` — проверка на Jira, Confluence, SVN, при успехе пароль уходит в Диспетчер учётных данных Windows и `domini secrets` (`corp`) |
| POST | `/api/credentials/prompt` | открыть нативное системное окно входа Windows через `domini ad login --prompt` |
| DELETE | `/api/credentials` | выйти — удалить логин AD и токен GitLab из Диспетчера |
| GET | `/api/public/status` | **публичный read-only статус VPN без Bearer-токена** для доверенных внутренних веб-приложений (белый список `Origin` из `settings.json`, поддержка `OPTIONS` + Chrome PNA `Access-Control-Allow-Private-Network: true`): только `ok`, `color`, `badge`, `score`, `latency_ms`, `speed_mbps`, `summary`, `checking`, `updated_at_ms` — без ПДн, секретов, имён сетей, хостов и логов |
| GET | `/api/help` | эта инструкция |

Поля записи истории: `t` — время, мс UNIX; `c` — цвет (`green`/`yellow`/`red`); `b` — знак (`score`, `novpn` — VPN не
включён, `weak` — слабый интернет); `s` — оценка VPN 1–99; `lat` — задержка, мс (медиана последних проверок); `spd` —
скорость, Мбит/с; `inet` — интернет, Мбит/с (только в проверках, где он мерился); `stab` — стабильность 0–1; `tg` — по
целям (`r` — ответила, `ok` — проба прошла, `lat`, `mbps`, `f` — причина провала).

## Готовый скилл для агента

```markdown
---
name: vpn-monitor
description: Состояние VPN в офис Domini на этой машине — проверить, запустить проверку, посмотреть историю.
---
1. Токен: прочитать одну строку из `%LOCALAPPDATA%\DominiVPNMonitor\api.token` и передавать в заголовке
   `Authorization: Bearer <token>` для всех запросов к `/api/*` и `POST /mcp`.
2. Состояние: `curl -s -H "Authorization: Bearer $TOK" http://127.0.0.1:{port}/api/state` — смотри `snapshot.color`,
   `snapshot.badge`, `snapshot.score`. `badge = novpn` — VPN не включён; `weak` — плохой сам интернет; иначе оценка 1–99 (≥70 — хорошо).
3. Проверить сейчас: `curl -s -X POST -H "Authorization: Bearer $TOK" http://127.0.0.1:{port}/api/check`, подождать, пока
   `/api/state` → `checking: false`.
4. Почему плохо: `POST /api/diagnostics`, затем `GET /api/diagnostics` до `running: false`; по каждой цели — шаги
   (DNS, маршрут, TCP, HTTP, вход) и `hint`.
5. История: `/api/history?range=day` — ищи записи с `b = novpn`, `lat` выше `thresholds.latency_bad_ms`, `spd` ниже
   `thresholds.speed_bad_mbps`.
Порт — 5151; если занят, приложение берёт следующий (до 5160).
```
