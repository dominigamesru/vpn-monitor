# Спека: мониторинг VPN для админов — Prometheus + Grafana

Статус: **согласована, отложена на отдельный этап** (решение заказчика 2026-11-29). Отправка выключена до запуска
корпоративного Collector/Ingest Proxy.

## Зачем
Каждое приложение видит только свою машину. Админам нужна **«температура по больнице»** — агрегированная картина по
всем 150–500 сотрудникам (по стране, городу, клиенту VPN и офисным сервисам), чтобы отличать локальный интернет одного
сотрудника от деградации VPN-шлюза или офисного сервиса. **Персональные алерты по конкретному сотруднику не нужны** —
только статистика и массовые алерты.

## Подчищенные данные и защита от взрыва кардинальности

> [!IMPORTANT]
> Главная ошибка при отправке метрик с ноутбуков в Prometheus — вешать меняющиеся метки (`city`, `country`, `client`,
> `version`) на каждую из 20+ метрик. На 150–500 машинах это даёт 35–220 тыс. лишних серий в месяц и рвёт графики.

### Разделение меток (паттерн `*_info` + `group_left`)
1. **Единственная мета-метрика с контекстом** (`value = 1`):
   `vpnmon_client_info{user="<ad_login>", country="<ISO-2>", city="<city>", client="<Happ|OpenVPN|none>", net_kind="<wifi|cable|phone>", version="<X.Y.Z>"} == 1`
   - Включаем: логин AD (`user`), страну (`country`), стабильный город (`city`), тип клиента VPN (`client`), тип сети
     (`net_kind`), версию (`version`).
   - **НЕ отправляем:** название VPN-профиля (содержит ФИО и сырые теги), имя Wi-Fi (SSID), BSSID, внутренние IP и любые
     секреты.
2. **Числовые метрики — только со стабильной меткой `{user}`** (и `link` / `service` с фиксированным enum):

| Метрика | Тип | Что |
|---|---|---|
| `vpnmon_score{user}` | gauge | оценка VPN 1–99 |
| `vpnmon_link_status{user, link="inet\|vpn\|svn\|office"}` | gauge | 0 — норма, 1 — так себе, 2 — плохо |
| `vpnmon_cause{user, link}` | gauge | 1 у звена-виновника |
| `vpnmon_inet_down_mbps{user}`, `vpnmon_inet_up_mbps{user}` | gauge | прямой интернет (мимо VPN, Download/Upload) |
| `vpnmon_inet_latency_ms{user}` | gauge | задержка до интернета (физ. интерфейс) |
| `vpnmon_vpn_latency_ms{user}` | gauge | задержка до офиса через VPN (для Happ — реальный HTTP/keep-alive RTT) |
| `vpnmon_svn_mbps{user}`, `vpnmon_svn_ops_per_sec{user}` | gauge | поток SVN и скорость мелких операций (`PROPFIND`) |
| `vpnmon_service_up{user, service="confluence\|jira\|svn\|gitlab"}` | gauge | 1 — отвечает, 0 — нет |
| `vpnmon_service_server_ms{user, service="confluence\|jira"}` | gauge | чистое время ответа сервера по keep-alive |
| `vpnmon_world_up{user, service="chatgpt\|claude\|luma"}` | gauge | доступность сервисов мира |
| `vpnmon_world_via_vpn{user}` | gauge | 1 — мир идёт через VPN (Happ), 0 — напрямую |
| `vpnmon_vpn_up{user}` | gauge | 1 — туннель работает, 0 — выключен/не пропускает |

В PromQL/Grafana агрегаты по стране, городу и клиенту строятся через джоин:
```promql
avg by (country, client) (
  vpnmon_vpn_latency_ms * on(user) group_left(country, city, client) vpnmon_client_info
)
```

## Транспорт: Collector / Ingest Proxy (НЕ голый Pushgateway)
- **Почему не Pushgateway:**
  1. У Pushgateway нет TTL — выключенный ноутбук вечно «висит» со старым статусом и портит долю `>= 30%` для алертов.
  2. Pushgateway не принимает исторические timestamp'ы (теряется период, когда VPN лежал, вопреки ADR 0002).
  3. Общий токен Pushgateway позволяет одному клиенту затереть или подменить метрики других.
- **Рекомендуемая архитектура:** небольшой корпоративный **HTTPS Collector / Ingest Proxy** перед Prometheus /
  VictoriaMetrics:
  - Клиенты шлют компактный JSON раз в проверку (0 новых Rust-зависимостей; при отсутствии сети копятся в буфере и
    досылаются с исходными timestamp'ами).
  - Прокси проверяет allowlist значений (защита от кардинальности и мусорных меток), ограничивает частоту, выставляет
    TTL неактивным машинам (например, 35 мин — спящие ноутбуки исчезают из знаменателя алертов), и может опционально
    отдавать корпоративный GeoIP (`/geo`) и агрегат «у всех ли лежит» (`crowd-status.md`).

## Grafana — дашборд «Температура по больнице»
1. **Сводка по парку:** доля зелёных/жёлтых/красных среди активных за последние 30 мин, разрез по странам (`RU` vs мир)
   и клиентам (`Happ` vs `OpenVPN`).
2. **Офис:** `avg by (service) (vpnmon_service_up)` и медиана `vpnmon_service_server_ms` / `vpnmon_svn_mbps` — сразу
   видно, если тормозит сам сервер SVN/Jira/Confluence.
3. **VPN-шлюзы:** медиана `vpnmon_vpn_latency_ms` и `vpnmon_svn_mbps` в разрезе `client` и `country`/`city`.
4. **Мир (РФ / Happ):** доля сотрудников в `country="RU"`, у которых `vpnmon_world_via_vpn == 0` или `vpnmon_world_up == 0`.

## Массовые алерты (только по статистике парка)
| Алерт | Условие | Кому |
|---|---|---|
| **Офисный сервис недоступен** | `vpnmon_service_up == 0` у ≥ 30% активных (и ≥ 5 машин) за 10 мин | админы офиса |
| **Деградация VPN-шлюза** | медиана `vpnmon_vpn_latency_ms > 700` мс или `vpnmon_svn_mbps < 2` у ≥ 30% (≥ 5 машин) | сетевики |
| **Деградация самого SVN** | `vpnmon_svn_mbps < 2` при `vpnmon_vpn_latency_ms < 300` у ≥ 30% активных | админы SVN |
| **Проблемы с миром из РФ (Happ)** | `vpnmon_world_up == 0` при `country="RU"` и `vpnmon_world_via_vpn == 1` у ≥ 30% | сетевики |
| **Устаревшие версии** | доля версий старше двух релизов > 10% | команда разработки |

## Приватность
- Отправка выключена по умолчанию до настройки корпоративного адреса Collector Proxy.
- Сотрудник видит в Настройках, какие поля уходят и куда; без профилей VPN, SSID и секретов.
