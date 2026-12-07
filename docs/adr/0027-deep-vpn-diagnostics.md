# ADR 0027: Двухуровневая глубокая диагностика VPN-клиентов, «чёрный ящик» и границы приватности

- **Статус:** Принято (`v0.18.0`, [#57](https://github.com/dominigamesru/vpn-monitor/issues/57))
- **Дата:** 2026-12-07
- **Связанные документы:** [docs/research/v018-vpn-clients-deep-diagnostics.md](../research/v018-vpn-clients-deep-diagnostics.md), [ADR 0022](0022-admin-ldap-and-unified-bundle.md)

## Контекст

При плавающих «рандомных» отключениях VPN (в частности, Happ Desktop на Windows) сотрудники часто отправляют пакет диагностики спустя часы после инцидента, когда VPN уже переподключён и работает. Существующего `diagnostics.json` и `vpn-monitor.log` не хватало, чтобы различить 6 разных первопричин: краш `happd`/`xray`/`sing-box`, сброс Wintun, сон / Modern Standby, конфликт NRPT/WFP с OpenVPN Connect или другим запущенным VPN, автообновление подписки или потерю keepalive.

При этом приложение работает **без прав локального администратора (UAC)**, а логи сторонних VPN-клиентов могут содержать чувствительные данные (ссылки подписок `vless://`, токены, приватные ключи `.ovpn`, историю доменов сотрудника).

## Решение

Ввести **двухуровневую модель глубокой диагностики** с обратной совместимостью формата пакета `format_version = 2` (ADR 0022):

1. **Уровень 1 (пассивный сбор в `domini_vpn_*.zip` по умолчанию, строго без UAC и без модификации чужих конфигов):**
   - `diagnostics/network_stack.json` — нативный снимок Win32 без PowerShell: маршруты IPv4 (`GetIpForwardTable`), адаптеры + DNS + счётчики (`GetAdaptersAddresses` без `GAA_FLAG_SKIP_DNS_SERVER`, `GetIfTable`), правила NRPT (`HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`), процессы VPN с PID и временем запуска (`CreateToolhelp32Snapshot` + `GetProcessTimes`).
   - `diagnostics/windows_events.json` — фильтр каналов `System`, `Application`, `NetworkProfile/Operational`, `WLAN-AutoConfig/Operational`, `NCSI/Operational` за 48 ч с фиксацией статуса доступа каждого канала (`ok` / `access_denied` / `disabled`), чтобы GPO не роняли сбор.
   - `diagnostics/incidents_ring.json` — кольцевой буфер 5 последних снимков сетевого стека **в момент обрыва** (`NoVpn` / `vpn_stall`), чтобы срез инцидента не терялся до момента создания заявки.
   - `logs/clients/*` — санитизированные хвосты (≤ 150 КБ/файл) `happd.log`, `OpenVPN Connect\agent.log` / `ovpnhelper_service.log` / `openvpn.log`, `OpenVPN GUI\*.log` + безопасные метаданные `clients_meta.json` (список имён `.dmp` в `Happ\dumps`, настройки TUN).
   - `security.running_services` — список запущенных служб Windows (`Running`, без UAC) внутри отчёта «Защита ПК».

2. **Уровень 2 (опциональный режим «Расширенная диагностика» на 3 ч / 24 ч / до выключения):**
   - Сверхлёгкий фоновый «чёрный ящик» (`logs/deep-trace.jsonl`): раз в 5 с сравнивает локальные нативные снимки (`collect_network_stack()`) и записывает **только дельты** (смена PID, Up/Down VPN-адаптера, смена маршрута `0.0.0.0/0`/`0.0.0.0/1`/`1.2.3.4`, появление/удаление NRPT); файл автоматически очищается старше 7 дней.
   - **OpenVPN GUI:** безопасное включение `HKCU\Software\OpenVPN-GUI\log_append = 1` и `verb 4` в `.ovpn` с резервной копией (`.vpnmon.bak`) и проверкой SHA-256 при откате (чтобы никогда не затереть ручные правки сотрудника).
   - **Happ Desktop:** `log.level = "debug"` вынесен в отдельную опциональную галку с явным предупреждением о нагрузке на диск (десятки МБ/ч) и автоматическом маскировании внешних доменов. **Никогда не трогаем** `subs.db` (секреты подписок) и `OpenVPN Connect\config.json` (риск повреждения базы профилей Electron).
   - **Автоотключение и авто-отправка:** по истечении таймера режим сам выключается, откатывает конфиги клиентов и (если включено) автоматически отправляет пакет в Jira Service Desk с уведомлением-баблом Windows; последний открытый тикет отображается гиперссылкой в футере меню трея слева от `?`.

3. **Разовый «Сисадминский снимок (UAC)» в `#admin`:**
   - Доступен только подтверждённым администраторам (`is_admin`) по ручному клику (`POST /api/admin/uac-snapshot`): запускает повышенный PowerShell через `ShellExecuteW("runas")` для сбора `netsh wfp show filters`, статуса `DNS-Client/Operational` и наличия `happ-diag.exe`. Обычных сотрудников запросами UAC не беспокоим.

4. **Единый санитайзинг (обязательная граница приватности):**
   - Все логи клиентов проходят через чистую тестируемую функцию `deep_diag::sanitize_client_log`: вырезаются `vless://`/`vmess://`/`trojan://`/`ss://`/`hysteria*://`/`tuic://`/`wireguard://`, PEM-блоки, `Authorization`, секретные параметры `token=`/`sub=`/`pbk=`/`sid=`/`uuid=`/`password=`, а не-корпоративные внешние домены маскируются как `[ext-domain]`.

## Альтернативы и последствия

- **Отвергнуто:** постоянный `debug`-лог Xray/Happ по умолчанию (создаёт десятки МБ/ч на диске и фиксирует все домены браузера); правка `OpenVPN Connect\config.json` при запущенном Electron-приложении (риск потери профилей); подключение к Management Interface OpenVPN GUI `127.0.0.1:25340` (рвёт сессию самого GUI); сбор WFP без UAC (невозможно на Windows).
- **Последствия:** размер пакета `domini_vpn_*.zip` вырастет ориентировочно на 150–600 КБ (в рамках лимитов Jira), старые версии `#admin` продолжат читать пакет без падений (игнорируют новые подпапки), а `#admin` v0.18+ получает вкладку «Сеть и клиенты» и автоматические красные флаги по NRPT/WFP, дампам Happ, крашам в Event Log и `KEEPALIVE_TIMEOUT`.
