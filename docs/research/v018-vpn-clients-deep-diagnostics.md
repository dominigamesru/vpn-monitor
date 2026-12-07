# Глубокая диагностика VPN-клиентов (`Happ`, `OpenVPN GUI`, `OpenVPN Connect`) на Windows — технический ресерч для `v0.18.0`

**Цель:** поднять диагностику Domini VPN Monitor до уровня «сисадмин сидит прямо за компьютером сотрудника» — чтобы по одному пакету диагностики (`domini_vpn_*.zip`) можно было однозначно установить первопричину обрыва VPN (в т.ч. «рандомных» отключений Happ как в кейсе реального обращения (обезличенный кейс)), а при плавающих сбоях — включать временный режим расширенной диагностики прямо из приложения, безопасно и без утечки секретов.

**Источники исследования:**
1. Код репозитория `vpn-monitor` (`app/src/vpn.rs`, `app/src/diag.rs`, `app/src/bundle.rs`, `app/src/win.rs`, `app/config/settings.json`).
2. Обезличенный разбор реального тикета реального обращения (обезличенный кейс) (`diagnostics.json`, `vpn-monitor.log`, `summary.md`).
3. Read-only инспекция живой Windows-среды с установленными **Happ** (`v4.7.2.636`, `C:\Program Files\FlyFrogLLC\Happ`) и **OpenVPN Connect** (`v3.9.0`, `C:\Program Files\OpenVPN Connect`), ACL файловой системы, HKLM Event Log SDDL и HKLM NRPT.
4. Официальная документация и исходники вендоров (Happ Desktop, Xray-core, sing-box, OpenVPN Connect v3, OpenVPN GUI / OpenVPN 2.6, Microsoft Learn).

---

## 1. Диагноз разрыва на примере реального обращения (обезличенный кейс) (обезличенно)

### 1.1. Картина инцидента по текущим данным `v0.17.0`

Среда сотрудника (обезличенно): Windows 10 Pro 22H2 (uptime 5 дней, последние обновления ОС ~3 года назад), проводной Ethernet (`<LAN_GW>`), 100% стабильный физический интернет (80–111 Мбит/с, задержка 13–18 мс, потери 0%).
На машине **одновременно запущены 4 VPN-клиента**:
- **Happ** `v4.8.11.650` (рабочий туннель `happ-xray`, описание `Happ Tunnel`, IP `172.19.0.1`, ~58% проверок за неделю),
- **OpenVPN Connect** `v3.7.2` (~42% проверок за неделю),
- **AmneziaVPN** `v4.8.1.9` (запущен),
- **Outline** `v1.0.0` (запущен),
плюс установлен (не запущен) **Paper VPN Lite** `v2.0.15`.

За 7 дней зафиксировано **5 эпизодов `vpn_stall`** (`VPN включён, но не пропускает трафик`), включая резкий обрыв прямо в рабочее время:

| Эпизод (UTC+3) | Длительность | Состояние до обрыва | Что видит `vpn-monitor.log` во время обрыва | Как восстановилось |
|---|---|---|---|---|
| День 1, `15:07` | 1 мин (Wi-Fi) | `Happ · proxy` | `vpn_stall` при всё ещё видимом `Happ · proxy` | Само за 1 проверку |
| День 2, `20:53–22:49` | 1 ч 56 мин | `Happ · proxy` | `клиент VPN не определён`, DNS корпоративных хостов → `1.2.3.4`, маршрут → `Ethernet`, `TCP 1.2.3.4:443 timed out` | Повторное подключение |
| День 3–4, `23:08–11:19` | 12 ч 11 мин | `Happ · proxy` | То же (`1.2.3.4` через `Ethernet`, мир идёт напрямую) | Повторное подключение |
| День 4–7, `18:18–01:49` | 55 ч 31 мин | `Happ · proxy` | То же; в `01:54` `«Офис» снова отвечает` через `happ-xray` | Появился `happ-xray` |
| **День 7, `10:08–10:19`** | **12 мин (рабочее утро)** | `09:52`: `Happ v4.8.11.650`, `happ-xray`, оценка 99, SVN 39.5 Мбит/с | В `10:08`: `клиент VPN не определён`; **DNS для Confluence/Jira занял 12–16 мс (не 0 мс кэш!) и вернул `1.2.3.4`**, маршрут → `Ethernet`, TCP таймаут | В `10:19` пришёл тост → в `10:21` сотрудник переподключил Happ |

### 1.2. Почему текущих логов `v0.17.0` не хватило для 100% диагноза

В момент создания тикета (`14:42`) Happ уже работал, а **в интервале обрыва `09:53–10:08` у нас полная «чёрная дыра»**. Текущий пакет диагностики **не позволяет отличить 6 принципиально разных причин**:

| # | Гипотеза причины обрыва Happ | Что видно в `v0.17.0` | Каких данных критически не хватает |
|---|---|---|---|
| 1 | **Краш/перезапуск службы `happd.exe` или ядра `xray.exe` / `sing-box.exe`** (panic, OOM, ошибка Wintun, обновление подписки) | Только факт `running: true` в 14:42 (спустя 4 часа после обрыва) | Хвост `C:\ProgramData\Happ\logs\happd.log`, список дампов `%LOCALAPPDATA%\Happ\dumps\*.dmp`, события Windows `Application Error` (1000) / `WER` (1001) / `SCM` (7031/7034), трекинг смены PID и времени старта процессов Happ |
| 2 | **Обрыв на уровне TUN-адаптера `happ-xray` / драйвера Wintun** (сброс интерфейса, конфликт identity адаптера, зависший `strict_route`) | Только то, что маршрут на `1.2.3.4` стал `Ethernet` (адаптер исчез или опустился) | `happd.log` (пишет имя адаптера и Win32 error code), `NetworkProfile/Operational` (10000/10001), `System` (NDIS/Tcpip/Wintun), статистика пакетов/ошибок адаптера |
| 3 | **Энергосбережение / Modern Standby / кратковременный сон или разрыв линка Ethernet** | `waking` живёт только в RAM на короткий грейс-период и не пишется в историю | Windows Event Log: `Kernel-Power` (42/107/506/507), `Power-Troubleshooter` (1), `NetworkProfile` (10001), плюс явное логирование `WM_POWERBROADCAST` самим `vpn-monitor` |
| 4 | **Конфликт с 3 другими запущенными VPN (`OpenVPN Connect`, `AmneziaVPN`, `Outline`)** — перехват маршрута, WFP-фильтры блокировки DNS, залипшее правило NRPT | Видно только, что 4 клиента запущены; не видно, кто трогал маршруты/DNS | `C:\Program Files\OpenVPN Connect\agent.log` (пишет добавление маршрутов, NRPT `OpenVPNDNSRouting-*` и WFP `block IPv4 DNS requests from other apps`!), снапшот таблицы маршрутов, метрик интерфейсов, DNS-серверов по адаптерам и правил NRPT (`HKLM\...\DnsPolicyConfig`) |
| 5 | **Проблема на стороне узла/подписки Happ** (таймаут VLESS/Reality, автообновление подписки, смена сервера — в `diagnostics.json` за неделю фигурировали два разных сервера `<VPN_SERVER_A>:443` и `<VPN_SERVER_B>:2221`) | Видно только `server` в моменты успешных проверок | `happd.log` + санитизированный хвост `%LOCALAPPDATA%\Happ\logs\subscription_log.txt` (время автообновления подписки и коды ошибок) |
| 6 | **Откуда взялся `1.2.3.4` за `12–16 мс` при выключенном `happ-xray`?** (залипший DNS-сервер на `Ethernet`, NRPT, или внешний stub-ответ) | Только строка `dns=12мс→1.2.3.4` и общий совет `advice:fake_dns` | Текущие DNS-серверы каждого активного адаптера + список NRPT-правил в момент провала (а не только при ручной диагностике спустя 4 часа) |

### 1.3. Попутно найденные пробелы в текущем коде (`vpn.rs` и `settings.json`)

1. **`app/config/settings.json` (строки 242–250):** у правила `Happ` в `adapters` указаны только `["happ-tun", "sing-tun"]`. В Happ 4.8+ с ядром Xray адаптер называется **`happ-xray`** (описание **`Happ Tunnel`**). Из-за этого `by_adapter` возвращает `0`, и Happ матчится только по запасному поиску первого запущенного процесса (если перед ним в списке окажется другой запущенный клиент — будет ложное определение). Также в `processes` стоит добавить дочерние/туннельные бинарники (`xray.exe`, `sing-box.exe`, `tun2proxy-bin.exe`) для надёжного трекинга.
2. **`app/src/vpn.rs` (строки 140–160, 738–782):** в Happ 4.8+ с Xray-ядром файл `%LOCALAPPDATA%\Happ\config.json` — это **обёртка `sing-box` для TUN**, в которой единственный outbound — `socks · proxy · 127.0.0.1:10808` (это подтверждено строкой L821 из `vpn-monitor.log (обезличенный кейс)`). Из-за этого `vpn-monitor` всегда показывает профиль `«proxy»` вместо реального имени выбранного сервера. Реальные метаданные состояния лежат в `HKCU\Software\Happ` / `C:\ProgramData\Happ\state.db` / `happd.log` (и **никогда** не стоит парсить `subs.db` целиком без строгой изоляции, т.к. там лежат секреты подписок).
3. **`app/src/vpn.rs` (`installed()`):** при сборе бандла сохраняется только текущее `running: bool`, но не фиксируются **события смены состояния VPN / перезапуска процессов / смены адаптеров** в динамике (между 10–15-минутными проверками).

---

## 2. Сводная таблица и детальный разбор 3 VPN-клиентов на Windows

### 2.1. Сводная матрица (проверено на живой Windows + документация вендоров)

| Критерий | **Happ Desktop** (`FlyFrogLLC`, v4.7–4.8+) | **OpenVPN Connect** (v3.x, `OpenVPN Inc.`) | **OpenVPN GUI** (Community / OpenVPN 2.6.x) |
|---|---|---|---|
| **Архитектура процессов и служб** | `Happ.exe` (Qt6 GUI, `asInvoker`) + служба `happd.exe` (*Happ Proxy Client Service*) + ядро `core\xray.exe` + TUN-движки `tun\sing-box.exe` / `tun2\tun2proxy-bin.exe` + `happ-diag.exe` (требует UAC). *(Проверено на живой среде)* | `OpenVPNConnect.exe` (Electron GUI+CLI) + служба `agent_ovpnconnect.exe` (Windows Service `OpenVPN Agent`) + `ovpnhelper_service.exe` (pipe `\\.\pipe\ovpnhelper_service`) + `ovpn_system_service.exe` / `ovpnconnector.exe`. *(Проверено на живой среде)* | `openvpn-gui.exe` (Win32 tray, `asInvoker`) + `openvpn.exe` (по одному на профиль, обычно без прав админа) + служба `OpenVPNServiceInteractive` (`openvpnserv.exe`, pipe для маршрутов/DNS/Wintun/DCO). *(По докам)* |
| **Сетевые адаптеры** | `happ-xray` (*Happ Tunnel*), `happ-tun`, `sing-tun` (Wintun `core\wintun.dll` / `tun2\wintun.dll`) | `OpenVPN Connect DCO Adapter` (*OpenVPN Data Channel Offload*), `TAP-Windows Adapter V9 for OpenVPN Connect` | `OpenVPN Data Channel Offload` (`ovpn-dco-win`), `Wintun Userspace Tunnel`, `TAP-Windows Adapter V9` (`tap0901`) |
| **Основные логи (читаются БЕЗ UAC)** | • `C:\ProgramData\Happ\logs\happd.log` *(ACL папки: `BUILTIN\Users: ReadAndExecute, Modify` — проверено!)*<br>• `C:\ProgramData\Happ\logs\install.log`<br>• `%LOCALAPPDATA%\Happ\logs\subscription_log.txt` *(НУЖЕН САНИТАЙЗИНГ URL!)*<br>• `%LOCALAPPDATA%\Happ\logs\push_log.txt`<br>• `%LOCALAPPDATA%\Happ\dumps\*.dmp` *(только имена/даты/размеры!)* | • `%APPDATA%\OpenVPN Connect\log\openvpn.log` / `latest.log` *(основной лог сессии v3)*<br>• `C:\Program Files\OpenVPN Connect\agent.log` *(ACL: `BUILTIN\Users: ReadAndExecute` — проверено! Содержит маршруты, DNS, NRPT, WFP, `TUN CONFIRM`)*<br>• `C:\Program Files\OpenVPN Connect\ovpnhelper_service.log` *(ACL: `BUILTIN\Users: ReadAndExecute` — проверено!)* | • `%USERPROFILE%\OpenVPN\log\<profile>.log` *(или путь из `HKCU\Software\OpenVPN-GUI\log_dir`)*<br>• `C:\Program Files\OpenVPN\log\*.log` *(для системного сервиса `OpenVPNService`)*<br>• Windows Event Log `Application` (источник `openvpnserv`) |
| **Конфиги и БД (осторожно — секреты!)** | • `%LOCALAPPDATA%\Happ\config.json` *(TUN-обёртка sing-box — в v4.8 обычно без ключей, но проверять!)*<br>• `%LOCALAPPDATA%\Happ\routing.json`<br>• `C:\ProgramData\Happ\state.db`<br>• `HKCU\Software\Happ`<br>• ⛔ `%LOCALAPPDATA%\Happ\subs.db` — **НЕ ЧИТАТЬ / НЕ КЛАСТЬ В БАНДЛ** (секретные ссылки `vless://` и подписки!) | • `%APPDATA%\OpenVPN Connect\config.json` — ⛔ **содержит встроенные профили/ключи, НЕ класть целиком!** (читать только безопасные поля/метаданные)<br>• `%APPDATA%\OpenVPN Connect\profiles\*.ovpn` — ⛔ **приватные ключи `<key>`/`<cert>`!** | • `%USERPROFILE%\OpenVPN\config\*.ovpn` *(или `HKCU\Software\OpenVPN-GUI\config_dir`)* — ⛔ **приватные ключи!** Читать только несекретные директивы (`verb`, `proto`, `dev`, `keepalive`, `ping-restart`, `windows-driver`)<br>• `HKCU\Software\OpenVPN-GUI` и `HKLM\SOFTWARE\OpenVPN` |
| **Локальное API / CLI / IPC** | • Локальный SOCKS5-прокси Xray (`127.0.0.1:10808` — виден в `config.json` обезличенный кейс)<br>• Внутренний IPC между `Happ.exe` и `happd.exe` (недокументирован)<br>• `happ-diag.exe` требует UAC (`requireAdministrator`) — для фонового сбора не подходит<br>• Стандартного документированного REST/gRPC API (как Clash API у Mihomo) у Happ по умолчанию нет | • **`OpenVPNConnect.exe` CLI** (без UAC): `--version`, `--list-profiles` (JSON: `id`, `name`, `host`, `type`, `username`), `--list-settings`, `--set-setting=<name> --value=<val>`<br>• `ovpnconnector.exe` — только для headless-сервиса, не для GUI<br>• Named pipes: `\\.\pipe\ovpnhelper_service`, `\\.\pipe\agent_ovpnconnect` (внутренние) | • **Management Interface** (`127.0.0.1:25340+` — создаётся `openvpn-gui.exe` для каждого туннеля и занят самим GUI; подключаться стороннему процессу к нему нельзя, иначе отвалится GUI)<br>• `status <file>` — опциональный файл статистики в `.ovpn` |
| **Как включить расширенное логирование** | **Умеренно сложно / риски перезаписи:**<br>1. В UI Happ (Настройки → Логи/Отладка) или `HKCU\Software\Happ` (если ключ не перезаписывается).<br>2. В `%LOCALAPPDATA%\Happ\config.json` есть `log.level` (`"debug"`), но **Happ перегенерирует `config.json` при каждом переподключении**.<br>3. `happd.log` уже пишется службой по умолчанию (554 КБ на живом ПК!). | **Ограничено без правки профиля:**<br>1. `OpenVPNConnect.exe --list-settings` **не имеет** глобального флага `log-level` (проверено по официальной доке CLI v3.3+).<br>2. Детализацию ядра задаёт директива `verb 4` / `verb 5` внутри импортированного `.ovpn` профиля (и/или `config.json`, но ручная правка `config.json` хрупка и может сломать клиент при активном `OpenVPNConnect.exe`).<br>3. При этом `agent.log` и `openvpn.log` уже очень информативны на дефолтном `verb 3–4`! | **Просто и безопасно (без UAC):**<br>1. В `HKCU\Software\OpenVPN-GUI`: выставить `log_append = 1` (чтобы лог не затирался при каждом реконнекте — критично для ловли обрывов!).<br>2. В `.ovpn` пользователя (`%USERPROFILE%\OpenVPN\config\*.ovpn`): поднять `verb 3` → `verb 4` (макс. `verb 5`, НЕ `verb 6+` из-за гигантских объёмов дампа пакетов `RrWw`) + опционально `mute 20`. Требует переподключения профиля. |
| **Типовые сигнатуры обрывов в логах** | • Wintun/TUN init error + Win32 error code в `happd.log`<br>• Падение/перезапуск `xray.exe` / `sing-box.exe` / `happd.exe`, появление `.dmp` в `dumps\`<br>• `connection timed out` / `EOF` / `context deadline exceeded` / `i/o timeout` до upstream-сервера<br>• Routing loop (`auto_route` + `strict_route` + fake-ip `1.2.3.4`/`198.18.0.0/15`)<br>• Ошибка DNS/IPv6 disabled в `sing-box` TUN<br>• Автообновление подписки в `subscription_log.txt` прямо перед разрывом | • `Session invalidated: KEEPALIVE_TIMEOUT` (потеря пингов — DPI/ISP/NAT/Wi-Fi)<br>• `CONNECTION_TIMEOUT` / `AUTH_FAILED` / `TLS handshake failed`<br>• `ovpnagent: request error` / разрыв pipe `agent_ovpnconnect`<br>• `TUN CONFIRM` — если обрыв сразу до/после него, конфликт маршрутов/WFP<br>• `NRPT::ActionCreate` / `block IPv4 DNS requests from other apps` в `agent.log` (показывает, когда Connect включил WFP-блокировку DNS и сломал соседний Happ!) | • `Inactivity timeout (--ping-restart), restarting` (классический обрыв канала/сна)<br>• `TLS Error: TLS key negotiation failed to occur within 60 seconds`<br>• `AUTH_FAILED` / `SIGTERM[soft,auth-failure]`<br>• `Connecting to management interface failed` (проблема `OpenVPNServiceInteractive` или порта `25340`)<br>• `Wintun` / `ovpn-dco` / `TAP-Windows` adapter error, `ROUTE: route addition failed`<br>• `openvpnserv` error в Event Log `Application` |

### 2.2. Важные технические детали по каждому клиенту

#### A. Happ Desktop (`FlyFrogLLC`, Windows)
- **Реальная архитектура на Windows (подтверждено инспекцией `C:\Program Files\FlyFrogLLC\Happ`):**
  - Приложение состоит из Qt6-оболочки (`Happ.exe`), системной службы (`happd.exe`) и **трёх** встроенных сетевых движков: `core\xray.exe`, `tun\sing-box.exe` и `tun2\tun2proxy-bin.exe` (`tun2proxy.dll` + `udpgw-server.exe`), со своими `wintun.dll`.
  - В режиме `happ-xray` (как в реального обращения (обезличенный кейс)) `xray.exe` поднимает локальный SOCKS5 (`127.0.0.1:10808`), а `sing-box` создаёт Wintun-интерфейс `happ-xray` (`172.19.0.1`) с `auto_route` + `strict_route` и заворачивает трафик в `127.0.0.1:10808`.
  - **Почему Happ «рандомно отваливается» на Windows (известные причины по issue-трекеру и практике):**
    1. **Сон / Modern Standby / энергосбережение адаптера:** Windows усыпляет физический NIC и Wintun; после пробуждения `happd.exe` / `sing-box` / `xray` оставляют зависшие сокеты или «мёртвый» TUN, пока пользователь не переподключит профиль.
    2. **Конфликт WFP / NRPT / маршрутов с другими VPN:** на живой машине доказано, что OpenVPN Connect ставит WFP-правило `block IPv4 DNS requests from other apps` и NRPT `OpenVPNDNSRouting-<PID>`. Если рядом запущен Happ (или AmneziaVPN/Outline), WFP и `strict_route` дерутся за DNS и таблицу маршрутов `0.0.0.0/0` / `0.0.0.0/1` + `128.0.0.0/1`.
    3. **Fake-IP / `1.2.3.4` + обрыв туннеля:** после падения `happ-xray` старые записи `1.2.3.4` или перехваченный DNS продолжают отдавать `1.2.3.4`, но маршрут уже ведёт в физический `Ethernet` → 100% `TCP connection timed out`.
    4. **Перезапуск ядра при автообновлении подписки** или падение `xray.exe` / `happd.exe` (краш-дампы складываются в `%LOCALAPPDATA%\Happ\dumps\`).
    5. **Конфликт `stack: system` vs `gvisor` в `sing-box` TUN** или отключённый IPv6 на интерфейсах Windows (частая проблема в релизах `happ-desktop`).
- **Риски включения debug-логирования в Happ:**
  - **Приватность:** при `loglevel: debug` Xray/sing-box логируют **каждый посещённый домен и IP** сотрудника (включая личные сайты и банки), а `subscription_log.txt` содержит URL подписки с токеном. Поэтому без жёсткого санитайзинга и явного согласия пользователя debug-логи ядра собирать нельзя!
  - **Перезапись конфига:** ручная правка `%LOCALAPPDATA%\Happ\config.json` (`log.level: "debug"`) сбрасывается самим Happ при переключении сервера/переподключении. Надёжнее собирать `C:\ProgramData\Happ\logs\happd.log` (уже пишется всегда!) и только при явном согласии подсказывать/включать debug в настройках Happ (или через проверенный ключ `HKCU\Software\Happ`, если подтвердится его формат на тестовой машине).
  - **Размер:** `access.log`/`debug` Xray на активном рабочем ПК может расти на десятки МБ в час — обязателен лимит (хвост последних 200–500 КБ) и автоотключение.

#### B. OpenVPN Connect v3 (Windows)
- **Ключевая находка на живой среде:** файл `C:\Program Files\OpenVPN Connect\agent.log` (и `ovpnhelper_service.log`) **открыт на чтение для `BUILTIN\Users` без UAC** и содержит бесценную сисадминскую телеметрию:
  - все добавленные/удалённые маршруты (`IPHelper: add route ... metric=...`),
  - настройки DNS (`netsh interface ip set dnsservers ...`),
  - создание/удаление NRPT (`NRPT::ActionCreate pid=[...] domains=[...] id=[OpenVPNDNSRouting-...]`),
  - включение/выключение WFP DNS-leak блокировки (`block IPv4 DNS requests from other apps`, `block IPv4 DNS requests to loopback from other apps`),
  - момент готовности туннеля (`TUN CONFIRM`).
- **Официальный CLI (`OpenVPNConnect.exe`):**
  - `--list-profiles` и `--list-settings` работают без UAC и возвращают структурированные данные (список профилей без приватных ключей + настройки `enable-dco`, `vpn-protocol`, `seamless-tunnel`, `allow-local-dns`, `google-dns-fallback`, `block-ipv6`, `timeout`).
  - **Ограничение:** CLI не умеет менять `verb` / `log-level` (подтверждено официальной документацией OpenVPN Connect CLI).
  - **Риск правки `config.json`:** `%APPDATA%\OpenVPN Connect\config.json` хранит всё состояние Electron-приложения, включая экранированные `.ovpn`-профили с сертификатами. Править его извне при запущенном `OpenVPNConnect.exe` **опасно** (риск гонки записи и потери профилей). Для `v0.18.0` правильнее: (а) пассивно читать `agent.log`, `ovpnhelper_service.log` и хвост `%APPDATA%\OpenVPN Connect\log\openvpn.log` (или `latest.log`), (б) читать настройки через `--list-settings` / `--list-profiles`, (в) **не модифицировать** `config.json` напрямую.

#### C. OpenVPN GUI (Community / OpenVPN 2.6.x)
- **Логи и реестр (без UAC):**
  - Реестр `HKCU\Software\OpenVPN-GUI` содержит `config_dir`, `log_dir`, `log_append`, `silent_connection` (фолбэк — `HKLM\SOFTWARE\OpenVPN` и `%USERPROFILE%\OpenVPN\{config,log}`).
  - По умолчанию `log_append = 0` — это **главная причина потери улик**: при первом же автореконнекте или ручном перезапуске лог затирается! Переключение `log_append = 1` в `HKCU\Software\OpenVPN-GUI` не требует UAC и безопасно.
  - В `.ovpn`-файле пользователя можно безопасно поднимать `verb 3` → `verb 4` (или `5` с `mute 20`), предварительно сохранив резервную копию `.ovpn.vpnmon.bak` и **строго не выводя содержимое `.ovpn` в бандл**.
- **Служба и Event Log:** `OpenVPNServiceInteractive` пишет ошибки (проблемы с правами/Wintun/DCO/маршрутами) в Windows Event Log → `Application` с источником `openvpnserv` (доступно для чтения).
- **Management Interface (`127.0.0.1:25340+`):** используется монопольно самим `openvpn-gui.exe` (один клиент на сокет); пытаться подключаться к нему из `vpn-monitor` нельзя — это разорвёт связь GUI с туннелем. Достаточно пассивно видеть, слушает ли `openvpn.exe` этот порт (через `GetExtendedTcpTable`).

---

## 3. Системная диагностика Windows (сисадминский слой)

### 3.1. Windows Event Log — что реально доступно БЕЗ прав администратора (UAC)

На живой Windows-машине были проверены фактические SDDL (`ChannelAccess`) и статус включения (`Enabled`) ключевых каналов в `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\`:

| Канал Event Log | Включён по умолчанию | Доступен без UAC для `domini-vpn-monitor.exe`? | Какие события (Event ID) ловим за последние 24–48 ч | Какую «слепую зону» закрывает |
|---|---|---|---|---|
| **`System`** | ✅ Да | ✅ **Да** *(для `Interactive Users` / `Authenticated Users` на стандартных Windows 10/11, если не ужесточено GPO `CustomSD`)* | • **`Microsoft-Windows-Kernel-Power`**: **42** (вход в сон S3), **107** (выход из сна), **506** (вход в Modern Standby S0ix), **507** (выход из Modern Standby), **41** (внезапное выключение)<br>• **`Microsoft-Windows-Power-Troubleshooter`**: **1** (пробуждение + причина)<br>• **`Service Control Manager`**: **7031** / **7034** (краш службы `happd`, `agent_ovpnconnect`, `OpenVPNServiceInteractive`), **7036** (остановка/старт служб)<br>• **`Microsoft-Windows-DNS-Client`**: **1014** (таймаут разрешения DNS — **пишется именно в `System`!**)<br>• **`Tcpip` / `NDIS` / `e1dexpress` / `rt640x64` / `Wintun` / `ovpn-dco`**: сбросы линка, ошибки минипорта | Сон/Modern Standby, краши VPN-служб, обрывы физического кабеля/драйвера, системные таймауты DNS |
| **`Application`** | ✅ Да | ✅ **Да** | • **`Application Error`**: **1000** (краш `Happ.exe`, `happd.exe`, `xray.exe`, `sing-box.exe`, `OpenVPNConnect.exe`, `openvpn.exe` — с модулем сбоя и кодом исключения)<br>• **`Windows Error Reporting`**: **1001** (бакет краша)<br>• **`openvpnserv`**: ошибки `OpenVPNServiceInteractive` | Немое падение ядра Xray / sing-box / GUI VPN-клиента |
| **`Microsoft-Windows-NetworkProfile/Operational`** | ✅ **Да** (`Enabled=1`, проверено!) | ✅ **Да** (`ChannelAccess` содержит `(A;;0x3;;;IU)` — `Interactive Users` Read+Write, проверено!) | • **10000** (сеть подключена, имя профиля/категория)<br>• **10001** (сеть отключена)<br>• **4004** (смена состояния сети) | Точный таймлайн появления/исчезновения сетевых интерфейсов (включая VPN-адаптеры) и флэппинга Ethernet/Wi-Fi |
| **`Microsoft-Windows-WLAN-AutoConfig/Operational`** | ✅ **Да** (`Enabled=1`, проверено!) | ✅ **Да** (`(A;;0x3;;;IU)`, проверено!) | • **8001** (подключение Wi-Fi), **8003** (отключение Wi-Fi + причина!), **8002** (ошибка подключения), **4003** (autoconfig reset), **11000–11006** (роуминг/переассоциация) | Разрывы и роуминг Wi-Fi, которые рвут VPN-туннель на ноутбуках |
| **`Microsoft-Windows-NCSI/Operational`** | ✅ **Да** (`Enabled=1`, проверено!) | ✅ **Да** (`(A;;0x3;;;IU)`, проверено!) | • **4042** (смена статуса доступности интернета Windows `CapabilityChange`) | Совпадает ли потеря VPN с потерей интернета глазами Windows |
| **`Microsoft-Windows-DNS-Client/Operational`** | ❌ **Нет** (`Enabled=0` по умолчанию, проверено!) | ⚠️ Канал читаем `(A;;0x3;;;IU)`, но **пуст**, пока админ не включит его (`wevtutil sl ... /e:true`) | **3008** (DNS-запрос завершён), **3018/3020** (ответы DNS), **8015** (сбой обновления DNS) | **Не полагаться в Уровне 1!** Собирать только если уже включён (`Enabled == 1`), а базовый DNS-таймаут брать из `System` (ID 1014) |

> **Критически важный вывод для реализации на Rust:** читать Event Log напрямую через Win32 API `EvtQuery` / `EvtNext` / `EvtRender` (`windows-sys::Win32::System::EventLog`) с XPath-фильтром по времени (`TimeCreated[timediff(@SystemTime) <= 86400000]`) и списку провайдеров/Event ID, **без запуска `powershell.exe`**, и обязательно корректно обрабатывать `ERROR_ACCESS_DENIED` на каждом канале отдельно (если GPO на корпоративном ПК закроет канал — просто пишем `"access_denied"` в отчёт и идём дальше).

### 3.2. Сетевой стек Windows без UAC (чистые Win32 API + HKLM реестр из Rust)

Всё нижеперечисленное работает **без прав администратора** и **без спавна PowerShell**, напрямую из `domini-vpn-monitor.exe`:

| Что снимаем | Как получить из Rust без UAC | Что даёт при расследовании обрыва |
|---|---|---|
| **Таблица маршрутов IPv4** (выборочно: `0.0.0.0/0`, `0.0.0.0/1`, `128.0.0.0/1`, `1.2.3.4`, `198.18.0.0/15`, `172.16.0.0/12`, `10.0.0.0/8`, корпоративные подсети) | `GetIpForwardTable2(AF_INET)` (`iphlpapi.dll`) | Мгновенно видно **кто захватил default route** (два конфликтующих VPN с `0.0.0.0/1` + `128.0.0.0/1`, кто выиграл по метрике, куда реально летит `1.2.3.4`) |
| **Метрики и MTU интерфейсов** | `GetIpInterfaceTable(AF_INET)` | Видно `Metric`, `AutomaticMetric`, `NlMtu` (критично при фрагментации/MTU-проблемах в Wintun/OpenVPN) |
| **DNS-серверы и DNS-суффиксы по каждому адаптеру** | `GetAdaptersAddresses` (**убрать флаг `GAA_FLAG_SKIP_DNS_SERVER`** в `diag.rs`!) | Видно, какой DNS прописан на `Ethernet` и на `happ-xray` (например, залипший `172.19.0.2` или `10.x.x.x` после падения VPN) |
| **Правила NRPT (Name Resolution Policy Table)** | `winreg` → `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\*` *(проверено на живой среде: 100% читаемо без UAC!)* | На живой машине сразу показало активное правило **`OpenVPNDNSRouting-<PID>`**! Сразу выявляется «залипшее» правило OpenVPN Connect, ломающее DNS для Happ |
| **Счётчики пакетов/ошибок/дропов адаптеров** | `GetIfTable2` (`MIB_IF_ROW2`: `InOctets`, `OutOctets`, `InErrors`, `OutErrors`, `InDiscards`, `OutDiscards`, `OperStatus`, `MediaConnectState`) | Отличает «туннель мёртв (`InOctets == 0` при растущем `OutOctets`)» от «туннель жив, но удалённый сервис не отвечает» |
| **Дерево процессов VPN + время старта + локальные порты** | `CreateToolhelp32Snapshot` + `GetProcessTimes` (время запуска!) + `GetExtendedTcpTable` (`LISTEN` + `ESTAB`) | Видно, перезапускался ли `happd.exe` / `xray.exe` / `sing-box.exe` 5 минут назад, и слушает ли `xray.exe` порт `127.0.0.1:10808` |
| **Собственный журнал событий питания и смен VPN внутри `vpn-monitor`** | Хук `WM_POWERBROADCAST` (`PBT_APMSUSPEND`, `PBT_APMRESUMEAUTOMATIC`, `PBT_APMRESUMESUSPEND`) в оконной процедуре трея + `NotifyIpInterfaceChange` / `NotifyRouteChange2` (`iphlpapi.dll`, **без UAC!**) | **Килер-фича!** `NotifyRouteChange2` + `NotifyIpInterfaceChange` + `WM_POWERBROADCAST` в реальном времени (с точностью до 100 мс!) пишут в `vpn-monitor.log` точный момент сна/пробуждения, падения адаптера `happ-xray` и изменения маршрута `0.0.0.0/0` — **даже между 15-минутными проверками!** |
| **WFP-фильтры (ограничение UAC)** | `netsh wfp show filters` / `FwpmEngineOpen0` требуют прав локального администратора | В Уровне 1 **не требуем UAC**: косвенно фиксируем WFP-конфликт по строкам `block IPv4 DNS requests from other apps` в `OpenVPN Connect\agent.log`, наличию NRPT и факту одновременного запуска нескольких VPN. (Опционально для админа — подсказка в `#admin` проверить WFP) |

---

## 4. Архитектурное предложение для `v0.18.0` (2 уровня)

### 4.1. Уровень 1 — Пассивный сбор в пакет диагностики по умолчанию (без UAC, без правки чужих конфигов, безопасно)

Полностью обратно совместим с форматом пакета `format_version = 2` (`app/src/bundle.rs`). Новые файлы добавляются в подпапки внутри `domini_vpn_<login>_<date>.zip`:

```text
domini_vpn_<login>_<YYYYMMDD>_<HHMM>.zip
├── manifest.json                         # + опциональное поле "deep_diag": { "level2_active": bool, ... }
├── summary.txt                           # + 2–3 строки про новые красные флаги (конфликт VPN / краш ядра / сон)
├── diagnostics/
│   ├── diagnostics.json                  # существующий срез + dns_servers у adapters[]
│   ├── network_stack.json                # НОВОЕ: маршруты, метрики/MTU, NRPT, счётчики GetIfTable2, VPN-процессы (PID, start_time, listen-порты)
│   └── windows_events.json               # НОВОЕ: фильтр Event Log за 24–48ч (System, Application, NetworkProfile, WLAN, NCSI) + статус доступа по каналам
├── logs/
│   ├── vpn-monitor.log                   # теперь с точными событиями WM_POWERBROADCAST и NotifyIpInterfaceChange/NotifyRouteChange2!
│   └── clients/                          # НОВОЕ: санитизированные хвосты (лимит ≤ 150 КБ на файл)
│       ├── happ_happd.log                # хвост C:\ProgramData\Happ\logs\happd.log
│       ├── happ_meta.json                # безопасная метаинфа: версия, список файлов в dumps/ (имя+дата+размер), структура config.json (stack/auto_route/strict_route/mtu/log.level БЕЗ серверов/ключей)
│       ├── openvpn_connect_agent.log     # хвост C:\Program Files\OpenVPN Connect\agent.log
│       ├── openvpn_connect_helper.log    # хвост ovpnhelper_service.log
│       ├── openvpn_connect_client.log    # хвост %APPDATA%\OpenVPN Connect\log\openvpn.log (или latest.log)
│       ├── openvpn_connect_meta.json     # вывод OpenVPNConnect.exe --list-settings и санитизированный --list-profiles (без username/host при желании)
│       └── openvpn_gui_<profile>.log     # хвост %USERPROFILE%\OpenVPN\log\*.log (из HKCU\Software\OpenVPN-GUI\log_dir)
└── metrics/
    └── metrics_{1d,7d,30d}.json
```

**Обязательный пайплайн санитайзинга (единая чистая функция `sanitize_client_log` с юнит-тестами):**
1. **Жёсткий запрет на чтение файлов с секретами:** никогда не читать/не включать `subs.db`, `*.ovpn` целиком, `OpenVPN Connect\config.json` целиком, `.key`/`.crt`/`.p12`, `.dmp`.
2. **Regex-редакция каждой строки логов клиентов:**
   - схемы прокси: `(vless|vmess|trojan|ss|ssr|hysteria2?|tuic|wireguard)://\S+` → `<scheme>://[REDACTED]`;
   - query-параметры и токены в URL (`?token=...`, `Authorization:`, `Bearer `, `sub=...`, `key=...`, `pbk=...`, `sid=...`, `uuid=...`) → `[REDACTED]`;
   - UUID, base64-блоки длиннее 48 символов, PEM-блоки (`-----BEGIN ...-----`);
   - логины/пароли/домены пользователя из `env` (`USERNAME`, `USERPROFILE`).
3. **Лимиты размера:** не более 150 КБ хвоста на один лог-файл клиента, суммарный прирост архива ≤ 1 МБ (безопасно для Jira-вложений).
4. **Автоматический снапшот в момент провала:** при переходе из `green/yellow` → `NoVpn`/`vpn_stall` сохранять мини-снапшот (`network_stack` + `VPN PIDs` + `DNS/NRPT`) в кольцевой буфер (последние 5 инцидентов в памяти / `incidents_ring.json`), чтобы в бандле был снимок **именно момента обрыва (`10:08`)**, а не только момента создания тикета (`14:42`)!
5. **Новые авто-флаги (`RedFlag` в `bundle.rs` и `#admin`):**
   - `Несколько VPN-клиентов запущены одновременно` (перечисление: Happ + OpenVPN Connect + AmneziaVPN + Outline) + наличие активного/залипшего правила NRPT `OpenVPNDNSRouting-*` при активном Happ;
   - `Обнаружен краш VPN-клиента` (по Event ID 1000 / 7031 / 7034 или свежим `.dmp` в `%LOCALAPPDATA%\Happ\dumps\`);
   - `Обрыв совпал с выходом из сна / Modern Standby` (корреляция времени инцидента с `Kernel-Power` 42/506/507 ± 2 мин);
   - `Туннель потерял keepalive` (`KEEPALIVE_TIMEOUT` / `ping-restart` в логах OpenVPN).
6. **Точечные фиксы в `settings.json` / `vpn.rs`:**
   - добавить `"happ-xray"` и `"Happ Tunnel"` в `vpn_clients[Happ].adapters`;
   - улучшить определение активного узла Happ (не показывать техническое `"proxy"` из sing-box обёртки).

---

### 4.2. Уровень 2 — Опциональный режим «Расширенная диагностика VPN» (по кнопке в UI, с таймером автоотключения)

Назначение: когда проблема плавающая (например, Happ отваливается раз в несколько часов, а в базовых логах недостаточно деталей), сотрудник или админ включает режим **«Расширенная диагностика»** на заданный срок (**по умолчанию 24 ч**, варианты 4 ч / 24 ч / до выключения) с явным бейджем в интерфейсе и гарантированным автооткатом по таймеру (и при повторном запуске приложения после перезагрузки — проверка дедлайна в `user.json`).

**Из чего состоит Уровень 2 (3 независимых модуля, каждый включается безопасно):**

1. **Высокочастотный «чёрный ящик» внутри `vpn-monitor` (работает для ВСЕХ 3 клиентов без UAC и без правки чужих файлов!):**
   - Подписка на `NotifyIpInterfaceChange` + `NotifyRouteChange2` + `WM_POWERBROADCAST` + лёгкий опрос раз в **5 секунд** (без сетевого трафика — только локальные Win32 API!):
     - PID и время старта всех VPN-процессов (`Happ.exe`, `happd.exe`, `xray.exe`, `sing-box.exe`, `OpenVPNConnect.exe`, `agent_ovpnconnect.exe`, `openvpn.exe`);
     - `OperStatus` + `InOctets`/`OutOctets` VPN-адаптеров;
     - маршрут на `1.2.3.4`, корпоративный хост (`<CORP_HOST>`) и `0.0.0.0/0`;
     - наличие NRPT-правил.
   - Пишет только **дельты (события изменений)** в `deep-trace.jsonl` (размер мизерный — сотни КБ за сутки!).
   - **Ценность:** с точностью до 1–5 секунд фиксирует хронологию обрыва: *«10:03:12 `xray.exe` (PID 8140) завершился → 10:03:13 адаптер `happ-xray` перешёл в Down → 10:03:14 маршрут `1.2.3.4` переехал на `Ethernet`»* или *«10:03:11 OpenVPN Connect создал NRPT `OpenVPNDNSRouting-17088` → 10:03:12 трафик `happ-xray` `InOctets` встал в 0»*.

2. **Безопасное повышение логирования в самих VPN-клиентах (только с явным чекбоксом и автоматическим бэкапом/откатом):**
   - **OpenVPN GUI (наиболее безопасно, без UAC):**
     - Сохраняем исходное значение `HKCU\Software\OpenVPN-GUI\log_append` в `deep_diag_backup.json` → ставим `log_append = 1`.
     - По желанию (чекбокс): для выбранного `.ovpn` делаем бэкап `<file>.ovpn.vpnmon.bak` (с хешем SHA-256), меняем/добавляем `verb 4` + `# added-by-vpn-monitor-deep-diag` (только если не было `verb >= 4`), показываем подсказку «Переподключите профиль в OpenVPN GUI». При выключении / истечении таймера — атомарно восстанавливаем `.ovpn` (если пользователь сам его не редактировал — проверяем хеш!) и исходный `log_append`.
   - **Happ Desktop (честные ограничения):**
     - `happd.log` уже пишется на диск; в режиме Уровня 2 мы включаем его ротационную фиксацию (копируем/индексируем хвост в момент каждого обрыва до перезаписи) + собираем санитизированный хвост `subscription_log.txt`.
     - **Не рекомендуется** вслепую патчить `%LOCALAPPDATA%\Happ\config.json`, т.к. Happ сам перезаписывает его при переподключении, а `loglevel: debug` у Xray/sing-box логирует **все посещённые домены сотрудника** (высокий риск по приватности!). Если заказчику нужен именно `debug` ядра Happ — включать его только отдельной явной галкой с предупреждением о доменах + жёсткой редакцией не-корпоративных доменов (корпоративные домены из `settings.json` оставлять, прочие маскировать как `[ext-domain]`) при экспорте в бандл.
   - **OpenVPN Connect v3 (честные ограничения):**
     - **Не патчить** `%APPDATA%\OpenVPN Connect\config.json` (риск повреждения базы профилей Electron).
     - Вместо этого в режиме Уровня 2: собирать `agent.log` + `ovpnhelper_service.log` + `openvpn.log` в момент каждого инцидента, плюс дать пользователю 1-кликовую инструкцию/кнопку «Прикрепить экспорт лога из OpenVPN Connect» (если понадобится `verb 5+`).

3. **Контроль приватности и автооткат:**
   - В окне «Расширенная диагностика» — прозрачный список, что именно будет собрано (и что **не** собирается: ключи VPN, пароли, история браузера, приватные сертификаты).
   - Таймер автоотключения (по умолчанию 24 ч) хранится в `user.json` (`deep_diag_until_ms`); при старте приложения и в основном цикле проверяется истечение → автоматический откат реестра/конфигов и удаление временного `deep-trace.jsonl` через N дней (например, 7 дней).

---

## 5. Открытые вопросы и развилки для согласования с заказчиком

1. **Глубина сбора доменов в логах клиентов (приватность vs точность):**
   - *Развилка:* оставлять ли в санитизированных логах Happ (`happd.log` / `subscription_log.txt`) и OpenVPN имена всех хостов, или маскировать все внешние домены кроме корпоративных (корпоративные домены из `settings.json`) и тестовых целей из `settings.json`?
   - *Рекомендация:* **маскировать не-корпоративные домены** (`[ext-domain]`) и все URL-пути/токены по умолчанию, оставляя корпоративные домены, порты, коды ошибок и тайминги — этого достаточно в 95% кейсов и снимает риски приватности сотрудников.

2. **Нужно ли вообще модифицировать конфиги сторонних VPN-клиентов в Уровне 2, или ограничиться безопасным «чёрным ящиком» + `HKCU\OpenVPN-GUI\log_append`?**
   - *Развилка:* (А) только read-only «чёрный ящик» (5-сек мониторинг PID/маршрутов/адаптеров/NRPT + `NotifyRouteChange2` + `WM_POWERBROADCAST` + захват хвостов логов в момент обрыва) + безопасный `log_append=1` для OpenVPN GUI; (Б) дополнительно патчить `.ovpn` (`verb 4`) и пытаться переключать `debug` в Happ.
   - *Рекомендация:* **в `v0.18.0` начать с варианта (А)** + опциональный `verb 4` только для OpenVPN GUI с бэкапом. Вариант (А) уже закрывает ~90% причин «рандомных» обрывов (включая все 6 гипотез реального обращения (обезличенный кейс)) с нулевым риском сломать чужой VPN-клиент.

3. **Сбор `Event Log` на машинах с нестандартными GPO:**
   - *Развилка:* собирать только без UAC (пропуская недоступные каналы с пометкой `access_denied`) или делать опциональную кнопку «Снять системный отчёт с правами администратора (UAC)» (куда также войдут `netsh wfp show filters`, `DNS-Client/Operational` и `happ-diag.exe`)?
   - *Рекомендация:* **в Уровне 1 — строго без UAC** (`System`, `Application`, `NetworkProfile`, `WLAN-AutoConfig`, `NCSI` уже доступны стандартному пользователю на обычных Windows 10/11). Кнопку UAC («Сисадминский снимок WFP + happ-diag») вынести как опцию в `#admin` или отдельный этап `v0.18.1`, чтобы не пугать обычных сотрудников запросами UAC.

4. **Порог предупреждения о конфликте нескольких VPN-клиентов:**
   - *Развилка:* в реального обращения (обезличенный кейс) у сотрудника одновременно запущены 4 VPN (Happ + OpenVPN Connect + AmneziaVPN + Outline). Показывать ли предупреждение самому сотруднику в UI (например, если запущено ≥2 VPN и обнаружен NRPT/WFP-конфликт), или только в `#admin` / `RedFlag`?
   - *Рекомендация:* **в `#admin` / `RedFlag` показывать всегда**, а сотруднику — только когда случился реальный `vpn_stall` / `fake_dns` и при этом запущено ≥2 VPN-клиентов (чтобы не спамить тех, у кого два клиента мирно уживаются в трее).

5. **Исправление детекта `happ-xray` и имени профиля Happ — в `v0.18.0` или хотфиксом раньше?**
   - *Рекомендация:* добавить `"happ-xray"` / `"Happ Tunnel"` в `settings.json` и разобраться с профилем `"proxy"` в первую очередь (маленький безопасный шаг в начале ветки `v0.18.0` или отдельный PR).

---

## 6. Ссылки на первоисточники

### Happ Desktop / Xray-core / sing-box
- Happ Desktop (GitHub Releases — история правок Windows TUN, `happd`, диагностики и восстановления после сна): https://github.com/Happ-proxy/happ-desktop/releases
- Официальная документация Happ: https://www.happ.su/main/dev-docs
- Xray-core — конфигурация логирования (`loglevel`, `access`, `error`, `dnsLog`): https://xtls.github.io/config/log.html
- sing-box — конфигурация логирования (`log.level`, `output`, `timestamp`): https://sing-box.sagernet.org/configuration/log/
- sing-box — TUN inbound (`interface_name`, `auto_route`, `strict_route`, `stack`): https://sing-box.sagernet.org/configuration/inbound/tun/

### OpenVPN Connect v3
- OpenVPN Connect v3 — официальный CLI справочник (`--list-profiles`, `--list-settings`, `--set-setting`): https://openvpn.net/connect-docs/command-line-functionality.html
- OpenVPN Connect v3 — работа с логами на Windows: https://openvpn.net/connect-docs/troubleshooting.html
- OpenVPN Connect v3 — системный сервис `ovpnconnector`: https://openvpn.net/connect-docs/windows-service.html

### OpenVPN GUI / OpenVPN 2.6
- OpenVPN GUI (GitHub — реестр `HKCU\Software\OpenVPN-GUI`, `log_dir`, `log_append`, `config_dir`, `silent_connection`): https://github.com/OpenVPN/openvpn-gui
- OpenVPN 2.6 Reference Manual (`--verb`, `--mute`, `--status`, `--management`, `--windows-driver`): https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/
- OpenVPN Interactive Service (`OpenVPNServiceInteractive` / `openvpnserv`): https://github.com/OpenVPN/openvpn/blob/master/doc/interactive-service-notes.rst

### Windows Event Log, Power & IP Helper API (Microsoft Learn)
- Modern Standby и события `Kernel-Power` (Event ID 506 / 507): https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby-sleepstudy
- Windows Event Log API (`EvtQuery`, `EvtNext`, `EvtRender`): https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery
- Права доступа к каналам Event Log (SDDL / `ChannelAccess` / `wevtutil`): https://learn.microsoft.com/en-us/windows/win32/wes/querying-for-events
- IP Helper API без UAC: `GetIpForwardTable2`, `GetIpInterfaceTable`, `GetIfTable2`, `NotifyIpInterfaceChange`, `NotifyRouteChange2`: https://learn.microsoft.com/en-us/windows/win32/api/netioapi/
- Уведомления о сне/пробуждении `WM_POWERBROADCAST`: https://learn.microsoft.com/en-us/windows/win32/power/wm-powerbroadcast
