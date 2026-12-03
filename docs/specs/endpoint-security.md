# Спека: модуль диагностики безопасности ПК (Endpoint Security / ИБ)

Статус: **Этап 1 (локальный MVP + API/MCP) реализован** в v0.11.6–v0.16.1 (`app/src/security.rs`, вкладка «Защита», `vpn_security`, `GET /api/security`, `GET /api/antiviruses`); **Этап 2** (телеметрия парка 150+ ПК) отложен вместе с [admin-monitoring.md](admin-monitoring.md), **Этап 3** (vendor-адаптеры) — опционально. Прототип: [endpoint-security-v013.html](../prototypes/endpoint-security-v013.html).

## 1. Контекст и ограничения заказчика

- **Парк:** ~150+ удалённых сотрудников (часть работает в РФ, часть — за рубежом: ЕС, СНГ, Сербия, Португалия и др.), подключаются в офисную сеть через VPN (Happ / OpenVPN).
- **Инфраструктура:** нет Active Directory GPO, нет WSUS / Intune / SCCM, нет бюджета и ресурса админов на централизованную закупку и накатку корпоративного антивируса.
- **Главное техническое ограничение:** `domini-vpn-monitor.exe` работает **в пространстве пользователя без прав администратора** (без UAC и без службы `SYSTEM`). Поэтому всё ядро модуля (MVP) строится на источниках Windows, доступных **стандартному пользователю**, а параметры, требующие прав администратора, явно отделены.
- **Приватность:** модуль проверяет только **гигиену защиты** (включено/выключено, возраст баз, факт шифрования диска), **никогда** не собирает и не отправляет пути пользовательских файлов, списки документов, имена угроз с путями, ключи восстановления BitLocker, пароли и личные настройки.
- **Стиль UX (по [docs/ux/scenarios.md](../ux/scenarios.md)):** защита ПК **не ломает светофор VPN** (оценка 1–99 по-прежнему отвечает на вопрос «можно ли сейчас работать по сети»). Индикатор защиты — отдельный компактный элемент, а каждое предупреждение сопровождается понятным действием в 1 клик.

---

## 2. Встроенная защита Windows 10/11: механика сбора и матрица прав

### 2.1. Сводная матрица: что читается БЕЗ прав администратора, а что требует elevated

| Компонент | Параметры | Основной источник (без админа) | Быстрый резерв в реестре (без админа) | Требует прав админа (не в MVP) |
|---|---|---|---|---|
| **Все антивирусы (WSC)** | Список AV, имя, активен/выкл/отложен/истёк, свежесть баз, конфликт (2+ активных) | WMI `root\SecurityCenter2` → `AntiVirusProduct` (`productState`) | — (только WSC) | Изменение статуса AV |
| **Microsoft Defender — статус и базы** | Real-Time, Behavior, Cloud, Tamper, версия баз, дата обновления баз, дата последнего быстрого/полного сканирования | WMI `root\Microsoft\Windows\Defender` → `MSFT_MpComputerStatus` | `HKLM\SOFTWARE\Microsoft\Windows Defender\{Signature Updates, Scan, Features, Real-Time Protection}` | Запуск системного изменения настроек, управление исключениями |
| **Ransomware (Controlled Folder Access)** | Вкл/выкл/аудит (`0`/`1`/`2`), факт наличия доп. папок | `HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access` (`EnableControlledFolderAccess`) | WMI `MSFT_MpPreference` (может ограничиваться на ужесточённых сборках) | Изменение режима CFA, добавление приложений (`Set-MpPreference`) |
| **BitLocker / Шифрование диска C: и др.** | Статус защиты тома (вкл / выкл / шифруется / приостановлен / ожидает активации — коды `0..8`) | Windows Shell Property **`System.Volume.BitLockerProtection`** через COM `IShellItem2` (`C:\`) | — | WMI `Win32_EncryptableVolume`, `manage-bde -status`, `Get-BitLockerVolume` (процент шифрования, алгоритм XTS-AES, тип протектора TPM/PIN) |
| **Брандмауэр Windows и сторонние FW** | Вкл/выкл по профилям Domain / Private / Public; регистрация стороннего файрвола | COM `HNetCfg.FwPolicy2` (`INetFwPolicy2`) + WMI `root\SecurityCenter2` → `FirewallProduct` | `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{Domain,Standard,Public}Profile` (`EnableFirewall`) | Чтение/изменение детальных правил WFP (`netsh advfirewall`) |
| **Обновления Windows** | Билд + UBR, дата последнего накопительного обновления, флаг «требуется перезагрузка» | COM `Microsoft.Update.Session` (`IUpdateSearcher::QueryHistory`) + реестр `RebootRequired` / `RebootPending` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`CurrentBuild`, `UBR`) + `CBS\Packages\Package_for_RollupFix*` | Установка обновлений (без политики `ElevateNonAdmins`) |
| **Базовая гигиена (опц.)** | UAC (`EnableLUA`, уровень), блокировка экрана | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` + `HKCU\Control Panel\Desktop` | — | Изменение политик UAC |

> [!TIP]
> **Почему комбинация WMI/COM + Реестр идеальна для Rust-клиента:**
> Прямое чтение `HKLM` через `windows-sys` (`RegOpenKeyExW` с `KEY_READ`) и `IShellItem2` выполняется за **< 5 мс** без запуска PowerShell (нет мигания консолей и нагрузки на CPU), не требует прав администратора и работает как надёжный fallback, если служба WMI тормозит или повреждён репозиторий WMI.

---

### 2.2. Microsoft Defender Antivirus

#### Первичный источник (WMI, стандартный пользователь)
Пространство имён `root\Microsoft\Windows\Defender`:
- **`MSFT_MpComputerStatus`** — читается стандартным пользователем:
  - `AMRunningMode` — `"Normal"`, `"Passive Mode"` (активен сторонний AV), `"EDR Block Mode"`, `"Not Running"`;
  - `AntivirusEnabled`, `RealTimeProtectionEnabled`, `BehaviorMonitorEnabled`, `IoavProtectionEnabled` (`bool`);
  - `IsTamperProtected` (`bool`) — защита от подделки настроек (блокирует отключение Defender вредоносами);
  - `AntivirusSignatureVersion` (например, `"1.463.546.0"`), `AntivirusSignatureLastUpdated` (`DATETIME`), `AntivirusSignatureAge` (в днях);
  - `QuickScanEndTime`, `FullScanEndTime` (`DATETIME`), `QuickScanAge`, `FullScanAge`.
- **`MSFT_MpPreference`** — `EnableControlledFolderAccess`, `PUAProtection` (`0`=выкл, `1`=блок, `2`=аудит), `MAPSReporting` (Cloud-delivered protection: `0`=выкл, `1`=базовая, `2`=расширенная). На части сборок с жёсткими политиками чтение `MSFT_MpPreference` без админа может вернуть пусто или `Access Denied` — в этом случае берём данные из реестра.

#### Быстрый резерв в реестре (проверено на Windows 11 без прав администратора)
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates`:
  - `AVSignatureVersion` (`REG_SZ`) — версия баз;
  - `SignaturesLastUpdated` (`REG_BINARY`, 8-байтовый `FILETIME`) — точное время обновления баз.
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Scan`:
  - `LastScanRun` (`REG_BINARY`, 8-байтовый `FILETIME`) — время завершения последней проверки;
  - `LastScanType` (`REG_DWORD`: `1` = быстрая, `2` = полная);
  - `AggressiveCatchupQuickScanReattemptElapsed` (`REG_DWORD`) — прошедшие дни без быстрой проверки.
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Features`:
  - `TamperProtection` (`REG_DWORD`: `1` или `5` = включено, `0` или `4` = выключено).
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`:
  - `DisableRealtimeMonitoring` (отсутствует или `0` = включено; `1` = выключено);
  - `DisableBehaviorMonitoring` (`0` = включено).

> [!IMPORTANT]
> **Учёт Passive Mode:** когда сотрудник установил сторонний AV (например, Kaspersky или ESET), Windows автоматически переводит Microsoft Defender в **Passive Mode / отключён**. Модель оценки **обязана** сначала смотреть список активных продуктов в `root\SecurityCenter2`: если активен сторонний AV, выключенный Defender считается **нормой**, а не проблемой.

---

### 2.3. Ransomware Protection (Controlled Folder Access)

- **Источник (читается БЕЗ прав администратора — проверено на Windows 11):**
  `HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`
  - `EnableControlledFolderAccess` (`REG_DWORD`):
    - `0` (или ключ отсутствует) — **Выключено**;
    - `1` — **Включено (блокировка)**;
    - `2` — **Режим аудита** (логирует попытки без блокировки).
  - Подветка `ProtectedFolders` — дополнительные пользовательские папки сверх стандартных (Документы, Изображения, Видео, Рабочий стол). В телеметрию отправляем только факт/счётчик, **никогда не отправляем сами пути**.
- **Резерв:** `MSFT_MpPreference.EnableControlledFolderAccess`.
- **Нюанс для удалённых разработчиков и художников:**
  - Если включён сторонний AV с собственным модулем защиты от вымогателей (Kaspersky *System Watcher*, Dr.Web *Превентивная защита*, Bitdefender *Ransomware Remediation*, ESET *Ransomware Shield*), штатный CFA Windows обычно недоступен или выключен — статус блока в таком случае: **«Покрыто сторонним AV (<имя>)»**, а не предупреждение.
  - Если используется Microsoft Defender: жёсткая блокировка CFA (`1`) иногда мешает Unity/Photoshop/IDE писать в `%USERPROFILE%\Documents`. Поэтому в статусе «Норма» принимаем `1` (блокировка), для `2` (аудит) показываем нейтрально-информационный статус, а при `0` — жёлтое предупреждение с кнопкой `windowsdefender://protectedfolders/` и подсказкой, как добавить IDE/графический редактор в разрешённые (`windowsdefender://allowappthroughfolder/`).

---

### 2.4. BitLocker / Шифрование диска C: и остальных томов

#### Ограничение прав администратора
Стандартные админские механизмы **недоступны** обычному пользователю:
- WMI `root\CIMV2\Security\MicrosoftVolumeEncryption` → `Win32_EncryptableVolume` → `Access Denied`;
- PowerShell `Get-BitLockerVolume` → требует elevated;
- CLI `manage-bde -status` → `ERROR: An attempt to access a required resource was denied`.

#### Решение БЕЗ прав администратора: `System.Volume.BitLockerProtection` (подтверждено проверкой)
Windows Explorer отображает иконку замка на дисках без прав администратора через Windows Property System — свойство **`System.Volume.BitLockerProtection`** (PropertyKey `{46B4E8DE-CDB2-440D-885C-1658EB65B914}, 2` или через `PSGetPropertyKeyFromName("System.Volume.BitLockerProtection")`).

- **Вызов в Rust (`windows` / `windows-sys`):**
  1. `CoInitializeEx(COINIT_APARTMENTTHREADED)`;
  2. `SHCreateItemFromParsingName("C:\\", None)` → `IShellItem2` (**обязательно с завершающим обратным слешем `C:\`**, иначе Shell вернёт `VT_EMPTY`!);
  3. `item.GetUInt32(&PKEY_Volume_BitLockerProtection)` (повторить для всех локальных фиксированных томов из `GetLogicalDriveStringsW` + `GetDriveTypeW == DRIVE_FIXED`).
- **Эквивалент в PowerShell (для быстрой проверки):**
  `(New-Object -ComObject Shell.Application).NameSpace('C:\').Self.ExtendedProperty('System.Volume.BitLockerProtection')`.

#### Расшифровка значений `System.Volume.BitLockerProtection` (`0..8`)

| Код | Состояние Windows | Оценка для диска C: | Оценка для доп. дисков (D:, E:) | Что пишем сотруднику |
|---|---|---|---|---|
| `1` | **BitLocker On** (полностью или занятое место зашифровано, защита активна) | **Норма** (`ok`) | **Норма** (`ok`) | «Диск C: зашифрован и защищён» |
| `3` | **Encrypting / Encryption Paused** (идёт шифрование) | **Внимание** (`warn`) | **Внимание** (`warn`) | «Идёт шифрование диска C: — не прерывайте процесс» |
| `5` | **BitLocker Suspended** (защита приостановлена, например после обновления BIOS) | **Внимание** (`warn`) | **Внимание** (`warn`) | «Защита BitLocker на C: приостановлена — возобновите её» |
| `6` | **BitLocker On (Locked)** (зашифрован и заблокирован — для доп. дисков) | — | **Норма** (`ok`) | «Диск зашифрован (заблокирован)» |
| `8` | **Waiting for Activation** (частый OEM-статус в Windows 11: том зашифрован «чистым» ключом, но защита не активирована) | **Внимание** (`warn`) | **Внимание** (`warn`) | «Шифрование C: ожидает активации — сохраните ключ восстановления» |
| `2` | **BitLocker Off** (расшифрован) | **Риск** (`bad`) | **Внимание** (`warn`) | «Диск C: не зашифрован — при потере ноутбука файлы можно прочитать» |
| `4` | **Decrypting** (идёт расшифровка) | **Риск** (`bad`) | **Внимание** (`warn`) | «Диск C: расшифровывается» |
| `0` / `7` / `VT_EMPTY` | Неизвестно / не применимо / заблокировано политикой | **Нет данных** (`unknown`) | **Нет данных** (`unknown`) | «Не удалось проверить шифрование C:» |

> [!NOTE]
> **Windows 10/11 Home:** в домашней редакции нет полной панели BitLocker, но есть **«Шифрование устройства» (Device Encryption)**, работающее на том же драйвере BitLocker — `System.Volume.BitLockerProtection` возвращает для него те же коды `1` (включено) и `8` (ожидает входа в учётку Microsoft / активации). Кнопка починки открывает `ms-settings:deviceencryption` (для Home) или `control /name Microsoft.BitLockerDriveEncryption` (для Pro/Enterprise).
>
> **Что остаётся недоступным без прав админа:** процент шифрования (`EncryptionPercentage`), шифр (`XTS-AES-128/256`) и список протекторов (TPM vs TPM+PIN). Для задачи контроля сохранности данных при утере/краже ноутбука статуса `System.Volume.BitLockerProtection` достаточно.

---

### 2.5. Базовая гигиена Windows (Брандмауэр, Обновления, UAC)

1. **Брандмауэр Windows:**
   - COM `HNetCfg.FwPolicy2` (`INetFwPolicy2::get_FirewallEnabled` для `NET_FW_PROFILE2_DOMAIN=1`, `PRIVATE=2`, `PUBLIC=4`).
   - Мгновенный резерв через реестр (проверено без админа):
     - Сначала проверяем GPO-путь `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\{DomainProfile,StandardProfile,PublicProfile}\EnableFirewall`;
     - Затем локальный путь `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{DomainProfile,StandardProfile,PublicProfile}\EnableFirewall` (`1` = вкл, `0` = выкл; `StandardProfile` = профиль «Частная сеть»).
   - **Обязательная связка со сторонним файрволом:** проверяем `root\SecurityCenter2` → `FirewallProduct`. Если активен файрвол Kaspersky/Dr.Web/ESET/Bitdefender, выключенный штатный брандмауэр Windows — это **норма**!
   - Уровни: все профили включены (или активен сторонний FW) → `ok`; выключен Private/Domain → `warn`; выключен **Public** (опасно в кафе/отеле!) → `bad`.
2. **Актуальность обновлений Windows:**
   - COM `Microsoft.Update.Session` → `CreateUpdateSearcher()` → `QueryHistory(0, 20)` — находим последнее успешное (`ResultCode == 2`) обновление безопасности / накопительное обновление (`Cumulative Update` / `Security Intelligence`).
   - Резерв без COM (проверено без админа):
     - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` → `DisplayVersion` (например `24H2`), `CurrentBuild`, `UBR` (Update Build Revision);
     - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages\Package_for_RollupFix*` → `InstallTimeHigh`/`InstallTimeLow` (дата последнего накопительного обновления).
   - **Ожидание перезагрузки (Pending Reboot):** наличие ключей (читаются без админа):
     - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`;
     - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`.
   - Пороги: обновление < 45 дней и нет застрявшего reboot → `ok`; обновление 45–90 дней или требуется перезагрузка → `warn`; нет обновлений > 90 дней → `bad`.
3. **UAC и блокировка экрана (деликатно, без вторжения в личное):**
   - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`: `EnableLUA` (`1` = UAC включён, `0` = выключен полностью — `warn`).
   - Таймаут автоблокировки экрана не делаем красным (у стационарных домашних ПК свои привычки), максимум мягкая подсказка в окне, если выключен UAC.

---

## 3. Определение сторонних антивирусов

### 3.1. Универсальный слой (100% без прав админа): `root\SecurityCenter2`

Все современные антивирусы под Windows регистрируются в Windows Security Center (WSC) через WMI-класс `root\SecurityCenter2` → `AntiVirusProduct`:
- `displayName` — человекочитаемое имя (например, `"Windows Defender"`, `"Kaspersky"`, `"ESET Security"`, `"Dr.Web Security Space"`, `"Bitdefender Antivirus"`, `"PRO32 Total Security"`);
- `instanceGuid` — уникальный GUID регистрации;
- `pathToSignedProductExe` — путь к подписанному бинарнику (используется локально для нормализации вендора, **не отправляется в телеметрию**);
- `timestamp` — время последнего обновления статуса продуктом;
- `productState` — 32-битное число (значащие 24 бита — 3 байта `0xPP_SS_UU`):

| Маска (Hex) | Что кодирует | Значения |
|---|---|---|
| `0xFF0000` | Тип провайдера | `0x040000` — антивирус (обычно сторонний), `0x060000` — антивирус + антишпион (Defender и др.) |
| `0x00F000` | Состояние защиты в реальном времени | `0x1000` — **Включён**, `0x0000` — **Выключен**, `0x2000` — **Отложен (Snoozed)**, `0x3000` — **Истекла лицензия** |
| `0x0000F0` | Актуальность баз | `0x00` — **Базы актуальны**, `0x10` — **Базы устарели** |

**Примеры реальных значений `productState`:**
- `397568` (`0x061100`) — Microsoft Defender: **включён**, **базы актуальны**;
- `397312` (`0x061000`) — Microsoft Defender / MSE: **включён**, **базы актуальны**;
- `393472` (`0x060100`) — Microsoft Defender: **выключен** (например, в Passive Mode при стороннем AV);
- `266240` (`0x041000`) — Сторонний AV (Kaspersky / ESET / Bitdefender / Dr.Web): **включён**, **базы актуальны**;
- `266256` (`0x041010`) — Сторонний AV: **включён**, **базы устарели**;
- `262144` (`0x040000`) — Сторонний AV: **выключен**, базы актуальны;
- `270336` (`0x042000`) — Сторонний AV: **отложен (пауза)**.

**Обнаружение конфликта:** если в `AntiVirusProduct` найдено **≥ 2 продуктов** со статусом `enabled` (`(state & 0xF000) == 0x1000`) одновременно — выставляем статус **`sec_conflict`** («Работают два антивируса одновременно — это замедляет ПК и сеть»).

### 3.2. Универсально vs Vendor-specific адаптеры (честные границы)

Современные антивирусы используют самозащиту (Self-Defense) и хранят журналы сканирований и базы в зашифрованных/защищённых БД, чтобы вредоносы не могли подделать статус. Поэтому честно разделяем два уровня глубины:

| Параметр | Microsoft Defender | Сторонние AV — универсально через WSC (MVP, без админа) | Сторонние AV — через vendor-адаптеры (Этап 2) |
|---|---|---|---|
| Имя продукта | Да | **Да** (`displayName`) | Да |
| Real-time вкл/выкл/пауза/истёк | Да | **Да** (`productState & 0xF000`) | Да |
| Базы актуальны (да/нет) | Да | **Да** (`productState & 0x00F0`) | Да |
| Точная версия баз и возраст в часах | **Да** (WMI + реестр) | Нет (только флаг «актуальны/устарели») | **Частично:** ESET (`HKLM\SOFTWARE\ESET\...\CurrentVersion\Info`), Kaspersky (`avp.com` / `kescli`), Bitdefender (`product.console.exe` — часто требует админа/корп. версию) |
| Дата последнего сканирования | **Да** (WMI + реестр) | Нет | **Частично / нестабильно:** Kaspersky CLI (`kescli` — в корп. KES; в домашнем Standard закрыто), ESET (логи `ProgramData\ESET\...\Logs`, формат меняется), Dr.Web / Avast / Norton (закрытая БД) |
| Модули (Web / Ransomware / Firewall) | **Да** (CFA + FW) | **Файрвол — да** (`FirewallProduct` в WSC); Web/Ransomware — нет | Зависит от вендора; в MVP отмечаем «Управляется <имя AV>» |

**Вывод для продукта:** в MVP не строим хрупкий парсинг закрытых баз сторонних AV. Для Microsoft Defender показываем полную телеметрию (версия баз, часы свежести, дата последнего сканирования, CFA, Tamper Protection), а для стороннего AV — достоверные данные из WSC (активность, свежесть баз, файрвол, отсутствие конфликта) + честная подпись «Детали сканирования и модулей — в окне \<имя AV\>».

---

## 4. Топ-5 международных + Топ-5 в России антивирусов (2025–2026)

С учётом пересечения (**Microsoft Defender** работает везде; **Kaspersky** — в топе мировых тестов, но ограничен/запрещён в США и сложен в оплате за рубежом) ниже приведены **9 уникальных решений**, покрывающих обе географии сотрудников Domini.

### 4.1. Сводная таблица (Международный Топ-5 и Российский Топ-5)

| # | Антивирус | Регион / рейтинг | Модель и ориентир цены (1 ПК/год) | Модули (RT / Ransom / Web / FW) | Определение в WSC и локальные детали | Плюсы и минусы для удалёнки (РФ и Мир) |
|---|---|---|---|---|---|---|
| 1 | **Microsoft Defender Antivirus** | **Мир #1 (Free) + РФ #2** · AV-TEST 6/6, AV-Comparatives Advanced+ | **Бесплатно** (встроен в Windows 10/11) | RT ✓ · Ransom (CFA) ✓ · Web (SmartScreen) ✓ · FW (встроен) ✓ | WSC `397568` (`0x061100`); **100% деталей** (версия баз, дата сканирования, CFA, Tamper) без админа | **+:** 0 ₽, 0 установки, одинаков в РФ и мире, полная диагностика в VPN Monitor.<br>**−:** CFA требует настройки под IDE/Photoshop; слабее веб-фильтр вне Edge без расширений. |
| 2 | **Bitdefender (Free / Antivirus Plus / Total Security)** | **Мир #1 (Paid/Free)** · AV-TEST 6/6, AV-Comparatives Advanced+ | **Free** (0 $) или **~$25–45/год** (Plus / Total) | RT ✓ · Ransom ✓ · Web/Phishing ✓ · FW (в Total/IS) ✓ | WSC `266240`; версия продукта в `Uninstall`; детали баз/скана закрыты в домашней версии (CLI есть в BEST) | **+:** эталонный детект и авто-восстановление после вымогателей, честный Free-тариф.<br>**−:** ушёл из РФ, не оплатить картой РФ, в РФ обновления требуют VPN. |
| 3 | **ESET HOME Security (Essential / NOD32)** | **Мир #2 (Лёгкость)** · стабильные высокие оценки AV-TEST / AV-Comparatives | **~$40–50/год** (без бесплатной версии) | RT ✓ · Ransom ✓ · Web/Phishing ✓ · FW ✓ | WSC `266240`; версия/метаданные в `HKLM\SOFTWARE\ESET\...\CurrentVersion\Info`; логи в `ProgramData\ESET` | **+:** **самый лёгкий** для разработчиков и художников (минимум нагрузки на CPU/диск и минимум ложных срабатываний на сборки).<br>**−:** ушёл из РФ, платный. |
| 4 | **Norton 360 (Standard / Deluxe)** | **Мир #3** · AV-TEST Top Product | **~$30–50/год** (продление дороже, ~$90+) | RT ✓ · Ransom ✓ · Web/Phishing ✓ · FW ✓ | WSC `266240`; закрытая БД (детали скана только в UI) | **+:** сильный веб-экран, встроенный файрвол, мониторинг утечек.<br>**−:** тяжелее ESET/Defender, агрессивный апселл и цена продления; недоступен в РФ. |
| 5 | **Avast Free / AVG AntiVirus Free** *(+ Malwarebytes как 2-й сканер)* | **Мир #4 (Free)** · AV-Comparatives Advanced+ | **Бесплатно** (платные ~$35–60/год; Malwarebytes ~$40–60/год) | RT ✓ · Ransom ✓ · Web ✓ · FW (базовый в Free) ✓ | WSC `266240`; закрытая БД (версия в `Uninstall`) | **+:** сильный бесплатный движок (Avast/AVG); Malwarebytes Free — отличный разовый «лекарь».<br>**−:** навязчивые попапы апселла и вопросы к приватности (Avast/AVG); в РФ блокируются без VPN. |
| 6 | **Kaspersky (Standard / Plus / Free в РФ)** | **РФ #1** (~90% рынка РФ) · топ AV-TEST / AV-Comparatives | **~1 800–3 000 ₽/год** (Мир/СБП); локальный Free в РФ (глобально сворачивается) | RT ✓ · Ransom (System Watcher) ✓ · Web/Phishing ✓ · FW ✓ | WSC `266240`; домашняя версия защищена Self-Defense (в корп. KES есть `kescli --opswat`) | **+:** лучший комплексный детект и откат шифровальщиков, лёгкий, оплата в РФ Мир/СБП.<br>**−:** запрещён в США, сложности с оплатой/использованием у зарубежных клиентов и подрядчиков. |
| 7 | **Dr.Web Security Space** | **РФ #3** · независимый российский движок | **~1 500–2 500 ₽/год** (Мир/СБП) + бесплатный CureIt! | RT ✓ · Ransom (Превентивная защита) ✓ · Web ✓ · FW ✓ | WSC `266240`; метаданные в `HKLM\SOFTWARE\DoctorWeb`; детали скана в защищённом сервисе | **+:** сильная автономная защита от шифровальщиков, работает на заражённых ПК, CureIt! бесплатен.<br>**−:** реже участвует в зарубежных тестах AV-TEST, интерфейс консервативный. |
| 8 | **PRO32 (Total / Ultimate Security)** | **РФ #4** · наследник дистрибуции ESET в РФ | **~1 300–2 300 ₽/год** (Мир/СБП, DNS, маркетплейсы) | RT ✓ · Ransom ✓ · Web/Phishing ✓ · FW (в Ultimate) ✓ | WSC `266240`; детали скана через WSC + `Uninstall` | **+:** очень лёгкий на слабых ПК, привычный для бывших пользователей NOD32, простая оплата в РФ.<br>**−:** нет регулярных независимых отчётов AV-TEST / AV-Comparatives. |
| 9 | **NANO Antivirus Pro** | **РФ #5** · независимый российский движок, награды VB100 | **~600–1 500 ₽/год** (динамическая лицензия по дням, Мир/СБП) | RT ✓ · Web (базовый) ✓ · Ransom/FW — нет | WSC `266240`; лёгкая регистрация без открытого CLI статуса | **+:** крайне малый расход RAM/CPU, дешёвая гибкая лицензия.<br>**−:** нет собственного файрвола и продвинутой защиты от вымогателей. |

---

### 4.2. Рекомендация для сценария Domini («нет бюджета и ресурсов на корп. накатку»)

1. **Единый бесплатный стандарт для всех 150+ сотрудников (0 ₽, 0 накатки):**
   - **Microsoft Defender Antivirus** (Real-Time + Cloud + Tamper Protection + PUA включены)
   - **+ BitLocker / «Шифрование устройства»** на системном диске `C:`
   - **+ Брандмауэр Windows** (все 3 профиля)
   - **+ Автообновления Windows** (не старше 45 дней)
   - **+ Controlled Folder Access** — в режиме блокировки для нетехнических ролей или в режиме аудита / с исключением рабочих папок для программистов и художников.
   - **Почему это лучшее решение сейчас:** по независимым тестам AV-TEST (6/6) и AV-Comparatives встроенный Defender в Windows 10/11 не уступает платным лидерам, **одинаково работает в РФ и за рубежом**, не требует закупки и продления 150 индивидуальных ключей и даёт **100% глубину диагностики** в VPN Monitor без прав администратора.
2. **Если сотрудник / лид хочет или обязан иметь платный сторонний AV (критичные роли: админы, релиз-инженеры, финансы):**
   - **В РФ:** **Kaspersky Standard** (~1 800 ₽/год) или **Dr.Web Security Space** (~1 600 ₽/год) — покупка самим сотрудником с компенсацией по чеку.
   - **За рубежом:** **Bitdefender Antivirus Free** (0 $) или **ESET HOME Security Essential** (~40 $/год — оптимально для Unity/C++/графики из-за минимального влияния на сборку).
3. **Анти-паттерны, которые ловит VPN Monitor:**
   - Выключенный Defender «потому что тормозит компиляция» (вместо исключения конкретной папки проекта);
   - Одновременная работа двух активных AV (конфликт и тормоза сети/VPN);
   - Ноутбук без шифрования диска `C:` (критический риск при утере/краже в поездке);
   - Устаревшие базы (> 3 дней) или «зависшая» перезагрузка после обновлений Windows.

---

## 5. UX-модель и таблица состояний (для `docs/ux/scenarios.md`)

Сводная оценка защиты ПК вычисляется **чистой функцией** `evaluate_security(snapshot) -> SecurityVerdict` (с unit-тестами в Rust) из 4 понятных сотруднику блоков:
1. **Антивирус и базы** (активность, свежесть баз, давность сканирования, отсутствие конфликта 2+ AV);
2. **Защита от вымогателей** (Controlled Folder Access при Defender, либо «покрыто сторонним AV»);
3. **Шифрование дисков (BitLocker)** (статус системного диска `C:` и доп. дисков через `System.Volume.BitLockerProtection`);
4. **Сеть и обновления Windows** (Брандмауэр / сторонний FW, актуальность Windows Update, pending reboot, UAC).

### Предлагаемые строки для таблицы состояний `docs/ux/scenarios.md`

| Состояние | Как распознаём | Знак в трее / вкладке | Фраза (вывод) | Действие (1 клик) | Уведомление | Влияет на оценку VPN? |
|---|---|---|---|---|---|---|
| **ПК защищён** (`sec_ok`) | 1 активный AV, базы свежие (≤ 3 дн.), скан ≤ 14 дн. (для Defender), BitLocker C: `1`, FW вкл., WU ≤ 45 дн. | зелёный щит `✓` | «ПК защищён» | — | нет | **Нет** |
| **Защита требует внимания** (`sec_warn`) | Базы старше 3 дн., нет сканирования > 14 дн., CFA выкл. (при Defender), BitLocker C: `3`/`5`/`8`, WU 45–90 дн., pending reboot, UAC выкл. | жёлтый щит `!` | «Защита требует внимания: \<главная причина\>» | Кнопка починки (`windowsdefender://...` / `ms-settings:...`) | **не чаще 1 раза в 7 дней** (опционально) | **Нет** |
| **Есть риск для ПК** (`sec_bad`) | Нет активного AV / AV выключен / лицензия истекла, или BitLocker C: выключен (`2`/`4`), или выключен брандмауэр на Public-профиле, или WU > 90 дн. | красный щит `✕` | «Есть риск для ПК: \<главная причина\>» | «Открыть Безопасность Windows» / «Включить BitLocker» | 1 раз в 3 дня, пока не исправлено | **Нет** |
| **Конфликт антивирусов** (`sec_conflict`) | В `SecurityCenter2` одновременно ≥ 2 активных AV | жёлтый щит `!` | «Работают два антивируса одновременно — это тормозит ПК и VPN» | «Открыть установленные программы» (`ms-settings:appsfeatures`) | 1 раз | **Нет** |
| **Проверено не всё** (`sec_partial`) | WMI `SecurityCenter2` / Defender не ответил, либо `BitLockerProtection == 0` | серый щит `–` | «Часть защиты не удалось проверить без прав администратора» | «Повторить проверку» / «Открыть Безопасность Windows» | нет | **Нет** |

### Кнопки действий в 1 клик (работают без прав админа через `ShellExecuteW`)
- Антивирус / базы / сканирование: `windowsdefender://threat/` (или `windowsdefender://customscan/`)
- Защита от вымогателей (CFA): `windowsdefender://protectedfolders/`
- Брандмауэр Windows: `windowsdefender://network/`
- Шифрование диска: `ms-settings:deviceencryption` (Windows Home) / `control /name Microsoft.BitLockerDriveEncryption` (Windows Pro/Enterprise)
- Обновления Windows: `ms-settings:windowsupdate`
- Удаление лишнего AV при конфликте: `ms-settings:appsfeatures`

---

## 6. Архитектура сбора статистики на флот 150+ машин (без GPO и WSUS)

Интегрируется напрямую в уже спроектированный конвейер из [admin-monitoring.md](admin-monitoring.md) (**клиент → HTTPS Collector / Ingest Proxy → Prometheus / VictoriaMetrics → Grafana**).

### 6.1. Расписание и локальный контракт
- **Периодичность:** проверка безопасности запускается **через 60 с после старта** приложения и далее **раз в 6 часов** (плюс ручной запуск кнопкой «Проверить сейчас» во вкладке «Защита»). Никакой нагрузки на 15-минутные сетевые циклы.
- **Локальный API (`127.0.0.1:5151`, ADR 0005):**
  - В `/api/state` добавляется необязательное поле `security` (`#[serde(default)]` — 100% обратная совместимость).
  - `POST /api/security/check` (требует `X-Domini-VPN-Monitor: 1`) — внеплановая проверка.
  - `POST /api/security/open` (`{"target": "threat|cfa|firewall|bitlocker|updates|apps"}`, с `X-Domini-VPN-Monitor: 1`) — открывает разрешённый белый список системных URI Windows (никакого произвольного запуска команд!).
- **Сводка для Jira:** 1 компактная строка в конце блока машины, например:
  `Защита ПК: ✓ норма · Microsoft Defender (базы 4 ч, скан 2 дн.), CFA вкл, BitLocker C: вкл, Брандмауэр вкл, Windows 11 24H2`.
- **MCP (`domini-vpn-monitor`):**
  - В `vpn_status` — краткое поле `security_summary` (`ok|warn|bad|conflict|partial` + список коротких тегов проблем);
  - Новый инструмент `vpn_security` — возвращает полную структуру `security` (с перечнем проверок, кодом BitLocker, возрастом баз и рекомендациями) для диагностики через AI-агента.

### 6.2. Метрики для Prometheus / Grafana (защита от взрыва кардинальности)

По тому же паттерну `*_info` + `group_left`, что и в [admin-monitoring.md](admin-monitoring.md):

1. **Единственная мета-метрика контекста ИБ (`value = 1`):**
   ```promql
   vpnmon_security_info{
     user="<ad_login>",
     av_vendor="<defender|kaspersky|drweb|pro32|nano|eset|bitdefender|norton|avast|malwarebytes|other|none>",
     av_mode="<active|passive_only|conflict|off|unknown>",
     os_ver="<win11_24h2|win10_22h2|other>"
   } == 1
   ```
   Collector Proxy нормализует `av_vendor` и `os_ver` по жёсткому allowlist — никаких произвольных строк и взрыва серий.

2. **Числовые gauge-метрики — только со стабильной меткой `{user}`:**

| Метрика | Значения | Что означает |
|---|---|---|
| `vpnmon_sec_status{user}` | `0` ok, `1` warn, `2` bad, `3` conflict, `-1` partial | Итоговый статус защиты ПК |
| `vpnmon_sec_av_enabled{user}` | `1` / `0` | Есть хотя бы один активный AV в WSC |
| `vpnmon_sec_av_active_count{user}` | `0`, `1`, `2+` | Число одновременно активных AV (≥ 2 = конфликт) |
| `vpnmon_sec_sig_uptodate{user}` | `1` / `0` | Базы актуальны (из WSC — есть для **всех** AV) |
| `vpnmon_sec_sig_age_hours{user}` | `>= 0` или `-1` | Возраст баз в часах (`-1`, если сторонний AV не отдаёт) |
| `vpnmon_sec_last_scan_days{user}` | `>= 0` или `-1` | Дней с последнего сканирования (`-1`, если недоступно) |
| `vpnmon_sec_ransomware_mode{user}` | `0` off, `1` block, `2` audit, `3` third_party, `-1` unknown | Защита от вымогателей |
| `vpnmon_sec_bitlocker_c{user}` | `0..8` | Сырой код `System.Volume.BitLockerProtection` для `C:` (`1` = защищён) |
| `vpnmon_sec_firewall_ok{user}` | `1` / `0` | Брандмауэр Windows (или сторонний FW) активен |
| `vpnmon_sec_wu_age_days{user}` | `>= 0` или `-1` | Дней с последнего накопительного обновления Windows |
| `vpnmon_sec_reboot_pending{user}` | `1` / `0` | Ожидается перезагрузка для установки обновлений |
| `vpnmon_sec_uac_enabled{user}` | `1` / `0` | Включён ли UAC (`EnableLUA == 1`) |

### 6.3. Дашборд Grafana «Гигиена парка 150+ ПК» и прозрачность для сотрудника

- **Плитки на дашборде:**
  - Доля защищённых ПК (`ok` / `warn` / `bad`) среди активных за последние 7 дней (TTL на стороне Collector Proxy — 7 дней для ИБ-среза, чтобы не терять сотрудников в отпуске, но отсекать уволенных);
  - Распределение по антивирусам (`count by (av_vendor) (vpnmon_security_info)`) в разрезе `country` (`RU` vs мир через `group_left` с `vpnmon_client_info`);
  - Доля ПК с зашифрованным диском `C:` (`vpnmon_sec_bitlocker_c == 1`);
  - Доля ПК с выключенным AV (`vpnmon_sec_av_enabled == 0`) или устаревшими базами (`vpnmon_sec_sig_uptodate == 0`);
  - Доля ПК с необновлённой Windows > 60 дней.
- **Массовые алерты (без спама по одиночным машинам, кроме критического «AV выкл > 3 дней» в сводке):**
  - Выросло число ПК с устаревшими базами (≥ 15% парка) — возможна блокировка обновлений на VPN/провайдере;
  - Еженедельный дайджест ИБ для админов: топ причин (например, «24 ПК без BitLocker C:, 7 ПК с выключенным CFA, 3 ПК с устаревшим Windows»).
- **Чего НИКОГДА не отправляем:** пути файлов и папок (в т.ч. `ProtectedFolders` и `pathToSignedProductExe`), список установленных программ, названия угроз, серийные номера дисков, ключи восстановления BitLocker, локальные IP, SSID Wi-Fi.
- **Прозрачность для сотрудника:** во вкладке «Защита» есть раскрываемый блок **«Что увидят админы»**, показывающий ровно тот компактный JSON, который уйдёт при включённой телеметрии (или статус «Отправка админам сейчас выключена — данные только на вашем ПК»).

---

## 7. Поэтапный план внедрения

1. **Этап 1 — Локальный MVP (без прав админа, без сервера):**
   - Модуль `app/src/security.rs` (чистая модель `evaluate_security` + unit-тесты + сборщики: WMI `SecurityCenter2`, WMI+реестр Defender/CFA, COM `IShellItem2` BitLocker, COM/реестр Firewall, WU + Pending Reboot + UAC).
   - UI: компактный индикатор в `flyout.html` (выбранный заказчиком вариант A или B) + новая вкладка «Защита» в `index.html` с 1-клик кнопками починки и блоком «Что увидят админы».
   - Интеграция в `/api/state`, сводку Jira и MCP (`vpn_status` + `vpn_security`).
2. **Этап 2 — Телеметрия на флот 150+ ПК:**
   - Подключение `vpnmon_sec_*` и `vpnmon_security_info` в JSON-payload существующего Collector / Ingest Proxy из [admin-monitoring.md](admin-monitoring.md).
   - Дашборд Grafana «Гигиена парка» + еженедельная сводка для админов.
3. **Этап 3 — Расширенные адаптеры под топ AV (опционально):**
   - Read-only парсинг точной версии баз ESET (`CurrentVersion\Info`) и статуса Kaspersky (где доступно без админа) — только если по итогам Этапа 2 окажется, что флагов WSC недостаточно.

---

## 8. Вопросы к заказчику перед реализацией (выбор в прототипе)

1. **Показ в меню трея (372 px):**
   - **Вариант A (рекомендую):** компактный чип-щит в контекстной строке под вердиктом (в норме почти незаметен, при `warn`/`bad` подсвечивается и по клику открывает вкладку «Защита»). Не увеличивает высоту меню.
   - **Вариант B:** отдельная мини-строка «Защита ПК» с иконкой и кратким итогом + раскрытие 4 пунктов прямо в меню трея.
2. **Строгость оценки BitLocker на `C:`:**
   - **Рекомендую:** для ноутбуков/удалённых машин считать выключенный BitLocker (`2`) **красным риском** (`bad`), а «ожидает активации» (`8`) и «приостановлен» (`5`) — **жёлтым** (`warn`). Альтернатива: сделать BitLocker жёлтым для всех, если у многих стационарные домашние ПК без TPM.
3. **Строгость Controlled Folder Access (при Microsoft Defender):**
   - **Рекомендую:** выключенный CFA (`0`) — **жёлтый** (`warn`) с подсказкой для разработчиков/художников (чтобы не ломать Unity/Photoshop); режим аудита (`2`) — **зелёный** (`ok`) с пометкой «аудит».
4. **Блок «Рекомендуемые антивирусы (РФ / Мир)» во вкладке «Защита»:**
   - **Рекомендую:** показывать компактной сворачиваемой памяткой внизу вкладки «Защита» (а при `sec_bad` «антивирус выключен» — раскрывать автоматически), чтобы сотрудники в РФ и за рубежом не искали, что можно безопасно поставить и оплатить.
