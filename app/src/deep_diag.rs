//! Глубокая диагностика VPN-клиентов (`Happ`, `OpenVPN Connect`, `OpenVPN GUI`) и системного слоя Windows (v0.18.0, #57).
//!
//! Два уровня:
//! - **Уровень 1 (пассивный сбор в `domini_vpn_*.zip` по умолчанию, без UAC):**
//!   - `diagnostics/network_stack.json`: маршруты IPv4, метрики/MTU, DNS адаптеров, правила NRPT (`HKLM\...\DnsPolicyConfig`),
//!     счётчики `GetIfTable`, дерево процессов VPN с PID и временем старта.
//!   - `diagnostics/windows_events.json`: фильтр Windows Event Log за 24–48 ч (`System`, `Application`, `NetworkProfile`,
//!     `WLAN-AutoConfig`, `NCSI`, и `DNS-Client/Operational` если включён) с явным статусом доступа каждого канала.
//!   - `diagnostics/incidents_ring.json`: кольцевой буфер 5 последних снимков именно в момент обрыва VPN (`NoVpn`/`vpn_stall`).
//!   - `logs/clients/*`: санитизированные хвосты (≤ 150 КБ/файл) `happd.log`, `OpenVPN Connect agent.log`/`openvpn.log`,
//!     `OpenVPN GUI *.log` + безопасные метаданные (строго без `subs.db`, ключей `.ovpn`, сертификатов и паролей).
//! - **Уровень 2 (опциональный режим «Расширенная диагностика» 3 ч / 24 ч / до выключения):**
//!   - локальный «чёрный ящик» `logs/deep-trace.jsonl` (раз в 5 с — только дельты PID/адаптеров/маршрутов/NRPT, без сети);
//!   - безопасное включение `log_append = 1` + `verb 4` в OpenVPN GUI с SHA-256 бэкапом и атомарным откатом;
//!   - опциональное включение `log.level = "debug"` в Happ (с предупреждением и маскированием внешних доменов);
//!   - автоматическое отключение по таймеру, откат конфигов и (если включено) авто-отправка пакета в Jira Service Desk.
//! - **Сисадминский снимок (UAC):** разовый запуск по кнопке в `#admin` (`netsh wfp show filters`, `happ-diag.exe`, DNS-Client).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

pub const MAX_CLIENT_LOG_BYTES: usize = 150 * 1024;
pub const MAX_INCIDENTS_RING: usize = 5;
pub const TRACE_RETENTION_MS: i64 = 7 * 86_400_000;
pub const TRACE_FILE: &str = "deep-trace.jsonl";
pub const INCIDENTS_RING_FILE: &str = "incidents_ring.json";
pub const BACKUP_FILE: &str = "deep_diag_backup.json";
pub const UAC_SNAPSHOT_FILE: &str = "uac_snapshot.json";

fn d_true() -> bool {
    true
}
fn d_dur_hours() -> u32 {
    24
}

/// Настройки и текущее состояние режима «Расширенная диагностика» в `user.json` (обратно совместимо).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeepDiagPrefs {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub started_at_ms: i64,
    /// Момент автоотключения (мс UNIX). `None` = до ручного выключения.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<i64>,
    /// Выбранный срок в часах: `3`, `24` или `0` (до выключения).
    #[serde(default = "d_dur_hours")]
    pub duration_hours: u32,
    /// Автоматически отправить пакет диагностики в Jira Service Desk по истечении таймера.
    #[serde(default = "d_true")]
    pub auto_send_ticket: bool,
    /// OpenVPN GUI: выставлять `log_append = 1` и `verb 4` с бэкапом и откатом.
    #[serde(default = "d_true")]
    pub ovpn_gui_verbose: bool,
    /// Happ: пробовать включить `log.level = "debug"` (с предупреждением и маскированием внешних доменов).
    #[serde(default)]
    pub happ_debug: bool,
    /// Маскировать внешние домены (кроме корпоративных и целей из `settings.json`) как `[ext-domain]`.
    #[serde(default = "d_true")]
    pub mask_external_domains: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_auto_ticket_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_auto_ticket_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rollback_note: Option<String>,
}

impl Default for DeepDiagPrefs {
    fn default() -> Self {
        Self {
            enabled: false,
            started_at_ms: 0,
            until_ms: None,
            duration_hours: d_dur_hours(),
            auto_send_ticket: true,
            ovpn_gui_verbose: true,
            happ_debug: false,
            mask_external_domains: true,
            last_auto_ticket_key: None,
            last_auto_ticket_url: None,
            last_rollback_note: None,
        }
    }
}

impl DeepDiagPrefs {
    pub fn remaining_ms(&self, now_ms: i64) -> Option<i64> {
        if !self.enabled {
            return None;
        }
        self.until_ms.map(|u| (u - now_ms).max(0))
    }

    pub fn is_expired(&self, now_ms: i64) -> bool {
        self.enabled && self.until_ms.is_some_and(|u| now_ms >= u)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteEntry {
    pub destination: String,
    pub prefix_len: u8,
    pub next_hop: String,
    pub interface: String,
    pub if_index: u32,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IfaceMetrics {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub vpn_like: bool,
    pub up: bool,
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    pub in_octets: u64,
    pub out_octets: u64,
    pub in_errors: u64,
    pub out_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NrptRule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnProcessInfo {
    pub name: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listening_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NetworkStackSnapshot {
    pub captured_at_ms: i64,
    #[serde(default)]
    pub routes: Vec<RouteEntry>,
    #[serde(default)]
    pub interfaces: Vec<IfaceMetrics>,
    #[serde(default)]
    pub nrpt_rules: Vec<NrptRule>,
    #[serde(default)]
    pub vpn_processes: Vec<VpnProcessInfo>,
    #[serde(default)]
    pub conflicts: Vec<String>,
}

/// Чистый детектор конфликтов сетевого стека (NRPT OpenVPN при Happ, ≥ 2 семейства VPN-процессов).
pub fn detect_stack_conflicts(
    nrpt: &[NrptRule],
    procs: &[VpnProcessInfo],
    ifaces: &[IfaceMetrics],
) -> Vec<String> {
    let mut out = Vec::new();
    let has_happ = procs.iter().any(|p| {
        let l = p.name.to_ascii_lowercase();
        l == "happ.exe" || l == "happd.exe" || l == "xray.exe"
    }) || ifaces.iter().any(|i| {
        let l = i.name.to_ascii_lowercase();
        l.contains("happ") || l.contains("sing-tun")
    });
    let ovpn_nrpt: Vec<&str> = nrpt
        .iter()
        .filter(|r| r.id.to_ascii_lowercase().contains("openvpn"))
        .map(|r| r.id.as_str())
        .collect();
    if has_happ && !ovpn_nrpt.is_empty() {
        out.push(format!(
            "Активно правило NRPT OpenVPN ({}) при наличии Happ — возможен конфликт DNS/WFP.",
            ovpn_nrpt.join(", ")
        ));
    }
    let mut fams: Vec<&'static str> = Vec::new();
    let mut add = |f: &'static str| {
        if !fams.contains(&f) {
            fams.push(f);
        }
    };
    for p in procs {
        let l = p.name.to_ascii_lowercase();
        // Фоновые Windows-службы (happd.exe, agent_ovpnconnect.exe, ovpnhelper_service.exe,
        // openvpnserv.exe, amneziavpn-service.exe) работают постоянно при выключенном клиенте
        // и сами по себе не создают конфликта маршрутов.
        if l == "happ.exe" || l == "xray.exe" || l == "sing-box.exe" || l == "tun2proxy-bin.exe" {
            add("Happ");
        } else if l == "openvpnconnect.exe" {
            add("OpenVPN Connect");
        } else if l == "openvpn-gui.exe" || l == "openvpn.exe" {
            add("OpenVPN GUI");
        } else if l == "amneziavpn.exe" {
            add("AmneziaVPN");
        } else if l == "outline.exe" {
            add("Outline");
        } else if l == "wireguard.exe" {
            add("WireGuard");
        }
    }
    for iface in ifaces.iter().filter(|i| i.up && i.vpn_like) {
        let l = format!("{} {}", iface.name, iface.description).to_ascii_lowercase();
        if l.contains("happ") || l.contains("sing-tun") {
            add("Happ");
        } else if l.contains("openvpn connect") || l.contains("data channel offload") {
            add("OpenVPN Connect");
        } else if l.contains("amnezia") {
            add("AmneziaVPN");
        } else if l.contains("wireguard") {
            add("WireGuard");
        }
    }
    if fams.len() >= 2 {
        out.push(format!(
            "Одновременно запущены {} семейства VPN-процессов: {}.",
            fams.len(),
            fams.join(", ")
        ));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelStatus {
    pub channel: String,
    /// `ok` | `access_denied` | `disabled` | `error`
    pub status: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WinEventEntry {
    pub time: String,
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct WindowsEventsSnapshot {
    pub captured_at_ms: i64,
    pub hours: u32,
    #[serde(default)]
    pub channels: Vec<ChannelStatus>,
    #[serde(default)]
    pub events: Vec<WinEventEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientLogFile {
    pub bundle_path: String,
    pub client: String,
    pub source_hint: String,
    pub bytes: usize,
    pub truncated: bool,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientLogsBundle {
    pub captured_at_ms: i64,
    pub mask_external_domains: bool,
    #[serde(default)]
    pub files: Vec<ClientLogFile>,
    #[serde(default)]
    pub happ_meta: Value,
    #[serde(default)]
    pub ovpn_connect_meta: Value,
    #[serde(default)]
    pub ovpn_gui_meta: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentSnapshot {
    pub at_ms: i64,
    pub reason: String,
    pub badge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_client: Option<String>,
    pub network_stack: NetworkStackSnapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_tails: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceDelta {
    pub at_ms: i64,
    /// `vpn_pid` | `adapter` | `route` | `nrpt` | `power` | `mode`
    pub kind: String,
    /// `info` | `warn` | `bad`
    pub severity: String,
    pub source: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OvpnBackupEntry {
    pub path: String,
    pub backup_path: String,
    pub patched_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeepDiagBackup {
    #[serde(default)]
    pub created_at_ms: i64,
    /// Прежнее значение `HKCU\Software\OpenVPN-GUI\log_append` (`Some(None)` = ключа не было, `None` = не трогали).
    #[serde(default)]
    pub ovpn_gui_log_append_prev: Option<Option<String>>,
    #[serde(default)]
    pub ovpn_files: Vec<OvpnBackupEntry>,
    #[serde(default)]
    pub happ_config_backup: Option<OvpnBackupEntry>,
}

// ============================================================================
// Чистые функции: санитайзинг, дельты «чёрного ящика», патч .ovpn, хеш
// ============================================================================

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Безопасные домены, которые оставляем читаемыми даже при `mask_external_domains = true`.
const ALLOWED_DOMAIN_SUFFIXES: &[&str] = &[
    "dominigames.com",
    "launcherdg.com",
    "localhost",
    "local",
    "localdomain",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "anthropic.com",
    "deepseek.com",
    "gemini.google.com",
    "googleapis.com",
    "lumalabs.ai",
    "midjourney.com",
    "klingai.com",
    "leonardo.ai",
    "z.ai",
    "kimi.com",
    "grok.com",
    "x.ai",
    "cloudflare.com",
    "github.com",
    "githubusercontent.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "openvpn.net",
    "happ.su",
    "ovh.net",
    "ipify.org",
    "ipwho.is",
];

fn is_allowed_domain(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    ALLOWED_DOMAIN_SUFFIXES
        .iter()
        .any(|suf| h == *suf || h.ends_with(&format!(".{suf}")))
}

fn looks_like_domain(tok: &str) -> bool {
    if tok.len() < 4 || tok.len() > 120 || !tok.contains('.') {
        return false;
    }
    // Не IPv4, не версия (1.2.3), не имя файла с типичным расширением кода/логов
    let lower = tok.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    if parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit())) {
        return false;
    }
    let tld = *parts.last().unwrap_or(&"");
    if tld.len() < 2 || tld.len() > 12 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // Исключаем расширения файлов, чтобы не портить `happd.log`, `xray.exe`, `config.json`, `wintun.dll`
    if matches!(
        tld,
        "exe"
            | "dll"
            | "log"
            | "txt"
            | "json"
            | "jsonl"
            | "xml"
            | "zip"
            | "dmp"
            | "ovpn"
            | "bak"
            | "db"
            | "sys"
            | "cfg"
            | "conf"
            | "ini"
            | "ps1"
            | "bat"
            | "cmd"
            | "rs"
            | "py"
            | "js"
            | "css"
            | "html"
            | "crt"
            | "key"
            | "pem"
            | "pfx"
            | "p12"
            | "msi"
    ) {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && !p.starts_with('-')
            && !p.ends_with('-')
            && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn scrub_proxy_uris(line: &str) -> String {
    const SCHEMES: &[&str] = &[
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "ssr://",
        "hysteria2://",
        "hysteria://",
        "tuic://",
        "wireguard://",
    ];
    let mut out = line.to_string();
    for scheme in SCHEMES {
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(pos) = lower.find(scheme) else {
                break;
            };
            let rest = &out[pos + scheme.len()..];
            if rest.starts_with("[REDACTED]") {
                break;
            }
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ',')
                })
                .map(|i| pos + scheme.len() + i)
                .unwrap_or(out.len());
            out.replace_range(pos..end, &format!("{scheme}[REDACTED]"));
        }
    }
    out
}

fn scrub_sensitive_kv(line: &str) -> String {
    let mut out = line.to_string();
    // Authorization: Bearer / Basic ...
    for marker in ["authorization:", "bearer ", "basic "] {
        let lower = out.to_ascii_lowercase();
        if let Some(pos) = lower.find(marker) {
            let after = pos + marker.len();
            let tail = &out[after..];
            let trimmed_start = tail.len() - tail.trim_start().len();
            let val_start = after + trimmed_start;
            let val_rest = &out[val_start..];
            if !val_rest.starts_with("[REDACTED]") {
                // Если это "Authorization: Bearer xxx", захватываем оба токена
                let end = if marker == "authorization:" {
                    val_rest
                        .find(['\r', '\n', ';', '"', '\''])
                        .map(|i| val_start + i)
                        .unwrap_or(out.len())
                } else {
                    val_rest
                        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                        .map(|i| val_start + i)
                        .unwrap_or(out.len())
                };
                if end > val_start {
                    out.replace_range(val_start..end, "[REDACTED]");
                }
            }
        }
    }
    // Query / key=value секреты
    for key in [
        "token=",
        "sub=",
        "key=",
        "pbk=",
        "sid=",
        "uuid=",
        "password=",
        "passwd=",
        "pass=",
        "secret=",
        "auth=",
    ] {
        let mut cursor = 0;
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(rel) = lower[cursor..].find(key) else {
                break;
            };
            let pos = cursor + rel;
            // Убедимся, что перед ключом граница (начало строки или разделитель)
            let boundary = pos == 0
                || !out.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && out.as_bytes()[pos - 1] != b'_';
            let val_start = pos + key.len();
            if !boundary || out[val_start..].starts_with("[REDACTED]") {
                cursor = val_start;
                continue;
            }
            let end = out[val_start..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ';' | ',' | ')' | ']' | '>')
                })
                .map(|i| val_start + i)
                .unwrap_or(out.len());
            out.replace_range(val_start..end, "[REDACTED]");
            cursor = val_start + "[REDACTED]".len();
        }
    }
    out
}

fn scrub_subscription_urls(line: &str) -> String {
    let mut out = line.to_string();
    let lower = out.to_ascii_lowercase();
    if !(lower.contains("sub") || lower.contains("subscription")) {
        return out;
    }
    for scheme in ["https://", "http://"] {
        let mut cursor = 0;
        loop {
            let l = out.to_ascii_lowercase();
            let Some(rel) = l[cursor..].find(scheme) else {
                break;
            };
            let pos = cursor + rel;
            let rest = &out[pos + scheme.len()..];
            if rest.starts_with("[REDACTED]") {
                cursor = pos + scheme.len() + "[REDACTED]".len();
                continue;
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
                .map(|i| pos + scheme.len() + i)
                .unwrap_or(out.len());
            out.replace_range(pos..end, &format!("{scheme}[REDACTED]"));
            cursor = pos + scheme.len() + "[REDACTED]".len();
        }
    }
    out
}

fn mask_external_domains_in_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'-' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'.')
            {
                i += 1;
            }
            let tok = &line[start..i];
            let trimmed = tok.trim_matches('.');
            if looks_like_domain(trimmed) && !is_allowed_domain(trimmed) {
                let lead = &tok[..tok.len() - tok.trim_start_matches('.').len()];
                let trail = &tok[tok.trim_end_matches('.').len()..];
                out.push_str(lead);
                out.push_str("[ext-domain]");
                out.push_str(trail);
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Чистая функция санитайзинга лога VPN-клиента: обрезка хвоста до `max_bytes`, вырезание PEM/подписок/токенов,
/// опциональное маскирование внешних доменов (`[ext-domain]`). Возвращает `(текст, был_ли_обрезан)`.
pub fn sanitize_client_log(
    raw: &str,
    max_bytes: usize,
    mask_external_domains: bool,
) -> (String, bool) {
    let (slice, truncated) = if max_bytes > 0 && raw.len() > max_bytes {
        let mut start = raw.len() - max_bytes;
        while start < raw.len() && !raw.is_char_boundary(start) {
            start += 1;
        }
        // Выравниваем по началу следующей полной строки
        if let Some(nl) = raw[start..].find('\n') {
            start += nl + 1;
        }
        (&raw[start..], true)
    } else {
        (raw, false)
    };

    let mut out = String::with_capacity(slice.len().min(max_bytes + 256));
    let mut in_pem = false;
    for line in slice.lines() {
        if line.contains("-----BEGIN ") {
            in_pem = true;
            out.push_str("[REDACTED PEM BLOCK]\n");
            continue;
        }
        if in_pem {
            if line.contains("-----END ") {
                in_pem = false;
            }
            continue;
        }
        let mut clean = scrub_proxy_uris(line);
        clean = scrub_sensitive_kv(&clean);
        clean = scrub_subscription_urls(&clean);
        if mask_external_domains {
            clean = mask_external_domains_in_line(&clean);
        }
        out.push_str(&clean);
        out.push('\n');
    }
    (out, truncated)
}

/// Безопасный патч `.ovpn` для OpenVPN GUI: гарантирует `verb >= 4` с маркером для последующего отката.
pub fn patch_ovpn_verb(content: &str) -> (String, bool) {
    let nl = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut lines: Vec<String> = Vec::new();
    let mut found_verb = false;
    let mut changed = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some(rest) = trimmed.strip_prefix("verb")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            found_verb = true;
            let level: u32 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(3);
            if level < 4 {
                lines.push("verb 4 # added-by-vpn-monitor-deep-diag".into());
                changed = true;
            } else {
                lines.push(raw_line.to_string());
            }
            continue;
        }
        lines.push(raw_line.to_string());
    }
    if !found_verb {
        lines.push("verb 4 # added-by-vpn-monitor-deep-diag".into());
        changed = true;
    }
    let mut out = lines.join(nl);
    if content.ends_with('\n') || changed {
        out.push_str(nl);
    }
    (out, changed)
}

/// Вычисляет дельты между двумя снимками сетевого стека (сердце «чёрного ящика» `deep-trace.jsonl`).
pub fn diff_network_stacks(
    prev: &NetworkStackSnapshot,
    cur: &NetworkStackSnapshot,
    now_ms: i64,
) -> Vec<TraceDelta> {
    let mut out = Vec::new();

    // 1. Процессы VPN (появление, исчезновение, перезапуск со сменой PID)
    let prev_procs: BTreeMap<String, BTreeSet<u32>> = {
        let mut m: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        for p in &prev.vpn_processes {
            m.entry(p.name.to_ascii_lowercase())
                .or_default()
                .insert(p.pid);
        }
        m
    };
    let cur_procs: BTreeMap<String, BTreeSet<u32>> = {
        let mut m: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        for p in &cur.vpn_processes {
            m.entry(p.name.to_ascii_lowercase())
                .or_default()
                .insert(p.pid);
        }
        m
    };
    let all_names: BTreeSet<&String> = prev_procs.keys().chain(cur_procs.keys()).collect();
    for nm in all_names {
        let a = prev_procs.get(nm);
        let b = cur_procs.get(nm);
        if a == b {
            continue;
        }
        match (a, b) {
            (Some(pa), None) => out.push(TraceDelta {
                at_ms: now_ms,
                kind: "vpn_pid".into(),
                severity: "bad".into(),
                source: "Процесс VPN".into(),
                summary: format!("{nm} завершился (были PID {:?})", pa),
            }),
            (None, Some(pb)) => out.push(TraceDelta {
                at_ms: now_ms,
                kind: "vpn_pid".into(),
                severity: "info".into(),
                source: "Процесс VPN".into(),
                summary: format!("{nm} запустился (PID {:?})", pb),
            }),
            (Some(pa), Some(pb)) => out.push(TraceDelta {
                at_ms: now_ms,
                kind: "vpn_pid".into(),
                severity: "warn".into(),
                source: "Процесс VPN".into(),
                summary: format!("{nm} сменил PID: {:?} → {:?}", pa, pb),
            }),
            (None, None) => {}
        }
    }

    // 2. VPN-адаптеры (Up / Down / исчезновение)
    let prev_if: BTreeMap<&str, &IfaceMetrics> = prev
        .interfaces
        .iter()
        .filter(|i| i.vpn_like)
        .map(|i| (i.name.as_str(), i))
        .collect();
    let cur_if: BTreeMap<&str, &IfaceMetrics> = cur
        .interfaces
        .iter()
        .filter(|i| i.vpn_like)
        .map(|i| (i.name.as_str(), i))
        .collect();
    let all_if: BTreeSet<&str> = prev_if.keys().chain(cur_if.keys()).copied().collect();
    for name in all_if {
        match (prev_if.get(name), cur_if.get(name)) {
            (Some(p), None) if p.up => out.push(TraceDelta {
                at_ms: now_ms,
                kind: "adapter".into(),
                severity: "bad".into(),
                source: "Адаптер VPN".into(),
                summary: format!("Адаптер «{name}» исчез"),
            }),
            (None, Some(c)) if c.up => out.push(TraceDelta {
                at_ms: now_ms,
                kind: "adapter".into(),
                severity: "info".into(),
                source: "Адаптер VPN".into(),
                summary: format!("Адаптер «{name}» поднялся ({})", c.ipv4.join(", ")),
            }),
            (Some(p), Some(c)) if p.up != c.up => out.push(TraceDelta {
                at_ms: now_ms,
                kind: "adapter".into(),
                severity: if c.up { "info" } else { "bad" }.into(),
                source: "Адаптер VPN".into(),
                summary: format!(
                    "Адаптер «{name}» перешёл {}",
                    if c.up { "Down → Up" } else { "Up → Down" }
                ),
            }),
            _ => {}
        }
    }

    // 3. Ключевые маршруты (default 0.0.0.0/0, split 0.0.0.0/1, fake-ip 1.2.3.4)
    let key_route = |snap: &NetworkStackSnapshot, dst: &str, pfx: u8| -> Option<String> {
        snap.routes
            .iter()
            .filter(|r| r.destination == dst && r.prefix_len == pfx)
            .min_by_key(|r| r.metric)
            .map(|r| format!("{} (metric {})", r.interface, r.metric))
    };
    for (dst, pfx, label) in [
        ("0.0.0.0", 0u8, "default 0.0.0.0/0"),
        ("0.0.0.0", 1u8, "VPN split 0.0.0.0/1"),
        ("1.2.3.4", 32u8, "fake-ip 1.2.3.4/32"),
    ] {
        let a = key_route(prev, dst, pfx);
        let b = key_route(cur, dst, pfx);
        if a != b {
            out.push(TraceDelta {
                at_ms: now_ms,
                kind: "route".into(),
                severity: "warn".into(),
                source: "Маршруты".into(),
                summary: format!(
                    "Маршрут {label}: {} → {}",
                    a.as_deref().unwrap_or("нет"),
                    b.as_deref().unwrap_or("нет")
                ),
            });
        }
    }

    // 4. Правила NRPT (например OpenVPNDNSRouting-*)
    let prev_nrpt: BTreeSet<&str> = prev.nrpt_rules.iter().map(|r| r.id.as_str()).collect();
    let cur_nrpt: BTreeSet<&str> = cur.nrpt_rules.iter().map(|r| r.id.as_str()).collect();
    for added in cur_nrpt.difference(&prev_nrpt) {
        out.push(TraceDelta {
            at_ms: now_ms,
            kind: "nrpt".into(),
            severity: "warn".into(),
            source: "NRPT / DNS".into(),
            summary: format!("Появилось правило NRPT «{added}»"),
        });
    }
    for removed in prev_nrpt.difference(&cur_nrpt) {
        out.push(TraceDelta {
            at_ms: now_ms,
            kind: "nrpt".into(),
            severity: "info".into(),
            source: "NRPT / DNS".into(),
            summary: format!("Удалено правило NRPT «{removed}»"),
        });
    }

    out
}

// ============================================================================
// Хранение на диске: кольцевой буфер инцидентов и журнал deep-trace.jsonl
// ============================================================================

pub fn load_incidents_ring(dir: &Path) -> Vec<IncidentSnapshot> {
    let p = dir.join(INCIDENTS_RING_FILE);
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<IncidentSnapshot>>(&s).ok())
        .unwrap_or_default()
}

pub fn record_incident_snapshot(
    dir: &Path,
    reason: &str,
    badge: &str,
    vpn_client: Option<String>,
    network_stack: NetworkStackSnapshot,
    client_tails: Vec<(String, String)>,
) {
    let mut ring = load_incidents_ring(dir);
    let now_ms = crate::metrics::now_ms();
    // Не плодим дубли чаще раза в 60 с по той же причине
    if ring
        .last()
        .is_some_and(|last| last.reason == reason && (now_ms - last.at_ms).abs() < 60_000)
    {
        return;
    }
    ring.push(IncidentSnapshot {
        at_ms: now_ms,
        reason: reason.to_string(),
        badge: badge.to_string(),
        vpn_client,
        network_stack,
        client_tails,
    });
    if ring.len() > MAX_INCIDENTS_RING {
        let drop_n = ring.len() - MAX_INCIDENTS_RING;
        ring.drain(0..drop_n);
    }
    if let Ok(json) = serde_json::to_string_pretty(&ring) {
        let _ = std::fs::write(dir.join(INCIDENTS_RING_FILE), json);
    }
}

pub fn append_trace_deltas(dir: &Path, deltas: &[TraceDelta]) {
    if deltas.is_empty() {
        return;
    }
    use std::io::Write;
    let p = dir.join(TRACE_FILE);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
    {
        for d in deltas {
            if let Ok(line) = serde_json::to_string(d) {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

pub fn prune_old_trace(dir: &Path, now_ms: i64) {
    let p = dir.join(TRACE_FILE);
    let Ok(meta) = std::fs::metadata(&p) else {
        return;
    };
    let cutoff = now_ms - TRACE_RETENTION_MS;
    if meta.len() > 2 * 1024 * 1024 {
        // Ограничиваем файл хвостом в 512 КБ
        if let Ok(txt) = std::fs::read_to_string(&p) {
            let kept: Vec<&str> = txt
                .lines()
                .filter(|l| {
                    serde_json::from_str::<TraceDelta>(l)
                        .ok()
                        .is_some_and(|d| d.at_ms >= cutoff)
                })
                .collect();
            let _ = std::fs::write(&p, kept.join("\n") + "\n");
        }
    }
}

pub fn trace_stats(dir: &Path) -> (usize, u64) {
    let p = dir.join(TRACE_FILE);
    let Ok(meta) = std::fs::metadata(&p) else {
        return (0, 0);
    };
    let bytes = meta.len();
    let count = std::fs::read_to_string(&p)
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);
    (count, bytes)
}

pub fn load_trace_tail(dir: &Path, max_lines: usize) -> Vec<TraceDelta> {
    let p = dir.join(TRACE_FILE);
    let Ok(txt) = std::fs::read_to_string(&p) else {
        return vec![];
    };
    let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..]
        .iter()
        .filter_map(|l| serde_json::from_str::<TraceDelta>(l).ok())
        .collect()
}

// ============================================================================
// Сбор данных Уровня 1 (Windows + кроссплатформенные заглушки)
// ============================================================================

#[cfg(not(windows))]
pub fn collect_network_stack() -> NetworkStackSnapshot {
    NetworkStackSnapshot {
        captured_at_ms: crate::metrics::now_ms(),
        ..Default::default()
    }
}

#[cfg(not(windows))]
pub fn collect_windows_events(hours: u32) -> WindowsEventsSnapshot {
    WindowsEventsSnapshot {
        captured_at_ms: crate::metrics::now_ms(),
        hours,
        ..Default::default()
    }
}

#[cfg(not(windows))]
pub fn collect_client_logs(mask_external_domains: bool) -> ClientLogsBundle {
    ClientLogsBundle {
        captured_at_ms: crate::metrics::now_ms(),
        mask_external_domains,
        ..Default::default()
    }
}

#[cfg(not(windows))]
pub fn apply_client_overrides(_dir: &Path, _cfg: &DeepDiagPrefs) -> Vec<String> {
    vec![]
}

#[cfg(not(windows))]
pub fn rollback_client_overrides(_dir: &Path) -> String {
    "Нет изменений для отката.".into()
}

#[cfg(not(windows))]
pub fn run_uac_snapshot(_dir: &Path) -> Result<Value, String> {
    Err("Сисадминский снимок (UAC) доступен только на Windows.".into())
}

#[cfg(windows)]
fn env_join(var: &str, rel: &str) -> Option<PathBuf> {
    let base = std::env::var(var).ok()?;
    let b = base.trim();
    if b.is_empty() {
        return None;
    }
    Some(PathBuf::from(b).join(rel))
}

#[cfg(windows)]
fn collect_nrpt_rules() -> Vec<NrptRule> {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let mut out = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig")
    else {
        return out;
    };
    for sub_name in root.enum_keys().flatten() {
        let Ok(sk) = root.open_subkey(&sub_name) else {
            continue;
        };
        let namespaces: Vec<String> = sk
            .get_value::<Vec<String>, _>("Name")
            .or_else(|_| sk.get_value::<String, _>("Name").map(|s| vec![s]))
            .unwrap_or_default()
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect();
        let dns_raw: String = sk.get_value("GenericDNSServers").unwrap_or_default();
        let dns_servers: Vec<String> = dns_raw
            .split([';', ',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let comment: String = sk.get_value("Comment").unwrap_or_default();
        out.push(NrptRule {
            id: sub_name,
            namespaces,
            dns_servers,
            comment,
        });
    }
    out
}

#[cfg(windows)]
fn filetime_to_unix_ms(ft: windows_sys::Win32::Foundation::FILETIME) -> Option<i64> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ticks < EPOCH_DIFF_100NS {
        return None;
    }
    Some(((ticks - EPOCH_DIFF_100NS) / 10_000) as i64)
}

#[cfg(windows)]
fn collect_vpn_processes() -> Vec<VpnProcessInfo> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const WATCH_PROCS: &[&str] = &[
        "happ.exe",
        "happd.exe",
        "xray.exe",
        "sing-box.exe",
        "tun2proxy-bin.exe",
        "openvpnconnect.exe",
        "agent_ovpnconnect.exe",
        "ovpnhelper_service.exe",
        "ovpn_system_service.exe",
        "openvpn-gui.exe",
        "openvpn.exe",
        "openvpnserv.exe",
        "amneziavpn.exe",
        "amneziavpn-service.exe",
        "outline.exe",
        "wireguard.exe",
    ];

    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let end = pe
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pe.szExeFile.len());
            let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
            let low = name.to_ascii_lowercase();
            if WATCH_PROCS.contains(&low.as_str()) {
                let pid = pe.th32ProcessID;
                let mut started_at_ms = None;
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !h.is_null() {
                    let mut ct: FILETIME = unsafe { std::mem::zeroed() };
                    let mut et: FILETIME = unsafe { std::mem::zeroed() };
                    let mut kt: FILETIME = unsafe { std::mem::zeroed() };
                    let mut ut: FILETIME = unsafe { std::mem::zeroed() };
                    if unsafe { GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) } != 0 {
                        started_at_ms = filetime_to_unix_ms(ct);
                    }
                    unsafe { CloseHandle(h) };
                }
                out.push(VpnProcessInfo {
                    name,
                    pid,
                    started_at_ms,
                    listening_ports: vec![],
                });
            }
            if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.pid.cmp(&b.pid)));
    out
}

#[cfg(windows)]
fn collect_interfaces_and_routes() -> (Vec<IfaceMetrics>, Vec<RouteEntry>) {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIfTable, GetIpForwardTable,
        IP_ADAPTER_ADDRESSES_LH, MIB_IFTABLE, MIB_IPFORWARDTABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    // 1. Счётчики пакетов/ошибок из GetIfTable
    let mut stats: BTreeMap<u32, (u64, u64, u64, u64, u32)> = BTreeMap::new();
    let mut sz: u32 = 0;
    unsafe { GetIfTable(std::ptr::null_mut(), &mut sz, 0) };
    if sz > 0 && sz < 4 * 1024 * 1024 {
        let mut buf = vec![0u8; sz as usize];
        if unsafe { GetIfTable(buf.as_mut_ptr() as *mut MIB_IFTABLE, &mut sz, 0) } == 0 {
            let tbl = unsafe { &*(buf.as_ptr() as *const MIB_IFTABLE) };
            let n = tbl.dwNumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), n) };
            for r in rows {
                stats.insert(
                    r.dwIndex,
                    (
                        r.dwInOctets as u64,
                        r.dwOutOctets as u64,
                        r.dwInErrors as u64,
                        r.dwOutErrors as u64,
                        r.dwMtu,
                    ),
                );
            }
        }
    }

    // 2. Адаптеры + DNS-серверы (БЕЗ GAA_FLAG_SKIP_DNS_SERVER!)
    let mut ifaces = Vec::new();
    let mut idx_to_name: BTreeMap<u32, String> = BTreeMap::new();
    let mut len: u32 = 32 * 1024;
    let mut buf = vec![0u8; len as usize];
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW && len < 8 * 1024 * 1024 {
        buf.resize(len as usize, 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut len,
            )
        };
    }
    if rc == 0 {
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = unsafe { &*cur };
            let idx = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let name = unsafe { wide_ptr(a.FriendlyName) };
            let desc = unsafe { wide_ptr(a.Description) };
            let up = a.OperStatus == 1; // IfOperStatusUp
            let mut ipv4 = Vec::new();
            let mut ua = a.FirstUnicastAddress;
            while !ua.is_null() {
                let u = unsafe { &*ua };
                if !u.Address.lpSockaddr.is_null() {
                    let sa = unsafe { &*(u.Address.lpSockaddr as *const SOCKADDR_IN) };
                    if sa.sin_family == AF_INET {
                        let ip = Ipv4Addr::from(u32::from_be(unsafe { sa.sin_addr.S_un.S_addr }));
                        ipv4.push(ip.to_string());
                    }
                }
                ua = u.Next;
            }
            let mut dns_servers = Vec::new();
            let mut da = a.FirstDnsServerAddress;
            while !da.is_null() {
                let d = unsafe { &*da };
                if !d.Address.lpSockaddr.is_null() {
                    let sa = unsafe { &*(d.Address.lpSockaddr as *const SOCKADDR_IN) };
                    if sa.sin_family == AF_INET {
                        let ip = Ipv4Addr::from(u32::from_be(unsafe { sa.sin_addr.S_un.S_addr }));
                        let s = ip.to_string();
                        if !dns_servers.contains(&s) {
                            dns_servers.push(s);
                        }
                    }
                }
                da = d.Next;
            }
            let low = format!("{name} {desc}").to_ascii_lowercase();
            let vpn_like = low.contains("tun")
                || low.contains("vpn")
                || low.contains("happ")
                || low.contains("wireguard")
                || low.contains("wintun")
                || low.contains("tap-windows")
                || low.contains("amnezia")
                || low.contains("xray")
                || low.contains("sing-");
            let (in_o, out_o, in_e, out_e, mtu) =
                stats.get(&idx).copied().unwrap_or((0, 0, 0, 0, a.Mtu));
            idx_to_name.insert(idx, name.clone());
            // Пропускаем выключенные loopback/виртуальные шумовые адаптеры
            if up || vpn_like {
                ifaces.push(IfaceMetrics {
                    if_index: idx,
                    name,
                    description: desc,
                    vpn_like,
                    up,
                    mtu,
                    ipv4,
                    dns_servers,
                    in_octets: in_o,
                    out_octets: out_o,
                    in_errors: in_e,
                    out_errors: out_e,
                });
            }
            cur = a.Next;
        }
    }

    // 3. Ключевые маршруты IPv4 из GetIpForwardTable
    let mut routes = Vec::new();
    let mut rsz: u32 = 0;
    unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut rsz, 0) };
    if rsz > 0 && rsz < 4 * 1024 * 1024 {
        let mut rbuf = vec![0u8; rsz as usize];
        if unsafe { GetIpForwardTable(rbuf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE, &mut rsz, 0) }
            == 0
        {
            let tbl = unsafe { &*(rbuf.as_ptr() as *const MIB_IPFORWARDTABLE) };
            let n = tbl.dwNumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), n) };
            for r in rows {
                let dst = Ipv4Addr::from(u32::from_be(r.dwForwardDest));
                let mask = u32::from_be(r.dwForwardMask);
                let pfx = mask.count_ones() as u8;
                let oct = dst.octets();
                let interesting = (dst == Ipv4Addr::UNSPECIFIED && pfx <= 1)
                    || (oct[0] == 128 && oct[1] == 0 && oct[2] == 0 && oct[3] == 0 && pfx == 1)
                    || dst == Ipv4Addr::new(1, 2, 3, 4)
                    || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
                    || (oct[0] == 172 && (16..=31).contains(&oct[1]) && pfx <= 24);
                if !interesting {
                    continue;
                }
                let hop = Ipv4Addr::from(u32::from_be(r.dwForwardNextHop));
                let iface = idx_to_name
                    .get(&r.dwForwardIfIndex)
                    .cloned()
                    .unwrap_or_else(|| format!("if#{}", r.dwForwardIfIndex));
                routes.push(RouteEntry {
                    destination: dst.to_string(),
                    prefix_len: pfx,
                    next_hop: hop.to_string(),
                    interface: iface,
                    if_index: r.dwForwardIfIndex,
                    metric: r.dwForwardMetric1,
                });
            }
        }
    }
    routes.sort_by(|a, b| {
        a.prefix_len
            .cmp(&b.prefix_len)
            .then(a.metric.cmp(&b.metric))
            .then(a.destination.cmp(&b.destination))
    });
    routes.truncate(60);

    (ifaces, routes)
}

#[cfg(windows)]
unsafe fn wide_ptr(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 && len < 512 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Быстрый нативный снимок сетевого стека Windows (без UAC и без PowerShell, < 5 мс).
#[cfg(windows)]
pub fn collect_network_stack() -> NetworkStackSnapshot {
    let (interfaces, routes) = collect_interfaces_and_routes();
    let nrpt_rules = collect_nrpt_rules();
    let vpn_processes = collect_vpn_processes();
    let conflicts = detect_stack_conflicts(&nrpt_rules, &vpn_processes, &interfaces);
    NetworkStackSnapshot {
        captured_at_ms: crate::metrics::now_ms(),
        routes,
        interfaces,
        nrpt_rules,
        vpn_processes,
        conflicts,
    }
}

/// Сбор ключевых событий Windows Event Log за `hours` часов (без UAC; корректно отмечает `access_denied` / `disabled`).
#[cfg(windows)]
pub fn collect_windows_events(hours: u32) -> WindowsEventsSnapshot {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let hours = hours.clamp(1, 72);
    let ps = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddHours(-{hours})
$out = @{{ channels = @(); events = @() }}
$specs = @(
  @{{ ch = 'System'; ids = @(41,42,107,506,507,1,1014,7031,7034); provs = @('Microsoft-Windows-Kernel-Power','Microsoft-Windows-Power-Troubleshooter','Microsoft-Windows-DNS-Client','Service Control Manager') }},
  @{{ ch = 'Application'; ids = @(1000,1001); provs = @('Application Error','Windows Error Reporting','openvpnserv') }},
  @{{ ch = 'Microsoft-Windows-NetworkProfile/Operational'; ids = @(10000,10001,4004); provs = @() }},
  @{{ ch = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; ids = @(8001,8002,8003,4003); provs = @() }},
  @{{ ch = 'Microsoft-Windows-NCSI/Operational'; ids = @(4042); provs = @() }},
  @{{ ch = 'Microsoft-Windows-DNS-Client/Operational'; ids = @(3008,8015); provs = @(); only_if_enabled = $true }}
)
foreach ($sp in $specs) {{
  $ch = $sp.ch
  $st = 'ok'
  $cnt = 0
  try {{
    if ($sp.only_if_enabled) {{
      $meta = Get-WinEvent -ListLog $ch -ErrorAction Stop
      if (-not $meta.IsEnabled) {{
        $out.channels += @{{ channel = $ch; status = 'disabled'; count = 0 }}
        continue
      }}
    }}
    $flt = @{{ LogName = $ch; StartTime = $since; Id = $sp.ids }}
    $evts = @(Get-WinEvent -FilterHashtable $flt -MaxEvents 40 -ErrorAction Stop)
    foreach ($e in $evts) {{
      if ($sp.provs.Count -gt 0 -and ($sp.provs -notcontains $e.ProviderName)) {{ continue }}
      $msg = ([string]$e.Message -replace '\r?\n', ' ').Trim()
      if ($msg.Length -gt 220) {{ $msg = $msg.Substring(0, 217) + '...' }}
      $out.events += @{{
        time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        channel = $ch
        provider = [string]$e.ProviderName
        event_id = [int]$e.Id
        level = [string]$e.LevelDisplayName
        message = $msg
      }}
      $cnt++
    }}
  }} catch {{
    $em = $_.Exception.Message
    if ($em -match 'Unauthorized|Access|Denied|отказано') {{ $st = 'access_denied' }}
    elseif ($em -match 'No events were found|не найдено') {{ $st = 'ok' }}
    else {{ $st = 'error' }}
  }}
  $out.channels += @{{ channel = $ch; status = $st; count = $cnt }}
}}
$out.events = @($out.events | Sort-Object time -Descending | Select-Object -First 80)
$out | ConvertTo-Json -Depth 4 -Compress
"#
    );

    let mut snap = WindowsEventsSnapshot {
        captured_at_ms: crate::metrics::now_ms(),
        hours,
        ..Default::default()
    };
    if let Ok(output) = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &ps,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        && output.status.success()
        && let Ok(txt) = String::from_utf8(output.stdout)
        && let Ok(v) = serde_json::from_str::<Value>(txt.trim())
    {
        if let Some(arr) = v["channels"].as_array() {
            for c in arr {
                snap.channels.push(ChannelStatus {
                    channel: c["channel"].as_str().unwrap_or("").to_string(),
                    status: c["status"].as_str().unwrap_or("error").to_string(),
                    count: c["count"].as_u64().unwrap_or(0) as usize,
                });
            }
        }
        if let Some(arr) = v["events"].as_array() {
            for e in arr {
                snap.events.push(WinEventEntry {
                    time: e["time"].as_str().unwrap_or("").to_string(),
                    channel: e["channel"].as_str().unwrap_or("").to_string(),
                    provider: e["provider"].as_str().unwrap_or("").to_string(),
                    event_id: e["event_id"].as_u64().unwrap_or(0) as u32,
                    level: e["level"].as_str().unwrap_or("").to_string(),
                    message: e["message"].as_str().unwrap_or("").to_string(),
                });
            }
        }
    }
    snap
}

#[cfg(windows)]
fn read_sanitized_tail(
    path: &Path,
    bundle_path: &str,
    client: &str,
    source_hint: &str,
    mask_external_domains: bool,
) -> Option<ClientLogFile> {
    let raw_bytes = std::fs::read(path).ok()?;
    if raw_bytes.is_empty() {
        return None;
    }
    // Читаем максимум 512 КБ хвоста до санитайзинга, затем режем до MAX_CLIENT_LOG_BYTES
    let tail_slice = if raw_bytes.len() > 512 * 1024 {
        &raw_bytes[raw_bytes.len() - 512 * 1024..]
    } else {
        &raw_bytes[..]
    };
    let text = String::from_utf8_lossy(tail_slice);
    let (clean, trunc) = sanitize_client_log(&text, MAX_CLIENT_LOG_BYTES, mask_external_domains);
    let truncated = trunc || raw_bytes.len() > 512 * 1024;
    Some(ClientLogFile {
        bundle_path: bundle_path.to_string(),
        client: client.to_string(),
        source_hint: source_hint.to_string(),
        bytes: clean.len(),
        truncated,
        content: clean,
    })
}

/// Пассивный сбор санитизированных логов и безопасных метаданных Happ, OpenVPN Connect и OpenVPN GUI (без UAC).
#[cfg(windows)]
pub fn collect_client_logs(mask_external_domains: bool) -> ClientLogsBundle {
    use std::os::windows::process::CommandExt;
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut bundle = ClientLogsBundle {
        captured_at_ms: crate::metrics::now_ms(),
        mask_external_domains,
        files: Vec::new(),
        happ_meta: Value::Null,
        ovpn_connect_meta: Value::Null,
        ovpn_gui_meta: Value::Null,
    };

    // --- 1. Happ Desktop ---
    let mut happd_present = false;
    if let Some(p) = env_join("ProgramData", "Happ\\logs\\happd.log")
        && let Some(f) = read_sanitized_tail(
            &p,
            "logs/clients/happ_happd.log",
            "Happ",
            "%ProgramData%\\Happ\\logs\\happd.log",
            mask_external_domains,
        )
    {
        happd_present = true;
        bundle.files.push(f);
    }
    if let Some(p) = env_join("LOCALAPPDATA", "Happ\\logs\\subscription_log.txt")
        && let Some(f) = read_sanitized_tail(
            &p,
            "logs/clients/happ_subscription.log",
            "Happ",
            "%LOCALAPPDATA%\\Happ\\logs\\subscription_log.txt",
            true, // subscription_log всегда жёстко маскируем
        )
    {
        bundle.files.push(f);
    }
    // Список краш-дампов (только имена/размеры/время, сами .dmp никогда не кладём)
    let mut dumps = Vec::new();
    if let Some(ddir) = env_join("LOCALAPPDATA", "Happ\\dumps")
        && let Ok(rd) = std::fs::read_dir(&ddir)
    {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("dmp"))
                && let Ok(m) = e.metadata()
            {
                let mod_ms = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                dumps.push(json!({
                    "name": e.file_name().to_string_lossy(),
                    "bytes": m.len(),
                    "modified_ms": mod_ms,
                }));
            }
        }
    }
    // Безопасная метаинфа из %LOCALAPPDATA%\Happ\config.json (без серверов/ключей; subs.db не читаем!)
    let mut config_meta = Value::Null;
    if let Some(cfg_p) = env_join("LOCALAPPDATA", "Happ\\config.json")
        && let Ok(txt) = std::fs::read_to_string(&cfg_p)
        && let Ok(v) = serde_json::from_str::<Value>(&txt)
    {
        let log_level = v["log"]["level"].as_str().map(String::from);
        let tun = v["inbounds"].as_array().and_then(|arr| {
            arr.iter()
                .find(|ib| ib["type"].as_str() == Some("tun"))
                .map(|ib| {
                    json!({
                        "interface_name": ib["interface_name"],
                        "stack": ib["stack"],
                        "mtu": ib["mtu"],
                        "auto_route": ib["auto_route"],
                        "strict_route": ib["strict_route"],
                    })
                })
        });
        config_meta = json!({ "log_level": log_level, "tun": tun });
    }
    if happd_present || !dumps.is_empty() || !config_meta.is_null() {
        bundle.happ_meta = json!({
            "happd_present": happd_present,
            "dumps": dumps,
            "config_meta": config_meta,
        });
    }

    // --- 2. OpenVPN Connect v3 ---
    for (rel_var, rel_path, bpath, hint) in [
        (
            "ProgramFiles",
            "OpenVPN Connect\\agent.log",
            "logs/clients/openvpn_connect_agent.log",
            "%ProgramFiles%\\OpenVPN Connect\\agent.log",
        ),
        (
            "ProgramFiles",
            "OpenVPN Connect\\ovpnhelper_service.log",
            "logs/clients/openvpn_connect_helper.log",
            "%ProgramFiles%\\OpenVPN Connect\\ovpnhelper_service.log",
        ),
        (
            "APPDATA",
            "OpenVPN Connect\\log\\openvpn.log",
            "logs/clients/openvpn_connect_client.log",
            "%APPDATA%\\OpenVPN Connect\\log\\openvpn.log",
        ),
        (
            "APPDATA",
            "OpenVPN Connect\\log\\latest.log",
            "logs/clients/openvpn_connect_latest.log",
            "%APPDATA%\\OpenVPN Connect\\log\\latest.log",
        ),
    ] {
        if let Some(p) = env_join(rel_var, rel_path)
            && let Some(f) =
                read_sanitized_tail(&p, bpath, "OpenVPN Connect", hint, mask_external_domains)
        {
            bundle.files.push(f);
        }
    }
    // CLI OpenVPNConnect.exe --list-settings (без секретов и без UAC)
    if let Some(cli) = env_join("ProgramFiles", "OpenVPN Connect\\OpenVPNConnect.exe")
        && cli.exists()
        && let Ok(out) = std::process::Command::new(&cli)
            .arg("--list-settings")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        let parsed = serde_json::from_str::<Value>(txt.trim())
            .unwrap_or_else(|_| json!({"raw": txt.chars().take(2048).collect::<String>()}));
        bundle.ovpn_connect_meta = json!({ "settings": parsed });
    }

    // --- 3. OpenVPN GUI ---
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let gui_reg = hkcu.open_subkey("Software\\OpenVPN-GUI").ok();
    let log_dir = gui_reg
        .as_ref()
        .and_then(|k| k.get_value::<String, _>("log_dir").ok())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| env_join("USERPROFILE", "OpenVPN\\log"));
    let config_dir = gui_reg
        .as_ref()
        .and_then(|k| k.get_value::<String, _>("config_dir").ok())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| env_join("USERPROFILE", "OpenVPN\\config"));
    let log_append = gui_reg
        .as_ref()
        .and_then(|k| k.get_value::<String, _>("log_append").ok());
    if let Some(ldir) = &log_dir
        && ldir.exists()
    {
        let mut logs: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(ldir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("log")) {
                    let m = e.metadata().ok()?.modified().ok()?;
                    Some((m, p))
                } else {
                    None
                }
            })
            .collect();
        logs.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, lp) in logs.into_iter().take(2) {
            let fname = lp
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "profile.log".into());
            let safe: String = fname
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            if let Some(f) = read_sanitized_tail(
                &lp,
                &format!("logs/clients/openvpn_gui_{safe}"),
                "OpenVPN GUI",
                &format!("OpenVPN GUI\\{fname}"),
                mask_external_domains,
            ) {
                bundle.files.push(f);
            }
        }
    }
    if gui_reg.is_some() || log_dir.as_ref().is_some_and(|p| p.exists()) {
        bundle.ovpn_gui_meta = json!({
            "log_dir": log_dir.map(|p| p.to_string_lossy().into_owned()),
            "config_dir": config_dir.map(|p| p.to_string_lossy().into_owned()),
            "log_append": log_append,
        });
    }

    bundle
}

// ============================================================================
// Уровень 2: применение и атомарный откат настроек VPN-клиентов (Windows)
// ============================================================================

#[cfg(windows)]
pub fn apply_client_overrides(dir: &Path, cfg: &DeepDiagPrefs) -> Vec<String> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let mut notes = Vec::new();
    let mut backup = DeepDiagBackup {
        created_at_ms: crate::metrics::now_ms(),
        ..Default::default()
    };

    // 1. OpenVPN GUI: log_append = 1 + verb 4 в .ovpn с SHA-256 бэкапом
    if cfg.ovpn_gui_verbose {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey_with_flags(
            "Software\\OpenVPN-GUI",
            winreg::enums::KEY_READ | winreg::enums::KEY_WRITE,
        ) {
            let prev = key.get_value::<String, _>("log_append").ok();
            if prev.as_deref() != Some("1") && key.set_value("log_append", &"1").is_ok() {
                backup.ovpn_gui_log_append_prev = Some(prev);
                notes.push("OpenVPN GUI: включён log_append=1".into());
            }
        }
        let cfg_dir = hkcu
            .open_subkey("Software\\OpenVPN-GUI")
            .ok()
            .and_then(|k| k.get_value::<String, _>("config_dir").ok())
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| env_join("USERPROFILE", "OpenVPN\\config"));
        if let Some(cdir) = cfg_dir
            && cdir.exists()
            && let Ok(rd) = std::fs::read_dir(&cdir)
        {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("ovpn"))
                    && let Ok(raw) = std::fs::read_to_string(&p)
                {
                    let (patched, changed) = patch_ovpn_verb(&raw);
                    if changed {
                        let bak = PathBuf::from(format!("{}.vpnmon.bak", p.display()));
                        if std::fs::write(&bak, raw.as_bytes()).is_ok()
                            && std::fs::write(&p, patched.as_bytes()).is_ok()
                        {
                            backup.ovpn_files.push(OvpnBackupEntry {
                                path: p.to_string_lossy().into_owned(),
                                backup_path: bak.to_string_lossy().into_owned(),
                                patched_sha256: sha256_hex(patched.as_bytes()),
                            });
                            notes.push(format!(
                                "OpenVPN GUI: verb 4 в {} (бэкап сохранён)",
                                e.file_name().to_string_lossy()
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. Happ Desktop: опциональный debug-лог в %LOCALAPPDATA%\Happ\config.json с бэкапом
    if cfg.happ_debug
        && let Some(cfg_p) = env_join("LOCALAPPDATA", "Happ\\config.json")
        && let Ok(raw) = std::fs::read_to_string(&cfg_p)
        && let Ok(mut v) = serde_json::from_str::<Value>(&raw)
    {
        let cur_lvl = v["log"]["level"].as_str().unwrap_or("");
        if cur_lvl != "debug" {
            if !v["log"].is_object() {
                v["log"] = json!({});
            }
            v["log"]["level"] = json!("debug");
            if let Ok(patched) = serde_json::to_string_pretty(&v) {
                let bak = dir.join("happ_config.vpnmon.bak");
                if std::fs::write(&bak, raw.as_bytes()).is_ok()
                    && std::fs::write(&cfg_p, patched.as_bytes()).is_ok()
                {
                    backup.happ_config_backup = Some(OvpnBackupEntry {
                        path: cfg_p.to_string_lossy().into_owned(),
                        backup_path: bak.to_string_lossy().into_owned(),
                        patched_sha256: sha256_hex(patched.as_bytes()),
                    });
                    notes.push("Happ: включён log.level=debug (бэкап сохранён; внешние домены маскируются)".into());
                }
            }
        }
    }

    if let Ok(json) = serde_json::to_string_pretty(&backup) {
        let _ = std::fs::write(dir.join(BACKUP_FILE), json);
    }
    notes
}

#[cfg(windows)]
pub fn rollback_client_overrides(dir: &Path) -> String {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let bp = dir.join(BACKUP_FILE);
    let Ok(raw) = std::fs::read_to_string(&bp) else {
        return "Настройки клиентов не изменялись — откат не требовался.".into();
    };
    let Ok(backup) = serde_json::from_str::<DeepDiagBackup>(&raw) else {
        let _ = std::fs::remove_file(&bp);
        return "Файл бэкапа повреждён — очищен.".into();
    };

    let mut notes = Vec::new();
    if let Some(prev) = backup.ovpn_gui_log_append_prev {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey_with_flags("Software\\OpenVPN-GUI", winreg::enums::KEY_WRITE)
        {
            match prev {
                Some(val) => {
                    if key.set_value("log_append", &val).is_ok() {
                        notes.push(format!("OpenVPN GUI: log_append восстановлен ({val})"));
                    }
                }
                None => {
                    let _ = key.delete_value("log_append");
                    notes.push("OpenVPN GUI: log_append удалён (как было)".into());
                }
            }
        }
    }
    for entry in backup.ovpn_files {
        let p = PathBuf::from(&entry.path);
        let bak = PathBuf::from(&entry.backup_path);
        if let (Ok(cur), Ok(orig)) = (std::fs::read(&p), std::fs::read(&bak)) {
            if sha256_hex(&cur) == entry.patched_sha256 {
                if std::fs::write(&p, orig).is_ok() {
                    notes.push(format!(
                        "OpenVPN GUI: восстановлен {}",
                        p.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    ));
                }
            } else {
                notes.push("OpenVPN GUI: .ovpn был изменён вручную — оставлен как есть".into());
            }
        }
        let _ = std::fs::remove_file(&bak);
    }
    if let Some(entry) = backup.happ_config_backup {
        let p = PathBuf::from(&entry.path);
        let bak = PathBuf::from(&entry.backup_path);
        if let (Ok(cur), Ok(orig)) = (std::fs::read(&p), std::fs::read(&bak)) {
            if sha256_hex(&cur) == entry.patched_sha256 {
                let _ = std::fs::write(&p, orig);
                notes.push("Happ: config.json восстановлен из бэкапа".into());
            } else {
                notes.push(
                    "Happ: config.json уже обновлён самим клиентом — оставлен как есть".into(),
                );
            }
        }
        let _ = std::fs::remove_file(&bak);
    }
    let _ = std::fs::remove_file(&bp);
    if notes.is_empty() {
        "Откат завершён (изменений не требовалось).".into()
    } else {
        notes.join("; ")
    }
}

/// Разовый сисадминский снимок с повышением прав UAC (только по кнопке подтверждённого админа в `#admin`).
#[cfg(windows)]
pub fn run_uac_snapshot(dir: &Path) -> Result<Value, String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;

    let out_json = dir.join(UAC_SNAPSHOT_FILE);
    let _ = std::fs::remove_file(&out_json);
    let ts = crate::metrics::now_ms();
    let tmp = std::env::temp_dir();
    let ps_path = tmp.join(format!("vpnmon_uac_{ts}.ps1"));
    let wfp_xml = tmp.join(format!("vpnmon_wfp_{ts}.xml"));
    let out_str = out_json.to_string_lossy().replace('\'', "''");
    let wfp_str = wfp_xml.to_string_lossy().replace('\'', "''");

    let script = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$res = @{{ captured_at_ms = [int64]((Get-Date).ToUniversalTime() - [datetime]'1970-01-01').TotalMilliseconds; wfp_matches = @(); wfp_total_filters = 0; dns_client_channel = ''; happ_diag = '' }}
try {{
  netsh wfp show filters file='{wfp_str}' | Out-Null
  if (Test-Path '{wfp_str}') {{
    [xml]$x = Get-Content -Path '{wfp_str}' -Raw -Encoding UTF8
    $items = @($x.wfpdiag.filters.item)
    $res.wfp_total_filters = $items.Count
    foreach ($it in $items) {{
      $nm = [string]$it.displayData.name
      $ds = [string]$it.displayData.description
      if ($nm -match 'OpenVPN|Happ|DNS|VPN|Wintun|WireGuard|Amnezia|Block' -or $ds -match 'OpenVPN|Happ|DNS|VPN|Block') {{
        $res.wfp_matches += @{{ name = $nm; desc = $ds; layer = [string]$it.layerKey; action = [string]$it.action.type }}
      }}
    }}
    Remove-Item -Path '{wfp_str}' -Force
  }}
}} catch {{
  $res.wfp_error = $_.Exception.Message
}}
try {{
  $res.dns_client_channel = ((wevtutil gl 'Microsoft-Windows-DNS-Client/Operational') -join "`n")
}} catch {{}}
try {{
  $hd = Join-Path $env:ProgramFiles 'FlyFrogLLC\Happ\happ-diag.exe'
  if (Test-Path $hd) {{
    $res.happ_diag = "found: $hd"
  }} else {{
    $res.happ_diag = 'not_installed'
  }}
}} catch {{}}
$res | ConvertTo-Json -Depth 5 | Set-Content -Path '{out_str}' -Encoding UTF8
"#
    );
    std::fs::write(&ps_path, script.as_bytes())
        .map_err(|e| format!("не записать скрипт UAC: {e}"))?;

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = "powershell.exe\0".encode_utf16().collect();
    let params_s = format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{}\"\0",
        ps_path.display()
    );
    let params: Vec<u16> = params_s.encode_utf16().collect();
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            0, // SW_HIDE
        )
    } as isize;
    if rc <= 32 {
        let _ = std::fs::remove_file(&ps_path);
        return Err("Запрос прав администратора (UAC) отменён или отклонился Windows.".into());
    }

    // Ждём до 25 секунд появления uac_snapshot.json
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
    while std::time::Instant::now() < deadline {
        if out_json.exists()
            && let Ok(txt) = std::fs::read_to_string(&out_json)
            && !txt.trim().is_empty()
            && let Ok(v) = serde_json::from_str::<Value>(txt.trim_start_matches('\u{feff}'))
        {
            let _ = std::fs::remove_file(&ps_path);
            return Ok(v);
        }
        std::thread::sleep(std::time::Duration::from_millis(350));
    }
    let _ = std::fs::remove_file(&ps_path);
    Err("Не дождались завершения UAC-снимка (таймаут 25 с).".into())
}

/// Собирает все доп. файлы Уровня 1 + Уровня 2 для включения в `domini_vpn_*.zip`.
pub fn collect_bundle_extra_files(
    dir: &Path,
    mask_external_domains: bool,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let net_stack = collect_network_stack();
    if let Ok(b) = serde_json::to_vec_pretty(&net_stack) {
        out.push(("diagnostics/network_stack.json".into(), b));
    }
    let win_events = collect_windows_events(48);
    if let Ok(b) = serde_json::to_vec_pretty(&win_events) {
        out.push(("diagnostics/windows_events.json".into(), b));
    }
    let ring = load_incidents_ring(dir);
    if !ring.is_empty()
        && let Ok(b) = serde_json::to_vec_pretty(&ring)
    {
        out.push(("diagnostics/incidents_ring.json".into(), b));
    }
    let clients = collect_client_logs(mask_external_domains);
    for cf in &clients.files {
        if !cf.content.is_empty() {
            out.push((cf.bundle_path.clone(), cf.content.as_bytes().to_vec()));
        }
    }
    let happ_dumps: Vec<String> = clients.happ_meta["dumps"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|d| {
                    let nm = d["name"].as_str()?;
                    let kb = d["bytes"].as_u64().unwrap_or(0) / 1024;
                    Some(format!("{nm} ({kb} КБ)"))
                })
                .collect()
        })
        .unwrap_or_default();
    let meta = json!({
        "captured_at_ms": clients.captured_at_ms,
        "mask_external_domains": clients.mask_external_domains,
        "happ_dumps": happ_dumps,
        "happ": clients.happ_meta,
        "openvpn_connect": clients.ovpn_connect_meta,
        "openvpn_gui": clients.ovpn_gui_meta,
    });
    if let Ok(b) = serde_json::to_vec_pretty(&meta) {
        out.push(("diagnostics/clients_meta.json".into(), b));
    }
    if let Ok(trace) = std::fs::read(dir.join(TRACE_FILE))
        && !trace.is_empty()
    {
        let slice = if trace.len() > 256 * 1024 {
            trace[trace.len() - 256 * 1024..].to_vec()
        } else {
            trace
        };
        out.push(("logs/deep-trace.jsonl".into(), slice));
    }
    if let Ok(uac) = std::fs::read(dir.join(UAC_SNAPSHOT_FILE))
        && !uac.is_empty()
    {
        out.push(("diagnostics/uac_snapshot.json".into(), uac));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_scrubs_secrets_pem_and_external_domains() {
        let raw = "\
2026-12-07 10:08:11 connect vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?pbk=secret123&sid=abcd#Work\n\
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecret\n\
subscription url=https://sub.example.org/get?token=mysecret999\n\
-----BEGIN PRIVATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n\
-----END PRIVATE KEY-----\n\
dns query jira.corp.dominigames.com ok; dns query my-private-bank.ru timeout; file happd.log\n";

        let (clean, trunc) = sanitize_client_log(raw, 64 * 1024, true);
        assert!(!trunc);
        assert!(clean.contains("vless://[REDACTED]"));
        assert!(!clean.contains("secret123"));
        assert!(!clean.contains("supersecret"));
        assert!(!clean.contains("mysecret999"));
        assert!(!clean.contains("MIIEvQIBADAN"));
        assert!(clean.contains("[REDACTED PEM BLOCK]"));
        assert!(clean.contains("jira.corp.dominigames.com"));
        assert!(clean.contains("[ext-domain]"));
        assert!(!clean.contains("my-private-bank.ru"));
        assert!(clean.contains("happd.log"));
    }

    #[test]
    fn sanitize_truncates_tail_cleanly() {
        let raw = (0..100)
            .map(|i| format!("line-{i:03} ok\n"))
            .collect::<String>();
        let (clean, trunc) = sanitize_client_log(&raw, 120, false);
        assert!(trunc);
        assert!(clean.len() <= 130);
        assert!(clean.contains("line-099 ok"));
        assert!(!clean.contains("line-000 ok"));
    }

    #[test]
    fn patch_ovpn_verb_upgrades_or_appends_and_keeps_high() {
        let (p1, c1) = patch_ovpn_verb("client\ndev tun\nverb 3\n");
        assert!(c1);
        assert!(p1.contains("verb 4 # added-by-vpn-monitor-deep-diag"));

        let (p2, c2) = patch_ovpn_verb("client\ndev tun\nverb 5\n");
        assert!(!c2);
        assert!(p2.contains("verb 5"));

        let (p3, c3) = patch_ovpn_verb("client\ndev tun\n");
        assert!(c3);
        assert!(p3.contains("verb 4 # added-by-vpn-monitor-deep-diag"));
    }

    #[test]
    fn diff_network_stacks_catches_nrpt_adapter_route_and_pid() {
        let prev = NetworkStackSnapshot {
            captured_at_ms: 1000,
            routes: vec![RouteEntry {
                destination: "1.2.3.4".into(),
                prefix_len: 32,
                next_hop: "0.0.0.0".into(),
                interface: "happ-xray".into(),
                if_index: 12,
                metric: 5,
            }],
            interfaces: vec![IfaceMetrics {
                if_index: 12,
                name: "happ-xray".into(),
                description: "Happ Tunnel".into(),
                vpn_like: true,
                up: true,
                mtu: 1500,
                ipv4: vec!["172.19.0.1".into()],
                dns_servers: vec![],
                in_octets: 100,
                out_octets: 200,
                in_errors: 0,
                out_errors: 0,
            }],
            nrpt_rules: vec![],
            vpn_processes: vec![VpnProcessInfo {
                name: "xray.exe".into(),
                pid: 8140,
                started_at_ms: Some(100),
                listening_ports: vec![10808],
            }],
            conflicts: vec![],
        };
        let cur = NetworkStackSnapshot {
            captured_at_ms: 6000,
            routes: vec![RouteEntry {
                destination: "1.2.3.4".into(),
                prefix_len: 32,
                next_hop: "10.0.0.1".into(),
                interface: "Ethernet".into(),
                if_index: 3,
                metric: 25,
            }],
            interfaces: vec![IfaceMetrics {
                if_index: 12,
                name: "happ-xray".into(),
                description: "Happ Tunnel".into(),
                vpn_like: true,
                up: false,
                mtu: 1500,
                ipv4: vec![],
                dns_servers: vec![],
                in_octets: 100,
                out_octets: 200,
                in_errors: 0,
                out_errors: 0,
            }],
            nrpt_rules: vec![NrptRule {
                id: "OpenVPNDNSRouting-17088".into(),
                namespaces: vec![".corp".into()],
                dns_servers: vec!["10.8.0.1".into()],
                comment: String::new(),
            }],
            vpn_processes: vec![VpnProcessInfo {
                name: "xray.exe".into(),
                pid: 14920,
                started_at_ms: Some(5900),
                listening_ports: vec![10808],
            }],
            conflicts: vec![],
        };
        let deltas = diff_network_stacks(&prev, &cur, 6000);
        assert!(
            deltas
                .iter()
                .any(|d| d.kind == "vpn_pid" && d.summary.contains("8140"))
        );
        assert!(
            deltas
                .iter()
                .any(|d| d.kind == "adapter" && d.summary.contains("Up → Down"))
        );
        assert!(
            deltas
                .iter()
                .any(|d| d.kind == "route" && d.summary.contains("1.2.3.4/32"))
        );
        assert!(
            deltas
                .iter()
                .any(|d| d.kind == "nrpt" && d.summary.contains("OpenVPNDNSRouting-17088"))
        );
    }

    #[test]
    fn deep_diag_prefs_backward_compatible_defaults() {
        let p: DeepDiagPrefs = serde_json::from_str("{}").unwrap();
        assert!(!p.enabled);
        assert_eq!(p.duration_hours, 24);
        assert!(p.auto_send_ticket);
        assert!(p.ovpn_gui_verbose);
        assert!(!p.happ_debug);
        assert!(p.mask_external_domains);
    }

    #[test]
    fn background_vpn_services_alone_do_not_trigger_conflict() {
        let procs = vec![
            VpnProcessInfo {
                name: "Happ.exe".into(),
                pid: 100,
                started_at_ms: None,
                listening_ports: vec![],
            },
            VpnProcessInfo {
                name: "happd.exe".into(),
                pid: 101,
                started_at_ms: None,
                listening_ports: vec![],
            },
            VpnProcessInfo {
                name: "AmneziaVPN-service.exe".into(),
                pid: 200,
                started_at_ms: None,
                listening_ports: vec![],
            },
            VpnProcessInfo {
                name: "agent_ovpnconnect.exe".into(),
                pid: 300,
                started_at_ms: None,
                listening_ports: vec![],
            },
            VpnProcessInfo {
                name: "ovpnhelper_service.exe".into(),
                pid: 301,
                started_at_ms: None,
                listening_ports: vec![],
            },
        ];
        let conflicts = detect_stack_conflicts(&[], &procs, &[]);
        assert!(
            conflicts.is_empty(),
            "got unexpected conflicts: {conflicts:?}"
        );

        let mut two_active = procs;
        two_active.push(VpnProcessInfo {
            name: "OpenVPNConnect.exe".into(),
            pid: 302,
            started_at_ms: None,
            listening_ports: vec![],
        });
        let conflicts = detect_stack_conflicts(&[], &two_active, &[]);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].contains("Happ"));
        assert!(conflicts[0].contains("OpenVPN Connect"));
    }
}
