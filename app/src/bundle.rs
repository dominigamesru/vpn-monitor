//! Единый пакет диагностики (`vpn-monitor-bundle.zip`, ADR 0022): сборка (и в тикет Jira, и в локальное скачивание
//! при ошибке) и разбор (для раздела `#admin`, MCP `vpn_inspect_bundle` и `scripts/fetch_ticket.py`).
//!
//! Структура пакета (format_version = 2):
//! - `manifest.json` — метаданные (версия формата, время, тема, логин, компьютер, версия приложения, список файлов)
//! - `summary.txt` — тема + описание из формы тикета + текстовая сводка (без ссылки на тикет)
//! - `diagnostics/diagnostics.json` — полный структурированный срез
//! - `logs/vpn-monitor.log` — хвост лога без секретов
//! - `metrics/metrics_1d.json`, `metrics/metrics_7d.json`, `metrics/metrics_30d.json` — история проверок
//!
//! Парсер обратно совместимо читает также плоский архив `0.13.0` (`vpn-monitor-support.zip`) и распакованную папку
//! тикета (`reports/tickets/<KEY>/`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

pub const BUNDLE_FILENAME: &str = "vpn-monitor-bundle.zip";
pub const FORMAT_VERSION: u32 = 2;

/// Генерирует имя файла пакета диагностики: `domini_vpn_<login>_<YYYYMMDD>_<HHMM>.zip`
/// (например, `domini_vpn_rykov_sergey_20261204_1345.zip`) по местному времени.
pub fn make_bundle_filename(login: &str, now_ms: i64) -> String {
    make_bundle_filename_with_offset(login, now_ms, crate::log::local_offset_secs())
}

/// Детерминированный вариант с явным смещением часового пояса (для тестов).
pub fn make_bundle_filename_with_offset(login: &str, now_ms: i64, offset_secs: i64) -> String {
    let trimmed = login.trim();
    // Срезаем домен (`CORP\user` или `user@corp.dominigames.com`)
    let bare = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .split('@')
        .next()
        .unwrap_or(trimmed);
    let mut safe = String::with_capacity(bare.len());
    for ch in bare.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_alphanumeric() || matches!(low, '_' | '-' | '.') {
            safe.push(low);
        } else if ch.is_whitespace() && !safe.ends_with('_') {
            safe.push('_');
        }
        if safe.len() >= 48 {
            break;
        }
    }
    let safe = safe.trim_matches(['_', '.', '-']);
    let user_part = if safe.is_empty() { "user" } else { safe };
    let secs = (now_ms / 1000) + offset_secs;
    let (y, mo, d, h, mi, _) = crate::log::civil(secs);
    format!("domini_vpn_{user_part}_{y:04}{mo:02}{d:02}_{h:02}{mi:02}.zip")
}

/// Возвращает `true`, если имя файла похоже на ZIP-пакет диагностики VPN Monitor (новый или legacy).
pub fn is_bundle_zip_name(name: &str) -> bool {
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    base.ends_with(".zip")
        && (base.starts_with("domini_vpn_")
            || base.starts_with("vpn-monitor-bundle")
            || base.starts_with("vpn-monitor-support"))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Manifest {
    #[serde(default)]
    pub format_version: u32,
    #[serde(default)]
    pub created_at_ms: i64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub login: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub computer: String,
    #[serde(default)]
    pub files: Vec<String>,
}

/// Файл внутри пакета (для дерева файлов в модалке `#admin`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleFileEntry {
    pub path: String,
    pub bytes: usize,
    pub kind: String,
    /// Текстовое превью (до 64 КБ для json/txt/log).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Автоматически найденный красный флаг / наблюдение по пакету.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedFlag {
    /// `bad` | `warn` | `info`
    pub level: String,
    pub title: String,
    pub detail: String,
}

/// Разобранный пакет диагностики (отдаётся в `#admin` и модалку).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedBundle {
    pub id: String,
    pub loaded_at_ms: i64,
    /// Откуда загружен: `upload` | `mcp` | `self`
    pub source: String,
    pub filename: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_url: Option<String>,
    pub manifest: Manifest,
    pub summary_text: String,
    pub diagnostics: Value,
    pub log_text: String,
    pub metrics: BTreeMap<String, Value>,
    pub red_flags: Vec<RedFlag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentry_url: Option<String>,
    /// Глубокая диагностика v0.18.0 (network_stack, windows_events, incidents_ring, deep_trace, client_logs, uac_snapshot).
    #[serde(default)]
    pub deep_diag: Value,
    pub files: Vec<BundleFileEntry>,
}

/// Входные данные для сборки единого пакета (в Jira и в фолбэк-скачивание).
pub struct BuildInput<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub app_version: &'a str,
    pub login: &'a str,
    pub user: &'a str,
    pub computer: &'a str,
    pub diagnostics_json: Option<&'a [u8]>,
    pub log_bytes: Option<&'a [u8]>,
    pub metrics: Vec<(&'a str, Vec<u8>)>,
    pub extra_files: Vec<(String, Vec<u8>)>,
}

/// Собирает единый самодостаточный ZIP-пакет (v2) с подпапками `diagnostics/`, `logs/`, `metrics/` и корневыми
/// `manifest.json` и `summary.txt` (без ссылки на тикет).
pub fn build_zip(inp: BuildInput<'_>) -> Vec<u8> {
    let now = crate::metrics::now_ms();
    let title = inp.title.trim();
    let desc = inp.description.trim();
    let summary_body = if title.is_empty() {
        format!("{desc}\n")
    } else if desc.is_empty() {
        format!("Тема: {title}\n")
    } else {
        format!("Тема: {title}\n\n{desc}\n")
    };

    let mut files: Vec<(String, Vec<u8>)> = vec![("summary.txt".into(), summary_body.into_bytes())];
    if let Some(d) = inp.diagnostics_json
        && !d.is_empty()
    {
        files.push(("diagnostics/diagnostics.json".into(), d.to_vec()));
    }
    if let Some(l) = inp.log_bytes
        && !l.is_empty()
    {
        files.push(("logs/vpn-monitor.log".into(), l.to_vec()));
    }
    for (name, data) in inp.metrics {
        if !data.is_empty() {
            let clean = name.trim_start_matches("metrics/");
            files.push((format!("metrics/{clean}"), data));
        }
    }
    for (name, data) in inp.extra_files {
        if !data.is_empty() {
            files.push((name, data));
        }
    }
    let mut names: Vec<String> = vec!["manifest.json".into()];
    names.extend(files.iter().map(|(n, _)| n.clone()));
    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        created_at_ms: now,
        title: title.to_string(),
        app_version: inp.app_version.to_string(),
        login: inp.login.to_string(),
        user: inp.user.to_string(),
        computer: inp.computer.to_string(),
        files: names,
    };
    let manifest_bytes = serde_json::to_string_pretty(&manifest)
        .unwrap_or_default()
        .into_bytes();

    let mut all: Vec<(String, Vec<u8>)> = Vec::with_capacity(files.len() + 1);
    all.push(("manifest.json".into(), manifest_bytes));
    all.extend(files);
    let refs: Vec<(&str, &[u8])> = all
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    crate::zipfile::many(&refs)
}

/// Разбирает ZIP-архив (v2 с подпапками, v1 плоский `vpn-monitor-support.zip` или вложенный `metrics.zip`).
pub fn parse_zip(
    bytes: &[u8],
    id: String,
    source: &str,
    filename: &str,
    ticket_key: Option<String>,
    ticket_url: Option<String>,
    title_override: Option<String>,
) -> Result<ParsedBundle, String> {
    let raw_files = crate::zipfile::read_many(bytes)?;
    if raw_files.is_empty() {
        return Err("ZIP-архив пустой".into());
    }
    parse_entries(
        raw_files,
        id,
        source,
        filename,
        ticket_key,
        ticket_url,
        title_override,
    )
}

/// Разбирает локальную папку тикета (например `reports/tickets/ITS-423/`), поддерживая и вложенный `vpn-monitor-bundle.zip`.
pub fn parse_dir(
    dir: &Path,
    id: String,
    source: &str,
    ticket_key: Option<String>,
    ticket_url: Option<String>,
    title_override: Option<String>,
) -> Result<ParsedBundle, String> {
    if !dir.is_dir() {
        return Err(format!("папка не найдена: {}", dir.display()));
    }
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    collect_dir(dir, dir, &mut entries, 0)?;
    if entries.is_empty() {
        return Err("папка не содержит файлов диагностики".into());
    }
    let fname = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ticket")
        .to_string();
    parse_entries(
        entries,
        id,
        source,
        &fname,
        ticket_key,
        ticket_url,
        title_override,
    )
}

fn collect_dir(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
    depth: usize,
) -> Result<(), String> {
    if depth > 4 || out.len() >= 150 {
        return Ok(());
    }
    let rd = std::fs::read_dir(cur).map_err(|e| format!("чтение {}: {e}", cur.display()))?;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_dir(root, &p, out, depth + 1)?;
        } else if p.is_file() {
            let meta = std::fs::metadata(&p).ok();
            if meta.is_some_and(|m| m.len() > 20 * 1024 * 1024) {
                continue;
            }
            let rel = p
                .strip_prefix(root)
                .ok()
                .map(|x| x.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if rel.is_empty() {
                continue;
            }
            if let Ok(data) = std::fs::read(&p) {
                out.push((rel, data));
            }
        }
    }
    Ok(())
}

fn file_kind(path: &str) -> String {
    let low = path.to_lowercase();
    if low.ends_with(".json") {
        "json".into()
    } else if low.ends_with(".log") {
        "log".into()
    } else if low.ends_with(".txt") || low.ends_with(".md") {
        "text".into()
    } else if low.ends_with(".png") || low.ends_with(".jpg") || low.ends_with(".jpeg") {
        "image".into()
    } else if low.ends_with(".zip") {
        "zip".into()
    } else {
        "file".into()
    }
}

/// Разбирает произвольный набор файлов в памяти (например, скачанные вложения тикета Jira + `issue.json`).
pub fn parse_files(
    raw_entries: Vec<(String, Vec<u8>)>,
    id: String,
    source: &str,
    filename: &str,
    ticket_key: Option<String>,
    ticket_url: Option<String>,
    title_override: Option<String>,
) -> Result<ParsedBundle, String> {
    if raw_entries.is_empty() {
        return Err("пакет диагностики пуст".into());
    }
    parse_entries(
        raw_entries,
        id,
        source,
        filename,
        ticket_key,
        ticket_url,
        title_override,
    )
}

fn parse_entries(
    raw_entries: Vec<(String, Vec<u8>)>,
    id: String,
    source: &str,
    filename: &str,
    mut ticket_key: Option<String>,
    mut ticket_url: Option<String>,
    title_override: Option<String>,
) -> Result<ParsedBundle, String> {
    // Разворачиваем вложенные zip (`domini_vpn_*.zip`, `vpn-monitor-bundle.zip`, `metrics.zip`, `vpn-monitor-support.zip`)
    let mut flat: Vec<(String, Vec<u8>)> = Vec::new();
    for (p, data) in raw_entries {
        let base = p.rsplit(['\\', '/']).next().unwrap_or(&p).to_lowercase();
        if (is_bundle_zip_name(&base) || base == "metrics.zip")
            && let Ok(inner) = crate::zipfile::read_many(&data)
        {
            for (ip, idata) in inner {
                flat.push((ip, idata));
            }
            continue;
        }
        flat.push((p, data));
    }

    let mut manifest = Manifest::default();
    let mut summary_text = String::new();
    let mut summary_md = String::new();
    let mut diagnostics = Value::Null;
    let mut issue_json = Value::Null;
    let mut log_text = String::new();
    let mut metrics: BTreeMap<String, Value> = BTreeMap::new();
    let mut files: Vec<BundleFileEntry> = Vec::new();
    let mut network_stack = Value::Null;
    let mut windows_events = Value::Null;
    let mut incidents_ring = Value::Null;
    let mut uac_snapshot = Value::Null;
    let mut clients_meta = Value::Null;
    let mut deep_trace: Vec<Value> = Vec::new();
    let mut client_logs: Vec<Value> = Vec::new();

    for (path, data) in &flat {
        let low = path.to_lowercase();
        let base = low.rsplit(['\\', '/']).next().unwrap_or(&low);
        let is_client_log = low.contains("/clients/") || low.contains("\\clients\\");
        let kind = file_kind(path);
        let preview_text = if matches!(kind.as_str(), "json" | "log" | "text") {
            let s = String::from_utf8_lossy(data);
            Some(s.chars().take(65_536).collect::<String>())
        } else {
            None
        };
        files.push(BundleFileEntry {
            path: path.clone(),
            bytes: data.len(),
            kind,
            text: preview_text,
        });

        if base == "manifest.json" {
            if let Ok(m) = serde_json::from_slice::<Manifest>(data) {
                manifest = m;
            }
        } else if base == "summary.txt" {
            summary_text = String::from_utf8_lossy(data).to_string();
        } else if base == "summary.md" {
            summary_md = String::from_utf8_lossy(data).to_string();
        } else if base == "diagnostics.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                diagnostics = v;
            }
        } else if base == "network_stack.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                network_stack = v;
            }
        } else if base == "windows_events.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                windows_events = v;
            }
        } else if base == "incidents_ring.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                incidents_ring = v;
            }
        } else if base == "uac_snapshot.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                uac_snapshot = v;
            }
        } else if base == "clients_meta.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                clients_meta = v;
            }
        } else if base == "deep-trace.jsonl" {
            let txt = String::from_utf8_lossy(data);
            for line in txt.lines().rev().take(200) {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    deep_trace.push(v);
                }
            }
            deep_trace.reverse();
        } else if is_client_log && base.ends_with(".log") {
            client_logs.push(json!({
                "filename": base,
                "bytes": data.len(),
                "text": String::from_utf8_lossy(data).chars().take(120_000).collect::<String>(),
            }));
        } else if base == "issue.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                issue_json = v;
            }
        } else if base == "vpn-monitor.log"
            || (!is_client_log && base.ends_with(".log") && log_text.is_empty())
        {
            log_text = String::from_utf8_lossy(data).to_string();
        } else if base.starts_with("metrics_")
            && base.ends_with(".json")
            && let Ok(v) = serde_json::from_slice::<Value>(data)
        {
            metrics.insert(base.to_string(), v);
        }
    }

    if summary_text.is_empty() {
        if let Some(desc) = issue_json["fields"]["description"].as_str() {
            summary_text = desc.to_string();
        } else if !summary_md.is_empty() {
            summary_text = summary_md;
        } else if let Some(arr) = diagnostics["summary"].as_array() {
            summary_text = arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join("\n");
        }
    }

    if ticket_key.is_none() {
        ticket_key = issue_json["key"].as_str().map(String::from);
    }
    if ticket_url.is_none()
        && let Some(k) = &ticket_key
    {
        ticket_url = Some(format!("https://jira.corp.dominigames.com/browse/{k}"));
    }

    // Дозаполняем manifest из diagnostics.json, если это v1 пакет или папка тикета без manifest.json
    if manifest.app_version.is_empty() {
        manifest.app_version = diagnostics["app"]["version"]
            .as_str()
            .or_else(|| diagnostics["environment"]["app"]["version"].as_str())
            .unwrap_or("")
            .to_string();
    }
    if manifest.login.is_empty() {
        manifest.login = diagnostics["app"]["login"]
            .as_str()
            .or_else(|| diagnostics["environment"]["os"]["ad_login"].as_str())
            .or_else(|| issue_json["fields"]["reporter"]["name"].as_str())
            .unwrap_or("")
            .to_string();
    }
    if manifest.user.is_empty() {
        manifest.user = diagnostics["app"]["user"]
            .as_str()
            .or_else(|| diagnostics["environment"]["os"]["windows_user"].as_str())
            .unwrap_or("")
            .to_string();
    }
    if manifest.computer.is_empty() {
        manifest.computer = diagnostics["app"]["computer"]
            .as_str()
            .or_else(|| diagnostics["environment"]["os"]["computer"].as_str())
            .unwrap_or("")
            .to_string();
    }

    let title = title_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let t = manifest.title.trim();
            (!t.is_empty()).then(|| t.to_string())
        })
        .or_else(|| {
            summary_text
                .lines()
                .find_map(|l| l.strip_prefix("Тема: "))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| issue_json["fields"]["summary"].as_str().map(String::from))
        .unwrap_or_else(|| filename.to_string());

    let sentry_url = diagnostics["environment"]["app"]["sentry_url"]
        .as_str()
        .map(crate::telemetry::upgrade_sentry_url)
        .or_else(|| {
            if !manifest.login.is_empty() {
                crate::telemetry::user_issues_url(&manifest.login)
            } else {
                None
            }
        });

    let deep_diag = json!({
        "network_stack": network_stack,
        "windows_events": windows_events,
        "incidents_ring": incidents_ring,
        "deep_trace": deep_trace,
        "uac_snapshot": uac_snapshot,
        "clients_meta": clients_meta,
        "client_logs": client_logs,
    });

    let mut red_flags = analyze_red_flags(&diagnostics, &log_text);
    red_flags.extend(analyze_deep_diag_flags(&deep_diag));
    if diagnostics.is_null() && log_text.is_empty() && metrics.is_empty() {
        red_flags.push(RedFlag {
            level: "info".into(),
            title: "В пакете нет diagnostics.json, лога и метрик".into(),
            detail: "Показаны доступные файлы и описание обращения из Jira.".into(),
        });
    }

    Ok(ParsedBundle {
        id,
        loaded_at_ms: crate::metrics::now_ms(),
        source: source.to_string(),
        filename: filename.to_string(),
        title,
        ticket_key,
        ticket_url,
        manifest,
        summary_text,
        diagnostics,
        log_text,
        metrics,
        red_flags,
        sentry_url,
        deep_diag,
        files,
    })
}

/// Дополнительные красные флаги из глубокой диагностики v0.18.0 (NRPT/WFP, краши, сон, keepalive).
pub fn analyze_deep_diag_flags(deep: &Value) -> Vec<RedFlag> {
    let mut flags = Vec::new();
    if let Some(conflicts) = deep["network_stack"]["conflicts"].as_array() {
        for c in conflicts.iter().filter_map(|x| x.as_str()) {
            flags.push(RedFlag {
                level: if c.contains("NRPT") {
                    "bad".into()
                } else {
                    "warn".into()
                },
                title: "Конфликт сетевого стека / VPN".into(),
                detail: c.to_string(),
            });
        }
    }
    if let Some(dumps) = deep["clients_meta"]["happ_dumps"].as_array()
        && !dumps.is_empty()
    {
        let names: Vec<&str> = dumps.iter().filter_map(|x| x.as_str()).take(3).collect();
        flags.push(RedFlag {
            level: "bad".into(),
            title: format!("Найдены краш-дампы Happ ({})", dumps.len()),
            detail: format!("Файлы в Happ\\dumps: {}", names.join(", ")),
        });
    }
    if let Some(evts) = deep["windows_events"]["events"].as_array() {
        let crashes: Vec<&str> = evts
            .iter()
            .filter(|e| {
                let eid = e["event_id"].as_u64().or_else(|| e["id"].as_u64());
                matches!(eid, Some(1000 | 7031 | 7034))
            })
            .filter_map(|e| e["message"].as_str())
            .filter(|m| {
                let l = m.to_ascii_lowercase();
                l.contains("happ")
                    || l.contains("xray")
                    || l.contains("sing-box")
                    || l.contains("openvpn")
                    || l.contains("wintun")
            })
            .take(2)
            .collect();
        if !crashes.is_empty() {
            flags.push(RedFlag {
                level: "bad".into(),
                title: "Зафиксирован краш VPN-процесса или службы в Event Log".into(),
                detail: crashes.join(" | "),
            });
        }
    }
    if let Some(clogs) = deep["client_logs"].as_array() {
        let mut saw_wfp = false;
        let mut saw_ka = false;
        for cl in clogs {
            let txt = cl["text"].as_str().unwrap_or("");
            if !saw_wfp && txt.contains("block IPv4 DNS requests from other apps") {
                saw_wfp = true;
                flags.push(RedFlag {
                    level: "bad".into(),
                    title: "OpenVPN Connect включал WFP-блокировку DNS сторонних приложений".into(),
                    detail: "В agent.log найдено `block IPv4 DNS requests from other apps` — это ломает DNS у соседнего Happ.".into(),
                });
            }
            if !saw_ka && (txt.contains("KEEPALIVE_TIMEOUT") || txt.contains("--ping-restart")) {
                saw_ka = true;
                flags.push(RedFlag {
                    level: "warn".into(),
                    title: "Туннель OpenVPN терял keepalive".into(),
                    detail: "В логе OpenVPN зафиксированы KEEPALIVE_TIMEOUT / ping-restart (обрыв канала, сна или DPI/NAT).".into(),
                });
            }
        }
    }
    flags
}

/// Автоматические красные флаги по разобранному пакету (паритет с `scripts/fetch_ticket.py` + `what_changed`).
pub fn analyze_red_flags(diag: &Value, log_text: &str) -> Vec<RedFlag> {
    let mut flags = Vec::new();
    if let Some(wc) = diag.get("what_changed").filter(|v| v.is_object()) {
        let sum = wc["summary"].as_str().unwrap_or("");
        let act = wc["action"].as_str().unwrap_or("");
        if !sum.is_empty() {
            flags.push(RedFlag {
                level: if wc["kind"].as_str() == Some("same_env_drop") {
                    "warn".into()
                } else {
                    "bad".into()
                },
                title: format!("Что изменилось ({})", wc["kind"].as_str().unwrap_or("diff")),
                detail: format!("{sum} {act}").trim().to_string(),
            });
        }
    }
    let env = &diag["environment"];
    if env["vpn"]["fake_ip_detected"].as_bool() == Some(true) {
        flags.push(RedFlag {
            level: "warn".into(),
            title: "Обнаружен fake-ip DNS (198.18.x.x / 1.2.3.4)".into(),
            detail: "Туннель перехватывает DNS локально; TCP 0–5 мс — до локального адаптера, смотрите server_ms/ttfb_ms.".into(),
        });
    }
    if let Some(adapters) = env["network"]["active_adapters"].as_array() {
        let vpn_adapters: Vec<&str> = adapters
            .iter()
            .filter(|a| a["vpn_like"].as_bool() == Some(true))
            .filter_map(|a| a["name"].as_str())
            .collect();
        if vpn_adapters.len() >= 2 {
            flags.push(RedFlag {
                level: "bad".into(),
                title: "Одновременно активны несколько VPN-адаптеров".into(),
                detail: format!(
                    "Активны: {} — возможен конфликт маршрутов.",
                    vpn_adapters.join(", ")
                ),
            });
        }
    }
    if let Some(installed_vpns) = env["vpn"]["installed"].as_array() {
        let running_vpns: Vec<&str> = installed_vpns
            .iter()
            .filter(|v| v["running"].as_bool() == Some(true))
            .filter_map(|v| v["name"].as_str())
            .collect();
        if running_vpns.len() >= 2 {
            flags.push(RedFlag {
                level: "warn".into(),
                title: format!(
                    "Одновременно запущены {} VPN-клиента",
                    running_vpns.len()
                ),
                detail: format!(
                    "В фоне работают: {} — возможен конфликт TUN-драйверов и маршрутов Windows. Оставьте один.",
                    running_vpns.join(", ")
                ),
            });
        }
    }
    if let Some(sec) = diag.get("security").filter(|v| v.is_object()) {
        let sst = sec["status"].as_str().unwrap_or("");
        if sst == "bad" || sst == "warn" {
            let line = sec["jira_line"]
                .as_str()
                .or_else(|| sec["subtitle"].as_str())
                .or_else(|| sec["title"].as_str())
                .unwrap_or("проверьте вкладку «Защита»");
            flags.push(RedFlag {
                level: sst.into(),
                title: format!(
                    "Защита ПК ({})",
                    if sst == "bad" {
                        "есть риск"
                    } else {
                        "внимание"
                    }
                ),
                detail: line.to_string(),
            });
        }
    }
    let net_cur = &env["network"]["current"];
    if net_cur["kind"].as_str() == Some("wifi")
        && let Some(sig) = net_cur["signal"].as_u64()
        && sig < 40
    {
        flags.push(RedFlag {
            level: "warn".into(),
            title: format!("Слабый сигнал Wi‑Fi ({sig}%)"),
            detail: format!(
                "Сеть «{}» ({}) — проблема может быть в локальном Wi‑Fi.",
                net_cur["name"].as_str().unwrap_or("?"),
                net_cur["band"].as_str().unwrap_or("?")
            ),
        });
    }
    if let Some(sp) = env["network"]["system_proxy"].as_str()
        && sp != "нет"
        && !sp.is_empty()
    {
        flags.push(RedFlag {
            level: "warn".into(),
            title: "Включён системный прокси Windows".into(),
            detail: sp.to_string(),
        });
    }
    if let Some(targets) = diag["state"]["snapshot"]["targets"].as_array() {
        let auth_bad: Vec<&str> = targets
            .iter()
            .filter(|t| t["fail"].as_str() == Some("Auth"))
            .filter_map(|t| t["name"].as_str())
            .collect();
        if !auth_bad.is_empty() {
            flags.push(RedFlag {
                level: "bad".into(),
                title: "Ошибка авторизации AD (401/403)".into(),
                detail: format!("Не приняли вход: {}.", auth_bad.join(", ")),
            });
        }
    }
    let eof_cnt = log_text
        .lines()
        .filter(|l| l.contains("unexpected end of file") || l.contains("ConnectionReset"))
        .count();
    if eof_cnt > 0 {
        flags.push(RedFlag {
            level: "bad".into(),
            title: format!("Обрывы TLS/TCP в логе ({eof_cnt}×)"),
            detail: "Присутствуют unexpected end of file / ConnectionReset — характерно для сломанного туннеля или перехвата трафика.".into(),
        });
    }
    let err_cnt = log_text.lines().filter(|l| l.contains(" ERROR ")).count();
    if err_cnt > 0 {
        flags.push(RedFlag {
            level: "warn".into(),
            title: format!("Строк ERROR в логе: {err_cnt}"),
            detail: "Откройте вкладку «Лог» с фильтром WARN+ERROR.".into(),
        });
    }
    if flags.is_empty() && !diag.is_null() {
        flags.push(RedFlag {
            level: "info".into(),
            title: "Критичных красных флагов не найдено".into(),
            detail: "Проверьте вкладку «История» и «Лог» для тонкой диагностики.".into(),
        });
    }
    flags
}

/// Упаковывает информацию о пакете в короткий элемент списка для `#admin`.
pub fn summary_item(b: &ParsedBundle) -> Value {
    json!({
        "id": b.id,
        "loaded_at_ms": b.loaded_at_ms,
        "source": b.source,
        "filename": b.filename,
        "title": b.title,
        "ticket_key": b.ticket_key,
        "ticket_url": b.ticket_url,
        "login": b.manifest.login,
        "computer": b.manifest.computer,
        "app_version": b.manifest.app_version,
        "red_flags_count": b.red_flags.iter().filter(|f| f.level == "bad").count(),
        "warn_flags_count": b.red_flags.iter().filter(|f| f.level == "warn").count(),
        "files_count": b.files.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_v2_bundle_roundtrip() {
        let diag = json!({
            "app": {"version": "0.14.0", "login": "i.ivanov", "user": "Ivan", "computer": "PC-1"},
            "environment": {
                "vpn": {"fake_ip_detected": true},
                "network": {"current": {"kind": "wifi", "name": "Home", "signal": 32, "band": "2,4 ГГц"}, "system_proxy": "нет", "active_adapters": []},
                "app": {"sentry_url": "https://sentry.launcherdg.com/issues/?project=18&query=user.username%3Ai.ivanov"}
            },
            "state": {"snapshot": {"targets": []}}
        });
        let diag_bytes = serde_json::to_vec_pretty(&diag).unwrap();
        let zip = build_zip(BuildInput {
            title: "VPN тормозит в офисе",
            description: "С 15:00 не открывается SVN",
            app_version: "0.14.0",
            login: "i.ivanov",
            user: "Ivan",
            computer: "PC-1",
            diagnostics_json: Some(&diag_bytes),
            log_bytes: Some(b"2026-12-01 15:01:00 ERROR [probe] unexpected end of file\n"),
            metrics: vec![("metrics_1d.json", b"{\"records\":[]}".to_vec())],
            extra_files: vec![],
        });
        // Проверяем подпапки в сыром ZIP
        let raw = crate::zipfile::read_many(&zip).unwrap();
        let names: Vec<&str> = raw.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"manifest.json"));
        assert!(names.contains(&"summary.txt"));
        assert!(names.contains(&"diagnostics/diagnostics.json"));
        assert!(names.contains(&"logs/vpn-monitor.log"));
        assert!(names.contains(&"metrics/metrics_1d.json"));

        let parsed = parse_zip(
            &zip,
            "b1".into(),
            "upload",
            BUNDLE_FILENAME,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(parsed.title, "VPN тормозит в офисе");
        assert!(parsed.summary_text.contains("С 15:00 не открывается SVN"));
        assert_eq!(parsed.manifest.login, "i.ivanov");
        assert!(parsed.metrics.contains_key("metrics_1d.json"));
        assert!(parsed.red_flags.iter().any(|f| f.title.contains("fake-ip")));
        assert!(parsed.red_flags.iter().any(|f| f.title.contains("Wi‑Fi")));
        assert!(parsed.red_flags.iter().any(|f| f.title.contains("Обрывы")));
        assert_eq!(
            parsed.sentry_url.as_deref(),
            Some(
                "https://sentry.launcherdg.com/organizations/sentry/explore/discover/homepage/?dataset=errors&field=title&field=project&field=user.display&field=timestamp&name=All%20Errors&project=18&query=user.display%3Ai.ivanov&queryDataset=error-events&sort=-timestamp&statsPeriod=14d&yAxis=count%28%29"
            )
        );
    }

    #[test]
    fn parses_legacy_v013_flat_zip() {
        let flat = crate::zipfile::many(&[
            ("summary.txt", b"Domini VPN Monitor 0.13.0"),
            (
                "diagnostics.json",
                br#"{"app":{"version":"0.13.0","login":"u1"}}"#,
            ),
            ("vpn-monitor.log", b"INFO ok\n"),
            ("metrics_7d.json", br#"{"records":[]}"#),
        ]);
        let parsed = parse_zip(
            &flat,
            "b2".into(),
            "upload",
            "vpn-monitor-support.zip",
            Some("ITS-423".into()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(parsed.manifest.app_version, "0.13.0");
        assert_eq!(parsed.manifest.login, "u1");
        assert_eq!(parsed.ticket_key.as_deref(), Some("ITS-423"));
        assert!(parsed.metrics.contains_key("metrics_7d.json"));
    }

    #[test]
    fn bundle_filename_format_and_matching() {
        // 2026-12-04 10:45:00 UTC + 03:00 = 2026-12-04 13:45
        let ts_ms = 1_796_381_100_000_i64;
        assert_eq!(
            make_bundle_filename_with_offset("rykov_sergey", ts_ms, 3 * 3600),
            "domini_vpn_rykov_sergey_20261204_1345.zip"
        );
        assert_eq!(
            make_bundle_filename_with_offset(r"CORP\Rykov_Sergey", ts_ms, 3 * 3600),
            "domini_vpn_rykov_sergey_20261204_1345.zip"
        );
        assert_eq!(
            make_bundle_filename_with_offset("ivan.petrov@corp.dominigames.com", ts_ms, 3 * 3600),
            "domini_vpn_ivan.petrov_20261204_1345.zip"
        );
        assert_eq!(
            make_bundle_filename_with_offset("   ", ts_ms, 3 * 3600),
            "domini_vpn_user_20261204_1345.zip"
        );
        assert!(is_bundle_zip_name(
            "domini_vpn_rykov_sergey_20261204_1345.zip"
        ));
        assert!(is_bundle_zip_name(r"C:\tmp\DOMINI_VPN_TEST.ZIP"));
        assert!(is_bundle_zip_name("vpn-monitor-bundle.zip"));
        assert!(is_bundle_zip_name("vpn-monitor-support.zip"));
        assert!(!is_bundle_zip_name("metrics.zip"));
        assert!(!is_bundle_zip_name("screenshot.png"));
    }
}
