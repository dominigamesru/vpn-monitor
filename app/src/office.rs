//! Удалённые настройки без релиза (v0.7): `office.json` в релизе `latest` — только разрешённые поля (пороги,
//! интервалы, список VPN-клиентов, включение/выключение целей, аварийное отключение скачиваний `disable_downloads`).
//!
//! Безопасность: белый список полей — `office.json` НЕ может менять `release_base_url`, `install_dir`, `support_url`,
//! `gitlab_oauth`, `schema`, `exe`, адреса `targets[].url` / `full_url` / `auth` и добавлять новые цели.

use crate::settings::Settings;
use crate::warn;
use serde_json::Value;
use std::time::Duration;

pub const FILE: &str = "office.json";
/// Как часто проверять удалённые настройки (с 0.11 — 15 мин с ETag, чтобы не нагружать GitHub).
pub const PERIOD: Duration = Duration::from_secs(15 * 60);

/// Белый список верхних ключей, которые разрешено менять через `office.json`.
const ALLOWED_TOP: &[&str] = &[
    "check_interval_green_sec",
    "check_interval_alert_sec",
    "full_probe_interval_min",
    "internet_interval_min",
    "update_interval_min",
    "light_ping_sec",
    "thresholds",
    "vpn_clients",
    "ignore_adapters",
    "targets",
    "internet",
    "disable_downloads",
];

/// Белый список полей внутри существующей цели (`targets[]`): менять можно только безопасные параметры.
const ALLOWED_TARGET: &[&str] = &["id", "name", "enabled", "timeout_sec"];

/// Белый список полей внутри `internet`: URL-ы через `office.json` не меняем, только таймауты и проверочные хосты.
const ALLOWED_INTERNET: &[&str] = &["check_hosts", "max_seconds", "timeout_sec"];

pub fn url(base: &str) -> String {
    format!("{}/latest/{FILE}", base.trim_end_matches('/'))
}

fn filter_obj(obj: &serde_json::Map<String, Value>, allowed: &[&str]) -> Value {
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if allowed.contains(&k.as_str()) {
            out.insert(k.clone(), v.clone());
        } else {
            warn!(
                "office",
                "поле «{k}» в {FILE} запрещено политикой безопасности — пропущено"
            );
        }
    }
    Value::Object(out)
}

fn deep_merge(a: &mut Value, b: &Value, key: &str) {
    match (a, b) {
        (Value::Object(ao), Value::Object(bo)) => {
            for (k, bv) in bo {
                match ao.get_mut(k) {
                    Some(av) => deep_merge(av, bv, k),
                    None => {
                        ao.insert(k.clone(), bv.clone());
                    }
                }
            }
        }
        (Value::Array(aa), Value::Array(ba)) if key == "targets" => {
            for bt in ba {
                let Some(obj) = bt.as_object() else {
                    continue;
                };
                let Some(id) = obj.get("id").and_then(|x| x.as_str()) else {
                    continue;
                };
                // Обновляем только уже известные цели (новые цели с произвольными URL не добавляем)
                if let Some(at) = aa
                    .iter_mut()
                    .find(|t| t.get("id").and_then(|x| x.as_str()) == Some(id))
                {
                    let filtered = filter_obj(obj, ALLOWED_TARGET);
                    deep_merge(at, &filtered, "");
                } else {
                    warn!("office", "неизвестная цель «{id}» в {FILE} — не добавляю");
                }
            }
        }
        (av, bv) => *av = bv.clone(),
    }
}

/// Накладывает `office.json` на настройки (строго по белому списку полей). Возвращает новые настройки и применённые ключи.
pub fn apply(base: &Settings, office_text: &str) -> Result<(Settings, Vec<String>), String> {
    let office: Value = serde_json::from_str(office_text).map_err(|e| format!("{FILE}: {e}"))?;
    let Value::Object(o) = &office else {
        return Err(format!("{FILE}: ждали объект JSON"));
    };
    if let Some(schema) = o.get("schema").and_then(|v| v.as_u64())
        && schema != 1
    {
        return Err(format!("{FILE}: неподдерживаемая схема {schema}"));
    }
    let mut sanitized = serde_json::Map::new();
    for (k, v) in o {
        if !ALLOWED_TOP.contains(&k.as_str()) {
            warn!(
                "office",
                "поле «{k}» в {FILE} запрещено политикой безопасности — пропущено"
            );
            continue;
        }
        if k == "internet"
            && let Some(io) = v.as_object()
        {
            sanitized.insert(k.clone(), filter_obj(io, ALLOWED_INTERNET));
        } else if k == "vpn_clients"
            && let Some(arr) = v.as_array()
        {
            // Политика безопасности: `office.json` не может задавать `version_cmd` (запуск локальных exe).
            let cleaned: Vec<Value> = arr
                .iter()
                .map(|item| {
                    let mut c = item.clone();
                    if let Some(obj) = c.as_object_mut()
                        && obj.remove("version_cmd").is_some()
                    {
                        warn!(
                            "office",
                            "поле «vpn_clients[].version_cmd» в {FILE} запрещено политикой безопасности — пропущено"
                        );
                    }
                    c
                })
                .collect();
            sanitized.insert(k.clone(), Value::Array(cleaned));
        } else {
            sanitized.insert(k.clone(), v.clone());
        }
    }
    let keys: Vec<String> = sanitized.keys().cloned().collect();
    let mut merged = serde_json::to_value(base).map_err(|e| e.to_string())?;
    deep_merge(&mut merged, &Value::Object(sanitized), "");
    let s = Settings::parse(&merged.to_string()).map_err(|e| format!("{FILE}: {e}"))?;
    Ok((s, keys))
}

/// Скачивает `office.json`; `None` — файла нет (404): удалённых настроек нет.
pub fn fetch(base: &str) -> Result<Option<String>, String> {
    let u = url(base);
    let agent = crate::net::agent(Duration::from_secs(20));
    let mut r = agent
        .get(&u)
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|e| format!("{u}: {e}"))?;
    match r.status().as_u16() {
        200 => r
            .body_mut()
            .read_to_string()
            .map(Some)
            .map_err(|e| format!("{u}: {e}")),
        404 => Ok(None),
        st => Err(format!("{u}: HTTP {st}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn office_overrides_allowed_and_blocks_sensitive_fields() {
        let base = Settings::embedded();
        let (s, keys) = apply(
            &base,
            r#"{
                "thresholds": {"vpn_good_ms": 400},
                "disable_downloads": true,
                "release_base_url": "https://evil.example/dl",
                "support_url": "https://evil.example/sd",
                "install_dir": "C:\\evil",
                "targets": [
                    {"id": "gitlab", "enabled": false, "url": "https://evil.example/steal", "auth": "svn"},
                    {"id": "injected", "name": "Evil", "role": "light", "url": "https://evil.example/", "auth": "svn", "timeout_sec": 10}
                ],
                "future_field": 1
            }"#,
        )
        .unwrap();
        assert_eq!(s.thresholds.vpn_good_ms, 400.0);
        assert!(s.disable_downloads);
        assert_eq!(
            s.thresholds.svn_good_mbps, base.thresholds.svn_good_mbps,
            "остальные пороги — как были"
        );
        // Критические поля НЕ изменились
        assert_eq!(s.release_base_url, base.release_base_url);
        assert_eq!(s.support_url, base.support_url);
        assert_eq!(s.install_dir, base.install_dir);
        let gl = s.targets.iter().find(|t| t.id == "gitlab").unwrap();
        let base_gl = base.targets.iter().find(|t| t.id == "gitlab").unwrap();
        assert!(!gl.enabled);
        assert_eq!(gl.url, base_gl.url, "url цели менять нельзя");
        assert_eq!(gl.auth, base_gl.auth, "auth цели менять нельзя");
        assert_eq!(
            s.targets.len(),
            base.targets.len(),
            "новые цели из office.json не добавляются"
        );
        assert!(keys.contains(&"thresholds".to_string()));
        assert!(!keys.contains(&"release_base_url".to_string()));

        // `office.json` не может подсунуть `version_cmd` внутри `vpn_clients`
        let (s2, _) = apply(
            &base,
            r#"{
                "vpn_clients": [
                    {"name": "Evil", "processes": ["evil.exe"], "version_cmd": {"exe": "C:\\Windows\\System32\\cmd.exe", "args": ["--version"]}}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(s2.vpn_clients.len(), 1);
        assert!(
            s2.vpn_clients[0].version_cmd.is_none(),
            "version_cmd из office.json должен отбрасываться политикой безопасности"
        );
    }

    #[test]
    fn broken_office_is_not_applied() {
        let base = Settings::embedded();
        assert!(apply(&base, "не json").is_err());
        assert!(
            apply(&base, r#"{"schema": 2}"#).is_err(),
            "неподдерживаемая схема отклоняется"
        );
        assert!(apply(&base, "[1]").is_err());
    }
}
