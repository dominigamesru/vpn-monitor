//! Обновление из публичного GitLab Generic Package Registry ([ADR 0023], наследует контракт [ADR 0004]):
//! `latest/latest.version` → версия, которую ставят все.
//! Сравнение на равенство: если последняя версия старше своей — это откат, тоже ставим.
//!
//! Раскладка (контракт со всеми установленными копиями):
//! - `{base}/latest/latest.version` — строка `0.1.2`;
//! - `{base}/v{ver}/settings.json` — настройки версии, в `exe.sha256` — контрольная сумма exe;
//! - `{base}/v{ver}/domini-vpn-monitor.exe` (с 0.5.4; в релизах есть и `vpn-monitor.exe` — для обновлятелей
//!   версий до 0.5.4, которые знают только это имя; у релизов до 0.5.4 — только `vpn-monitor.exe`).

use crate::settings::ExeInfo;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const EXE_ASSET: &str = "domini-vpn-monitor.exe";
/// Имя exe в бета-релизах (`vX.Y.Z-beta.N`).
pub const EXE_ASSET_BETA: &str = "domini-vpn-monitor-beta.exe";
/// Имя exe в релизах до 0.5.4 — запасное: откат на старую версию.
pub const LEGACY_EXE_ASSET: &str = "vpn-monitor.exe";

pub fn latest_version_url(base: &str) -> String {
    format!("{}/latest/latest.version", base.trim_end_matches('/'))
}

fn asset_url(base: &str, ver: &str, name: &str) -> String {
    format!("{}/v{ver}/{name}", base.trim_end_matches('/'))
}

/// Semver: `0.1.2` или бета `0.6.0-beta.1` (с `v` или без) → нормализованная строка; иначе ошибка.
/// Версии до 0.5.4 бету не понимают — в стабильный канал (`latest.version`) бета не попадает никогда.
pub fn parse_version(s: &str) -> Result<String, String> {
    let v = s
        .trim()
        .trim_start_matches('\u{feff}')
        .trim_start_matches('v');
    let (core, pre) = v.split_once('-').unwrap_or((v, ""));
    let parts: Vec<&str> = core.split('.').collect();
    let pre_ok = !v.contains('-')
        || (!pre.is_empty()
            && pre
                .split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric())));
    if parts.len() == 3
        && pre_ok
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        Ok(v.to_string())
    } else {
        Err(format!(
            "latest.version: не версия: {:?}",
            s.chars().take(40).collect::<String>()
        ))
    }
}

/// Минимальная безопасная версия: защита от тихого отката на старую версию без исправлений безопасности (ADR 0019).
pub const MIN_SAFE_VERSION: &str = "0.11.0";

fn semver_tuple(v: &str) -> Option<(u64, u64, u64, bool)> {
    let v = v.trim().trim_start_matches('v');
    let (core, pre) = v.split_once('-').unwrap_or((v, ""));
    let mut it = core.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c, pre.is_empty()))
}

/// `v >= min` по semver (релиз старше пререлиза с тем же X.Y.Z).
pub fn version_at_least(v: &str, min: &str) -> bool {
    match (semver_tuple(v), semver_tuple(min)) {
        (Some(a), Some(b)) => a >= b,
        _ => false,
    }
}

/// Разрешённый адрес для скачивания обновлений: только HTTPS (или локальный loopback для E2E upgrade_test.py).
fn check_release_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:")
    {
        Ok(())
    } else {
        Err(format!(
            "обновление разрешено только по HTTPS: {}",
            crate::net::sanitize_url(url)
        ))
    }
}

/// Нужно ли ставить `latest` вместо `current` (новее или откат, но не ниже `min`).
pub fn needs_update_safe(current: &str, latest: &str, min: &str) -> bool {
    needs_update(current, latest) && version_at_least(latest, min)
}

/// Нужно ли ставить `latest` вместо `current` (новее или откат).
pub fn needs_update(current: &str, latest: &str) -> bool {
    current.trim_start_matches('v') != latest.trim_start_matches('v')
}

fn get_text(url: &str) -> Result<String, String> {
    check_release_url(url)?;
    let agent = crate::net::agent(Duration::from_secs(30));
    let mut resp = agent
        .get(url)
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|e| format!("{url}: {e}"))?;
    let st = resp.status().as_u16();
    if st != 200 {
        return Err(format!("{url}: HTTP {st}"));
    }
    resp.body_mut()
        .read_to_string()
        .map_err(|e| format!("{url}: {e}"))
}

pub fn fetch_latest_version(base: &str) -> Result<String, String> {
    parse_version(&get_text(&latest_version_url(base))?)
}

/// Адрес последней версии канала: `latest` (стабильный) — `{base}/latest/latest.version`, `beta` —
/// `{base}/beta/latest.version` (v0.5).
pub fn channel_version_url(base: &str, channel: &str) -> String {
    let ch = if channel == "beta" { "beta" } else { "latest" };
    format!("{}/{ch}/latest.version", base.trim_end_matches('/'))
}

/// Последняя версия канала; если бета-канала ещё нет — стабильная.
pub fn fetch_channel_version(base: &str, channel: &str) -> Result<String, String> {
    if channel == "beta"
        && let Ok(t) = get_text(&channel_version_url(base, "beta"))
        && let Ok(v) = parse_version(&t)
    {
        return Ok(v);
    }
    fetch_latest_version(base)
}

/// Настройки версии `ver` (сырой текст и разобранные).
/// Настройки версии `ver`: сырой текст и данные exe. Целиком их здесь не разбираем — это схема другой версии;
/// нужен только блок `exe` (контракт: все JSON обратно совместимы, ADR 0004).
pub fn fetch_settings(base: &str, ver: &str) -> Result<(String, ExeInfo), String> {
    let text = get_text(&asset_url(base, ver, "settings.json"))?;
    let exe = exe_info(&text)?;
    Ok((text, exe))
}

pub fn exe_info(settings_text: &str) -> Result<ExeInfo, String> {
    let v: serde_json::Value =
        serde_json::from_str(settings_text).map_err(|e| format!("settings.json: {e}"))?;
    serde_json::from_value::<ExeInfo>(
        v.get("exe")
            .cloned()
            .ok_or("в settings.json релиза нет блока exe")?,
    )
    .map_err(|e| format!("settings.json, блок exe: {e}"))
}

/// Какие имена exe пробовать по порядку: имя из `settings.json` релиза (0.10.0: с версией и платформой), затем старые —
/// бета `-beta`, стабильный без, у релизов до 0.5.4 — `vpn-monitor.exe`.
pub fn exe_names(ver: &str, asset: &str) -> Vec<String> {
    let old = if ver.contains('-') {
        [EXE_ASSET_BETA, EXE_ASSET, LEGACY_EXE_ASSET]
    } else {
        [EXE_ASSET, EXE_ASSET_BETA, LEGACY_EXE_ASSET]
    };
    let mut v: Vec<String> = vec![];
    if !asset.is_empty() && !asset.contains(['/', '\\']) {
        v.push(asset.to_string());
    }
    v.extend(old.iter().map(|s| s.to_string()).filter(|s| s != asset));
    v
}

/// Имя exe нового релиза: `domini-vpn-monitor-0.10.0-windows-x64.exe` (бета — с `-beta.N` в версии).
pub fn release_asset(ver: &str) -> String {
    format!("domini-vpn-monitor-{ver}-windows-x64.exe")
}

/// Качает exe версии `ver` в `dest` через `dest.part`, сверяя SHA-256. Возвращает размер.
pub fn download_exe(
    base: &str,
    ver: &str,
    expected_sha256: &str,
    asset: &str,
    dest: &Path,
) -> Result<u64, String> {
    check_release_url(base)?;
    let agent = crate::net::agent(Duration::from_secs(600));
    let names = exe_names(ver, asset);
    let mut url = asset_url(base, ver, &names[0]);
    let mut resp = agent.get(&url).call().map_err(|e| format!("{url}: {e}"))?;
    for name in names.iter().skip(1) {
        if resp.status().as_u16() != 404 {
            break;
        }
        url = asset_url(base, ver, name);
        resp = agent.get(&url).call().map_err(|e| format!("{url}: {e}"))?;
    }
    let st = resp.status().as_u16();
    if st != 200 {
        return Err(format!("{url}: HTTP {st}"));
    }
    let part: PathBuf = dest.with_extension("exe.part");
    let mut f = std::fs::File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
    let mut hasher = Sha256::new();
    let mut reader = resp.body_mut().as_reader();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("{url}: обрыв после {total} байт: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        f.write_all(&buf[..n])
            .map_err(|e| format!("{}: {e}", part.display()))?;
        total += n as u64;
    }
    drop(f);
    let got = hex(&hasher.finalize());
    if !got.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = std::fs::remove_file(&part);
        return Err(format!(
            "SHA-256 не совпал: ждали {expected_sha256}, получили {got}"
        ));
    }
    let _ = std::fs::remove_file(dest);
    std::fs::rename(&part, dest)
        .map_err(|e| format!("{} → {}: {e}", part.display(), dest.display()))?;
    Ok(total)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Имя exe версии в папке установки.
pub fn exe_name(ver: &str) -> String {
    format!("vpn-monitor-{ver}.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_names_new_then_old() {
        assert_eq!(
            exe_names("0.10.0", "domini-vpn-monitor-0.10.0-windows-x64.exe"),
            vec![
                "domini-vpn-monitor-0.10.0-windows-x64.exe",
                "domini-vpn-monitor.exe",
                "domini-vpn-monitor-beta.exe",
                "vpn-monitor.exe"
            ]
        );
        // старый settings.json (без asset) — как раньше
        assert_eq!(exe_names("0.9.12", "")[0], "domini-vpn-monitor.exe");
        assert_eq!(
            exe_names("0.10.0-beta.1", "")[0],
            "domini-vpn-monitor-beta.exe"
        );
        // путь в имени — не доверяем
        assert_eq!(exe_names("0.10.0", "../x.exe")[0], "domini-vpn-monitor.exe");
        assert_eq!(
            release_asset("0.10.0"),
            "domini-vpn-monitor-0.10.0-windows-x64.exe"
        );
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.6.0-beta.1").unwrap(), "0.6.0-beta.1");
        assert!(parse_version("0.6.0-").is_err());
        assert!(parse_version("0.6.0-beta..1").is_err());
        assert!(parse_version("0.6.0-beta 1").is_err());
        assert_eq!(parse_version("v0.1.2\n").unwrap(), "0.1.2");
        assert_eq!(parse_version("\u{feff}1.0.0").unwrap(), "1.0.0");
        assert!(parse_version("latest").is_err());
        assert!(parse_version("<html>").is_err());
        assert!(needs_update("0.2.0", "0.1.0"), "откат тоже обновление");
        assert!(needs_update("0.1.0", "0.2.0"));
        assert!(!needs_update("0.1.0", "v0.1.0"));
        assert!(!needs_update_safe("0.16.2", "0.10.0", MIN_SAFE_VERSION));
        assert!(needs_update_safe("0.16.2", "0.11.0", MIN_SAFE_VERSION));
        assert!(needs_update_safe("0.16.2", "0.16.3", MIN_SAFE_VERSION));
    }

    #[test]
    fn exe_info_ignores_unknown_settings() {
        // настройки будущей версии с незнакомыми полями и значениями — блок exe всё равно читается
        let text = r#"{"schema": 1, "targets": [{"auth": "kerberos"}], "new_field": {"x": 1},
            "exe": {"version": "9.9.9", "sha256": "ab", "crc32": "01", "size": 3, "future": true}}"#;
        let e = exe_info(text).unwrap();
        assert_eq!(e.version, "9.9.9");
        assert!(exe_info(r#"{"schema": 1}"#).is_err());
    }

    #[test]
    fn channel_urls() {
        let b = "https://gitlab.dominigames.com/api/v4/projects/218/packages/generic/vpn-monitor";
        assert_eq!(
            channel_version_url(b, "beta"),
            format!("{b}/beta/latest.version")
        );
        assert_eq!(
            channel_version_url(b, "latest"),
            format!("{b}/latest/latest.version")
        );
        assert_eq!(
            channel_version_url(b, "что-то"),
            format!("{b}/latest/latest.version")
        );
    }

    #[test]
    fn urls() {
        let b = "https://gitlab.dominigames.com/api/v4/projects/218/packages/generic/vpn-monitor/";
        assert_eq!(
            latest_version_url(b),
            "https://gitlab.dominigames.com/api/v4/projects/218/packages/generic/vpn-monitor/latest/latest.version"
        );
        assert_eq!(
            asset_url(b, "0.1.0", EXE_ASSET),
            "https://gitlab.dominigames.com/api/v4/projects/218/packages/generic/vpn-monitor/v0.1.0/domini-vpn-monitor.exe"
        );
    }
}
