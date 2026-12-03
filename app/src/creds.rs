//! Креды AD и токены (Confluence PAT, Jira PAT, GitLab OAuth) в Диспетчере учётных данных Windows (ADR 0006):
//! шифрование DPAPI, привязка к пользователю Windows; ни в файлы, ни в лог не попадают. Секреты затираются в памяти
//! (`zeroize`) при освобождении. Не на Windows — только в памяти процесса (тесты, `--check`).

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const AD_TARGET: &str = "DominiVPNMonitor/ad";
const GITLAB_TARGET: &str = "DominiVPNMonitor/gitlab-oauth";
const CONFLUENCE_PAT_TARGET: &str = "DominiVPNMonitor/confluence-pat";
const JIRA_PAT_TARGET: &str = "DominiVPNMonitor/jira-pat";

#[derive(Clone)]
pub struct AdCreds {
    pub login: String,
    pub password: String,
}

impl Drop for AdCreds {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl std::fmt::Debug for AdCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AdCreds {{ login: {:?}, password: *** }}", self.login)
    }
}

/// Токен GitLab, полученный по паролю AD (OAuth, право `read_api`).
#[derive(Clone, Serialize, Deserialize)]
pub struct GitlabToken {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Секунды UNIX; 0 — без срока.
    #[serde(default)]
    pub expires_at: u64,
}

impl Drop for GitlabToken {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(rt) = &mut self.refresh_token {
            rt.zeroize();
        }
    }
}

impl std::fmt::Debug for GitlabToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GitlabToken {{ access_token: ***, refresh_token: {}, expires_at: {} }}",
            if self.refresh_token.is_some() {
                "Some(***)"
            } else {
                "None"
            },
            self.expires_at
        )
    }
}

pub fn load_ad() -> Option<AdCreds> {
    let (user, secret) = store::read(AD_TARGET)?;
    (!user.is_empty() && !secret.is_empty()).then_some(AdCreds {
        login: user,
        password: secret,
    })
}

/// Только логин AD без расшифровки и копирования пароля в кучу (для `/api/state`, сводок и UI).
pub fn load_ad_login() -> Option<String> {
    store::read_user(AD_TARGET).filter(|u| !u.is_empty())
}

pub fn save_ad(c: &AdCreds) -> Result<(), String> {
    store::write(AD_TARGET, &c.login, &c.password)
}

pub fn delete_ad() -> Result<(), String> {
    let _ = store::delete(GITLAB_TARGET);
    let _ = store::delete(CONFLUENCE_PAT_TARGET);
    let _ = store::delete(JIRA_PAT_TARGET);
    store::delete(AD_TARGET)
}

pub fn load_gitlab() -> Option<GitlabToken> {
    let (_, mut secret) = store::read(GITLAB_TARGET)?;
    let parsed = serde_json::from_str(&secret).ok();
    secret.zeroize();
    parsed
}

pub fn save_gitlab(t: &GitlabToken) -> Result<(), String> {
    let mut json = serde_json::to_string(t).map_err(|e| e.to_string())?;
    let res = store::write(GITLAB_TARGET, "gitlab", &json);
    json.zeroize();
    res
}

pub fn load_confluence_pat() -> Option<String> {
    let (_, secret) = store::read(CONFLUENCE_PAT_TARGET)?;
    (!secret.is_empty()).then_some(secret)
}

pub fn save_confluence_pat(token: &str) -> Result<(), String> {
    store::write(CONFLUENCE_PAT_TARGET, "confluence-pat", token)
}

pub fn delete_confluence_pat() -> Result<(), String> {
    store::delete(CONFLUENCE_PAT_TARGET)
}

pub fn load_jira_pat() -> Option<String> {
    let (_, secret) = store::read(JIRA_PAT_TARGET)?;
    (!secret.is_empty()).then_some(secret)
}

pub fn save_jira_pat(token: &str) -> Result<(), String> {
    store::write(JIRA_PAT_TARGET, "jira-pat", token)
}

pub fn delete_jira_pat() -> Result<(), String> {
    store::delete(JIRA_PAT_TARGET)
}

#[cfg(windows)]
mod store {
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use zeroize::Zeroize;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        unsafe {
            while *p.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
        }
    }

    pub fn read_user(target: &str) -> Option<String> {
        let t = wide(target);
        let mut p: *mut CREDENTIALW = std::ptr::null_mut();
        unsafe {
            if CredReadW(t.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) == 0 || p.is_null() {
                return None;
            }
            let c = &*p;
            let user = from_wide(c.UserName);
            if !c.CredentialBlob.is_null() && c.CredentialBlobSize > 0 {
                std::slice::from_raw_parts_mut(c.CredentialBlob, c.CredentialBlobSize as usize)
                    .zeroize();
            }
            CredFree(p as *const _);
            Some(user)
        }
    }

    pub fn read(target: &str) -> Option<(String, String)> {
        let t = wide(target);
        let mut p: *mut CREDENTIALW = std::ptr::null_mut();
        unsafe {
            if CredReadW(t.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) == 0 || p.is_null() {
                return None;
            }
            let c = &*p;
            let user = from_wide(c.UserName);
            let secret = if !c.CredentialBlob.is_null() && c.CredentialBlobSize > 0 {
                let blob =
                    std::slice::from_raw_parts_mut(c.CredentialBlob, c.CredentialBlobSize as usize);
                let mut units: Vec<u16> = blob
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes(*b))
                    .collect();
                let s = String::from_utf16_lossy(&units);
                units.zeroize();
                blob.zeroize();
                s
            } else {
                String::new()
            };
            CredFree(p as *const _);
            Some((user, secret))
        }
    }

    pub fn write(target: &str, user: &str, secret: &str) -> Result<(), String> {
        let mut t = wide(target);
        let mut u = wide(user);
        let mut blob: Vec<u8> = secret
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: t.as_mut_ptr(),
            UserName: u.as_mut_ptr(),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..Default::default()
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        blob.zeroize();
        if ok == 0 {
            Err(format!(
                "Диспетчер учётных данных: не записать ({})",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }

    pub fn delete(target: &str) -> Result<(), String> {
        let t = wide(target);
        if unsafe { CredDeleteW(t.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(1168) {
                return Ok(()); // ERROR_NOT_FOUND
            }
            return Err(format!("Диспетчер учётных данных: не удалить ({e})"));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod store {
    use std::collections::HashMap;
    use std::sync::Mutex;

    static MEM: Mutex<Option<HashMap<String, (String, String)>>> = Mutex::new(None);

    pub fn read_user(target: &str) -> Option<String> {
        MEM.lock()
            .ok()?
            .as_ref()?
            .get(target)
            .map(|(u, _)| u.clone())
    }
    pub fn read(target: &str) -> Option<(String, String)> {
        MEM.lock().ok()?.as_ref()?.get(target).cloned()
    }
    pub fn write(target: &str, user: &str, secret: &str) -> Result<(), String> {
        let mut g = MEM.lock().map_err(|e| e.to_string())?;
        g.get_or_insert_with(HashMap::new)
            .insert(target.into(), (user.into(), secret.into()));
        Ok(())
    }
    pub fn delete(target: &str) -> Result<(), String> {
        if let Ok(mut g) = MEM.lock()
            && let Some(m) = g.as_mut()
        {
            m.remove(target);
        }
        Ok(())
    }
}

/// Имя файла постоянного пользовательского Bearer-токена для локального HTTP API и MCP (ADR 0026).
pub const API_TOKEN_FILE: &str = "api.token";

/// Читает токен из `dir/api.token` или создаёт новый криптостойкий 256-битный hex-токен (64 символа).
/// Токен постоянный для текущего пользователя Windows, чтобы подключённые MCP-клиенты не ломались после
/// перезапуска или автообновления. Папка `%LOCALAPPDATA%\DominiVPNMonitor` доступна только текущему пользователю.
pub fn load_or_create_api_token(dir: &std::path::Path) -> String {
    let path = dir.join(API_TOKEN_FILE);
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let tok = raw.trim();
        if is_valid_api_token_format(tok) {
            return tok.to_string();
        }
    }
    let tok = generate_api_token();
    let _ = std::fs::create_dir_all(dir);
    if let Err(e) = write_private_file(&path, &format!("{tok}\n")) {
        crate::warn!("api", "не записать {}: {e}", path.display());
    } else {
        crate::info!("api", "создан локальный Bearer-токен ({})", path.display());
    }
    tok
}

/// Проверяет, что строка похожа на валидный токен из `api.token` (32..=128 ASCII-символов без пробелов).
pub fn is_valid_api_token_format(s: &str) -> bool {
    (32..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Генерирует 256-битный криптостойкий hex-токен (64 символа) из системного CSPRNG.
pub fn generate_api_token() -> String {
    let mut bytes = [0u8; 32];
    if !os_random_bytes(&mut bytes) {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.update(now.to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        let addr = (&bytes as *const [u8; 32]) as usize;
        h.update(addr.to_le_bytes());
        bytes.copy_from_slice(&h.finalize());
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Извлекает токен из заголовка `Authorization: Bearer <token>` (регистронезависимо к схеме `Bearer`).
pub fn extract_bearer(header_val: &str) -> Option<&str> {
    let trimmed = header_val.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    (!tok.is_empty()).then_some(tok)
}

/// Сравнение секретов за постоянное время (защита от timing-атак).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(windows)]
fn os_random_bytes(buf: &mut [u8]) -> bool {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn SystemFunction036(buf: *mut u8, len: u32) -> u8;
    }
    // SAFETY: `buf` валиден на `buf.len()` байт; RtlGenRandom заполняет переданный буфер.
    unsafe { SystemFunction036(buf.as_mut_ptr(), buf.len() as u32) != 0 }
}

#[cfg(not(windows))]
fn os_random_bytes(buf: &mut [u8]) -> bool {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .is_ok()
}

fn write_private_file(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_token_persists_and_extracts_bearer() {
        let dir = std::env::temp_dir().join(format!("vpnmon-api-tok-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t1 = load_or_create_api_token(&dir);
        assert_eq!(t1.len(), 64);
        assert!(is_valid_api_token_format(&t1));
        let t2 = load_or_create_api_token(&dir);
        assert_eq!(t1, t2, "токен должен сохраняться между перезапусками");
        assert_eq!(extract_bearer(&format!("Bearer {t1}")), Some(t1.as_str()));
        assert_eq!(
            extract_bearer(&format!("bearer   {t1}  ")),
            Some(t1.as_str())
        );
        assert_eq!(extract_bearer("Basic abc"), None);
        assert_eq!(extract_bearer("Bearer "), None);
        assert!(ct_eq(t1.as_bytes(), t2.as_bytes()));
        assert!(!ct_eq(t1.as_bytes(), b"wrong"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_hides_secrets() {
        let c = AdCreds {
            login: "s.rykov".into(),
            password: "p@ss".into(),
        };
        assert_eq!(c.login, "s.rykov");
        assert!(!format!("{c:?}").contains("p@ss"));
        let g = GitlabToken {
            access_token: "glpat-secret".into(),
            refresh_token: Some("refresh-secret".into()),
            expires_at: 123,
        };
        let dbg = format!("{g:?}");
        assert!(!dbg.contains("glpat-secret"));
        assert!(!dbg.contains("refresh-secret"));
    }

    #[test]
    fn test_target_roundtrip_does_not_touch_production_ad() {
        // Пишем в отдельный тестовый ключ, чтобы не затирать боевой вход разработчика в Windows Credential Manager
        const TEST_TARGET: &str = "DominiVPNMonitor/ad-unit-test";
        if let Err(e) = store::write(TEST_TARGET, "s.rykov", "p@ss") {
            // В изолированной песочнице Windows Credential Manager может вернуть Access denied (5)
            assert!(
                e.contains("os error 5") || e.contains("Access is denied"),
                "неожиданная ошибка записи: {e}"
            );
            return;
        }
        let (u, p) = store::read(TEST_TARGET).unwrap();
        assert_eq!(u, "s.rykov");
        assert_eq!(p, "p@ss");
        assert_eq!(store::read_user(TEST_TARGET).as_deref(), Some("s.rykov"));
        store::delete(TEST_TARGET).unwrap();
        assert!(store::read(TEST_TARGET).is_none());
    }
}
