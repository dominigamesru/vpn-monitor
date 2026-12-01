//! ZIP-архивы: запись без сжатия (STORE) для вложений в Jira и чтение (STORE + Deflate) для раздела `#admin`.
//! Чтение использует `flate2` (уже в дереве зависимостей) с защитой от zip-bomb и path traversal.

use std::io::Read;

/// CRC-32 (IEEE), как в ZIP.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// Архив из одного файла `name` с содержимым `data`.
pub fn one(name: &str, data: &[u8]) -> Vec<u8> {
    many(&[(name, data)])
}

/// Архив из нескольких файлов (STORE, с поддержкой подпапок вроде `diagnostics/diagnostics.json`).
pub fn many(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let crc = crc32(data);
        let (n, len) = (name.as_bytes(), data.len() as u32);
        let offset = out.len() as u32;
        // локальный заголовок: версия 20, флаг UTF-8 (0x0800), STORE, время 00:00, дата 1980-01-01
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0x08, 0, 0, 0, 0, 0x21, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(n.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(n);
        out.extend_from_slice(data);
        // запись центрального каталога
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0x08, 0, 0, 0, 0, 0x21, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(n.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]); // доп. поле, комментарий, диск, атрибуты
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(n);
    }
    let cd = out.len() as u32;
    let cd_len = central.len() as u32;
    let count = files.len() as u16;
    out.extend_from_slice(&central);
    // конец каталога
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const MAX_READ_FILES: usize = 200;
const MAX_READ_TOTAL_BYTES: usize = 50 * 1024 * 1024;
const MAX_READ_FILE_BYTES: usize = 20 * 1024 * 1024;

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Нормализует путь внутри архива и отбрасывает опасные (`..`, абсолютные).
fn sanitize_zip_name(raw: &str) -> Option<String> {
    let norm = raw.replace('\\', "/");
    let trimmed = norm.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.ends_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for p in trimmed.split('/') {
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." || p.contains('\0') {
            return None;
        }
        parts.push(p);
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Читает ZIP-архив (методы STORE и Deflate) по центральному каталогу.
pub fn read_many(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() < 22 {
        return Err("файл слишком мал — это не ZIP-архив".into());
    }
    // Ищем EOCD (0x06054b50) с конца (с учётом возможного комментария до 65 КБ)
    let search_start = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    for i in (search_start..=bytes.len() - 22).rev() {
        if u32le(bytes, i) == 0x0605_4b50 {
            let comment_len = u16le(bytes, i + 20) as usize;
            if i + 22 + comment_len == bytes.len() {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or("не найден каталог ZIP (EOCD)")?;
    let total_entries = u16le(bytes, eocd + 10) as usize;
    let cd_size = u32le(bytes, eocd + 12) as usize;
    let cd_offset = u32le(bytes, eocd + 16) as usize;
    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end > bytes.len())
    {
        return Err("повреждён центральный каталог ZIP".into());
    }

    let mut pos = cd_offset;
    let cd_end = cd_offset + cd_size;
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    for _ in 0..total_entries.min(MAX_READ_FILES) {
        if pos + 46 > cd_end || u32le(bytes, pos) != 0x0201_4b50 {
            break;
        }
        let method = u16le(bytes, pos + 10);
        let comp_size = u32le(bytes, pos + 20) as usize;
        let uncomp_size = u32le(bytes, pos + 24) as usize;
        let name_len = u16le(bytes, pos + 28) as usize;
        let extra_len = u16le(bytes, pos + 30) as usize;
        let comment_len = u16le(bytes, pos + 32) as usize;
        let local_off = u32le(bytes, pos + 42) as usize;
        let entry_end = pos + 46 + name_len + extra_len + comment_len;
        if entry_end > cd_end {
            return Err("повреждена запись каталога ZIP".into());
        }
        let raw_name = String::from_utf8_lossy(&bytes[pos + 46..pos + 46 + name_len]).to_string();
        pos = entry_end;

        let Some(clean_name) = sanitize_zip_name(&raw_name) else {
            continue;
        };
        if uncomp_size > MAX_READ_FILE_BYTES {
            return Err(format!("файл «{clean_name}» в архиве слишком большой"));
        }
        if local_off + 30 > bytes.len() || u32le(bytes, local_off) != 0x0403_4b50 {
            return Err(format!("повреждён локальный заголовок «{clean_name}»"));
        }
        let l_name_len = u16le(bytes, local_off + 26) as usize;
        let l_extra_len = u16le(bytes, local_off + 28) as usize;
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let Some(data_end) = data_start.checked_add(comp_size) else {
            return Err(format!("переполнение размера «{clean_name}»"));
        };
        if data_end > bytes.len() {
            return Err(format!("обрезаны данные файла «{clean_name}»"));
        }
        let raw_slice = &bytes[data_start..data_end];
        let content = match method {
            0 => raw_slice.to_vec(),
            8 => {
                let dec = flate2::read::DeflateDecoder::new(raw_slice);
                let mut buf = Vec::with_capacity(uncomp_size.min(1024 * 1024));
                dec.take((MAX_READ_FILE_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("ошибка распаковки «{clean_name}»: {e}"))?;
                if buf.len() > MAX_READ_FILE_BYTES {
                    return Err(format!("файл «{clean_name}» превысил лимит размера"));
                }
                buf
            }
            other => {
                return Err(format!(
                    "неподдерживаемый метод сжатия ZIP ({other}) для «{clean_name}»"
                ));
            }
        };
        total_bytes = total_bytes.saturating_add(content.len());
        if total_bytes > MAX_READ_TOTAL_BYTES {
            return Err("архив превышает допустимый суммарный размер (50 МБ)".into());
        }
        out.push((clean_name, content));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn crc_and_layout() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let z = one("metrics_7d.json", b"{\"records\":[]}");
        assert_eq!(&z[..4], b"PK\x03\x04");
        assert_eq!(&z[z.len() - 22..z.len() - 18], b"PK\x05\x06");
        assert!(z.windows(15).any(|w| w == b"metrics_7d.json"));
    }

    #[test]
    fn roundtrip_store_with_subdirs() {
        let z = many(&[
            ("summary.txt", b"hello\nworld"),
            ("diagnostics/diagnostics.json", b"{\"ok\":true}"),
            ("metrics/metrics_1d.json", b"{\"records\":[]}"),
        ]);
        let files = read_many(&z).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[0], ("summary.txt".into(), b"hello\nworld".to_vec()));
        assert_eq!(
            files[1],
            (
                "diagnostics/diagnostics.json".into(),
                b"{\"ok\":true}".to_vec()
            )
        );
    }

    #[test]
    fn reads_deflate_zip() {
        // Собираем валидный Deflate ZIP вручную
        let payload = b"{\"hello\":\"deflate-world\",\"repeat\":\"aaaaaaaaaaaaaaaaaaaa\"}";
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(payload).unwrap();
        let comp = enc.finish().unwrap();
        let crc = crc32(payload);
        let name = b"diagnostics/diagnostics.json";
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0x21, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&comp);
        let cd_off = out.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0x21, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 12]);
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name);
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let parsed = read_many(&out).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "diagnostics/diagnostics.json");
        assert_eq!(parsed[0].1, payload);
    }
}
