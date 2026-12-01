//! Минималистичный LDAPv3-клиент (RFC 4511) для проверки членства пользователя AD в группе администраторов
//! (`CN=AG_vpn-monitor-admins,OU=Groups,DC=corp,DC=dominigames,DC=com`) через корпоративный сервер `ldap://172.20.8.19:389`
//! (ADR 0022). Работает только внутри VPN/офисной сети без внешних зависимостей и без предупреждений про TLS.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use zeroize::Zeroize;

/// AD OID `LDAP_MATCHING_RULE_IN_CHAIN`: находит членство в группе с учётом вложенных групп за один запрос.
const MATCHING_RULE_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// Из `ldap://172.20.8.19:389` (или `172.20.8.19:389`) извлекает `(host, port)`.
pub fn parse_ldap_url(url: &str) -> Result<(String, u16), String> {
    let raw = url.trim();
    let rest = raw
        .strip_prefix("ldap://")
        .or_else(|| raw.strip_prefix("LDAP://"))
        .unwrap_or(raw);
    let host_port = rest.split('/').next().unwrap_or("").trim();
    if host_port.is_empty() {
        return Err("пустой адрес LDAP".into());
    }
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| format!("некорректный порт LDAP: {p}"))?;
        Ok((h.trim_matches(['[', ']']).to_string(), port))
    } else {
        Ok((host_port.trim_matches(['[', ']']).to_string(), 389))
    }
}

/// Извлекает `DC=corp,DC=dominigames,DC=com` и домен `corp.dominigames.com` из DN группы.
pub fn base_dn_and_domain(group_dn: &str) -> (String, String) {
    let dcs: Vec<String> = group_dn
        .split(',')
        .map(str::trim)
        .filter(|part| part.len() > 3 && part[..3].eq_ignore_ascii_case("DC="))
        .map(|part| format!("DC={}", &part[3..]))
        .collect();
    let base_dn = dcs.join(",");
    let domain = dcs
        .iter()
        .map(|d| d[3..].to_lowercase())
        .collect::<Vec<_>>()
        .join(".");
    (base_dn, domain)
}

/// Экранирование значения фильтра LDAP (RFC 4515).
pub fn escape_filter(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'\\' => out.push_str("\\5c"),
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            0 => out.push_str("\\00"),
            _ => out.push(b as char),
        }
    }
    out
}

/// Из логина `CORP\rykov_sergey` или `rykov_sergey@corp.dominigames.com` вытаскивает чистый `sAMAccountName`.
pub fn sam_account_name(login: &str) -> String {
    let t = login.trim();
    let no_dom = t.rsplit_once('\\').map_or(t, |(_, u)| u);
    no_dom
        .split_once('@')
        .map_or(no_dom, |(u, _)| u)
        .to_string()
}

// ---------- BER кодирование ----------

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ]
    }
}

fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + val.len());
    out.push(tag);
    out.extend_from_slice(&ber_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn ber_int(v: i32) -> Vec<u8> {
    if (0..=127).contains(&v) {
        ber_tlv(0x02, &[v as u8])
    } else if (128..=32767).contains(&v) {
        ber_tlv(0x02, &[(v >> 8) as u8, (v & 0xFF) as u8])
    } else {
        ber_tlv(0x02, &v.to_be_bytes())
    }
}

fn ber_enum(v: u8) -> Vec<u8> {
    ber_tlv(0x0A, &[v])
}

fn ber_bool(v: bool) -> Vec<u8> {
    ber_tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

fn ber_octet(s: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, s)
}

fn encode_bind_request(msg_id: i32, bind_dn: &str, password: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&ber_int(3)); // LDAPv3
    body.extend_from_slice(&ber_octet(bind_dn.as_bytes()));
    body.extend_from_slice(&ber_tlv(0x80, password.as_bytes())); // simple auth
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_int(msg_id));
    msg.extend_from_slice(&ber_tlv(0x60, &body)); // APPLICATION 0: BindRequest
    ber_tlv(0x30, &msg)
}

/// SearchRequest: `(&(sAMAccountName=<sam>)(memberOf:1.2.840.113556.1.4.1941:=<group_dn>))`.
fn encode_member_search(msg_id: i32, base_dn: &str, sam: &str, group_dn: &str) -> Vec<u8> {
    // equalityMatch [3] (0xA3): sAMAccountName = sam
    let mut eq_body = Vec::new();
    eq_body.extend_from_slice(&ber_octet(b"sAMAccountName"));
    eq_body.extend_from_slice(&ber_octet(sam.as_bytes()));
    let eq_filter = ber_tlv(0xA3, &eq_body);

    // extensibleMatch [9] (0xA9): matchingRule [1] (0x81), type [2] (0x82), matchValue [3] (0x83)
    let mut ext_body = Vec::new();
    ext_body.extend_from_slice(&ber_tlv(0x81, MATCHING_RULE_IN_CHAIN.as_bytes()));
    ext_body.extend_from_slice(&ber_tlv(0x82, b"memberOf"));
    ext_body.extend_from_slice(&ber_tlv(0x83, group_dn.as_bytes()));
    let ext_filter = ber_tlv(0xA9, &ext_body);

    // AND [0] (0xA0)
    let mut and_body = Vec::new();
    and_body.extend_from_slice(&eq_filter);
    and_body.extend_from_slice(&ext_filter);
    let filter = ber_tlv(0xA0, &and_body);

    // attributes: ["cn"]
    let attrs = ber_tlv(0x30, &ber_octet(b"cn"));

    let mut req = Vec::new();
    req.extend_from_slice(&ber_octet(base_dn.as_bytes()));
    req.extend_from_slice(&ber_enum(2)); // wholeSubtree
    req.extend_from_slice(&ber_enum(0)); // neverDerefAliases
    req.extend_from_slice(&ber_int(1)); // sizeLimit = 1
    req.extend_from_slice(&ber_int(5)); // timeLimit = 5s
    req.extend_from_slice(&ber_bool(false)); // typesOnly
    req.extend_from_slice(&filter);
    req.extend_from_slice(&attrs);

    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_int(msg_id));
    msg.extend_from_slice(&ber_tlv(0x63, &req)); // APPLICATION 3: SearchRequest
    ber_tlv(0x30, &msg)
}

fn encode_unbind(msg_id: i32) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_int(msg_id));
    msg.extend_from_slice(&ber_tlv(0x42, &[])); // APPLICATION 2: UnbindRequest
    ber_tlv(0x30, &msg)
}

// ---------- BER декодирование ----------

fn read_tlv(stream: &mut impl Read) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("LDAP чтение заголовка: {e}"))?;
    let tag = head[0];
    let len = if head[1] & 0x80 == 0 {
        head[1] as usize
    } else {
        let n = (head[1] & 0x7F) as usize;
        if n == 0 || n > 4 {
            return Err("LDAP некорректная длина BER".into());
        }
        let mut lb = [0u8; 4];
        stream
            .read_exact(&mut lb[..n])
            .map_err(|e| format!("LDAP чтение длины: {e}"))?;
        let mut v = 0usize;
        for &b in &lb[..n] {
            v = (v << 8) | b as usize;
        }
        v
    };
    if len > 2 * 1024 * 1024 {
        return Err(format!("LDAP слишком большой ответ ({len} байт)"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("LDAP чтение тела: {e}"))?;
    Ok((tag, buf))
}

fn parse_tlv_slice(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if data.len() < 2 {
        return Err("LDAP обрезан BER-пакет".into());
    }
    let tag = data[0];
    let (len, hdr) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2usize)
    } else {
        let n = (data[1] & 0x7F) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return Err("LDAP некорректная длина в ответе".into());
        }
        let mut v = 0usize;
        for &b in &data[2..2 + n] {
            v = (v << 8) | b as usize;
        }
        (v, 2 + n)
    };
    if data.len() < hdr + len {
        return Err("LDAP неполный BER-элемент".into());
    }
    Ok((tag, &data[hdr..hdr + len], &data[hdr + len..]))
}

/// Разбирает LDAPMessage SEQUENCE → `(protocol_op_tag, op_body)`.
fn read_ldap_message(stream: &mut impl Read) -> Result<(u8, Vec<u8>), String> {
    let (seq_tag, body) = read_tlv(stream)?;
    if seq_tag != 0x30 {
        return Err(format!("LDAP неожиданный тег 0x{seq_tag:02x}"));
    }
    let (id_tag, _id_val, rest) = parse_tlv_slice(&body)?;
    if id_tag != 0x02 {
        return Err("LDAP отсутствует messageID".into());
    }
    let (op_tag, op_val, _) = parse_tlv_slice(rest)?;
    Ok((op_tag, op_val.to_vec()))
}

/// Из BindResponse / SearchResultDone извлекает `resultCode` и `diagnosticMessage`.
fn parse_ldap_result(op_body: &[u8]) -> Result<(u8, String), String> {
    let (code_tag, code_val, rest) = parse_tlv_slice(op_body)?;
    if code_tag != 0x0A || code_val.is_empty() {
        return Err("LDAP отсутствует resultCode".into());
    }
    let code = *code_val.last().unwrap_or(&255);
    let (_, _matched_dn, rest2) = parse_tlv_slice(rest)?;
    let (_, diag_msg, _) = parse_tlv_slice(rest2).unwrap_or((0x04, &[], &[]));
    Ok((code, String::from_utf8_lossy(diag_msg).trim().to_string()))
}

fn try_bind(
    stream: &mut TcpStream,
    msg_id: i32,
    bind_dn: &str,
    password: &str,
) -> Result<(u8, String), String> {
    let mut pkt = encode_bind_request(msg_id, bind_dn, password);
    let wr = stream.write_all(&pkt);
    pkt.zeroize();
    wr.map_err(|e| format!("LDAP отправка Bind: {e}"))?;
    let (tag, body) = read_ldap_message(stream)?;
    if tag != 0x61 {
        return Err(format!("LDAP ожидался BindResponse, получен 0x{tag:02x}"));
    }
    parse_ldap_result(&body)
}

/// Проверяет через plain LDAP (`ldap://host:port`), входит ли пользователь AD в `group_dn` (включая вложенные группы).
/// Возвращает `Ok(true)` (админ), `Ok(false)` (не в группе) или `Err(...)` (нет сети / неверный пароль / ошибка LDAP).
pub fn check_group_member(
    ldap_url: &str,
    group_dn: &str,
    login: &str,
    password: &str,
) -> Result<bool, String> {
    if ldap_url.trim().is_empty() || group_dn.trim().is_empty() {
        return Err("LDAP или группа администраторов не заданы в настройках".into());
    }
    if login.trim().is_empty() || password.is_empty() {
        return Err("нет учётных данных AD".into());
    }
    let (host, port) = parse_ldap_url(ldap_url)?;
    let (base_dn, domain) = base_dn_and_domain(group_dn);
    if base_dn.is_empty() {
        return Err("в DN группы не найдены компоненты DC=...".into());
    }
    let sam = sam_account_name(login);
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("LDAP DNS {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("LDAP адрес {host} не разрешён"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("LDAP {host}:{port} недоступен: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Пробуем стандартный AD UPN (`login@corp.dominigames.com`), затем `CORP\login`
    let mut bind_candidates = Vec::new();
    let trimmed = login.trim();
    if trimmed.contains('@') || trimmed.contains('\\') || trimmed.contains('=') {
        bind_candidates.push(trimmed.to_string());
    } else {
        if !domain.is_empty() {
            bind_candidates.push(format!("{sam}@{domain}"));
            if let Some(short) = domain.split('.').next() {
                bind_candidates.push(format!("{}\\{sam}", short.to_uppercase()));
            }
        }
        bind_candidates.push(sam.clone());
    }

    let mut bound = false;
    let mut last_err = String::new();
    let mut msg_id = 1;
    for cand in &bind_candidates {
        let (code, diag) = try_bind(&mut stream, msg_id, cand, password)?;
        msg_id += 1;
        if code == 0 {
            bound = true;
            break;
        }
        last_err = if code == 49 {
            "LDAP отклонил учётную запись AD (код 49)".into()
        } else if diag.is_empty() {
            format!("LDAP Bind ошибка {code}")
        } else {
            format!("LDAP Bind ошибка {code}: {diag}")
        };
    }
    if !bound {
        return Err(last_err);
    }

    let search = encode_member_search(msg_id, &base_dn, &sam, group_dn.trim());
    msg_id += 1;
    stream
        .write_all(&search)
        .map_err(|e| format!("LDAP отправка Search: {e}"))?;

    let mut found = false;
    loop {
        let (tag, body) = read_ldap_message(&mut stream)?;
        match tag {
            0x64 => {
                // SearchResultEntry
                found = true;
            }
            0x73 => {
                // SearchResultReference — пропускаем (AD часто шлёт рефералы на Configuration/ForestDnsZones)
            }
            0x65 => {
                // SearchResultDone
                let (code, diag) = parse_ldap_result(&body)?;
                let _ = stream.write_all(&encode_unbind(msg_id));
                // code 0 (success) или 4 (sizeLimitExceeded — при sizeLimit=1 значит нашли!)
                if code == 0 || (code == 4 && found) {
                    return Ok(found);
                }
                return Err(format!("LDAP Search ошибка {code}: {diag}"));
            }
            other => {
                return Err(format!("LDAP неожиданный ответ Search 0x{other:02x}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn ldap_result_msg(msg_id: i32, op_tag: u8, code: u8) -> Vec<u8> {
        let mut res = Vec::new();
        res.extend_from_slice(&ber_enum(code));
        res.extend_from_slice(&ber_octet(b""));
        res.extend_from_slice(&ber_octet(b""));
        let mut msg = Vec::new();
        msg.extend_from_slice(&ber_int(msg_id));
        msg.extend_from_slice(&ber_tlv(op_tag, &res));
        ber_tlv(0x30, &msg)
    }

    fn search_entry_msg(msg_id: i32, dn: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&ber_octet(dn.as_bytes()));
        body.extend_from_slice(&ber_tlv(0x30, &[]));
        let mut msg = Vec::new();
        msg.extend_from_slice(&ber_int(msg_id));
        msg.extend_from_slice(&ber_tlv(0x64, &body));
        ber_tlv(0x30, &msg)
    }

    #[test]
    fn url_and_dn_parsing() {
        assert_eq!(
            parse_ldap_url("ldap://172.20.8.19:389").unwrap(),
            ("172.20.8.19".into(), 389)
        );
        assert_eq!(
            parse_ldap_url("ldap://dc1.corp.local").unwrap(),
            ("dc1.corp.local".into(), 389)
        );
        let (base, dom) =
            base_dn_and_domain("CN=AG_vpn-monitor-admins,OU=Groups,DC=corp,DC=dominigames,DC=com");
        assert_eq!(base, "DC=corp,DC=dominigames,DC=com");
        assert_eq!(dom, "corp.dominigames.com");
        assert_eq!(sam_account_name("CORP\\rykov_sergey"), "rykov_sergey");
        assert_eq!(
            sam_account_name("rykov_sergey@corp.dominigames.com"),
            "rykov_sergey"
        );
        assert_eq!(escape_filter("a*(b)\\c"), "a\\2a\\28b\\29\\5cc");
    }

    #[test]
    fn mock_ldap_member_and_non_member() {
        for expected_member in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let (tag1, _b1) = read_ldap_message(&mut s).unwrap();
                assert_eq!(tag1, 0x60); // BindRequest
                s.write_all(&ldap_result_msg(1, 0x61, 0)).unwrap();

                let (tag2, b2) = read_ldap_message(&mut s).unwrap();
                assert_eq!(tag2, 0x63); // SearchRequest
                assert!(b2.windows(14).any(|w| w == b"sAMAccountName"));
                assert!(
                    b2.windows(23)
                        .any(|w| w == MATCHING_RULE_IN_CHAIN.as_bytes())
                );
                if expected_member {
                    s.write_all(&search_entry_msg(
                        2,
                        "CN=Rykov Sergey,OU=Users,DC=corp,DC=dominigames,DC=com",
                    ))
                    .unwrap();
                }
                s.write_all(&ldap_result_msg(2, 0x65, 0)).unwrap();
                let _ = read_ldap_message(&mut s); // Unbind
            });

            let res = check_group_member(
                &format!("ldap://127.0.0.1:{port}"),
                "CN=AG_vpn-monitor-admins,OU=Groups,DC=corp,DC=dominigames,DC=com",
                "rykov_sergey",
                "secret",
            )
            .unwrap();
            assert_eq!(res, expected_member);
            handle.join().unwrap();
        }
    }
}
