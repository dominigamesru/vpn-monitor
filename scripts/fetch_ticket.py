"""Скачать заявку и вложения пользователя из Jira Service Desk (транспортный скрипт скилла triage-ticket).

Что делает:
  1. Принимает номер заявки (ITS-423) или полную ссылку Jira / Service Desk.
  2. Берёт доступ к Jira без вывода секретов: JIRA_TOKEN -> Диспетчер учётных данных Windows
     (DominiVPNMonitor/jira-pat или DominiVPNMonitor/ad) -> логин/пароль из .env.
  3. Скачивает `issue.json` и все вложения (до 25 МБ) в `reports/tickets/<KEY>/` (в .gitignore).
  4. Передаёт скачанную папку в доменный анализатор `scripts/analyze_ticket_bundle.py`
     (распаковка ZIP v1/v2, красные флаги, метрики, Sentry, `summary.md` и загрузка в `#admin`).

Примечание: разбор контента вынесен в `scripts/analyze_ticket_bundle.py`, а сборка данных для создания
тикета — в `scripts/prepare_ticket_data.py`. После выноса транспорта в `domini servicedesk fetch`
этот файл можно будет безопасно удалить без потери доменного анализатора.

Примеры запуска:
  python scripts/fetch_ticket.py ITS-423
  python scripts/fetch_ticket.py https://jira.corp.dominigames.com/browse/ITS-423
  python scripts/fetch_ticket.py ITS-423 --no-attachments
  python scripts/fetch_ticket.py ITS-423 --download-only
"""
import common  # noqa: F401 — UTF-8 в консоли Windows

import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from analyze_ticket_bundle import (  # noqa: F401 — реэкспорт для обратной совместимости
    DEFAULT_JIRA_URL,
    analyze_ticket_dir,
    build_summary_md,
    detect_deep_diag_flags,
    detect_flags,
    safe_name,
    sentry_user_url,
    summarize_metrics,
)
from console import detail, info, ok, section, warn

KEY_RE = re.compile(r"\b([A-Z][A-Z0-9_]{1,19}-\d{1,12})\b")
MAX_ATTACH_BYTES = 25 * 1024 * 1024


def parse_target(raw: str) -> tuple[str, str]:
    """Извлечь (jira_base_url, issue_key) из ключа или URL."""
    s = raw.strip()
    m = KEY_RE.search(s.upper() if "/" not in s else s)
    if not m:
        raise SystemExit(f"Не удалось найти ключ заявки Jira (например ITS-423) в «{raw}».")
    key = m.group(1)
    base = common.ENV.get("JIRA_URL", "").strip() or DEFAULT_JIRA_URL
    if s.startswith(("https://", "http://")):
        u = urllib.parse.urlsplit(s)
        if u.scheme and u.netloc:
            base = f"{u.scheme}://{u.netloc}"
    return base.rstrip("/"), key


def _read_win_cred(target: str) -> tuple[str, str] | None:
    """Прочитать Generic-запись из Диспетчера учётных данных Windows (как в app/src/creds.rs)."""
    if os.name != "nt":
        return None

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wt.DWORD),
            ("Type", wt.DWORD),
            ("TargetName", wt.LPWSTR),
            ("Comment", wt.LPWSTR),
            ("LastWritten", wt.FILETIME),
            ("CredentialBlobSize", wt.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wt.DWORD),
            ("AttributeCount", wt.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wt.LPWSTR),
            ("UserName", wt.LPWSTR),
        ]

    advapi32 = ctypes.windll.advapi32
    advapi32.CredReadW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.POINTER(CREDENTIALW))]
    advapi32.CredReadW.restype = wt.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None

    pcred = ctypes.POINTER(CREDENTIALW)()
    if not advapi32.CredReadW(target, 1, 0, ctypes.byref(pcred)):
        return None
    try:
        c = pcred.contents
        user = c.UserName or ""
        blob = bytes(ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize))
        try:
            secret = blob.decode("utf-8")
            if "\x00" in secret and len(blob) % 2 == 0:
                secret = blob.decode("utf-16-le")
        except UnicodeDecodeError:
            secret = blob.decode("utf-16-le", errors="replace")
        secret = secret.strip("\x00")
        return (user, secret) if secret else None
    finally:
        advapi32.CredFree(pcred)


def _valid(val: str | None) -> str | None:
    if not val:
        return None
    v = val.strip()
    if not v or v.startswith(("your_", "paste_")):
        return None
    return v


def resolve_auth() -> tuple[str, str]:
    """Подобрать заголовок Authorization и человекочитаемое имя источника (без самого секрета)."""
    env = common.ENV
    tok = _valid(os.environ.get("JIRA_TOKEN") or env.get("JIRA_TOKEN"))
    if tok:
        return f"Bearer {tok}", "JIRA_TOKEN (.env)"

    cred = _read_win_cred("DominiVPNMonitor/jira-pat")
    if cred and cred[1]:
        return f"Bearer {cred[1]}", "Windows Credential Manager (DominiVPNMonitor/jira-pat)"

    cred = _read_win_cred("DominiVPNMonitor/ad")
    if cred and cred[0] and cred[1]:
        raw = base64.b64encode(f"{cred[0]}:{cred[1]}".encode("utf-8")).decode("ascii")
        return f"Basic {raw}", f"Windows Credential Manager (DominiVPNMonitor/ad, {cred[0]})"

    for u_key, p_key in (("JIRA_USER", "JIRA_PASSWORD"), ("CONFLUENCE_USER", "CONFLUENCE_PASSWORD"), ("SVN_USER", "SVN_PASSWORD")):
        u = _valid(os.environ.get(u_key) or env.get(u_key))
        p = _valid(os.environ.get(p_key) or env.get(p_key))
        if u and p:
            raw = base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")
            return f"Basic {raw}", f"{u_key}/{p_key} (.env, {u})"

    raise SystemExit(
        "Нет доступа к Jira: задайте JIRA_TOKEN в .env (или CONFLUENCE_USER/CONFLUENCE_PASSWORD), "
        "либо войдите под AD в установленном Domini VPN Monitor."
    )


def http_get(url: str, auth_header: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": auth_header,
            "Accept": "application/json",
            "User-Agent": "DominiVPNMonitor-Triage/1.0",
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:300]
        except OSError:
            pass
        if e.code == 401:
            raise SystemExit("Jira вернула 401 (не авторизовано) — проверьте JIRA_TOKEN или вход AD.")
        if e.code == 403:
            raise SystemExit("Jira вернула 403 (нет доступа к заявке).")
        if e.code == 404:
            raise SystemExit("Jira вернула 404 — заявка не найдена или нет прав её видеть.")
        raise SystemExit(f"Jira вернула HTTP {e.code}: {body}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise SystemExit(f"Не удалось связаться с Jira ({e}) — проверьте VPN и доступ к офису.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ticket", help="Ключ заявки (ITS-423) или полная ссылка Jira / Service Desk")
    ap.add_argument("--no-attachments", action="store_true", help="Не скачивать вложения")
    ap.add_argument("--download-only", action="store_true", help="Только скачать тикет и вложения без разбора контента")
    ap.add_argument("--no-open", action="store_true", help="Не подгружать тикет в локальный #admin")
    ap.add_argument("--out", default="", help="Куда сохранить (по умолчанию reports/tickets/<KEY>)")
    args = ap.parse_args()

    base, key = parse_target(args.ticket)
    auth_header, auth_src = resolve_auth()
    out_dir = Path(args.out) if args.out else (common.REPORTS / "tickets" / key)
    out_dir.mkdir(parents=True, exist_ok=True)

    section(f"Загрузка заявки {key}")
    info(f"Jira: {base} · вход: {auth_src}")

    fields = "summary,description,status,priority,created,updated,reporter,assignee,comment,attachment,issuetype,labels"
    issue_url = f"{base}/rest/api/2/issue/{key}?fields={fields}"
    raw_issue = http_get(issue_url, auth_header)
    issue = json.loads(raw_issue.decode("utf-8"))
    common.write_json(out_dir / "issue.json", issue)

    f = issue.get("fields") or {}
    ok(f"{key}: {f.get('summary') or '(без темы)'}")
    detail(
        f"Статус: {(f.get('status') or {}).get('name', '?')} · "
        f"Приоритет: {(f.get('priority') or {}).get('name', '?')} · "
        f"Автор: {(f.get('reporter') or {}).get('displayName', '?')}"
    )

    if not args.no_attachments:
        for att in f.get("attachment") or []:
            fname = safe_name(att.get("filename") or "file.bin")
            size = int(att.get("size") or 0)
            content_url = att.get("content") or ""
            if not content_url:
                continue
            if size > MAX_ATTACH_BYTES:
                warn(f"Пропущено большое вложение {fname} ({size // (1024 * 1024)} МБ)")
                continue
            data = http_get(content_url, auth_header, timeout=60)
            (out_dir / fname).write_bytes(data)
            info(f"Скачано вложение: {fname} ({len(data)} Б)")

    if not args.download_only:
        analyze_ticket_dir(out_dir, key=key, browse_url=f"{base}/browse/{key}", open_admin=not args.no_open)
    else:
        ok(f"Файлы заявки сохранены: {out_dir}")

    info("Напоминание: reports/tickets/ содержит данные сотрудника (в .gitignore, не коммитить в публичный репо).")


if __name__ == "__main__":
    main()
