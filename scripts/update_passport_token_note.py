"""Добавляет или обновляет expand-секцию в конце паспорта VPN Monitor в Confluence (страница 46499140)
с якорем `gitlab-release-token`, напоминанием о сроке действия токена (до 30 ноября 2027) и
инструкцией по перевыпуску.

Авторизация в Confluence:
  1. Windows Credential Manager (`DominiVPNMonitor/confluence-pat` → Bearer, `DominiVPNMonitor/ad` → Basic)
  2. `.env` (`CONFLUENCE_TOKEN` → Bearer, `CONFLUENCE_USER` + `CONFLUENCE_PASSWORD` → Basic)
"""
import common  # noqa: F401

import base64
import ctypes
from ctypes import wintypes
import html
import json
import os
import re
import urllib.request

PAGE_ID = "46499140"
ANCHOR_NAME = "gitlab-release-token"
MARKER_START = "<!-- gitlab-release-token-section:start -->"
MARKER_END = "<!-- gitlab-release-token-section:end -->"
DEFAULT_RENEW_URL = "https://gitlab.dominigames.com/admin/users/vpn-monitor/impersonation_tokens"
DEFAULT_REPO_URL = "https://gitlab.dominigames.com/vpn-monitor-public/releases"
GITHUB_SECRETS_URL = "https://github.com/dominigamesru/vpn-monitor/settings/secrets/actions"
GITHUB_VARS_URL = "https://github.com/dominigamesru/vpn-monitor/settings/variables/actions"


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIAL_ATTRIBUTEW(ctypes.Structure):
    _fields_ = [
        ("Keyword", wintypes.LPWSTR),
        ("Flags", wintypes.DWORD),
        ("ValueSize", wintypes.DWORD),
        ("Value", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.POINTER(_CREDENTIAL_ATTRIBUTEW)),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _read_win_cred(target: str) -> tuple[str, str] | None:
    if os.name != "nt":
        return None
    advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
    advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
    advapi32.CredReadW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None

    pcred = ctypes.POINTER(_CREDENTIALW)()
    if not advapi32.CredReadW(target, 1, 0, ctypes.byref(pcred)):
        return None
    try:
        c = pcred.contents
        user = c.UserName or ""
        blob = bytes(c.CredentialBlob[: c.CredentialBlobSize]) if c.CredentialBlobSize else b""
        # Rust creds.rs сохраняет секрет в UTF-8, а стандартные клиенты могут в UTF-16LE
        try:
            secret = blob.decode("utf-8")
            if "\x00" in secret:
                secret = blob.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            secret = blob.decode("utf-16-le", errors="replace").rstrip("\x00")
        return user, secret
    finally:
        advapi32.CredFree(pcred)


def auth_headers() -> dict[str, str]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    # 1. Windows Credential Manager (как в самом Domini VPN Monitor)
    pat = _read_win_cred("DominiVPNMonitor/confluence-pat")
    if pat and pat[1]:
        headers["Authorization"] = "Bearer " + pat[1]
        return headers
    ad = _read_win_cred("DominiVPNMonitor/ad")
    if ad and ad[0] and ad[1]:
        raw = base64.b64encode(f"{ad[0]}:{ad[1]}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = "Basic " + raw
        return headers
    # 2. .env fallback
    env = common.ENV
    tok = env.get("CONFLUENCE_TOKEN", "")
    if tok and not tok.startswith(("paste_", "your_")):
        headers["Authorization"] = "Bearer " + tok
        return headers
    user, pwd = common.require_env("CONFLUENCE_USER", "CONFLUENCE_PASSWORD")
    raw = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
    headers["Authorization"] = "Basic " + raw
    return headers


def build_section_xhtml() -> tuple[str, str, str]:
    env = common.ENV
    renew_raw = (env.get("GITLAB_RELEASE_RENEW_TOKEN_URL") or DEFAULT_RENEW_URL).strip()
    repo_raw = (env.get("GITLAB_RELEASE_REPO_URL") or DEFAULT_REPO_URL).strip().rstrip("/")
    renew_url = html.escape(renew_raw, quote=True)
    repo_url = html.escape(repo_raw, quote=True)
    gh_sec = html.escape(GITHUB_SECRETS_URL, quote=True)
    gh_var = html.escape(GITHUB_VARS_URL, quote=True)
    xhtml = (
        f"{MARKER_START}"
        f'<ac:structured-macro ac:name="anchor"><ac:parameter ac:name="">{ANCHOR_NAME}</ac:parameter></ac:structured-macro>'
        f'<ac:structured-macro ac:name="expand">'
        f'<ac:parameter ac:name="title">Для сопровождения: зеркало релизов в GitLab и обновление токена (действует до 30 ноября 2027)</ac:parameter>'
        f"<ac:rich-text-body>"
        f"<p><strong>Напоминание:</strong> токен публикации релизов <code>GITLAB_RELEASE_TOKEN</code> действует <strong>до 30 ноября 2027 года</strong>. "
        f"Когда срок подойдёт к концу (или workflow <code>release</code> в GitHub Actions упадёт с HTTP 401/403), выполните шаги ниже.</p>"
        f"<p><strong>Зеркало релизов в GitLab:</strong> <a href=\"{repo_url}/-/releases\">{repo_url}/-/releases</a> "
        f"(публичный проект, только бинари <code>.exe</code>, <code>settings.json</code> и заметки релизов — без исходников).</p>"
        f"<ol>"
        f"<li>Откройте страницу токенов сервисной учётной записи в GitLab: "
        f"<a href=\"{renew_url}\">{renew_url}</a>.</li>"
        f"<li>Создайте новый токен с правом (scope) <code>api</code> (у учётной записи должна оставаться роль <code>Maintainer</code> в проекте зеркала релизов).</li>"
        f"<li>Обновите секрет <code>GITLAB_RELEASE_TOKEN</code> в GitHub Actions: "
        f"<a href=\"{gh_sec}\">{gh_sec}</a> (и при необходимости в локальном <code>.env</code>).</li>"
        f"<li>Если меняли путь репозитория в GitLab (например, на <code>vpn-monitor-public/vpn-monitor</code>), "
        f"обновите переменную <code>GITLAB_RELEASE_REPO_URL</code> в <a href=\"{gh_var}\">{gh_var}</a>.</li>"
        f"<li>Обновите дату истечения токена в заголовке этой секции и перезапустите упавший workflow <code>release</code> в GitHub Actions.</li>"
        f"</ol>"
        f"</ac:rich-text-body>"
        f"</ac:structured-macro>"
        f"{MARKER_END}"
    )
    return xhtml, renew_raw, repo_raw


def main() -> int:
    base = (common.ENV.get("CONFLUENCE_URL") or "https://confluence.corp.dominigames.com").rstrip("/")
    headers = auth_headers()
    url = f"{base}/rest/api/content/{PAGE_ID}?expand=body.storage,version,space"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as resp:
        page = json.loads(resp.read().decode("utf-8"))

    body = page["body"]["storage"]["value"]
    section, renew_raw, repo_raw = build_section_xhtml()
    if MARKER_START in body and MARKER_END in body:
        new_body = re.sub(
            re.escape(MARKER_START) + r".*?" + re.escape(MARKER_END),
            lambda _m: section,
            body,
            flags=re.S,
        )
    else:
        new_body = body + "\n" + section

    payload = {
        "id": page["id"],
        "type": "page",
        "title": page["title"],
        "space": {"key": page["space"]["key"]},
        "version": {
            "number": page["version"]["number"] + 1,
            "message": "Добавлена expand-секция с инструкцией обновления GITLAB_RELEASE_TOKEN (до 30.11.2027)",
        },
        "body": {"storage": {"value": new_body, "representation": "storage"}},
    }
    put_req = urllib.request.Request(
        f"{base}/rest/api/content/{PAGE_ID}",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="PUT",
    )
    with urllib.request.urlopen(put_req, timeout=25) as resp:
        updated = json.loads(resp.read().decode("utf-8"))

    anchor_id = re.sub(r"\s+", "", updated["title"]) + "-" + ANCHOR_NAME
    print(f"OK: Confluence page {PAGE_ID} updated to v{updated['version']['number']}")
    print(f"Title: {updated['title']}")
    print(f"Anchor fragment: #{anchor_id}")
    print(f"Renew URL used: {renew_raw}")
    print(f"Repo URL used: {repo_raw}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
