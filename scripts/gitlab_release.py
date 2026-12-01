"""Публикация релизов Domini VPN Monitor в публичный GitLab (только бинари и заметки, без исходников)
и перенос всех уже выпущенных релизов с GitHub.

Использует:
  - GITLAB_RELEASE_REPO_URL (по умолчанию https://gitlab.dominigames.com/vpn-monitor-public/releases)
  - GITLAB_RELEASE_TOKEN    (токен с правами `api` и ролью Maintainer в проекте; текущий до 2027-11-30)

При ошибке авторизации (401/403) печатает инструкцию по перевыпуску токена со ссылкой на якорь
в паспорте VPN Monitor в Confluence (в GitHub Actions — в формате `::error::`).
"""
import common  # noqa: F401 — UTF-8, ENV, ROOT

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_REPO_URL = "https://gitlab.dominigames.com/vpn-monitor-public/releases"
PACKAGE_NAME = "vpn-monitor"
TOKEN_EXPIRES_NOTE = "30 ноября 2027"
PASSPORT_ANCHOR_URL = (
    "https://confluence.corp.dominigames.com/spaces/IT/pages/46499140/"
    "IT+%D0%A2%D1%80%D0%B5%D0%B9+%D0%BF%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D0%B5+Domini+VPN+Monitor"
    "#IT%D0%A2%D1%80%D0%B5%D0%B9%D0%BF%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D0%B5DominiVPNMonitor-gitlab-release-token"
)
GITHUB_SECRETS_URL = "https://github.com/dominigamesru/vpn-monitor/settings/secrets/actions"


def _env(key: str, default: str = "") -> str:
    val = os.environ.get(key)
    if val is None or not val.strip():
        val = common.ENV.get(key, "")
    return (val or default).strip()


def parse_repo_url(repo_url: str) -> tuple[str, str, str]:
    """'https://gitlab.dominigames.com/vpn-monitor-public/releases' -> (origin, project_path, encoded_path)."""
    clean = repo_url.strip().rstrip("/")
    if clean.endswith(".git"):
        clean = clean[:-4]
    u = urllib.parse.urlsplit(clean)
    if not u.scheme or not u.netloc or not u.path.strip("/"):
        raise SystemExit(f"Некорректный GITLAB_RELEASE_REPO_URL: {repo_url!r}")
    origin = f"{u.scheme}://{u.netloc}"
    project_path = u.path.strip("/")
    encoded = urllib.parse.quote(project_path, safe="")
    return origin, project_path, encoded


def emit_error(msg: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in msg.splitlines():
            if line.strip():
                print(f"::error::{line}", file=sys.stderr)
    else:
        print(f"ОШИБКА: {msg}", file=sys.stderr)


def fail_token_error(status: int, detail: str = "") -> None:
    renew = _env("GITLAB_RELEASE_RENEW_TOKEN_URL")
    lines = [
        f"Публикация в GitLab не прошла (HTTP {status}): токен GITLAB_RELEASE_TOKEN истёк (текущий до {TOKEN_EXPIRES_NOTE}), отозван или не хватает прав (нужны scope `api` и роль Maintainer).",
        f"Инструкция по перевыпуску и обновлению секрета — в паспорте Confluence: {PASSPORT_ANCHOR_URL}",
        f"Куда вставить новый токен: {GITHUB_SECRETS_URL} (секрет GITLAB_RELEASE_TOKEN).",
    ]
    if renew:
        lines.append(f"Страница перевыпуска токена: {renew}")
    if detail:
        lines.append(f"Ответ GitLab: {detail[:300]}")
    emit_error("\n".join(lines))
    raise SystemExit(2)


class GitLabClient:
    def __init__(self, repo_url: str, token: str):
        if not token or token.startswith(("paste_", "your_")):
            fail_token_error(401, "переменная GITLAB_RELEASE_TOKEN не задана или содержит заглушку")
        self.repo_url = repo_url.rstrip("/")
        self.origin, self.project_path, self.encoded = parse_repo_url(repo_url)
        self.api_base = f"{self.origin}/api/v4/projects/{self.encoded}"
        self.project_id: int | None = None
        self._token = token

    def _request(
        self,
        method: str,
        path: str,
        *,
        data: bytes | None = None,
        json_body: dict | None = None,
        content_type: str | None = None,
        allow_status: tuple[int, ...] = (),
        timeout: int = 120,
    ) -> tuple[int, bytes]:
        url = path if path.startswith("http") else f"{self.api_base}{path}"
        headers = {"PRIVATE-TOKEN": self._token, "User-Agent": "domini-vpn-monitor-release/1"}
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            body = e.read()
            if e.code in allow_status:
                return e.code, body
            text = body.decode("utf-8", errors="replace")
            if e.code in (401, 403):
                fail_token_error(e.code, text)
            raise RuntimeError(f"GitLab {method} {url} -> HTTP {e.code}: {text[:400]}") from None

    def get_project(self) -> dict:
        _, raw = self._request("GET", "")
        proj = json.loads(raw.decode("utf-8"))
        self.project_id = proj.get("id")
        return proj

    def package_file_url(self, pkg_version: str, filename: str) -> str:
        v = urllib.parse.quote(pkg_version, safe="")
        fn = urllib.parse.quote(filename, safe="")
        base = f"{self.origin}/api/v4/projects/{self.project_id}" if self.project_id else self.api_base
        return f"{base}/packages/generic/{PACKAGE_NAME}/{v}/{fn}"

    def delete_package_if_exists(self, pkg_version: str) -> None:
        st, raw = self._request(
            "GET",
            f"/packages?package_type=generic&package_name={urllib.parse.quote(PACKAGE_NAME)}&package_version={urllib.parse.quote(pkg_version)}",
            allow_status=(404,),
        )
        if st != 200:
            return
        for pkg in json.loads(raw.decode("utf-8")):
            if pkg.get("name") == PACKAGE_NAME and pkg.get("version") == pkg_version:
                self._request("DELETE", f"/packages/{pkg['id']}", allow_status=(204, 404))

    def upload_package_file(self, pkg_version: str, filename: str, content: bytes) -> str:
        url = self.package_file_url(pkg_version, filename)
        self._request("PUT", url, data=content, content_type="application/octet-stream", timeout=180)
        return url

    def get_release(self, tag: str) -> dict | None:
        st, raw = self._request("GET", f"/releases/{urllib.parse.quote(tag, safe='')}", allow_status=(404,))
        if st == 404:
            return None
        return json.loads(raw.decode("utf-8"))

    def publish_release(
        self,
        *,
        version: str,
        tag: str,
        title: str,
        notes: str,
        files: list[tuple[str, bytes]],
        released_at: str | None = None,
        default_branch: str = "main",
        skip_existing: bool = False,
    ) -> dict:
        existing = self.get_release(tag)
        if existing and skip_existing:
            existing_names = {lnk.get("name") for lnk in existing.get("assets", {}).get("links", [])}
            wanted = {fn for fn, _ in files}
            if wanted.issubset(existing_names):
                print(f"  [skip] {tag} уже опубликован ({len(wanted)} файлов)")
                return existing

        # Версия пакета в Generic Package Registry — с ведущей `v` (например `v0.14.0`), чтобы раскладка
        # `{base}/v{ver}/settings.json` и `{base}/v{ver}/{asset}` совпадала 1-в-1 с контрактом `update.rs`.
        pkg_ver = tag if tag.startswith("v") else f"v{version}"
        links = []
        for fn, data in files:
            pkg_url = self.upload_package_file(pkg_ver, fn, data)
            links.append({
                "name": fn,
                "url": pkg_url,
                "direct_asset_path": f"/{fn}",
                "link_type": "package",
            })

        description = (notes or "").strip() or f"Релиз {title}"
        if not existing:
            payload: dict = {
                "name": title,
                "tag_name": tag,
                "ref": default_branch,
                "description": description,
                "assets": {"links": links},
            }
            if released_at:
                payload["released_at"] = released_at
            _, raw = self._request("POST", "/releases", json_body=payload)
            print(f"  [new]  {tag} ({len(links)} файлов)")
            return json.loads(raw.decode("utf-8"))

        # Релиз уже есть — обновим метаданные и докинем недостающие ссылки
        self._request(
            "PUT",
            f"/releases/{urllib.parse.quote(tag, safe='')}",
            json_body={"name": title, "description": description},
        )
        existing_links = {lnk.get("name"): lnk for lnk in existing.get("assets", {}).get("links", [])}
        for lnk in links:
            if lnk["name"] in existing_links:
                old_id = existing_links[lnk["name"]]["id"]
                self._request(
                    "DELETE",
                    f"/releases/{urllib.parse.quote(tag, safe='')}/assets/links/{old_id}",
                    allow_status=(200, 204, 404),
                )
            self._request(
                "POST",
                f"/releases/{urllib.parse.quote(tag, safe='')}/assets/links",
                json_body=lnk,
            )
        print(f"  [upd]  {tag} ({len(links)} файлов)")
        return self.get_release(tag) or existing

    def update_channel(self, channel: str, version: str) -> str:
        # Пересоздаём пакет канала, чтобы в реестре всегда лежал один свежий latest.version
        self.delete_package_if_exists(channel)
        return self.upload_package_file(channel, "latest.version", (version.strip() + "\n").encode("utf-8"))


def _client_from_args(args) -> GitLabClient:
    repo_url = (args.repo_url or _env("GITLAB_RELEASE_REPO_URL", DEFAULT_REPO_URL)).strip()
    token = _env("GITLAB_RELEASE_TOKEN")
    return GitLabClient(repo_url, token)


def cmd_check_token(args) -> int:
    gl = _client_from_args(args)
    proj = gl.get_project()
    # Проверим доступ к releases API с токеном (чтение + проверка прав доступа в project)
    gl._request("GET", "/releases?per_page=1")
    perms = proj.get("permissions") or {}
    access = max(
        (perms.get("project_access") or {}).get("access_level") or 0,
        (perms.get("group_access") or {}).get("access_level") or 0,
    )
    print(f"OK: {proj['path_with_namespace']} (id={proj['id']}, branch={proj.get('default_branch')}, access_level={access})")
    if access < 40:
        fail_token_error(403, f"у токена уровень доступа {access}, для создания релизов нужен Maintainer (40)")
    return 0


def cmd_publish(args) -> int:
    gl = _client_from_args(args)
    proj = gl.get_project()
    default_branch = proj.get("default_branch") or "main"

    ver = args.version.lstrip("v")
    tag = args.tag or f"v{ver}"
    title = args.title or f"Domini VPN Monitor {tag}"
    notes = Path(args.notes_file).read_text(encoding="utf-8") if args.notes_file else ""
    files: list[tuple[str, bytes]] = []
    for fp in args.file or []:
        p = Path(fp)
        files.append((p.name, p.read_bytes()))

    gl.publish_release(
        version=ver,
        tag=tag,
        title=title,
        notes=notes,
        files=files,
        released_at=args.released_at,
        default_branch=default_branch,
        skip_existing=args.skip_existing,
    )
    for ch in args.channel or []:
        url = gl.update_channel(ch, ver)
        print(f"  [chan] {ch} := {ver} ({url})")
    return 0


def cmd_promote(args) -> int:
    gl = _client_from_args(args)
    ver = args.version.lstrip("v")
    url = gl.update_channel(args.channel, ver)
    print(f"OK: канал {args.channel} := {ver} ({url})")
    return 0


def _download_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "domini-vpn-monitor-release/1"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        return resp.read()


def cmd_sync_github(args) -> int:
    gl = _client_from_args(args)
    proj = gl.get_project()
    default_branch = proj.get("default_branch") or "main"

    gh_repo = args.github_repo
    out = subprocess.check_output(
        ["gh", "api", f"repos/{gh_repo}/releases?per_page=100", "--paginate"],
        text=True,
        encoding="utf-8",
    )
    # --paginate может склеить несколько JSON-массивов подряд
    releases: list[dict] = []
    dec = json.JSONDecoder()
    idx = 0
    s = out.strip()
    while idx < len(s):
        while idx < len(s) and s[idx].isspace():
            idx += 1
        if idx >= len(s):
            break
        chunk, idx = dec.raw_decode(s, idx)
        if isinstance(chunk, list):
            releases.extend(chunk)

    service_tags = {"latest", "beta"}
    version_releases = [
        r for r in releases
        if not r.get("draft") and r.get("tag_name") not in service_tags and re.match(r"^v\d+\.\d+\.\d+", r.get("tag_name", ""))
    ]
    # От старых к новым, чтобы хронология в GitLab совпадала с GitHub
    version_releases.sort(key=lambda r: r.get("published_at") or r.get("created_at") or "")

    if args.only_tag:
        want_tags = set(args.only_tag)
        version_releases = [r for r in version_releases if r["tag_name"] in want_tags]

    print(f"Найдено релизов на GitHub ({gh_repo}): {len(version_releases)} версионных")
    for rel in version_releases:
        tag = rel["tag_name"]
        ver = tag.lstrip("v")
        title = rel.get("name") or f"Domini VPN Monitor {tag}"
        body = rel.get("body") or ""
        published_at = rel.get("published_at") or rel.get("created_at")
        assets = rel.get("assets") or []

        if args.skip_existing:
            existing = gl.get_release(tag)
            if existing:
                existing_names = {lnk.get("name") for lnk in existing.get("assets", {}).get("links", [])}
                wanted = {a["name"] for a in assets}
                if wanted.issubset(existing_names):
                    print(f"  [skip] {tag} ({len(wanted)} файлов)")
                    continue

        files: list[tuple[str, bytes]] = []
        with tempfile.TemporaryDirectory() as _td:
            for a in assets:
                data = _download_bytes(a["browser_download_url"])
                files.append((a["name"], data))

        gl.publish_release(
            version=ver,
            tag=tag,
            title=title,
            notes=body,
            files=files,
            released_at=published_at,
            default_branch=default_branch,
            skip_existing=False,
        )

    # Обновим служебные каналы latest и beta по факту на GitHub
    for ch in ("latest", "beta"):
        svc = next((r for r in releases if r.get("tag_name") == ch), None)
        if not svc:
            continue
        asset = next((a for a in (svc.get("assets") or []) if a.get("name") == "latest.version"), None)
        if not asset:
            continue
        ch_ver = _download_bytes(asset["browser_download_url"]).decode("utf-8").strip()
        if ch_ver:
            url = gl.update_channel(ch, ch_ver)
            print(f"  [chan] {ch} := {ch_ver} ({url})")

    print(f"Готово: зеркало GitLab актуально ({gl.repo_url}/-/releases)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Публикация релизов Domini VPN Monitor в GitLab")
    ap.add_argument("--repo-url", default="", help="URL проекта GitLab (по умолчанию из GITLAB_RELEASE_REPO_URL)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_chk = sub.add_parser("check-token", help="Проверить валидность GITLAB_RELEASE_TOKEN и права на репо")
    p_chk.set_defaults(func=cmd_check_token)

    p_pub = sub.add_parser("publish", help="Опубликовать один релиз в GitLab")
    p_pub.add_argument("--version", required=True)
    p_pub.add_argument("--tag", default="")
    p_pub.add_argument("--title", default="")
    p_pub.add_argument("--notes-file", default="")
    p_pub.add_argument("--file", action="append", default=[])
    p_pub.add_argument("--released-at", default=None)
    p_pub.add_argument("--channel", action="append", choices=["latest", "beta"], default=[])
    p_pub.add_argument("--skip-existing", action="store_true")
    p_pub.set_defaults(func=cmd_publish)

    p_pro = sub.add_parser("promote", help="Обновить latest.version канала в GitLab")
    p_pro.add_argument("--version", required=True)
    p_pro.add_argument("--channel", required=True, choices=["latest", "beta"])
    p_pro.set_defaults(func=cmd_promote)

    p_sync = sub.add_parser("sync-github", help="Перенести все выпущенные релизы из GitHub в GitLab")
    p_sync.add_argument("--github-repo", default="dominigamesru/vpn-monitor")
    p_sync.add_argument("--only-tag", action="append", default=[], help="Перенести только указанные теги (например v0.13.0)")
    p_sync.add_argument("--no-skip-existing", dest="skip_existing", action="store_false", default=True)
    p_sync.set_defaults(func=cmd_sync_github)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
