"""Ответить сотруднику в заявку Jira Service Desk и/или закрыть тикет (скилл triage-ticket).

Что делает:
  1. Без флагов `--comment`/`--close`/`--transition` безопасно показывает текущий статус заявки и доступные переходы
     (включая обязательные поля и допустимые значения `resolution`).
  2. С `--list` выводит список открытых заявок VPN Monitor в Jira (с `--all` — включая закрытые).
  3. С `--comment` / `--comment-file` отправляет публичный ответ сотруднику через Jira Service Desk API
     (`/rest/servicedeskapi/request/{KEY}/comment`, с откатом на `/rest/api/2/issue/{KEY}/comment` для обычных задач);
     с `--internal` добавляет внутренний комментарий (не виден сотруднику на портале).
  4. С `--close` (или `--transition`) переводит заявку в статус категории Done (например `Mark as Done`),
     автоматически подставляя обязательное поле `resolution` (по умолчанию `Done`).

Доступ к Jira берётся так же, как в `scripts/fetch_ticket.py` (без вывода секретов): JIRA_TOKEN -> Windows Credential
Manager (`DominiVPNMonitor/jira-pat`, `DominiVPNMonitor/ad`) -> логин/пароль из `.env`.

Примеры запуска:
  python scripts/reply_ticket.py --list
  python scripts/reply_ticket.py ITS-436
  python scripts/reply_ticket.py ITS-436 --comment "Спасибо, поправлено в v0.17.1." --close
  python scripts/reply_ticket.py ITS-436 --comment-file reports/tickets/ITS-436/reply.txt --close --resolution Done
  python scripts/reply_ticket.py ITS-436 --comment "Внутренняя заметка" --internal
  python scripts/reply_ticket.py ITS-436 --comment "Тест" --close --dry-run
"""
import common  # noqa: F401 — UTF-8 в консоли Windows

import argparse
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from console import detail, info, ok, section, warn
from fetch_ticket import DEFAULT_JIRA_URL, http_get, parse_target, resolve_auth

VPN_TICKETS_JQL = (
    '(project = ITS AND (labels = "vpn-monitor" OR text ~ "Domini VPN Monitor" '
    'OR text ~ "vpn-monitor-bundle" OR text ~ "domini_vpn_" OR summary ~ "VPN Monitor"))'
)


def http_post_json(url: str, auth_header: str, payload: dict, timeout: int = 30) -> tuple[int, dict | str]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Authorization": auth_header,
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
            "X-Atlassian-Token": "no-check",
            "X-ExperimentalApi": "opt-in",
            "User-Agent": "DominiVPNMonitor-Triage/1.0",
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            if not raw:
                return resp.status, {}
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:500]
        except OSError:
            pass
        if e.code == 401:
            raise SystemExit("Jira вернула 401 (не авторизовано) — проверьте JIRA_TOKEN или вход AD.")
        if e.code == 403:
            raise SystemExit(f"Jira вернула 403 (нет прав на изменение заявки): {body}")
        if e.code == 404:
            return 404, body
        raise SystemExit(f"Jira вернула HTTP {e.code}: {body}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise SystemExit(f"Не удалось связаться с Jira ({e}) — проверьте VPN и доступ к офису.")


def list_tickets(base: str, auth_header: str, include_closed: bool, limit: int) -> None:
    jql = VPN_TICKETS_JQL
    if not include_closed:
        jql += " AND statusCategory != Done"
    jql += " ORDER BY updated DESC"
    qs = urllib.parse.urlencode(
        {
            "jql": jql,
            "maxResults": str(limit),
            "fields": "summary,status,reporter,assignee,created,updated,labels",
        }
    )
    raw = http_get(f"{base}/rest/api/2/search?{qs}", auth_header)
    data = json.loads(raw.decode("utf-8"))
    issues = data.get("issues") or []
    total = data.get("total", len(issues))
    label = "все" if include_closed else "только открытые"
    section(f"Тикеты VPN Monitor в Jira ({label}: {len(issues)} из {total})")
    if not issues:
        ok("Открытых тикетов нет.")
        return
    for it in issues:
        f = it.get("fields") or {}
        key = it.get("key", "?")
        status = (f.get("status") or {}).get("name", "?")
        who = (f.get("reporter") or {}).get("displayName", "?")
        created = (f.get("created") or "")[:16].replace("T", " ")
        summary = f.get("summary") or ""
        info(f"{key} [{status}] {created} · {who} — {summary}")
        detail(f"  {base}/browse/{key}")


def fetch_transitions(base: str, key: str, auth_header: str) -> list[dict]:
    raw = http_get(f"{base}/rest/api/2/issue/{key}/transitions?expand=transitions.fields", auth_header)
    data = json.loads(raw.decode("utf-8"))
    return data.get("transitions") or []


def show_transitions(key: str, status_name: str, transitions: list[dict]) -> None:
    section(f"Доступные переходы для {key} (сейчас: {status_name})")
    if not transitions:
        warn("Для текущего статуса нет доступных переходов (возможно, тикет уже закрыт или нет прав).")
        return
    for t in transitions:
        to_info = t.get("to") or {}
        to_name = to_info.get("name", "?")
        cat = (to_info.get("statusCategory") or {}).get("key", "")
        req_fields = []
        for fid, fmeta in (t.get("fields") or {}).items():
            if fmeta.get("required"):
                allowed = [a.get("name") for a in (fmeta.get("allowedValues") or []) if a.get("name")]
                req_fields.append(f"{fid}={allowed}" if allowed else fid)
        extra = f" · обязательные поля: {', '.join(req_fields)}" if req_fields else ""
        info(f"id={t.get('id')} «{t.get('name')}» -> {to_name} [{cat}]{extra}")


def pick_transition(transitions: list[dict], want: str | None, close: bool) -> dict:
    if want:
        w = want.strip().lower()
        for t in transitions:
            if str(t.get("id")) == w or (t.get("name") or "").strip().lower() == w:
                return t
        for t in transitions:
            if w in (t.get("name") or "").strip().lower() or w in ((t.get("to") or {}).get("name") or "").strip().lower():
                return t
        avail = ", ".join(f"{t.get('id')}:{t.get('name')}" for t in transitions)
        raise SystemExit(f"Переход «{want}» не найден. Доступны: {avail or 'нет'}.")
    if close:
        for t in transitions:
            if ((t.get("to") or {}).get("statusCategory") or {}).get("key") == "done":
                return t
        for t in transitions:
            nm = (t.get("name") or "").lower()
            if any(k in nm for k in ("done", "close", "resolve", "закры", "выполн", "решен")):
                return t
        avail = ", ".join(f"{t.get('id')}:{t.get('name')}" for t in transitions)
        raise SystemExit(f"Переход в закрытый статус (Done) не найден. Доступны: {avail or 'нет'}.")
    raise SystemExit("Не указан переход.")


def post_comment(base: str, key: str, auth_header: str, body: str, internal: bool, dry_run: bool) -> None:
    vis = "внутренний" if internal else "публичный (виден сотруднику)"
    if dry_run:
        info(f"[dry-run] Комментарий в {key} ({vis}):")
        detail(body)
        return
    jsm_url = f"{base}/rest/servicedeskapi/request/{key}/comment"
    status, resp = http_post_json(jsm_url, auth_header, {"body": body, "public": not internal})
    if status == 404:
        # Фолбэк для задач вне Service Desk
        api_url = f"{base}/rest/api/2/issue/{key}/comment"
        payload: dict = {"body": body}
        if internal:
            payload["properties"] = [{"key": "sd.public.comment", "value": {"internal": True}}]
        status, resp = http_post_json(api_url, auth_header, payload)
        if status == 404:
            raise SystemExit(f"Заявка {key} не найдена в Jira (HTTP 404).")
    ok(f"Комментарий добавлен в {key} ({vis}, HTTP {status}).")


def do_transition(
    base: str,
    key: str,
    auth_header: str,
    transition: dict,
    resolution: str,
    dry_run: bool,
) -> None:
    payload: dict = {"transition": {"id": str(transition["id"])}}
    t_fields = transition.get("fields") or {}
    if "resolution" in t_fields:
        res_meta = t_fields["resolution"]
        allowed = [a.get("name") for a in (res_meta.get("allowedValues") or []) if a.get("name")]
        chosen = resolution
        if allowed and chosen not in allowed:
            matched = next((a for a in allowed if a.lower() == chosen.lower()), None)
            if matched:
                chosen = matched
            else:
                raise SystemExit(f"Недопустимая резолюция «{resolution}». Допустимы: {', '.join(allowed)}.")
        if res_meta.get("required") or resolution:
            payload["fields"] = {"resolution": {"name": chosen}}

    to_name = (transition.get("to") or {}).get("name", "?")
    if dry_run:
        info(f"[dry-run] Перевод {key}: «{transition.get('name')}» -> {to_name}")
        detail(json.dumps(payload, ensure_ascii=False))
        return

    status, _ = http_post_json(f"{base}/rest/api/2/issue/{key}/transitions", auth_header, payload)
    if status == 404:
        raise SystemExit(f"Заявка {key} не найдена при переводе статуса (HTTP 404).")
    ok(f"Заявка {key} переведена: «{transition.get('name')}» -> {to_name} (HTTP {status}).")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ticket", nargs="?", help="Ключ заявки (ITS-436) или полная ссылка Jira / Service Desk")
    ap.add_argument("--list", action="store_true", help="Показать список открытых тикетов VPN Monitor")
    ap.add_argument("--all", action="store_true", help="Вместе с --list показывать и закрытые тикеты")
    ap.add_argument("--limit", type=int, default=30, help="Максимум тикетов для --list (по умолчанию 30)")
    ap.add_argument("--comment", default="", help="Текст комментария для отправки в заявку")
    ap.add_argument("--comment-file", default="", help="UTF-8 файл с текстом комментария")
    ap.add_argument("--internal", action="store_true", help="Сделать комментарий внутренним (не показывать сотруднику)")
    ap.add_argument("--close", action="store_true", help="Закрыть заявку (перевести в статус категории Done)")
    ap.add_argument("--transition", default="", help="Явный ID или название перехода (например 'Mark as Done' или '61')")
    ap.add_argument("--resolution", default="Done", help="Резолюция при закрытии (по умолчанию Done)")
    ap.add_argument("--dry-run", action="store_true", help="Показать действия без реальной отправки в Jira")
    args = ap.parse_args()

    auth_header, auth_src = resolve_auth()

    if args.list or not args.ticket:
        base = (common.ENV.get("JIRA_URL", "").strip() or DEFAULT_JIRA_URL).rstrip("/")
        info(f"Jira: {base} · вход: {auth_src}")
        list_tickets(base, auth_header, include_closed=args.all, limit=args.limit)
        return

    base, key = parse_target(args.ticket)
    info(f"Jira: {base} · вход: {auth_src}")

    raw_issue = http_get(f"{base}/rest/api/2/issue/{key}?fields=summary,status,reporter,resolution", auth_header)
    issue = json.loads(raw_issue.decode("utf-8"))
    f = issue.get("fields") or {}
    status_name = (f.get("status") or {}).get("name", "?")
    reporter = (f.get("reporter") or {}).get("displayName", "?")
    ok(f"{key} [{status_name}] {reporter} — {f.get('summary') or ''}")

    comment_text = args.comment.replace("\\n", "\n").strip()
    if args.comment_file:
        p = Path(args.comment_file)
        if not p.exists():
            raise SystemExit(f"Файл комментария не найден: {p}")
        comment_text = p.read_text(encoding="utf-8").strip()

    transitions = fetch_transitions(base, key, auth_header)

    if not comment_text and not args.close and not args.transition:
        show_transitions(key, status_name, transitions)
        return

    if comment_text:
        post_comment(base, key, auth_header, comment_text, internal=args.internal, dry_run=args.dry_run)

    if args.close or args.transition:
        tr = pick_transition(transitions, want=args.transition or None, close=args.close)
        do_transition(base, key, auth_header, tr, resolution=args.resolution, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
