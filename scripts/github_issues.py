"""Ведение задач проекта Domini VPN Monitor в GitHub Issues (скилл manage-issue).

Что делает:
  1. Работает с GitHub Issues репозитория dominigamesru/vpn-monitor через авторизованный `gh` CLI
     (секреты и токены никогда не читаются из .env и не выводятся в консоль).
  2. Формирует каноническую карточку из 5 секций:
     - «Для чего (смысл)»
     - «Контекст (описание)»
     - «Критерии приёмки»
     - «Релиз и исправления»
     - «Запрос пользователя (as-is)» (с возможностью дозаписи новых цитат через `update --append-asis`)
  3. Добавляет структурированные комментарии (`--kind decisions|docs|feedback|verification|release|note`),
     связывает родственные задачи (`link`), контролирует заполнение критериев приёмки перед закрытием (`--close`)
     и защищает публичный репозиторий от случайной утечки секретов, внутренних корпоративных URL/IP и сырых тикетов.

Примеры запуска:
  python scripts/github_issues.py whoami
  python scripts/github_issues.py list
  python scripts/github_issues.py show 1
  python scripts/github_issues.py create --title "Заголовок" --why "..." --context "..." --acceptance "- [ ] Пункт" --asis-file raw.txt
  python scripts/github_issues.py comment 1 --kind docs --body-file docs_note.md
  python scripts/github_issues.py comment 1 --kind verification --body-file verification.md
  python scripts/github_issues.py update 1 --acceptance-file acceptance_checked.md
  python scripts/github_issues.py update 1 --append-asis-file extra_quote.txt
  python scripts/github_issues.py update 1 --release-info "- Выпущено в релизе: v0.18.0" --close
  python scripts/github_issues.py link 2 --to 1 --kind relates
"""
import common  # noqa: F401 — UTF-8 в консоли Windows

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

from console import detail, info, ok, section, warn

REPO = "dominigamesru/vpn-monitor"
REPO_URL = f"https://github.com/{REPO}"

COMMENT_HEADINGS = {
    "decisions": "### Ключевые решения и находки",
    "docs": "### Новые и обновлённые документы",
    "feedback": "### Отработка замечаний пользователя",
    "verification": "### Итоги проверки критериев приёмки",
    "release": "### Релиз и исправления",
    "note": "",
}

LINK_LABELS = {
    "relates": ("Связана с", "Связана с"),
    "blocks": ("Блокирует", "Зависит от"),
    "blocked-by": ("Зависит от", "Блокирует"),
}

# Защита публичного репозитория от случайной утечки секретов и внутренних данных
SECRET_PATTERNS = [
    (r"(?i)\b(?:vless|vmess|trojan|ss|ssr|hysteria2?|tuic)://[^\s`\"'\)\]]{6,}", "ссылка VPN-подписки/ключа"),
    (r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----", "приватный ключ PEM"),
    (r"(?i)\b(?:ghp|gho|ghu|ghs|glpat|xoxb|xoxp)_[A-Za-z0-9_-]{12,}", "токен API"),
    (r"(?i)Authorization:\s*(?:Bearer|Basic)\s+\S{8,}", "заголовок Authorization"),
]

INTERNAL_PATTERNS = [
    (r"https?://jira\.corp\.dominigames\.com/\S+", "внутренняя ссылка Jira"),
    (r"https?://gitlab\.dominigames\.com/devops/\S+", "внутренняя ссылка GitLab"),
    (r"\bITS-\d{2,6}\b", "номер внутреннего тикета Jira Service Desk"),
    (r"\b172\.20\.\d{1,3}\.\d{1,3}\b", "внутренний IP офисной подсети"),
]


def check_privacy(text: str, allow_internal: bool = False) -> None:
    """Блокировать секреты всегда; внутренние ссылки/IP — если не передан --allow-internal-refs."""
    for pat, label in SECRET_PATTERNS:
        if re.search(pat, text):
            raise SystemExit(
                f"Остановлено защитой публичного репо: в тексте найдена потенциальная утечка ({label}). "
                "Уберите секреты перед публикацией в GitHub Issue."
            )
    if not allow_internal:
        hits = [label for pat, label in INTERNAL_PATTERNS if re.search(pat, text)]
        if hits:
            joined = ", ".join(dict.fromkeys(hits))
            raise SystemExit(
                f"Остановлено защитой публичного репо: найдены внутренние данные ({joined}). "
                "Обезличьте текст (для публичного GitHub нельзя публиковать тикеты сотрудников и внутренние IP/URL). "
                "Если ссылка намеренно безопасна, передайте --allow-internal-refs."
            )


def run_gh(args: list[str], stdin_text: str | None = None) -> str:
    cmd = ["gh", *args]
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError:
        raise SystemExit("Не найден `gh` (GitHub CLI). Установите GitHub CLI и выполните `gh auth login`.")
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise SystemExit(f"Команда `gh {' '.join(args[:3])}` завершилась с ошибкой ({proc.returncode}):\n{err}")
    return proc.stdout.strip()


def read_text_arg(inline: str, file_path: str, required: bool = False, label: str = "текст") -> str:
    if file_path:
        p = Path(file_path)
        if not p.exists():
            raise SystemExit(f"Файл не найден: {p}")
        val = p.read_text(encoding="utf-8").strip()
    else:
        val = (inline or "").replace("\\n", "\n").strip()
    if required and not val:
        raise SystemExit(f"Не задан обязательный параметр: {label}.")
    return val


def normalize_acceptance_checkboxes(text: str) -> str:
    """Превращает пункты верхнего уровня `- текст` без чекбокса в `- [ ] текст`."""
    out: list[str] = []
    for ln in normalize_newlines(text).splitlines():
        if re.match(r"^[-*]\s+(?!\[[ xX]\])", ln):
            out.append(re.sub(r"^([-*])\s+", r"\1 [ ] ", ln, count=1))
        else:
            out.append(ln)
    return "\n".join(out).strip()


def build_issue_body(
    why: str,
    context: str,
    acceptance: str,
    asis: str,
    release_info: str = "- Выпущено в релизе: —\n- Исправления багов: —",
    materials: list[str] | None = None,
) -> str:
    parts = [
        "## Для чего (смысл)",
        why.strip(),
        "",
        "## Контекст (описание)",
        context.strip(),
        "",
        "## Критерии приёмки",
        normalize_acceptance_checkboxes(acceptance),
        "",
    ]
    if materials:
        parts.append("## Связанные материалы и ресерчи")
        for item in materials:
            if "=" in item:
                title, target = item.split("=", 1)
                title = title.strip()
                target = target.strip()
                if not target.startswith(("http://", "https://")):
                    target = f"{REPO_URL}/blob/main/{target.lstrip('/')}"
                parts.append(f"- [{title}]({target})")
            else:
                parts.append(f"- {item.strip()}")
        parts.append("")
    parts.extend(
        [
            "## Релиз и исправления",
            release_info.strip(),
            "",
            "## Запрос пользователя (as-is)",
            "",
            "```text",
            asis.strip(),
            "```",
            "",
        ]
    )
    return "\n".join(parts)


def normalize_newlines(text: str) -> str:
    return re.sub(r"\r+\n", "\n", text).replace("\r", "\n")


def replace_section(body: str, heading: str, new_content: str) -> str:
    """Заменяет секцию `## <heading>` (нормализуя переводы строк и удаляя возможные дубликаты секции)."""
    body = normalize_newlines(body)
    pattern = re.compile(rf"(^## {re.escape(heading)}\n)(.*?)(?=^## |\Z)", re.M | re.S)
    replacement = f"## {heading}\n{new_content.strip()}\n\n"
    matches = list(pattern.finditer(body))
    if not matches:
        return body.rstrip() + "\n\n" + replacement.rstrip() + "\n"
    # Заменяем первое вхождение, а повторные дубликаты этой же секции вырезаем.
    out_parts: list[str] = []
    pos = 0
    for idx, m in enumerate(matches):
        out_parts.append(body[pos : m.start()])
        if idx == 0:
            out_parts.append(replacement)
        pos = m.end()
    out_parts.append(body[pos:])
    return "".join(out_parts).rstrip() + "\n"


def extract_section(body: str, heading: str) -> str:
    body = normalize_newlines(body)
    pattern = re.compile(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", re.M | re.S)
    m = pattern.search(body)
    return m.group(1).strip() if m else ""


def find_unchecked_acceptance(body: str) -> list[str]:
    """Возвращает список незакрытых пунктов (`- [ ] ...` или `- ...` без `[x]`) в секции «Критерии приёмки»."""
    sec = extract_section(body, "Критерии приёмки")
    if not sec:
        return []
    unchecked: list[str] = []
    for ln in sec.splitlines():
        if re.match(r"^\s*[-*]\s+\[\s\]\s+", ln):
            unchecked.append(ln.strip())
        elif re.match(r"^[-*]\s+(?!\[[xX]\])", ln):
            unchecked.append(ln.strip())
    return unchecked


def append_asis_quote(body: str, quote: str, note_label: str = "") -> str:
    body = normalize_newlines(body)
    block_header = f"\n\n### Уточнение ({note_label})\n\n" if note_label else "\n\n### Уточнение по ходу задачи\n\n"
    addition = f"{block_header}```text\n{quote.strip()}\n```\n"
    if "## Запрос пользователя (as-is)" in body:
        return body.rstrip() + addition
    return body.rstrip() + "\n\n## Запрос пользователя (as-is)" + addition


def cmd_whoami(_args: argparse.Namespace) -> None:
    section(f"GitHub Issues · {REPO}")
    out = run_gh(["api", "user", "--jq", ".login + \" (\" + (.name // \"\") + \")\""])
    ok(f"Авторизован в GitHub: {out}")


def cmd_list(args: argparse.Namespace) -> None:
    section(f"Задачи {REPO} ({args.state})")
    raw = run_gh(
        [
            "issue",
            "list",
            "--repo",
            REPO,
            "--state",
            args.state,
            "--limit",
            str(args.limit),
            "--json",
            "number,title,state,labels,updatedAt,url",
        ]
    )
    items = json.loads(raw or "[]")
    if not items:
        ok("Задач не найдено.")
        return
    for it in items:
        labels = ", ".join(lb.get("name", "") for lb in (it.get("labels") or []))
        lbl_str = f" [{labels}]" if labels else ""
        info(f"#{it['number']} ({it['state']}){lbl_str} — {it['title']}")
        detail(f"  {it['url']}")


def cmd_show(args: argparse.Namespace) -> None:
    raw = run_gh(
        [
            "issue",
            "view",
            str(args.number),
            "--repo",
            REPO,
            "--json",
            "number,title,state,url,labels,body,comments",
        ]
    )
    it = json.loads(raw)
    section(f"Issue #{it['number']} [{it['state']}]: {it['title']}")
    info(it["url"])
    print()
    print(it.get("body") or "")
    comments = it.get("comments") or []
    if comments:
        section(f"Комментарии ({len(comments)})")
        for c in comments:
            who = (c.get("author") or {}).get("login", "?")
            at = (c.get("createdAt") or "")[:16].replace("T", " ")
            info(f"{who} ({at}):")
            detail(c.get("body") or "")


def cmd_create(args: argparse.Namespace) -> None:
    why = read_text_arg(args.why, args.why_file, required=True, label="--why")
    context = read_text_arg(args.context, args.context_file, required=True, label="--context")
    acceptance = read_text_arg(args.acceptance, args.acceptance_file, required=True, label="--acceptance")
    asis = read_text_arg(args.asis, args.asis_file, required=True, label="--asis / --asis-file")
    body = build_issue_body(why, context, acceptance, asis, materials=args.attach_link)
    check_privacy(f"{args.title}\n{body}", allow_internal=args.allow_internal_refs)

    if args.dry_run:
        section(f"[dry-run] Создание Issue: {args.title}")
        print(body)
        return

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", suffix=".md", delete=False) as tf:
        tf.write(body)
        body_file = Path(tf.name)
    try:
        gh_args = ["issue", "create", "--repo", REPO, "--title", args.title, "--body-file", str(body_file)]
        for lb in args.label or []:
            gh_args.extend(["--label", lb])
        url = run_gh(gh_args)
    finally:
        body_file.unlink(missing_ok=True)
    ok(f"Создана задача: {url}")


def cmd_comment(args: argparse.Namespace) -> None:
    text = read_text_arg(args.body, args.body_file, required=True, label="--body / --body-file")
    heading = COMMENT_HEADINGS[args.kind]
    full_body = f"{heading}\n\n{text}\n" if heading else f"{text}\n"
    check_privacy(full_body, allow_internal=args.allow_internal_refs)

    if args.dry_run:
        section(f"[dry-run] Комментарий в #{args.number} ({args.kind})")
        print(full_body)
        return

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", suffix=".md", delete=False) as tf:
        tf.write(full_body)
        body_file = Path(tf.name)
    try:
        url = run_gh(["issue", "comment", str(args.number), "--repo", REPO, "--body-file", str(body_file)])
    finally:
        body_file.unlink(missing_ok=True)
    ok(f"Комментарий ({args.kind}) добавлен в #{args.number}: {url}")


def cmd_update(args: argparse.Namespace) -> None:
    raw = run_gh(["issue", "view", str(args.number), "--repo", REPO, "--json", "body,state,url"])
    it = json.loads(raw)
    body = normalize_newlines(it.get("body") or "")
    changed = False

    acc = read_text_arg(args.acceptance, args.acceptance_file, required=False)
    if acc:
        body = replace_section(body, "Критерии приёмки", acc)
        changed = True

    rel = read_text_arg(args.release_info, args.release_info_file, required=False)
    if rel:
        body = replace_section(body, "Релиз и исправления", rel)
        changed = True

    extra_asis = read_text_arg(args.append_asis, args.append_asis_file, required=False)
    if extra_asis:
        body = append_asis_quote(body, extra_asis, note_label=args.quote_label)
        changed = True

    if args.close:
        unchecked = find_unchecked_acceptance(body)
        if unchecked and not args.allow_unchecked:
            lines = "\n".join(f"  {item}" for item in unchecked)
            raise SystemExit(
                f"Остановлено: в задаче #{args.number} остались непроставленные критерии приёмки ({len(unchecked)}):\n"
                f"{lines}\n"
                "Заполните секцию «Критерии приёмки» (--acceptance-file): отметьте [x] только реально проверенные пункты,\n"
                "а для непроверенных/перенесённых/неактуальных оставьте доказательный комментарий (--kind verification)\n"
                "с объяснением причины, замены или ссылкой на отдельную задачу #M, и закройте с флагом --allow-unchecked."
            )
        if unchecked and args.allow_unchecked:
            warn(f"Закрытие #{args.number} с --allow-unchecked: осталось {len(unchecked)} незакрытых критериев приёмки.")

    if changed:
        check_privacy(body, allow_internal=args.allow_internal_refs)
        if args.dry_run:
            section(f"[dry-run] Обновление описания #{args.number}")
            print(body)
        else:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", suffix=".md", delete=False) as tf:
                tf.write(body)
                body_file = Path(tf.name)
            try:
                run_gh(["issue", "edit", str(args.number), "--repo", REPO, "--body-file", str(body_file)])
            finally:
                body_file.unlink(missing_ok=True)
            ok(f"Обновлено описание #{args.number}.")

    if args.close:
        if args.dry_run:
            info(f"[dry-run] Закрыть #{args.number}")
        else:
            run_gh(["issue", "close", str(args.number), "--repo", REPO])
            ok(f"Задача #{args.number} закрыта.")
    elif args.reopen:
        if args.dry_run:
            info(f"[dry-run] Переоткрыть #{args.number}")
        else:
            run_gh(["issue", "reopen", str(args.number), "--repo", REPO])
            ok(f"Задача #{args.number} переоткрыта.")

    if not changed and not args.close and not args.reopen:
        warn("Не передано изменений (--acceptance, --release-info, --append-asis, --close или --reopen).")


def cmd_link(args: argparse.Namespace) -> None:
    src = args.number
    dst = args.to
    if src == dst:
        raise SystemExit("Нельзя связать задачу саму с собой.")
    fwd_label, rev_label = LINK_LABELS[args.kind]
    note_suffix = f"\n\nКонтекст связи: {args.note.strip()}" if args.note.strip() else ""
    fwd_body = f"### Связанные задачи\n\n- {fwd_label} #{dst} ({REPO_URL}/issues/{dst}){note_suffix}\n"
    rev_body = f"### Связанные задачи\n\n- {rev_label} #{src} ({REPO_URL}/issues/{src}){note_suffix}\n"
    check_privacy(fwd_body + rev_body, allow_internal=args.allow_internal_refs)

    if args.dry_run:
        info(f"[dry-run] #{src}: {fwd_label} #{dst}")
        info(f"[dry-run] #{dst}: {rev_label} #{src}")
        return

    run_gh(["issue", "comment", str(src), "--repo", REPO, "--body", fwd_body])
    run_gh(["issue", "comment", str(dst), "--repo", REPO, "--body", rev_body])
    ok(f"Задачи #{src} и #{dst} связаны ({args.kind}).")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("whoami", help="Проверить авторизацию в GitHub CLI")

    p_list = sub.add_parser("list", help="Список задач в репозитории")
    p_list.add_argument("--state", choices=["open", "closed", "all"], default="open", help="Фильтр состояния")
    p_list.add_argument("--limit", type=int, default=30, help="Максимум задач")

    p_show = sub.add_parser("show", help="Показать описание и комментарии задачи")
    p_show.add_argument("number", type=int, help="Номер GitHub Issue")

    p_create = sub.add_parser("create", help="Создать каноническую карточку задачи (5 секций)")
    p_create.add_argument("--title", required=True, help="Короткое понятное название задачи")
    p_create.add_argument("--why", default="", help="Секция «Для чего (смысл)»")
    p_create.add_argument("--why-file", default="", help="Файл для секции «Для чего»")
    p_create.add_argument("--context", default="", help="Секция «Контекст (описание)»")
    p_create.add_argument("--context-file", default="", help="Файл для секции «Контекст»")
    p_create.add_argument("--acceptance", default="", help="Секция «Критерии приёмки»")
    p_create.add_argument("--acceptance-file", default="", help="Файл для секции «Критерии приёмки»")
    p_create.add_argument("--asis", default="", help="Дословная цитата запроса пользователя (as-is)")
    p_create.add_argument("--asis-file", default="", help="UTF-8 файл с дословным запросом пользователя")
    p_create.add_argument("--label", action="append", help="GitHub label (можно указывать несколько раз)")
    p_create.add_argument(
        "--attach-link",
        action="append",
        help="Ссылка на ресерч/прототип/документ в формате 'Название=путь/или/URL' (можно несколько)",
    )
    p_create.add_argument("--allow-internal-refs", action="store_true", help="Разрешить внутренние ссылки (кроме секретов)")
    p_create.add_argument("--dry-run", action="store_true", help="Показать тело задачи без создания в GitHub")

    p_comment = sub.add_parser("comment", help="Добавить структурированный комментарий в задачу")
    p_comment.add_argument("number", type=int, help="Номер GitHub Issue")
    p_comment.add_argument(
        "--kind",
        choices=list(COMMENT_HEADINGS.keys()),
        default="decisions",
        help="Тип комментария: decisions | docs | feedback | verification | release | note",
    )
    p_comment.add_argument("--body", default="", help="Текст комментария")
    p_comment.add_argument("--body-file", default="", help="UTF-8 файл с текстом комментария")
    p_comment.add_argument("--allow-internal-refs", action="store_true", help="Разрешить внутренние ссылки (кроме секретов)")
    p_comment.add_argument("--dry-run", action="store_true", help="Показать комментарий без отправки")

    p_upd = sub.add_parser("update", help="Обновить критерии приёмки, релизный блок, дописать цитату as-is или закрыть задачу")
    p_upd.add_argument("number", type=int, help="Номер GitHub Issue")
    p_upd.add_argument("--acceptance", default="", help="Новое содержимое секции «Критерии приёмки»")
    p_upd.add_argument("--acceptance-file", default="", help="UTF-8 файл для секции «Критерии приёмки»")
    p_upd.add_argument("--release-info", default="", help="Новое содержимое секции «Релиз и исправления»")
    p_upd.add_argument("--release-info-file", default="", help="Файл для секции «Релиз и исправления»")
    p_upd.add_argument("--append-asis", default="", help="Дописать новую цитату пользователя в конец секции as-is")
    p_upd.add_argument("--append-asis-file", default="", help="UTF-8 файл с новой цитатой пользователя")
    p_upd.add_argument("--quote-label", default="", help="Пометка для дописываемой цитаты (например дата/этап)")
    p_upd.add_argument("--close", action="store_true", help="Закрыть задачу (проверяет заполнение критериев приёмки)")
    p_upd.add_argument(
        "--allow-unchecked",
        action="store_true",
        help="Разрешить закрытие при наличии `- [ ]` в критериях приёмки (только после комментария --kind verification)",
    )
    p_upd.add_argument("--reopen", action="store_true", help="Переоткрыть задачу")
    p_upd.add_argument("--allow-internal-refs", action="store_true", help="Разрешить внутренние ссылки (кроме секретов)")
    p_upd.add_argument("--dry-run", action="store_true", help="Показать изменения без записи в GitHub")

    p_link = sub.add_parser("link", help="Связать две задачи взаимными ссылками")
    p_link.add_argument("number", type=int, help="Номер текущей задачи")
    p_link.add_argument("--to", type=int, required=True, help="Номер связанной задачи")
    p_link.add_argument("--kind", choices=list(LINK_LABELS.keys()), default="relates", help="Тип связи")
    p_link.add_argument("--note", default="", help="Краткое пояснение связи")
    p_link.add_argument("--allow-internal-refs", action="store_true", help="Разрешить внутренние ссылки (кроме секретов)")
    p_link.add_argument("--dry-run", action="store_true", help="Показать связь без отправки")

    args = ap.parse_args()
    if not args.cmd:
        args = ap.parse_args(["list"])

    handlers = {
        "whoami": cmd_whoami,
        "list": cmd_list,
        "show": cmd_show,
        "create": cmd_create,
        "comment": cmd_comment,
        "update": cmd_update,
        "link": cmd_link,
    }
    handlers[args.cmd](args)


if __name__ == "__main__":
    main()
