"""Сборка данных и ZIP-пакета диагностики Domini VPN Monitor для создания заявки в Service Desk (без обращения к Jira).

Что делает:
  1. Обращается к локальному Domini VPN Monitor (`http://127.0.0.1:5151/api/support` и `POST /api/support/bundle.zip`)
     и собирает свежий самодостаточный ZIP-пакет (diagnostics.json, vpn-monitor.log, metrics, deep_diag, running_services).
  2. Прогоняет собранный пакет через `scripts/analyze_ticket_bundle.py` (выделяет предварительные красные флаги).
  3. Сохраняет артефакты в `reports/outgoing/<timestamp>/` (в `.gitignore`) и формирует `ticket_payload.json`
     с готовыми полями (`summary`, `description`, `bundle_path`, `red_flags`) для передачи в общий
     `domini servicedesk create` / корпоративный скилл `servicedesk`.

Примеры запуска:
  python scripts/prepare_ticket_data.py --summary "Рвётся Happ при работе в SVN"
  python scripts/prepare_ticket_data.py --summary "Тормозит Confluence" --description "С 14:00 обрывы каждые 10 мин" --json
"""
import common  # noqa: F401 — UTF-8 в консоли Windows

import argparse
import datetime as dt
import json
import urllib.error
import urllib.request
from pathlib import Path

from analyze_ticket_bundle import build_summary_md, detect_flags, extract_zip_bundle, safe_name, summarize_metrics
from console import detail, info, ok, section, warn

DEFAULT_API_BASE = "http://127.0.0.1:5151"
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _local_get_json(url: str, timeout: int = 10) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "X-Domini-VPN-Monitor": "1"})
    with _LOCAL_OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _local_post_zip(url: str, payload: dict, timeout: int = 30) -> tuple[bytes, str]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Domini-VPN-Monitor": "1",
        },
    )
    with _LOCAL_OPENER.open(req, timeout=timeout) as resp:
        cd = resp.headers.get("Content-Disposition") or ""
        fname = "vpn-monitor-bundle.zip"
        if "filename=" in cd:
            raw_name = cd.split("filename=", 1)[1].strip().strip('"').strip("'")
            if raw_name:
                fname = safe_name(raw_name)
        return resp.read(), fname


def collect_ticket_data(
    *,
    api_base: str = DEFAULT_API_BASE,
    summary: str = "",
    description: str = "",
    out_dir: Path | None = None,
    attach: list[str] | None = None,
) -> dict:
    """Собрать локальный черновик, ZIP-пакет диагностики и `ticket_payload.json` в out_dir."""
    base = api_base.rstrip("/")
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    target_dir = out_dir or (common.REPORTS / "outgoing" / f"vpn_ticket_{stamp}")
    target_dir.mkdir(parents=True, exist_ok=True)

    try:
        draft = _local_get_json(f"{base}/api/support")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise SystemExit(
            f"Локальный Domini VPN Monitor недоступен по {base} ({e}). "
            "Запустите приложение Domini VPN Monitor и повторите сборку пакета."
        )

    final_summary = (summary or draft.get("summary") or "Проблема с VPN / корпоративными сервисами").strip()
    draft_desc = (draft.get("description") or "").strip()
    if description and draft_desc:
        final_desc = f"{description.strip()}\n\n{draft_desc}"
    else:
        final_desc = (description or draft_desc).strip()

    inc = attach or ["diagnostics", "log", "metrics"]
    zip_bytes, bundle_filename = _local_post_zip(
        f"{base}/api/support/bundle.zip",
        {"summary": final_summary, "description": final_desc, "attach": inc},
    )
    bundle_path = target_dir / bundle_filename
    bundle_path.write_bytes(zip_bytes)

    unpacked_dir = target_dir / "unpacked"
    unpacked_dir.mkdir(exist_ok=True)
    diag_data, log_text, deep_diag = extract_zip_bundle(bundle_path, unpacked_dir)

    issue_stub = {"fields": {"summary": final_summary, "description": final_desc}}
    flags = detect_flags(issue_stub, diag_data, log_text, deep_diag=deep_diag)
    metrics_lines = summarize_metrics(unpacked_dir / "metrics")
    md = build_summary_md(
        "DRAFT",
        "",
        issue_stub,
        diag_data,
        log_text,
        metrics_lines,
        [f"{bundle_filename} ({len(zip_bytes)} Б)"],
        flags,
        deep_diag=deep_diag,
    )
    summary_path = target_dir / "summary.md"
    common.write_text(summary_path, md)

    payload = {
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "project_key": "ITS",
        "suggested_request_type": "VPN / сеть",
        "summary": final_summary,
        "description": final_desc,
        "bundle_path": str(bundle_path.resolve()),
        "bundle_filename": bundle_filename,
        "bundle_bytes": len(zip_bytes),
        "summary_md": str(summary_path.resolve()),
        "red_flags": flags,
        "has_deep_diag": any(
            deep_diag.get(k)
            for k in ("network_stack", "windows_events", "incidents_ring", "deep_trace", "clients_meta", "client_logs", "uac_snapshot")
        ),
    }
    common.write_json(target_dir / "ticket_payload.json", payload)
    return payload


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--api", default=DEFAULT_API_BASE, help=f"Адрес локального VPN Monitor (по умолчанию {DEFAULT_API_BASE})")
    ap.add_argument("--summary", default="", help="Тема будущей заявки")
    ap.add_argument("--description", default="", help="Описание проблемы от пользователя")
    ap.add_argument("--out", default="", help="Папка сохранения (по умолчанию reports/outgoing/vpn_ticket_<ts>)")
    ap.add_argument("--json", action="store_true", help="Вывести готовый JSON-манифест для domini servicedesk create")
    args = ap.parse_args()

    payload = collect_ticket_data(
        api_base=args.api,
        summary=args.summary,
        description=args.description,
        out_dir=Path(args.out) if args.out else None,
    )

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    section("Данные для создания тикета собраны")
    ok(f"Тема: {payload['summary']}")
    info(f"Пакет диагностики: {payload['bundle_path']} ({payload['bundle_bytes']} Б)")
    info(f"Манифест полей: {Path(payload['bundle_path']).parent / 'ticket_payload.json'}")
    if payload["red_flags"]:
        section("Предварительные красные флаги")
        for fl in payload["red_flags"]:
            warn(fl)
    else:
        detail("Предварительных красных флагов не обнаружено.")
    info("Напоминание: reports/outgoing/ содержит локальные логи ПК (в .gitignore, не коммитить в публичный репо).")


if __name__ == "__main__":
    main()
