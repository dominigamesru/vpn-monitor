"""Разбор контента тикета или ZIP-пакета диагностики Domini VPN Monitor (без обращения к Jira).

Что делает:
  1. Принимает папку тикета (`reports/tickets/<KEY>/`) или ZIP-пакет (`domini_vpn_*.zip` / `vpn-monitor-bundle.zip`).
  2. Распаковывает вложенные ZIP-пакеты v1/v2 (v0.18+): `diagnostics.json`, `vpn-monitor.log`, `metrics_*.json`,
     `deep/*` (`network_stack.json`, `windows_events.json`, `incidents_ring.json`, `clients_meta.json`,
     `uac_snapshot.json`, `deep-trace.jsonl`) и `clients/*.log` (не затирая `vpn-monitor.log`).
  3. Запускает автоматическую проверку красных флагов (`detect_flags` + `detect_deep_diag_flags` в паритете с
     `app/src/bundle.rs`), строит сводку `metrics.zip`, ссылку на Sentry пользователя и сохраняет `summary.md`.
  4. Опционально подгружает папку в локальный `#admin` (`POST http://127.0.0.1:5151/api/admin/inspect`).

Примеры запуска:
  python scripts/analyze_ticket_bundle.py reports/tickets/ITS-423
  python scripts/analyze_ticket_bundle.py path/to/domini_vpn_user_20261207_1500.zip --no-open
  python scripts/analyze_ticket_bundle.py reports/tickets/ITS-423 --json --no-open
"""
import common  # noqa: F401 — UTF-8 в консоли Windows

import argparse
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

from console import detail, info, ok, section, warn

DEFAULT_JIRA_URL = "https://jira.corp.dominigames.com"


def safe_name(name: str) -> str:
    clean = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", name).strip(". ")
    return clean or "attachment.bin"


def _valid(val: str | None) -> str | None:
    if not val:
        return None
    v = val.strip()
    if not v or v.startswith(("your_", "paste_")):
        return None
    return v


def empty_deep_diag() -> dict:
    return {
        "network_stack": None,
        "windows_events": None,
        "incidents_ring": None,
        "clients_meta": None,
        "uac_snapshot": None,
        "deep_trace": [],
        "client_logs": [],
    }


def extract_zip_bundle(
    zip_path: Path,
    out_dir: Path,
    deep_diag: dict | None = None,
) -> tuple[dict | None, str, dict]:
    """Распаковать v1/v2 ZIP-пакет диагностики в out_dir (metrics/, deep/, clients/), вернуть (diag, log_text, deep_diag)."""
    diag_data: dict | None = None
    log_text = ""
    deep = deep_diag if deep_diag is not None else empty_deep_diag()
    metrics_dir = out_dir / "metrics"
    deep_dir = out_dir / "deep"
    clients_dir = out_dir / "clients"
    metrics_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            mraw = zf.read(member)
            mpath_low = member.filename.replace("\\", "/").lower()
            is_client_log = "/clients/" in mpath_low or mpath_low.startswith("clients/")
            mname = safe_name(Path(member.filename).name)
            mlow = mname.lower()

            if mlow == "diagnostics.json":
                (out_dir / "diagnostics.json").write_bytes(mraw)
                try:
                    diag_data = json.loads(mraw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
            elif mlow in (
                "network_stack.json",
                "windows_events.json",
                "incidents_ring.json",
                "clients_meta.json",
                "uac_snapshot.json",
            ):
                deep_dir.mkdir(exist_ok=True)
                (deep_dir / mname).write_bytes(mraw)
                key_name = mlow[:-5]
                try:
                    deep[key_name] = json.loads(mraw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
            elif mlow == "deep-trace.jsonl":
                deep_dir.mkdir(exist_ok=True)
                (deep_dir / mname).write_bytes(mraw)
                parsed_trace = []
                for ln in mraw.decode("utf-8", errors="replace").splitlines()[-200:]:
                    try:
                        parsed_trace.append(json.loads(ln))
                    except json.JSONDecodeError:
                        pass
                deep["deep_trace"] = parsed_trace
            elif is_client_log and mlow.endswith(".log"):
                clients_dir.mkdir(exist_ok=True)
                (clients_dir / mname).write_bytes(mraw)
                deep["client_logs"].append({
                    "filename": mname,
                    "bytes": len(mraw),
                    "text": mraw.decode("utf-8", errors="replace")[:120_000],
                })
            elif mlow == "vpn-monitor.log" or (not is_client_log and mlow.endswith(".log") and not log_text):
                (out_dir / mname).write_bytes(mraw)
                log_text = mraw.decode("utf-8", errors="replace")
            elif mlow in ("summary.txt", "manifest.json"):
                (out_dir / mname).write_bytes(mraw)
            else:
                (metrics_dir / mname).write_bytes(mraw)

    return diag_data, log_text, deep


def load_ticket_dir(target_dir: Path) -> tuple[dict, dict | None, str, dict, list[str]]:
    """Загрузить содержимое распакованной папки тикета (и при необходимости дораспаковать ZIP-вложения)."""
    issue: dict = {}
    diag_data: dict | None = None
    log_text = ""
    deep_diag = empty_deep_diag()
    saved_files: list[str] = []

    issue_file = target_dir / "issue.json"
    if issue_file.exists():
        try:
            issue = json.loads(issue_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass

    for item in sorted(target_dir.iterdir()):
        if item.is_dir():
            continue
        if item.name in ("issue.json", "summary.md"):
            continue
        try:
            sz = item.stat().st_size
        except OSError:
            sz = 0
        saved_files.append(f"{item.name} ({sz} Б)")
        low = item.name.lower()
        if low.endswith(".zip"):
            try:
                z_diag, z_log, deep_diag = extract_zip_bundle(item, target_dir, deep_diag=deep_diag)
                if z_diag is not None:
                    diag_data = z_diag
                if z_log:
                    log_text = z_log
            except zipfile.BadZipFile:
                warn(f"Не удалось распаковать {item.name} как ZIP")
        elif low == "diagnostics.json" or (low.endswith(".json") and low not in ("manifest.json",) and diag_data is None):
            try:
                diag_data = json.loads(item.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                pass
        elif low == "vpn-monitor.log" or (low.endswith(".log") and not log_text):
            try:
                log_text = item.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

    # Дочитать ранее распакованные файлы из deep/ и clients/, если ZIP не было или уже распакованы отдельно
    deep_dir = target_dir / "deep"
    if deep_dir.is_dir():
        for fname in ("network_stack.json", "windows_events.json", "incidents_ring.json", "clients_meta.json", "uac_snapshot.json"):
            key_name = fname[:-5]
            p = deep_dir / fname
            if deep_diag.get(key_name) is None and p.exists():
                try:
                    deep_diag[key_name] = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    pass
        trace_p = deep_dir / "deep-trace.jsonl"
        if not deep_diag["deep_trace"] and trace_p.exists():
            parsed_trace = []
            for ln in trace_p.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]:
                try:
                    parsed_trace.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
            deep_diag["deep_trace"] = parsed_trace

    clients_dir = target_dir / "clients"
    if clients_dir.is_dir() and not deep_diag["client_logs"]:
        for p in sorted(clients_dir.glob("*.log")):
            raw = p.read_bytes()
            deep_diag["client_logs"].append({
                "filename": p.name,
                "bytes": len(raw),
                "text": raw.decode("utf-8", errors="replace")[:120_000],
            })

    return issue, diag_data, log_text, deep_diag, saved_files


def detect_deep_diag_flags(deep_diag: dict) -> list[str]:
    """Красные флаги из глубокой диагностики v0.18+ (паритет с app/src/bundle.rs::analyze_deep_diag_flags)."""
    flags: list[str] = []

    net_stack = deep_diag.get("network_stack") or {}
    if isinstance(net_stack, dict):
        for conflict in net_stack.get("conflicts") or []:
            if isinstance(conflict, str) and conflict.strip():
                prefix = "Конфликт NRPT/DNS" if "NRPT" in conflict else "Конфликт сетевого стека / VPN"
                flags.append(f"{prefix}: {conflict.strip()}")

    clients_meta = deep_diag.get("clients_meta") or {}
    if isinstance(clients_meta, dict):
        dumps = clients_meta.get("happ_dumps") or []
        if isinstance(dumps, list) and dumps:
            sample = ", ".join(str(x) for x in dumps[:3])
            flags.append(f"Найдены краш-дампы Happ ({len(dumps)}): {sample}")

    win_events = deep_diag.get("windows_events") or {}
    if isinstance(win_events, dict):
        evts = win_events.get("events") or []
        if isinstance(evts, list):
            crashes: list[str] = []
            sleep_cnt = 0
            for e in evts:
                if not isinstance(e, dict):
                    continue
                eid = e.get("event_id")
                if eid is None:
                    eid = e.get("id")
                msg = str(e.get("message") or "")
                low_msg = msg.lower()
                if eid in (1000, 7031, 7034) and any(
                    kw in low_msg for kw in ("happ", "xray", "sing-box", "openvpn", "wintun")
                ):
                    if len(crashes) < 2:
                        crashes.append(msg.strip()[:180])
                if eid in (42, 107, 506, 507) or (
                    eid == 1 and "power-troubleshooter" in str(e.get("provider") or e.get("source") or "").lower()
                ):
                    sleep_cnt += 1
            if crashes:
                flags.append(f"Зафиксирован краш VPN-процесса или службы в Event Log: {' | '.join(crashes)}")
            if sleep_cnt > 0:
                flags.append(
                    f"В Event Log за 48 ч зафиксированы события сна / Modern Standby ({sleep_cnt}×) — проверьте корреляцию с обрывами"
                )

    client_logs = deep_diag.get("client_logs") or []
    if isinstance(client_logs, list):
        saw_wfp = False
        saw_ka = False
        for cl in client_logs:
            if not isinstance(cl, dict):
                continue
            txt = str(cl.get("text") or "")
            if not saw_wfp and "block IPv4 DNS requests from other apps" in txt:
                saw_wfp = True
                flags.append(
                    "OpenVPN Connect включал WFP-блокировку DNS сторонних приложений (`block IPv4 DNS requests from other apps`) — это ломает DNS у соседнего Happ"
                )
            if not saw_ka and ("KEEPALIVE_TIMEOUT" in txt or "--ping-restart" in txt):
                saw_ka = True
                flags.append(
                    "Туннель OpenVPN терял keepalive (`KEEPALIVE_TIMEOUT` / `--ping-restart` — обрыв канала, сна или DPI/NAT)"
                )

    return flags


def detect_flags(
    issue: dict,
    diag: dict | None,
    log_text: str,
    deep_diag: dict | None = None,
) -> list[str]:
    """Автоматический чек-лист типовых проблем VPN Monitor, сети сотрудника и глубокой диагностики v0.18+."""
    flags: list[str] = []
    fields = issue.get("fields") or {}
    desc = fields.get("description") or ""
    summary = fields.get("summary") or ""
    blob = f"{summary}\n{desc}"

    if diag:
        env = diag.get("environment") or {}
        net_env = env.get("network") or {}
        net = net_env.get("current") or {}
        adapters = net_env.get("active_adapters") or (diag.get("diagnostics") or {}).get("adapters") or []
        up_vpn = [a for a in adapters if a.get("up", True) and a.get("vpn_like")]
        fake_adapters = [a for a in up_vpn if any(ip.startswith(("198.18.", "198.19.")) for ip in (a.get("ipv4") or []))]
        if fake_adapters:
            names = ", ".join(f"{a.get('name')} ({', '.join(a.get('ipv4') or [])})" for a in fake_adapters)
            flags.append(f"Активен fake-ip TUN-адаптер (198.18/15): {names} — локально принимает TCP, реальный обрыв выглядит как TLS/EOF")
        if len(up_vpn) > 1:
            names = ", ".join(a.get("name", "?") for a in up_vpn)
            flags.append(f"Поднято несколько VPN-адаптеров одновременно ({len(up_vpn)}): {names} — возможен конфликт маршрутов")

        pgw = net_env.get("physical_gateway") or {}
        gw = pgw.get("gateway") if isinstance(pgw, dict) else str(pgw or "")
        net_name_l = (net.get("name") or "").lower()
        phone_brand = any(
            kw in net_name_l
            for kw in ("iphone", "poco", "xiaomi", "redmi", "galaxy", "samsung", "pixel", "oneplus", "realme", "oppo", "vivo", "huawei", "honor", "android", "phone", "mobile", "hotspot", "модем")
        )
        if net.get("kind") == "phone" and not phone_brand and gw and gw != "172.20.10.1" and not gw.startswith(("192.168.43.", "192.168.42.")):
            flags.append(f"Ложное определение «phone» для сети «{net.get('name')}»: физический шлюз {gw} не похож на хотспот телефона")

        sig = net.get("signal")
        if isinstance(sig, (int, float)) and sig < 40:
            flags.append(f"Слабый Wi-Fi сигнал: {sig}% ({net.get('band') or '?'})")

        snap = (diag.get("state") or {}).get("snapshot") or {}
        client = snap.get("client") or {}
        if client.get("name") == "OpenVPN GUI":
            ad_name = (client.get("adapter") or "").lower()
            if ad_name and "openvpn" not in ad_name and "tap" not in ad_name and "dco" not in ad_name:
                flags.append(f"Клиент определён как «OpenVPN GUI», но адаптер «{client.get('adapter')}» — вероятно сторонний Wintun-туннель")

        dg = diag.get("diagnostics") or {}
        targets = dg.get("targets") or []
        tcp_no_http = [t.get("name") for t in targets if "TCP есть, но HTTP" in (t.get("hint") or "")]
        if tcp_no_http:
            flags.append(f"TCP проходит, но HTTP/TLS падает у {len(tcp_no_http)} целей: {', '.join(tcp_no_http)}")
        blocked_http = [t.get("name") for t in (snap.get("targets") or []) if "заблокирован: трафик идёт мимо VPN" in (t.get("error") or "")]
        if blocked_http:
            flags.append(f"HTTP с паролем AD заблокирован (без VPN, вероятно работа внутри офисной LAN): {', '.join(blocked_http)}")
        auth_fail = [t.get("name") for t in (snap.get("targets") or []) if t.get("fail") == "auth"]
        if auth_fail:
            flags.append(f"Вход AD не принят (fail=auth) на: {', '.join(auth_fail)}")

        toks = (env.get("app") or {}).get("tokens") or {}
        if toks.get("ad") and not toks.get("jira_pat") and not toks.get("confluence_pat"):
            atlassian_ok = [t for t in targets if t.get("id") in ("confluence", "jira") and t.get("verdict") == "ok"]
            if len(atlassian_ok) < 2:
                flags.append("Есть вход AD, но PAT для Confluence и Jira не выпущены (Confluence/Jira отклонили вход или не отвечали)")

        sproxy = net_env.get("system_proxy") or ""
        if sproxy and sproxy.lower() not in ("нет", "none", "direct"):
            flags.append(f"Задан системный прокси: {sproxy}")

        sec = diag.get("security") or {}
        if sec.get("status") in ("warn", "bad"):
            flags.append(f"Защита ПК ({sec.get('status')}): {sec.get('jira_line') or sec.get('title')}")

        inst_vpns = ((env.get("vpn") or {}).get("installed")) or []
        running_vpns = [v.get("name") for v in inst_vpns if v.get("running") and v.get("name")]
        if len(running_vpns) >= 2:
            flags.append(f"Одновременно запущены {len(running_vpns)} VPN-клиента: {', '.join(running_vpns)} (возможен конфликт маршрутов/Wintun)")

        running_svcs = sec.get("running_services") or []
        if isinstance(running_svcs, list) and running_svcs:
            vpn_svc_kw = ("happ", "openvpn", "ovpn", "wireguard", "wintun", "amnezia", "outline", "xray", "sing-box")
            vpn_svcs = [
                str(s.get("name") or s.get("display_name") or "")
                for s in running_svcs
                if isinstance(s, dict)
                and any(kw in f"{s.get('name', '')} {s.get('display_name', '')}".lower() for kw in vpn_svc_kw)
            ]
            if len(vpn_svcs) >= 2:
                flags.append(
                    f"В системе одновременно запущены {len(vpn_svcs)} VPN-службы ({', '.join(vpn_svcs[:5])}) — проверьте конфликт маршрутов/DNS"
                )

    if deep_diag:
        flags.extend(detect_deep_diag_flags(deep_diag))

    if "io: unexpected end of file" in blob.lower() or "io: unexpected end of file" in log_text.lower():
        flags.append("Зафиксирована ошибка «io: unexpected end of file» (обрыв соединения при отправке в Jira)")

    if log_text:
        if "через=«tun_" in log_text or "→198.19." in log_text or "→198.18." in log_text:
            flags.append("В vpn-monitor.log зафиксирован трафик через fake-ip туннель (198.18/15)")
        warns = [ln for ln in log_text.splitlines() if " WARN " in ln or " ERROR " in ln]
        if warns:
            def _is_noise(ln: str) -> bool:
                return (
                    "No such host is known" in ln
                    or "нет интернета:" in ln
                    or ("DeepSeek" in ln and "HTTP 403" in ln)
                    or ("Leonardo AI" in ln and "HTTP 429" in ln)
                )
            meaningful = [ln for ln in warns if not _is_noise(ln)]
            if meaningful:
                noise_cnt = len(warns) - len(meaningful)
                suffix = f" (ещё {noise_cnt} — офлайн/ограничения внешних ИИ)" if noise_cnt else ""
                flags.append(f"В vpn-monitor.log найдено {len(meaningful)} значимых WARN/ERROR{suffix}")

    return flags


def summarize_metrics(metrics_dir: Path) -> list[str]:
    lines: list[str] = []
    if not metrics_dir.exists():
        return lines
    for fname in ("metrics_1d.json", "metrics_7d.json", "metrics_30d.json"):
        p = metrics_dir / fname
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        recs = data.get("records") if isinstance(data, dict) else data
        if not isinstance(recs, list) or not recs:
            continue
        total = len(recs)
        bad = sum(1 for r in recs if r.get("c") == "red" or r.get("b") == "novpn")
        badges = Counter(r.get("b") or "?" for r in recs)
        clients = Counter((r.get("vc") or r.get("vpn") or "без VPN") for r in recs)
        nets = Counter(r.get("net") or "?" for r in recs)
        top_b = ", ".join(f"{k}:{v}" for k, v in badges.most_common(4))
        top_c = ", ".join(f"{k}:{v}" for k, v in clients.most_common(3))
        top_n = ", ".join(f"{k}:{v}" for k, v in nets.most_common(3))
        lines.append(f"- `{fname}`: {total} проверок, плохо/без VPN {bad} ({bad * 100 // total}%) · статусы [{top_b}] · VPN [{top_c}] · сети [{top_n}]")
    return lines


def _sentry_discover_url(host: str, proj: str, ad_login: str) -> str:
    q = urllib.parse.quote(f"user.display:{ad_login}", safe="")
    return (
        f"https://{host}/organizations/sentry/explore/discover/homepage/"
        f"?dataset=errors&field=title&field=project&field=user.display&field=timestamp"
        f"&name=All%20Errors&project={proj}&query={q}&queryDataset=error-events"
        f"&sort=-timestamp&statsPeriod=14d&yAxis=count%28%29"
    )


def sentry_user_url(diag: dict | None) -> str | None:
    """Ссылка на события пользователя в Sentry (из diagnostics.json или по SENTRY_DSN из .env — без секретного ключа)."""
    if not diag:
        return None
    env = diag.get("environment") or {}
    app_env = env.get("app") or {}
    raw = str(app_env.get("sentry_url") or "").strip()
    if raw:
        u = urllib.parse.urlsplit(raw)
        if u.path.rstrip("/") == "/issues" and u.hostname:
            qs = urllib.parse.parse_qs(u.query)
            proj = (qs.get("project") or [""])[0]
            qval = (qs.get("query") or [""])[0]
            user = qval.split(":", 1)[1].strip() if ":" in qval else ""
            if proj and user:
                host = f"{u.hostname}:{u.port}" if u.port else u.hostname
                return _sentry_discover_url(host, proj, user)
        return raw
    ad_login = (env.get("os") or {}).get("ad_login") or (diag.get("app") or {}).get("login") or ""
    ad_login = str(ad_login).strip()
    if not ad_login:
        return None
    dsn = _valid(os.environ.get("SENTRY_DSN") or common.ENV.get("SENTRY_DSN"))
    if not dsn:
        return None
    u = urllib.parse.urlsplit(dsn)
    proj = u.path.strip("/")
    if not u.hostname or not proj.isdigit():
        return None
    host = f"{u.hostname}:{u.port}" if u.port else u.hostname
    return _sentry_discover_url(host, proj, ad_login)


def build_summary_md(
    key: str,
    url: str,
    issue: dict,
    diag: dict | None,
    log_text: str,
    metrics_lines: list[str],
    saved_files: list[str],
    flags: list[str],
    deep_diag: dict | None = None,
) -> str:
    f = issue.get("fields") or {}
    reporter = (f.get("reporter") or {}).get("displayName") or (f.get("reporter") or {}).get("name") or "—"
    assignee = (f.get("assignee") or {}).get("displayName") or "не назначен"
    status = (f.get("status") or {}).get("name") or "—"
    priority = (f.get("priority") or {}).get("name") or "—"
    created = (f.get("created") or "")[:19].replace("T", " ")
    comments = ((f.get("comment") or {}).get("comments")) or []
    s_url = sentry_user_url(diag)

    parts = [
        f"# {key}: {f.get('summary') or ''}".rstrip(": "),
        "",
        f"- **Ссылка:** {url}" if url else "- **Источник:** локальный пакет диагностики",
        f"- **Статус:** {status} · **Приоритет:** {priority}",
        f"- **Автор:** {reporter} · **Исполнитель:** {assignee} · **Создана:** {created or '—'}",
        f"- **Файлы:** {', '.join(saved_files) if saved_files else 'нет'}",
    ]
    if s_url:
        parts.append(f"- **Sentry (ошибки пользователя):** {s_url}")
    parts.append("")
    if flags:
        parts.append("## Красные флаги (авто-проверка)")
        parts.extend(f"- {fl}" for fl in flags)
        parts.append("")

    if diag:
        app = diag.get("app") or {}
        env = diag.get("environment") or {}
        os_info = env.get("os") or {}
        loc = env.get("location") or {}
        net_env = env.get("network") or {}
        net = net_env.get("current") or {}
        pgw = net_env.get("physical_gateway") or {}
        gw = pgw.get("gateway") if isinstance(pgw, dict) else str(pgw or "—")
        parts.append("## Контекст из diagnostics.json")
        parts.append(f"- **Приложение:** v{app.get('version', '?')} (канал {app.get('channel', '?')}), ПК `{app.get('computer', '?')}`")
        if isinstance(os_info, dict) and os_info.get("version"):
            parts.append(f"- **ОС / ТЗ:** {os_info.get('version')} ({os_info.get('arch', '')}, {os_info.get('timezone', '')})")
        if loc.get("city") or loc.get("country_code"):
            vpn_loc = f", через VPN: {loc.get('vpn_city') or loc.get('vpn_country_code')}" if (loc.get("vpn_city") or loc.get("vpn_country_code")) else ""
            parts.append(f"- **Локация:** {loc.get('city', '?')} ({loc.get('country_code', '?')}) · {loc.get('asn', '?')}{vpn_loc}")
        if net:
            parts.append(f"- **Сеть:** {net.get('kind', '?')} «{net.get('name', '?')}», сигнал {net.get('signal', '—')}%, {net.get('band', '')}, физ. шлюз `{gw}`")
        adapters = net_env.get("active_adapters") or [a for a in ((diag.get("diagnostics") or {}).get("adapters") or []) if a.get("up")]
        if adapters:
            parts.append("- **Активные адаптеры:**")
            for a in adapters:
                ips = ", ".join(a.get("ipv4") or []) or "—"
                vpn_tag = " [VPN]" if a.get("vpn_like") else ""
                desc_str = f": {a.get('description')}" if a.get("description") else ""
                parts.append(f"  - `{a.get('name')}` ({a.get('kind', '')}{vpn_tag}){desc_str} · `{ips}`")
        sec = diag.get("security") or {}
        running_svcs = sec.get("running_services") or []
        if isinstance(running_svcs, list) and running_svcs:
            svc_kw = ("happ", "openvpn", "ovpn", "wireguard", "wintun", "amnezia", "outline", "xray", "sing-box", "defender", "windefend", "kaspersky", "avp", "eset", "ekrn", "drweb")
            notable = [
                f"`{s.get('name')}` ({s.get('display_name') or '—'})"
                for s in running_svcs
                if isinstance(s, dict)
                and any(kw in f"{s.get('name', '')} {s.get('display_name', '')}".lower() for kw in svc_kw)
            ]
            suffix = f" · VPN/AV: {', '.join(notable[:10])}" if notable else ""
            parts.append(f"- **Запущенные службы (Защита ПК):** {len(running_svcs)}{suffix}")
        parts.append("")

    if deep_diag and any(deep_diag.get(k) for k in ("network_stack", "windows_events", "incidents_ring", "deep_trace", "clients_meta", "client_logs", "uac_snapshot")):
        parts.append("## Глубокая диагностика (v0.18+)")
        ns = deep_diag.get("network_stack")
        if isinstance(ns, dict) and ns:
            parts.append(
                f"- **Сетевой стек (`network_stack.json`):** маршрутов {len(ns.get('routes') or [])}, "
                f"правил NRPT {len(ns.get('nrpt_rules') or [])}, VPN-процессов {len(ns.get('vpn_processes') or [])}, "
                f"конфликтов {len(ns.get('conflicts') or [])}"
            )
        we = deep_diag.get("windows_events")
        if isinstance(we, dict) and we:
            parts.append(f"- **События Windows (`windows_events.json`):** {len(we.get('events') or [])} событий за 48 ч")
        inc = deep_diag.get("incidents_ring")
        if isinstance(inc, dict) and inc:
            items = inc.get("incidents") or inc.get("items") or []
            parts.append(f"- **Снимки момента обрыва (`incidents_ring.json`):** {len(items) if isinstance(items, list) else 0}")
        elif isinstance(inc, list) and inc:
            parts.append(f"- **Снимки момента обрыва (`incidents_ring.json`):** {len(inc)}")
        dt = deep_diag.get("deep_trace")
        if isinstance(dt, list) and dt:
            parts.append(f"- **Чёрный ящик (`deep-trace.jsonl`):** {len(dt)} записей дельт")
        cm = deep_diag.get("clients_meta")
        if isinstance(cm, dict) and cm:
            parts.append(f"- **Метаданные клиентов (`clients_meta.json`):** дампов Happ {len(cm.get('happ_dumps') or [])}")
        clogs = deep_diag.get("client_logs")
        if isinstance(clogs, list) and clogs:
            names = ", ".join(f"`{c.get('filename')}` ({c.get('bytes', 0)} Б)" for c in clogs)
            parts.append(f"- **Логи VPN-клиентов (`clients/`):** {names}")
        if deep_diag.get("uac_snapshot"):
            parts.append("- **Сисадминский UAC-снимок (`uac_snapshot.json`):** приложен")
        parts.append("")

    if metrics_lines:
        parts.append("## История (metrics.zip)")
        parts.extend(metrics_lines)
        parts.append("")

    if f.get("description"):
        parts.append("## Описание заявки")
        parts.append("")
        parts.append((f.get("description") or "_пусто_").strip())
        parts.append("")

    if comments:
        parts.append(f"## Комментарии ({len(comments)})")
        for c in comments:
            who = (c.get("author") or {}).get("displayName") or "?"
            at = (c.get("created") or "")[:19].replace("T", " ")
            body = (c.get("body") or "").strip()
            parts.append(f"### {who} ({at})")
            parts.append(body)
            parts.append("")

    if log_text:
        warns = [ln for ln in log_text.splitlines() if " WARN " in ln or " ERROR " in ln]
        if warns:
            parts.append(f"## WARN / ERROR из vpn-monitor.log (последние {min(len(warns), 25)} из {len(warns)})")
            parts.append("```")
            parts.extend(warns[-25:])
            parts.append("```")
            parts.append("")

    return "\n".join(parts).rstrip() + "\n"


def open_in_local_admin(out_dir: Path, key: str, browse_url: str, summary: str) -> str | None:
    try:
        payload = json.dumps({
            "path": str(out_dir.resolve()),
            "ticket_key": key,
            "ticket_url": browse_url,
            "title": f"{key}: {summary}".strip(": "),
            "open_browser": True,
        }).encode("utf-8")
        req = urllib.request.Request(
            "http://127.0.0.1:5151/api/admin/inspect",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json", "X-Domini-VPN-Monitor": "1"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            if body.get("ok"):
                return str(body.get("url") or "")
    except urllib.error.HTTPError as e:
        if e.code == 403:
            detail("Локальный #admin закрыт (права администратора AD ещё не подтверждены через LDAP — выполните vpn_admin_check).")
    except Exception:
        pass
    return None


def analyze_ticket_dir(
    target_dir: Path,
    *,
    key: str = "",
    browse_url: str = "",
    open_admin: bool = True,
    as_json: bool = False,
) -> dict:
    """Разобрать папку тикета (или распакованный ZIP), записать summary.md и вернуть структурированный отчёт."""
    issue, diag_data, log_text, deep_diag, saved_files = load_ticket_dir(target_dir)
    if not key:
        key = str(issue.get("key") or target_dir.name)
    if not browse_url and re.match(r"^[A-Z][A-Z0-9_]+-\d+$", key):
        base = (common.ENV.get("JIRA_URL") or "").strip() or DEFAULT_JIRA_URL
        browse_url = f"{base.rstrip('/')}/browse/{key}"

    metrics_lines = summarize_metrics(target_dir / "metrics")
    flags = detect_flags(issue, diag_data, log_text, deep_diag=deep_diag)
    md = build_summary_md(
        key,
        browse_url,
        issue,
        diag_data,
        log_text,
        metrics_lines,
        saved_files,
        flags,
        deep_diag=deep_diag,
    )
    summary_path = target_dir / "summary.md"
    common.write_text(summary_path, md)

    admin_url = None
    if open_admin:
        summary_title = ((issue.get("fields") or {}).get("summary") or "") if isinstance(issue, dict) else ""
        admin_url = open_in_local_admin(target_dir, key, browse_url, summary_title)

    result = {
        "key": key,
        "path": str(target_dir.resolve()),
        "summary_md": str(summary_path.resolve()),
        "flags": flags,
        "metrics": metrics_lines,
        "sentry_url": sentry_user_url(diag_data),
        "has_deep_diag": any(
            deep_diag.get(k)
            for k in ("network_stack", "windows_events", "incidents_ring", "deep_trace", "clients_meta", "client_logs", "uac_snapshot")
        ),
        "admin_url": admin_url,
    }

    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        section("Красные флаги")
        if flags:
            for fl in flags:
                warn(fl)
        else:
            ok("Явных красных флагов авто-проверка не нашла — смотрите summary.md и лог.")
        if metrics_lines:
            section("История (metrics.zip)")
            for ml in metrics_lines:
                detail(ml)
        ok(f"Сводка сохранена: {summary_path}")
        if admin_url:
            ok(f"Открыто в локальном #admin: {admin_url}")
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("target", help="Путь к папке тикета (reports/tickets/ITS-423) или к ZIP-пакету диагностики")
    ap.add_argument("--key", default="", help="Ключ заявки (если не указан — берётся из issue.json или имени папки)")
    ap.add_argument("--url", default="", help="Ссылка на заявку в Jira")
    ap.add_argument("--out", default="", help="Куда распаковать, если передан ZIP-файл")
    ap.add_argument("--no-open", action="store_true", help="Не подгружать тикет в локальный #admin")
    ap.add_argument("--json", action="store_true", help="Вывести структурированный JSON-отчёт в stdout")
    args = ap.parse_args()

    target = Path(args.target)
    if not target.exists():
        raise SystemExit(f"Путь не найден: {target}")

    if target.is_file() and target.suffix.lower() == ".zip":
        out_dir = Path(args.out) if args.out else (common.REPORTS / "bundles" / safe_name(target.stem))
        out_dir.mkdir(parents=True, exist_ok=True)
        extract_zip_bundle(target, out_dir)
        if not args.json:
            info(f"Распакован пакет {target.name} -> {out_dir}")
        analyze_ticket_dir(out_dir, key=args.key or target.stem, browse_url=args.url, open_admin=not args.no_open, as_json=args.json)
    elif target.is_dir():
        analyze_ticket_dir(target, key=args.key, browse_url=args.url, open_admin=not args.no_open, as_json=args.json)
    else:
        raise SystemExit(f"Ожидается папка тикета или .zip архив, получено: {target}")


if __name__ == "__main__":
    main()
