"""Прогон обновления «последний опубликованный релиз → эта сборка» на Windows-runner (ADR 0004).

Поднимает локальную копию раскладки релизов (latest/latest.version, vX/settings.json, vX/vpn-monitor.exe), ставит в
папку установки exe последнего релиза с его же settings.json (адрес релизов → локальный сервер), запускает его в
режиме трея и ждёт, что он сам обновится на новую сборку: скачает, сверит SHA-256, перезапустится, и новая версия
ответит по API. Ловит главное: старый обновлятель не понимает settings.json новой версии.

Запуск (из корня репо, Windows): python .github/scripts/upgrade_test.py --exe app/target/release/vpn-monitor.exe
Код возврата: 0 — обновилось (или нечего проверять: версии совпадают), 1 — не обновилось.
"""

import argparse
import functools
import hashlib
import http.server
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.request
import zlib

DEFAULT_RELEASE_BASE = "https://gitlab.dominigames.com/api/v4/projects/218/packages/generic/vpn-monitor"
PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"


def fetch(url: str, headers: dict[str, str] | None = None) -> bytes:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main() -> int:
    # консоль Windows-runner — cp1252; лог и сообщения — по-русски
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exe", required=True, help="новая сборка vpn-monitor.exe")
    ap.add_argument("--timeout", type=int, default=150, help="сколько ждать обновления, с")
    args = ap.parse_args()

    root = pathlib.Path(__file__).resolve().parents[2]
    cfg_settings = json.loads((root / "app/config/settings.json").read_text(encoding="utf-8"))
    GH = (cfg_settings.get("release_base_url") or DEFAULT_RELEASE_BASE).rstrip("/")
    new_ver = tomllib.loads((root / "app/Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    old_ver = fetch(f"{GH}/latest/latest.version").decode().strip()
    print(f"последний релиз {old_ver}, эта сборка {new_ver}")
    if old_ver == new_ver:
        print("::notice::Версия не поднята — обновлению не на что переходить, прогон пропущен.")
        return 0

    work = pathlib.Path(os.environ.get("RUNNER_TEMP", ".")) / "upgrade-test"
    shutil.rmtree(work, ignore_errors=True)
    srv = work / "releases"
    (srv / "latest").mkdir(parents=True)
    (srv / f"v{new_ver}").mkdir()

    # новая сборка в локальной раскладке релизов — так же, как её публикует release.yml
    exe = pathlib.Path(args.exe).read_bytes()
    new_settings = json.loads((root / "app/config/settings.json").read_text(encoding="utf-8"))
    new_settings["release_base_url"] = BASE
    new_settings["exe"] = {
        "version": new_ver,
        "sha256": hashlib.sha256(exe).hexdigest(),
        "crc32": f"{zlib.crc32(exe) & 0xFFFFFFFF:08x}",
        "size": len(exe),
        "asset": f"domini-vpn-monitor-{new_ver}-windows-x64.exe",
    }
    # как в release.yml (ADR 0018, с 0.11.1): только exe с версией и платформой (обновлятели 0.10.0+ читают exe.asset)
    (srv / f"v{new_ver}/domini-vpn-monitor-{new_ver}-windows-x64.exe").write_bytes(exe)
    (srv / f"v{new_ver}/settings.json").write_text(json.dumps(new_settings, ensure_ascii=False, indent=2), encoding="utf-8")
    (srv / "latest/latest.version").write_text(new_ver + "\n", encoding="utf-8")

    # установленная копия — последний релиз со своими же настройками, но адрес релизов — локальный
    install = pathlib.Path(os.environ["LOCALAPPDATA"]) / "DominiVPNMonitor"
    shutil.rmtree(install, ignore_errors=True)
    install.mkdir(parents=True)
    # с 0.5.4 установка живёт в постоянном domini-vpn-monitor.exe (обновление — переименованием), до — по версиям
    stable_era = tuple(int(x) for x in old_ver.split("-")[0].split(".")) >= (0, 5, 4)
    old_exe = install / ("domini-vpn-monitor.exe" if stable_era else f"vpn-monitor-{old_ver}.exe")
    old_settings = json.loads(fetch(f"{GH}/v{old_ver}/settings.json"))
    # exe последнего релиза: с 0.10.0 — имя из settings.json, раньше — domini-vpn-monitor.exe или vpn-monitor.exe
    names = [old_settings.get("exe", {}).get("asset") or "", "domini-vpn-monitor.exe", "vpn-monitor.exe"]
    for name in [n for n in names if n]:
        try:
            old_exe.write_bytes(fetch(f"{GH}/v{old_ver}/{name}"))
            print(f"последний релиз: {name}")
            break
        except Exception as e:  # noqa: BLE001 — пробуем следующее имя
            print(f"нет {name}: {e}")
    else:
        raise SystemExit(f"в релизе v{old_ver} не нашёл exe")
    old_settings["release_base_url"] = BASE
    (install / "settings.json").write_text(json.dumps(old_settings, ensure_ascii=False, indent=2), encoding="utf-8")

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(srv))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    print(f"запускаю {old_exe.name} --tray")
    # новая версия наследует окружение и сразу откроет меню у иконки — проверить, что WebView2 его рисует
    env = dict(os.environ, VPN_MONITOR_SHOW_FLYOUT="1")
    subprocess.Popen([str(old_exe), "--tray"], cwd=install, env=env)
    log = install / "vpn-monitor.log"
    ok = False
    ok_port = None
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        time.sleep(3)
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        if "ERROR [update]" in text or "не создать иконку" in text:
            break
        tok_file = install / "api.token"
        auth_headers = (
            {"Authorization": f"Bearer {tok_file.read_text(encoding='utf-8').strip()}"}
            if tok_file.exists()
            else {}
        )
        for port in range(5151, 5161):
            try:
                st = json.loads(fetch(f"http://127.0.0.1:{port}/api/state", headers=auth_headers))
            except Exception:
                continue
            if st.get("version") == new_ver:
                ok = True
                ok_port = port
            break
        if ok:
            break

    # Проверяем, что новая версия действительно закрыла /api/state Bearer-токеном (401 без токена)
    if ok and ok_port is not None:
        try:
            fetch(f"http://127.0.0.1:{ok_port}/api/state")
            print("::error::GET /api/state без Bearer-токена вернул 200 вместо 401")
            ok = False
        except urllib.error.HTTPError as e:
            if e.code != 401:
                print(f"::error::GET /api/state без токена вернул {e.code} вместо 401")
                ok = False
            else:
                print("OK: GET /api/state без Bearer-токена отклонён (401), с api.token — 200")

    # Меню у иконки: страница в WebView2 должна загрузиться и заговорить (её скрипт шлёт первое сообщение).
    # В браузере на моках это не проверить — v0.5.0 там работала, а у заказчика меню было пустым.
    flyout_ok = False
    if ok:
        marker = f"VPN Monitor {new_ver}, режим трей"
        deadline = time.time() + 60
        while time.time() < deadline:
            text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
            tail = text[text.rfind(marker):] if marker in text else ""
            if "страница меню на связи" in tail and "страница меню нарисована" in tail:
                flyout_ok = True
                break
            if "меню на WebView2 не создано" in tail:
                break
            time.sleep(2)

    # снимок экрана с меню — артефакт CI (посмотреть глазами, как меню выглядит в настоящем WebView2)
    if ok:
        time.sleep(3)
        shot = pathlib.Path(os.environ.get("GITHUB_WORKSPACE", ".")) / "flyout-screen.png"
        ps = (
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
            "$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds;"
            "$bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height;"
            "$g=[System.Drawing.Graphics]::FromImage($bmp);"
            "$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size);"
            f"$bmp.Save('{shot}')"
        )
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
        print(f"снимок экрана: {shot}" if shot.exists() else f"снимок не сделан: {r.stderr.strip()[:300]}")

    # папки WebView2: общая `WebView2`, старые `vpn-monitor-X.Y.Z.exe.WebView2` удаляются (занятые — в следующий раз)
    if ok:
        dirs = sorted(p.name for p in install.iterdir() if p.is_dir())
        print(f"папки в установке: {dirs}")

    print("---- vpn-monitor.log ----")
    print(log.read_text(encoding="utf-8", errors="replace") if log.exists() else "(лога нет)")
    subprocess.run(["taskkill", "/F", "/IM", old_exe.name], capture_output=True)
    subprocess.run(["taskkill", "/F", "/IM", f"vpn-monitor-{new_ver}.exe"], capture_output=True)
    subprocess.run(["taskkill", "/F", "/IM", "domini-vpn-monitor.exe"], capture_output=True)
    httpd.shutdown()
    # постоянный путь: Windows помнит иконку в трее по пути exe — новая версия должна работать из domini-vpn-monitor.exe
    text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    marker = f"VPN Monitor {new_ver}, режим трей"
    tail = text[text.rfind(marker):] if marker in text else ""
    stable_ok = (install / "domini-vpn-monitor.exe").exists() and "domini-vpn-monitor.exe" in tail.split("\n", 2)[1] if tail else False
    if ok and not stable_ok:
        print(f"::error::{new_ver} работает не из domini-vpn-monitor.exe — иконка в трее будет прятаться после обновлений")
        return 1
    if ok and not flyout_ok:
        print(f"::error::{new_ver}: страница меню у иконки в WebView2 не ответила за 60 с — см. лог выше")
        return 1
    if ok:
        print(f"OK: {old_ver} сам обновился до {new_ver}, новая версия отвечает по API, меню у иконки на связи")
        return 0
    print(f"::error::{old_ver} не обновился до {new_ver} за {args.timeout} с — см. лог выше")
    return 1


if __name__ == "__main__":
    sys.exit(main())
