"""E2E-тест CLI-контракта тихой установки и программной настройки (ADR 0025).

Проверяет собранный Windows-бинарник по реальному stdout/stderr pipe (без моков, в изолированном LOCALAPPDATA):
1. `--setup-schema`: валидный JSON (`schema: 1`, поля мастера, каталог `world_catalog`, `current` без секретов).
2. `--setup --stdin --no-start`: применение JSON-конфига + терпимость к незнакомым полям + запись `user.json`
   и отражение новых значений в последующем `--setup-schema`.
3. `--setup --config <file> --no-start`: чтение настроек из JSON-файла.
4. `--setup --stdin --no-start` со `schema: 99`: forward-совместимость (применяет известные поля + предупреждение).
5. `--setup --login ... --password ...`: жёсткий отказ принимать пароль в аргументах CLI (код != 0, `ok: false`).
6. `--setup --login ... --no-start` (без пароля): предупреждение без падения и без записи в Credential Manager.
7. С флагом `--include-install` (в Windows CI):
   - `--quiet --no-start` из внешнего пути: тихая установка файлов (`domini-vpn-monitor.exe`, `settings.json`, `secrets.env`)
     и JSON-итог в stdout без окон;
   - `--quiet --setup --stdin --no-start` из внешнего пути: установка + настройка за один вызов;
   - `--tray --first-run --quiet`: трей поднимает локальный API и НЕ открывает мастер/WebView2 автоматически.

Запуск:
  python .github/scripts/cli_setup_test.py --exe app/target/release/vpn-monitor.exe [--include-install]
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def run_cli(
    exe: pathlib.Path,
    args: list[str],
    env: dict[str, str],
    stdin_text: str | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(exe), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


def parse_json_output(raw: str, label: str) -> dict:
    text = raw.strip()
    if not text:
        raise AssertionError(f"{label}: пустой вывод (сломан stdout/stderr pipe?)")
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise AssertionError(f"{label}: невалидный JSON ({e}): {text[:400]!r}") from e


def check_contract_without_system_install(src_exe: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory(prefix="vpnmon-cli-e2e-") as tmp:
        tmp_path = pathlib.Path(tmp)
        install_dir = tmp_path / "DominiVPNMonitor"
        install_dir.mkdir(parents=True, exist_ok=True)
        exe = install_dir / "domini-vpn-monitor.exe"
        shutil.copy2(src_exe, exe)

        env = dict(os.environ, LOCALAPPDATA=str(tmp_path))

        # 0. --help и неизвестный флаг не должны запускать установку или убивать трей
        r_help = run_cli(exe, ["--help"], env)
        assert r_help.returncode == 0, f"--help завершился с кодом {r_help.returncode}: {r_help.stderr}"
        assert "--setup-schema" in r_help.stdout and "--quiet" in r_help.stdout, (
            f"--help не напечатал справку по флагам: {r_help.stdout[:300]!r}"
        )
        r_unk = run_cli(exe, ["--definitely-unknown-flag"], env)
        assert r_unk.returncode != 0, "неизвестный флаг обязан завершаться с ненулевым кодом"
        assert "Неизвестный аргумент" in r_unk.stderr, f"нет сообщения об ошибке в stderr: {r_unk.stderr!r}"
        print("OK [0/6]: --help печатает справку (код 0), неизвестный флаг отклоняется без запуска установки")

        # 1. --setup-schema
        r = run_cli(exe, ["--setup-schema"], env)
        if r.returncode != 0:
            raise AssertionError(f"--setup-schema завершился с кодом {r.returncode}: {r.stderr}")
        schema = parse_json_output(r.stdout, "--setup-schema")
        assert schema.get("schema") == 1, f"ожидали schema=1, получили {schema.get('schema')}"
        assert isinstance(schema.get("parameters"), list) and len(schema["parameters"]) >= 10, "мало полей в schema.parameters"
        assert isinstance(schema.get("world_catalog"), list) and len(schema["world_catalog"]) >= 3, "пустой world_catalog"
        assert "password" not in (schema.get("current") or {}), "секрет password не должен попадать в current"
        print("OK [1/6]: --setup-schema возвращает валидную схему v1 без секретов")

        # 2. --setup --stdin --no-start (+ незнакомое поле для проверки обратной/прямой совместимости)
        payload = {
            "schema": 1,
            "world_visible": ["chatgpt", "claude"],
            "world_requires_happ": True,
            "notify": {"vpn": True, "auth": True, "tickets": False, "update": True, "slow": False},
            "tone": "strict",
            "taskbar_anim": False,
            "theme": "dark",
            "window_theme": "light",
            "channel": "latest",
            "security_tray_shield": True,
            "security_tray_block": False,
            "future_unknown_field": {"nested": True},
        }
        r = run_cli(exe, ["--setup", "--stdin", "--no-start"], env, stdin_text=json.dumps(payload))
        if r.returncode != 0:
            raise AssertionError(f"--setup --stdin завершился с кодом {r.returncode}: {r.stderr}")
        rep = parse_json_output(r.stdout, "--setup --stdin")
        assert rep.get("ok") is True, f"ok != true: {rep}"
        assert rep.get("schema") == 1, f"schema != 1: {rep}"
        assert rep.get("installed") is False, f"не должно переустанавливать из папки установки: {rep}"
        assert rep.get("started") is False, f"--no-start не должен запускать трей: {rep}"
        assert rep.get("onboarded") is True, f"onboarded должен стать true: {rep}"
        assert (install_dir / "user.json").exists(), "user.json не создан"

        # Перечитываем схему и убеждаемся, что значения применились
        r2 = run_cli(exe, ["--setup-schema"], env)
        assert r2.returncode == 0
        cur = parse_json_output(r2.stdout, "--setup-schema (after)")["current"]
        assert cur.get("world_visible") == ["chatgpt", "claude"], f"world_visible не применился: {cur}"
        assert cur.get("world_requires_happ") is True, f"world_requires_happ не применился: {cur}"
        assert cur.get("tone") == "strict", f"tone не применился: {cur}"
        assert cur.get("taskbar_anim") is False, f"taskbar_anim не применился: {cur}"
        assert cur.get("theme") == "dark" and cur.get("window_theme") == "light", f"темы не применились: {cur}"
        assert cur.get("onboarded") is True, f"onboarded не сохранился: {cur}"
        assert cur.get("notify", {}).get("slow") is False and cur.get("notify", {}).get("tickets") is False
        print("OK [2/6]: --setup --stdin --no-start применил параметры и сохранил user.json")

        # 3. --setup --config <file> --no-start
        cfg_file = tmp_path / "setup.json"
        cfg_file.write_text(json.dumps({"tone": "fun", "world_visible": None}), encoding="utf-8")
        r = run_cli(exe, ["--setup", "--config", str(cfg_file), "--no-start"], env)
        if r.returncode != 0:
            raise AssertionError(f"--setup --config завершился с кодом {r.returncode}: {r.stderr}")
        rep = parse_json_output(r.stdout, "--setup --config")
        assert rep.get("ok") is True
        cur = parse_json_output(run_cli(exe, ["--setup-schema"], env).stdout, "--setup-schema (config)")["current"]
        assert cur.get("tone") == "fun", f"tone из --config не применился: {cur}"
        assert cur.get("world_visible") is None, f"world_visible=null не сбросил выбор в авто: {cur}"
        print("OK [3/6]: --setup --config применил JSON-файл и сброс world_visible в null")

        # 4. Forward compatibility: schema: 99
        r = run_cli(
            exe,
            ["--setup", "--stdin", "--no-start"],
            env,
            stdin_text=json.dumps({"schema": 99, "tone": "ny"}),
        )
        assert r.returncode == 0, f"schema=99 упала: {r.stderr}"
        rep = parse_json_output(r.stdout, "--setup schema=99")
        assert rep.get("ok") is True
        assert any("99" in w or "новее" in w for w in rep.get("warnings", [])), f"нет предупреждения о schema=99: {rep}"
        print("OK [4/6]: forward-совместимость для schema > 1 работает с предупреждением")

        # 5. Запрет пароля в аргументах CLI
        r = run_cli(exe, ["--setup", "--login", "test.user", "--password", "secret123", "--no-start"], env)
        assert r.returncode != 0, "--password в аргументах CLI обязан завершаться с ошибкой"
        err_rep = parse_json_output(r.stderr, "--setup --password")
        assert err_rep.get("ok") is False and err_rep.get("error"), f"ожидали ok=false и error: {err_rep}"
        print("OK [5/6]: --password в аргументах CLI заблокирован с JSON-ошибкой")

        # 6. login без пароля → предупреждение, выход 0, без касания Credential Manager
        r = run_cli(exe, ["--setup", "--login", "test.user", "--no-start"], env)
        assert r.returncode == 0, f"login без пароля упал: {r.stderr}"
        rep = parse_json_output(r.stdout, "--setup --login only")
        assert rep.get("ok") is True and rep.get("login") is None
        assert any("парол" in w.lower() for w in rep.get("warnings", [])), f"нет предупреждения о пароле: {rep}"
        print("OK [6/6]: --login без пароля возвращает предупреждение и не ломает настройку")


def check_quiet_install_and_tray_in_ci(src_exe: pathlib.Path) -> None:
    # 7a. Тихая установка --quiet --no-start из внешнего пути
    with tempfile.TemporaryDirectory(prefix="vpnmon-quiet-inst-") as tmp:
        tmp_path = pathlib.Path(tmp)
        env = dict(os.environ, LOCALAPPDATA=str(tmp_path))
        r = run_cli(src_exe, ["--quiet", "--no-start"], env, timeout=45)
        if r.returncode != 0:
            raise AssertionError(f"--quiet --no-start завершился с кодом {r.returncode}: {r.stderr}")
        rep = parse_json_output(r.stdout, "--quiet --no-start")
        assert rep.get("ok") is True and rep.get("quiet") is True and rep.get("started") is False, rep
        install_dir = tmp_path / "DominiVPNMonitor"
        installed_exe = install_dir / "domini-vpn-monitor.exe"
        token_file = install_dir / "api.token"
        assert installed_exe.exists(), "domini-vpn-monitor.exe не установлен"
        assert (install_dir / "settings.json").exists(), "settings.json не установлен"
        assert (install_dir / "secrets.env").exists(), "secrets.env не создан"
        assert token_file.exists(), "api.token не создан при тихой установке"
        api_token = token_file.read_text(encoding="utf-8").strip()
        assert len(api_token) == 64, f"ожидали 64-hex api.token, получили длину {len(api_token)}"
        print("OK [CI 1/3]: --quiet --no-start тихо поставил файлы, создал api.token и вернул JSON")

        # 7c. Запуск --tray --first-run --quiet не должен поднимать мастер WebView2 автоматически
        proc = subprocess.Popen([str(installed_exe), "--tray", "--first-run", "--quiet"], cwd=install_dir, env=env)
        try:
            api_port = None
            deadline = time.time() + 45
            while time.time() < deadline:
                for port in range(5151, 5161):
                    try:
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/api/state",
                            headers={"Authorization": f"Bearer {api_token}"},
                        )
                        with urllib.request.urlopen(req, timeout=3) as resp:
                            st = json.loads(resp.read().decode("utf-8"))
                            if st.get("version"):
                                api_port = port
                                break
                    except Exception:
                        continue
                if api_port is not None:
                    break
                time.sleep(1.5)
            assert api_port is not None, "--tray --first-run --quiet не поднял локальный API за 45 с"

            # Проверяем Bearer-защиту /api/* и POST /mcp (401 без токена, 200 с токеном) и публичность /api/help + /llms.txt
            for unauth_url, unauth_data in (
                (f"http://127.0.0.1:{api_port}/api/state", None),
                (f"http://127.0.0.1:{api_port}/mcp", b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'),
            ):
                req = urllib.request.Request(
                    unauth_url,
                    data=unauth_data,
                    headers={"Content-Type": "application/json"} if unauth_data else {},
                )
                try:
                    urllib.request.urlopen(req, timeout=5)
                    raise AssertionError(f"{unauth_url} без Bearer-токена вернул 200 вместо 401")
                except urllib.error.HTTPError as e:
                    assert e.code == 401, f"{unauth_url} без токена вернул {e.code} вместо 401"

            for doc_url in (f"http://127.0.0.1:{api_port}/api/help", f"http://127.0.0.1:{api_port}/llms.txt"):
                with urllib.request.urlopen(doc_url, timeout=5) as resp:
                    doc_body = resp.read().decode("utf-8")
                    assert "api.token" in doc_body and "Bearer" in doc_body, f"{doc_url} не описывает api.token"

            mcp_req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/mcp",
                data=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(mcp_req, timeout=5) as resp:
                mcp_body = json.loads(resp.read().decode("utf-8"))
                assert "result" in mcp_body, f"MCP initialize с Bearer-токеном не вернул result: {mcp_body}"

            time.sleep(3)
            log_path = install_dir / "vpn-monitor.log"
            log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            assert "0 процессов WebView2" in log_text, (
                f"в --quiet режиме не должно быть авто-подъёма WebView2 мастера; лог:\n{log_text[-1500:]}"
            )
            assert "страница меню нарисована" not in log_text, (
                f"в --quiet режиме окно мастера не должно само открываться; лог:\n{log_text[-1500:]}"
            )
            # Проверяем #64 и #74: до POST /api/quit трей активен (tray_visible == True),
            # POST /api/quit скрывает трей (tray_visible == False), а повторный --tray --quiet возвращает его (tray_visible == True)
            st_before_req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/api/state",
                headers={"Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(st_before_req, timeout=5) as resp:
                st_before = json.loads(resp.read().decode("utf-8"))
                assert st_before.get("tray_visible") is True, st_before
            quit_req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/api/quit",
                data=b"{}",
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(quit_req, timeout=5) as resp:
                q_body = json.loads(resp.read().decode("utf-8"))
                assert q_body.get("ok") is True and q_body.get("service_running") is True, q_body
            time.sleep(1.5)
            st_req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/api/state",
                headers={"Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(st_req, timeout=5) as resp:
                st_after = json.loads(resp.read().decode("utf-8"))
                assert st_after.get("version") and st_after.get("service_enabled") is True, st_after
                assert st_after.get("tray_visible") is False, st_after
            run_cli(installed_exe, ["--tray", "--quiet"], env, timeout=15)
            time.sleep(1.5)
            with urllib.request.urlopen(st_req, timeout=5) as resp:
                st_restored = json.loads(resp.read().decode("utf-8"))
                assert st_restored.get("tray_visible") is True, st_restored
            print("OK [CI 2/3]: --tray --first-run --quiet поднял защищённый Bearer API/MCP; POST /api/quit скрыл трей (tray_visible=false), --tray --quiet вернул его (tray_visible=true)")
        finally:
            proc.terminate()
            subprocess.run(["taskkill", "/F", "/IM", "domini-vpn-monitor.exe"], capture_output=True)
            time.sleep(1)

    # 7b. Установка + настройка за один вызов --quiet --setup --stdin --no-start
    with tempfile.TemporaryDirectory(prefix="vpnmon-quiet-setup-") as tmp:
        tmp_path = pathlib.Path(tmp)
        env = dict(os.environ, LOCALAPPDATA=str(tmp_path))
        payload = {"schema": 1, "tone": "strict", "world_visible": ["chatgpt"]}
        r = run_cli(
            src_exe,
            ["--quiet", "--setup", "--stdin", "--no-start"],
            env,
            stdin_text=json.dumps(payload),
            timeout=45,
        )
        if r.returncode != 0:
            raise AssertionError(f"--quiet --setup --stdin завершился с кодом {r.returncode}: {r.stderr}")
        rep = parse_json_output(r.stdout, "--quiet --setup --stdin")
        assert rep.get("ok") is True and rep.get("installed") is True and rep.get("onboarded") is True, rep
        assert (tmp_path / "DominiVPNMonitor" / "domini-vpn-monitor.exe").exists()
        assert (tmp_path / "DominiVPNMonitor" / "user.json").exists()
        print("OK [CI 3/3]: --quiet --setup --stdin --no-start установил и настроил за один вызов")


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exe", required=True, help="путь к собранному vpn-monitor.exe")
    ap.add_argument(
        "--include-install",
        action="store_true",
        help="также проверять --quiet установку и запуск трея (использовать в CI / чистой среде)",
    )
    args = ap.parse_args()

    src_exe = pathlib.Path(args.exe).resolve()
    if not src_exe.exists():
        print(f"::error::не найден exe: {src_exe}")
        return 1

    check_contract_without_system_install(src_exe)
    if args.include_install:
        check_quiet_install_and_tray_in_ci(src_exe)
    print("OK: CLI-контракт тихой установки и настройки подтверждён")
    return 0


if __name__ == "__main__":
    sys.exit(main())
