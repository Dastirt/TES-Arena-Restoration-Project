"""Проверка распакованного ZIP на Windows без данных Arena."""

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import zipfile


def digest(path):
    if path.is_file():
        return hashlib.sha256(path.read_bytes()).hexdigest()
    return None


def dismiss_diagnostic(pid):
    user32 = ctypes.WinDLL("user32")
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

    @callback_type
    def close_if_expected(hwnd, _):
        window_pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(window_pid))
        if window_pid.value == pid:
            title = ctypes.create_unicode_buffer(128)
            user32.GetWindowTextW(hwnd, title, len(title))
            if title.value == "OpenTESArena Error":
                user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
        return True

    user32.EnumWindows(close_if_expected, 0)


def require_clean_environment(app, profile, registry):
    """Проверяет отсутствие признаков автообнаружения до запуска процесса."""
    for view in (registry.KEY_WOW64_64KEY, registry.KEY_WOW64_32KEY):
        access = registry.KEY_READ | view
        try:
            with registry.OpenKey(registry.HKEY_CURRENT_USER, r"Software\Valve\Steam", 0, access) as key:
                steam_path, _ = registry.QueryValueEx(key, "SteamPath")
        except FileNotFoundError:
            pass
        else:
            if steam_path:
                raise RuntimeError("Обнаружен настроенный Steam. Нужна чистая или изолированная Windows.")
        for subkey in (r"SOFTWARE\WOW6432Node\GOG.com\Games\1435828982",
                       r"SOFTWARE\GOG.com\Games\1435828982"):
            try:
                with registry.OpenKey(registry.HKEY_LOCAL_MACHINE, subkey, 0, access):
                    raise RuntimeError("Обнаружена регистрация Arena GOG. Нужна чистая или изолированная Windows.")
            except FileNotFoundError:
                pass
    try:
        Path("C:/Program Files (x86)/Steam").stat()
    except FileNotFoundError:
        pass
    else:
        raise RuntimeError("Обнаружен стандартный каталог Steam. Нужна чистая или изолированная Windows.")

    defaults = (app / "options/options-default.txt").read_text(encoding="utf-8")
    for key, value in (("ArenaPaths", "data/ARENACD,data/ARENA"),
                       ("OptionsSaveOverridePath", f"options/profile-{profile}")):
        if re.findall(rf"^{key}=(.*)$", defaults, flags=re.M) != [value]:
            raise RuntimeError(f"Неожиданная настройка диагностики: {key}")
    blocked = {"acd.exe", "a.exe", "global.bsa", "options-changes.txt"}
    if any(path.name.casefold() in blocked for path in app.rglob("*")):
        raise RuntimeError("В диагностической копии найдены ресурсы Arena или пользовательские настройки")


def smoke(profile):
    if os.name != "nt":
        raise RuntimeError("Запуск проверки предусмотрен только на Windows")
    import winreg
    root = Path(f"build-tarp-{profile}").resolve()
    zip_path, = (root / "dist").glob("*.zip")
    evidence = root / "evidence"
    user_root = Path(os.environ["APPDATA"]) / "OpenTESArena"
    user_options = user_root / "options/options-changes.txt"
    initial_options = digest(user_options)
    initial_logs = {p: digest(p) for p in (user_root / "log").glob("*.txt")}
    system = Path(os.environ["SystemRoot"])
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("MSYS", "MINGW", "SDL_"))}
    env["PATH"] = os.pathsep.join((str(system / "System32"), str(system)))
    output = evidence / "smoke-process.log"

    with tempfile.TemporaryDirectory(prefix="tarp-win-smoke-") as temp:
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(temp)
        app, = Path(temp).iterdir()
        require_clean_environment(app, profile, winreg)
        with output.open("wb") as log:
            with subprocess.Popen(
                [app / "otesa.exe"], cwd=app, env=env,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            ) as process:
                deadline = time.monotonic() + 45
                while process.poll() is None and time.monotonic() < deadline:
                    dismiss_diagnostic(process.pid)
                    time.sleep(0.25)
                if process.poll() is None:
                    process.kill()
                    process.wait()
                    raise RuntimeError("Истекло время ожидания диагностического выхода")
                code = process.returncode
        messages = b"\n".join(
            p.read_bytes() for log_dir in (user_root / "log", app / "log")
            for p in log_dir.glob("*.txt") if digest(p) != initial_logs.get(p)
        )
        (evidence / "smoke-engine.log").write_bytes(messages)
        (evidence / "smoke-exit-code.txt").write_text(f"{code}\n", encoding="ascii")
        combined = output.read_bytes() + messages
        if b'assets found in "' in combined:
            raise RuntimeError("Движок сообщил о найденных ресурсах Arena. Диагностика недействительна.")
        if code != 1 or b"Couldn't find Arena executable" not in combined:
            raise RuntimeError(f"Ожидались диагностика отсутствия Arena и код 1, получен код {code}")
        if not (app / f"options/profile-{profile}/options-changes.txt").is_file():
            raise RuntimeError("Изолированный файл настроек не создан")
        if digest(user_options) != initial_options:
            raise RuntimeError("Изменилось состояние обычных пользовательских настроек")
    print("Запуск без данных Arena и изоляция пользовательских настроек: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("sdl", "vulkan"))
    smoke(parser.parse_args().profile)
