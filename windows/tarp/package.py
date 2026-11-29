"""Упаковка проверенного PE и ресурсов Git в автономный ZIP."""

import argparse
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import tarfile
from typing import NamedTuple
import zipfile


SYSTEM_DLLS = frozenset("""
    advapi32 avrt bcrypt cfgmgr32 comctl32 comdlg32 crypt32 d3d9 d3d11
    d3d12 d3dcompiler_47 dbghelp dhcpcsvc dinput8 dnsapi dwmapi dxcore dxgi
    dxva2 gdi32 hid imm32 iphlpapi kernel32 kernelbase ksuser mf mfplat
    mfreadwrite mmdevapi mpr msacm32 msimg32 mswsock msvcrt ncrypt netapi32 normaliz ntdll ole32 oleacc
    oleaut32 opengl32 powrprof propsys psapi rpcrt4 secur32 setupapi
    shcore shell32 shlwapi ucrtbase user32 userenv usp10 uxtheme
    version windowscodecs winhttp wininet winmm winscard winspool
    wintrust ws2_32 wtsapi32 xinput1_4
""".split())
RESOURCE_TYPES = {
    "audio": {".txt"}, "exe": {".txt"}, "meshes": {".obj"},
    "shaders": {".spv", ".glsl", ".vert", ".frag", ".comp"}, "ui": {".txt"},
}
PROFILES = {"sdl": "1", "vulkan": "0"}
DLL_NAME = re.compile(r"[a-z0-9_.+\-]+\.(dll|drv)")


class ImportEntry(NamedTuple):
    name: str
    table: str
    rva: int


def import_context(module, table, rva, name=None):
    dll = "<не определена>" if name is None else ascii(name[:96])
    return f"модуль={ascii(module.name)}, DLL={dll}, таблица={table}, RVA={rva:#x}"


def command(*args):
    return subprocess.check_output(args, text=True, encoding="utf-8").strip()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_pe_imports(path):
    """Читает обычные и отложенные импорты из PE32+ AMD64."""
    data = path.read_bytes()
    def read(fmt, offset):
        return struct.unpack_from("<" + fmt, data, offset)

    try:
        if data[:2] != b"MZ":
            raise ValueError("нет заголовка MZ")
        pe = read("I", 0x3C)[0]
        if data[pe:pe + 4] != b"PE\x00\x00":
            raise ValueError("нет подписи PE")
        machine, count, _, _, _, optional_size, _ = read("HHIIIHH", pe + 4)
        optional = pe + 24
        if machine != 0x8664 or read("H", optional)[0] != 0x20B:
            raise ValueError("требуется PE32+ AMD64")
        tables = optional + optional_size
        if optional_size < 112 or tables + count * 40 > len(data):
            raise ValueError("повреждён заголовок или таблица секций PE")
        directory_count = read("I", optional + 108)[0]
        if directory_count > (optional_size - 112) // 8:
            raise ValueError("неверная таблица каталогов PE")
        image_base = read("Q", optional + 24)[0]
        sections = [read("IIII", tables + i * 40 + 8) for i in range(count)]

        def section_data(rva, table):
            for _, virtual, raw_size, raw in sections:
                if rva > 0 and virtual <= rva < virtual + raw_size and 0 < raw <= len(data) - raw_size:
                    return data[raw + rva - virtual:raw + raw_size]
            raise ValueError(f"ошибочный RVA: {import_context(path, table, rva)}")

        imports = []
        for index, table, width, name_index in ((1, "обычная", 20, 3), (13, "отложенная", 32, 1)):
            if index >= directory_count:
                continue
            rva, size = read("II", optional + 112 + index * 8)
            if not rva and not size:
                continue
            descriptors = section_data(rva, table)
            if size < width or size > len(descriptors):
                raise ValueError(f"некорректный размер таблицы импорта: {import_context(path, table, rva)}")
            for offset in range(0, size - width + 1, width):
                desc = struct.unpack_from("<" + "I" * (width // 4), descriptors, offset)
                if not any(desc):
                    break
                name_rva = desc[name_index]
                if index == 13 and not desc[0] & 1:
                    name_rva -= image_base
                raw_name, nul, _ = section_data(name_rva, table).partition(b"\x00")
                context = import_context(path, table, name_rva, raw_name)
                if not nul:
                    raise ValueError(f"отсутствует завершающий NUL: {context}")
                if any(byte < 0x20 or byte >= 0x7f for byte in raw_name):
                    raise ValueError(f"недопустимый ASCII: {context}")
                name = raw_name.decode("ascii").lower()
                if not DLL_NAME.fullmatch(name):
                    raise ValueError(f"некорректное имя импортируемой DLL: {context}")
                imports.append(ImportEntry(name, table, name_rva))
            else:
                raise ValueError(f"таблица импорта без нулевого дескриптора: {import_context(path, table, rva)}")
        return imports
    except (struct.error, ValueError) as exc:
        raise ValueError(f"{ascii(path.name)}: {exc}") from exc


def pe_imports(path):
    return sorted({entry.name for entry in read_pe_imports(path)})


def objdump_direct_imports(report):
    """Извлекает имена DLL из обычной таблицы отчёта GNU objdump -p."""
    entry = re.search(r"^Entry[ \t]+1[ \t]+([0-9a-f]+)[ \t]+[0-9a-f]+[ \t]+Import Directory\b", report, re.M | re.I)
    if entry is None:
        raise ValueError("objdump не показал каталог обычных PE-импортов")
    names = set()
    in_table = False
    for line in report.splitlines():
        if line.startswith("The Import Tables"):
            in_table = True
        elif in_table and line and not line[0].isspace():
            break
        elif in_table:
            match = re.fullmatch(r"[ \t]+DLL Name:[ \t]+(.+)", line)
            if match:
                names.add(match[1].lower())
    if int(entry[1], 16) and not in_table:
        raise ValueError("objdump не расшифровал обычную таблицу PE-импортов")
    return names


def inspected_imports(module, objdump):
    if objdump is None:
        return read_pe_imports(module)
    # Печать только экранированных имён сохраняет читаемость журнала CI.
    result = subprocess.run([objdump, "-p", str(module.resolve())], capture_output=True,
                            env={**os.environ, "LC_ALL": "C"}, check=False)
    if result.returncode:
        raise ValueError(f"objdump -p завершился с кодом {result.returncode} "
                         f"для {ascii(module.name)}: {ascii(result.stderr[:240])}")
    try:
        external = objdump_direct_imports(result.stdout.decode("utf-8", errors="backslashreplace"))
    except ValueError as exc:
        raise ValueError(f"{ascii(module.name)}: {exc}") from exc
    display = ", ".join(ascii(name[:96]) for name in sorted(external)) or "<пусто>"
    print(f"objdump -p: модуль={ascii(module.name)}, обычные импорты: {display}", flush=True)
    entries = read_pe_imports(module)
    for entry in entries:
        print(f"PE: {import_context(module, entry.table, entry.rva, entry.name)}")
    internal = {entry.name for entry in entries if entry.table == "обычная"}
    if external != internal:
        raise ValueError(f"обычные импорты не совпали для {ascii(module.name)}: "
                         f"только objdump={ascii(sorted(external - internal))}, "
                         f"только инспектор={ascii(sorted(internal - external))}")
    return entries


def collect_imports(exe, prefix_bins, system_dir, runtime_dlls=(), objdump=None):
    """Возвращает локальные DLL и граф импортов с назначением каждого ребра."""
    available = {}
    for directory in prefix_bins:
        for path in directory.glob("*.dll"):
            key = path.name.lower()
            if key in available and sha256(path.read_bytes()) != sha256(available[key].read_bytes()):
                raise ValueError(f"Два разных кандидата для {key}")
            available[key] = path
    pending = [exe]
    dlls, graph = {}, []
    for importer, name in runtime_dlls:
        if name not in available:
            raise ValueError(f"Не найдена динамически загружаемая DLL: модуль={ascii(importer)}, "
                             f"DLL={ascii(name)}, таблица=динамическая загрузка, RVA=<не применяется>")
        dlls[name] = available[name]
        pending.append(available[name])
        graph.append(f"{importer} -> {name} [ZIP, динамическая загрузка]")
    while pending:
        module = pending.pop()
        for entry in inspected_imports(module, objdump):
            name = entry.name
            context = import_context(module, entry.table, entry.rva, name)
            if name in {"msys-2.0.dll", "cygwin1.dll"}:
                raise ValueError(f"Обнаружена зависимость от среды сборки: {context}")
            if name.startswith(("api-ms-win-", "ext-ms-win-")):
                origin = "Windows API set"
            elif name == "winspool.drv" or (name.endswith(".dll") and name[:-4] in SYSTEM_DLLS):
                if not (system_dir / name).is_file():
                    raise ValueError(f"Неразрешённый импорт, системная DLL отсутствует: {context}")
                origin = "Windows"
            elif name in available:
                if name not in dlls:
                    dlls[name] = available[name]
                    pending.append(available[name])
                origin = "ZIP"
            else:
                raise ValueError(f"Неразрешённый импорт: {context}")
            graph.append(f"{module.name} -> {name} [{origin}]")
    return dlls, sorted(graph, key=str.casefold)


def allowed_resource(path):
    parts = path.parts
    if len(parts) == 1:
        return path.name in {"LICENSE.txt", "AUTHORS.md"}
    if len(parts) == 2:
        return str(path) in {"data/icon.bmp", "data/Clocks.txt", "options/options-default.txt"}
    return (len(parts) == 3 and parts[0] == "data" and
            path.suffix.lower() in RESOURCE_TYPES.get(parts[1], ()))


def git_resources():
    archive = subprocess.check_output(["git", "archive", "HEAD", "--", "data", "options", "LICENSE.txt", "AUTHORS.md"])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for member in tar:
            if member.isdir():
                continue
            path = PurePosixPath(member.name)
            if not member.isfile() or path.is_absolute() or ".." in path.parts or not allowed_resource(path):
                raise ValueError(f"Ресурс вне разрешённого перечня: {path}")
            yield path, tar.extractfile(member).read()


def copy_resources(stage):
    for path, data in git_resources():
        target = stage.joinpath(*path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def verify_build_resources(build):
    expected = set()
    for path, data in git_resources():
        if path.parts[0] not in {"data", "options"}:
            continue
        expected.add(path.as_posix())
        copied = build.joinpath(*path.parts).read_bytes()
        # Git на Windows может менять окончания строк при извлечении дерева.
        if path.suffix.lower() not in {".bmp", ".spv"}:
            data = data.replace(b"\r\n", b"\n")
            copied = copied.replace(b"\r\n", b"\n")
        if copied != data:
            raise ValueError(f"Содержимое ресурса отличается от HEAD: {path}")
    actual = {path.relative_to(build).as_posix()
              for directory in ("data", "options")
              for path in (build / directory).rglob("*") if path.is_file()}
    if actual != expected:
        raise ValueError("Скопированные CMake ресурсы не совпадают с перечнем Git")
    return len(expected)


def write_profile(options, profile):
    text = options.read_text(encoding="utf-8")
    for key, value in (("GraphicsAPI", PROFILES[profile]),
                       ("OptionsSaveOverridePath", f"options/profile-{profile}")):
        text, count = re.subn(rf"^{key}=.*$", f"{key}={value}", text, flags=re.M)
        if count != 1:
            raise ValueError(f"Ожидалась ровно одна настройка {key}")
    options.write_text(text, encoding="utf-8", newline="\n")


def collect_licenses(stage, dlls, root, mingw, pacman):
    licenses = stage / "licenses"
    licenses.mkdir()
    wild = root / "wildmidi"
    wild_license = licenses / "WildMIDI"
    wild_license.mkdir()
    for path in (wild / "COPYING", wild / "docs/license/LGPLv3.txt", wild / "docs/license/GPLv3.txt"):
        shutil.copyfile(path, wild_license / path.name)
    shutil.copyfile(root / "engine/_deps/joltphysics-src/LICENSE", licenses / "Jolt-LICENSE.txt")
    provenance = []
    copied = set()
    for dll in sorted(dlls.values(), key=lambda p: p.name.lower()):
        if dll.parent == root / "wild-install/bin":
            provenance.append(f"{dll.name} WildMIDI {command('git', '-C', wild, 'rev-parse', 'HEAD')}")
            continue
        owner = command(pacman, "-Qqo", f"/mingw64/bin/{dll.name}")
        if not re.fullmatch(r"mingw-w64-x86_64-[\w+.-]+", owner, re.ASCII):
            raise ValueError(f"Неожиданный пакет DLL {dll.name}")
        package_version = command(pacman, "-Q", owner)
        provenance.append(f"{dll.name} {package_version}")
        if owner in copied:
            continue
        candidates = []
        for line in command(pacman, "-Qql", owner).splitlines():
            if not line.startswith("/mingw64/share/"):
                continue
            relative = PurePosixPath(line.removeprefix("/mingw64/"))
            path = mingw.joinpath(*relative.parts)
            if path.is_file() and (relative.parts[1] == "licenses" or
                                   re.match(r"(copyright|copying|licen[sc]e|notice)([._-]|$)", path.name, re.I)):
                candidates.append((relative, path))
        if not candidates and owner == "mingw-w64-x86_64-openal":
            version = re.fullmatch(r"[^ ]+ (?:\d+:)?(\d+\.\d+\.\d+)-[\d.]+", package_version)
            if version:
                url = f"https://raw.githubusercontent.com/kcat/openal-soft/{version[1]}/COPYING"
                copying = subprocess.check_output(["curl", "--fail", "--silent", "--show-error", "--location", url])
                if b"GNU LIBRARY GENERAL PUBLIC LICENSE" not in copying:
                    raise ValueError("Некорректный текст лицензии OpenAL Soft")
                target = licenses / owner
                target.mkdir()
                (target / "COPYING.txt").write_bytes(copying)
                provenance.append(f"OpenAL Soft COPYING {url} {sha256(copying)}")
                copied.add(owner)
                continue
        if not candidates:
            raise ValueError(f"Не найдены лицензионные файлы пакета {owner}")
        for relative, path in candidates:
            target = licenses.joinpath(owner, *relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        copied.add(owner)
    (licenses / "COMPONENTS.txt").write_text("\n".join(provenance) + "\n", encoding="utf-8")


def create_zip(stage, destination):
    files = sorted(path for path in stage.rglob("*") if path.is_file())
    manifest = "".join(f"{sha256(path.read_bytes())}  {path.relative_to(stage).as_posix()}\n" for path in files)
    manifest_file = stage / "SHA256SUMS"
    manifest_file.write_text(manifest, encoding="utf-8", newline="\n")
    files.append(manifest_file)
    expected = [f"{stage.name}/{path.relative_to(stage).as_posix()}" for path in files]
    with zipfile.ZipFile(destination, "x") as zip_file:
        for path, name in zip(files, expected, strict=True):
            zip_file.writestr(zipfile.ZipInfo(name), path.read_bytes(),
                              compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    with zipfile.ZipFile(destination) as zip_file:
        if zip_file.testzip() or zip_file.namelist() != expected:
            raise ValueError("Повреждённый ZIP или неверный перечень файлов")
        checked = []
        for line in zip_file.read(expected[-1]).decode("utf-8").splitlines():
            digest, relative = line.split("  ", 1)
            name = f"{stage.name}/{relative}"
            checked.append(name)
            if sha256(zip_file.read(name)) != digest:
                raise ValueError(f"SHA-256 в ZIP не совпал: {name}")
        if checked != expected[:-1]:
            raise ValueError("Манифест не покрывает ZIP")
    checksum_file = destination.with_suffix(".zip.sha256")
    checksum_file.write_text(f"{sha256(destination.read_bytes())}  {destination.name}\n", encoding="ascii")


def package(profile, mingw, pacman, system_dir, inspect_only=False, objdump=None):
    root = Path(f"build-tarp-{profile}")
    exe = root / "engine/otesa.exe"
    wild_bin = root / "wild-install/bin"
    sdl_owner = command(pacman, "-Qqo", "/mingw64/bin/SDL2.dll")
    runtime_dlls = (("SDL2.dll", "sdl3.dll"),) if sdl_owner == "mingw-w64-x86_64-sdl2-compat" else ()
    dlls, graph = collect_imports(exe, (wild_bin, mingw / "bin"), system_dir, runtime_dlls, objdump)
    if not {"sdl2.dll", "libopenal-1.dll"}.issubset(dlls) or not any(p.parent == wild_bin for p in dlls.values()):
        raise ValueError("В импортах ожидаются SDL2, OpenAL и собранная WildMIDI")
    if ("vulkan-1.dll" in dlls) != (profile == "vulkan"):
        raise ValueError("Импорт Vulkan расходится с выбранным профилем")
    evidence = root / "evidence"
    (evidence / "pe-imports.txt").write_text("\n".join(graph) + "\n", encoding="utf-8")
    if inspect_only:
        count = verify_build_resources(exe.parent)
        print(f"PE32+ AMD64, импорты и {count} файлов ресурсов CMake: PASS")
        return
    revision = command("git", "rev-parse", "HEAD")
    name = f"OpenTESArena-win10-x64-ReleaseGeneric-{profile}-{revision[:12]}"
    stage = root / "stage" / name
    stage.mkdir(parents=True)
    shutil.copyfile(exe, stage / "otesa.exe")
    for dll in dlls.values():
        shutil.copyfile(dll, stage / dll.name)
    copy_resources(stage)
    write_profile(stage / "options/options-default.txt", profile)
    collect_licenses(stage, dlls, root, mingw, pacman)
    shutil.copyfile("windows/tarp/START_RU.txt", stage / "START_RU.txt")
    info = (evidence / "build-info.txt").read_text(encoding="utf-8")
    info += "\n" + (stage / "licenses/COMPONENTS.txt").read_text(encoding="utf-8")
    (stage / "BUILD-INFO.txt").write_text(info, encoding="utf-8", newline="\n")
    dist = root / "dist"
    dist.mkdir()
    create_zip(stage, dist / (name + ".zip"))
    print("Комплектность ZIP: FILES_COMPLETE")
    print("Архитектура AMD64, импорты, CRC и SHA-256: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=tuple(PROFILES))
    parser.add_argument("--mingw", type=Path, required=True)
    parser.add_argument("--pacman", type=Path, required=True)
    parser.add_argument("--inspect-only", action="store_true")
    parser.add_argument("--objdump", default="objdump")
    args = parser.parse_args()
    package(args.profile, args.mingw, args.pacman,
            Path(os.environ["SystemRoot"]) / "System32", args.inspect_only, args.objdump)
