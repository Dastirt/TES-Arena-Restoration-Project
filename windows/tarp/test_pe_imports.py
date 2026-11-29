"""Регрессии PE-инспектора. Фикстуры читаются как данные и не запускаются."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import package


SECTION_RVA = 0x1000
SECTION_FILE = 0x200
OPTIONAL_HEADER = 0x98


def image(imports=(), delayed=(), machine=0x8664):
    data = bytearray(0x1200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    struct.pack_into("<4sHHIIIHH", data, 0x80, b"PE\0\0", machine, 1, 0, 0, 0, 240, 0x22)
    struct.pack_into("<H", data, OPTIONAL_HEADER, 0x20B)
    struct.pack_into("<Q", data, OPTIONAL_HEADER + 24, 0x140000000)
    struct.pack_into("<I", data, OPTIONAL_HEADER + 108, 16)
    struct.pack_into("<IIII", data, OPTIONAL_HEADER + 248, 0x1000, SECTION_RVA, 0x1000, SECTION_FILE)
    for index, names, offset, width, name_field in (
        (1, imports, 0x000, 20, 3), (13, delayed, 0x400, 32, 1)
    ):
        if not names:
            continue
        struct.pack_into("<II", data, OPTIONAL_HEADER + 112 + 8 * index,
                         SECTION_RVA + offset, (len(names) + 1) * width)
        cursor = offset + 0x100
        for i, name in enumerate(names):
            fields = [0] * (width // 4)
            if index == 13:
                fields[0] = 1
            fields[name_field] = SECTION_RVA + cursor
            struct.pack_into("<" + "I" * len(fields), data, SECTION_FILE + offset + i * width, *fields)
            end = cursor + len(name) + 1
            data[SECTION_FILE + cursor:SECTION_FILE + end] = name + b"\0"
            cursor = end
    return data


class ImportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.exe = self.root / "otesa.exe"
        self.bin = self.root / "bin"
        self.bin.mkdir()

    def test_mingw_names(self):
        self.exe.write_bytes(image((b"LIBSTDC++-6.DLL", b"libgcc_s_seh-1.dll")))
        self.assertEqual(package.pe_imports(self.exe), ["libgcc_s_seh-1.dll", "libstdc++-6.dll"])

    def test_delayed_import_context(self):
        self.exe.write_bytes(image((b"direct.dll",), (b"delayed.dll",)))
        entries = package.read_pe_imports(self.exe)
        self.assertEqual(entries, [
            ("direct.dll", "обычная", 0x1100),
            ("delayed.dll", "отложенная", 0x1500),
        ])

    def test_closure(self):
        self.exe.write_bytes(image((b"libstdc++-6.dll",), (b"delayed.dll",)))
        (self.bin / "libstdc++-6.dll").write_bytes(image((b"libgcc_s_seh-1.dll",)))
        (self.bin / "libgcc_s_seh-1.dll").write_bytes(image())
        (self.bin / "delayed.dll").write_bytes(image())
        dlls, graph = package.collect_imports(self.exe, (self.bin,), self.root)
        self.assertEqual(set(dlls), {"libstdc++-6.dll", "libgcc_s_seh-1.dll", "delayed.dll"})
        self.assertIn("libstdc++-6.dll -> libgcc_s_seh-1.dll [ZIP]", graph)

    def test_damaged_headers(self):
        for data, reason in ((b"", "нет заголовка MZ"),
                             (image()[:0x130], "повреждён заголовок"),
                             (image(machine=0x14C), "PE32\\+ AMD64")):
            with self.subTest(reason=reason):
                self.exe.write_bytes(data)
                with self.assertRaisesRegex(ValueError, reason):
                    package.pe_imports(self.exe)

    def test_invalid_rva(self):
        data = image((b"wire.dll",))
        struct.pack_into("<I", data, SECTION_FILE + 12, 0x3000)
        self.exe.write_bytes(data)
        with self.assertRaisesRegex(ValueError, r"ошибочный RVA: .*таблица=обычная, RVA=0x3000"):
            package.pe_imports(self.exe)
        self.exe.write_bytes(image((b"wire.dll",))[:-1])
        with self.assertRaisesRegex(ValueError, "ошибочный RVA"):
            package.pe_imports(self.exe)

    def test_missing_nul(self):
        data = image(delayed=(b"wire.dll",))
        struct.pack_into("<I", data, SECTION_FILE + 0x404, 0x1FFF)
        data[-1] = 65
        self.exe.write_bytes(data)
        with self.assertRaisesRegex(ValueError, r"отсутствует завершающий NUL: .*DLL=b'A', таблица=отложенная, RVA=0x1fff"):
            package.pe_imports(self.exe)

    def test_invalid_ascii_is_escaped(self):
        for name in (b"bad\x1b.dll", b"bad\xff.dll", b"bad\n.dll", b"bad\x7f.dll"):
            with self.subTest(name=name):
                self.exe.write_bytes(image((name,)))
                with self.assertRaisesRegex(ValueError, "недопустимый ASCII") as error:
                    package.pe_imports(self.exe)
                self.assertIn(repr(name), str(error.exception))
                self.assertNotIn("\x1b", str(error.exception))
                self.assertNotIn("\n", str(error.exception))

    def test_paths_and_extensions(self):
        for name in (b"/root/a.dll", br"C:\a.dll", b"c:a.dll", br"\\server\a.dll",
                     b"../a.dll", br".\a.dll", b"sub/a.dll", br"sub\a.dll",
                     b"a.exe", b"a.dll ", b"a.dll:ads", b".dll"):
            with self.subTest(name=name):
                self.exe.write_bytes(image((name,)))
                with self.assertRaisesRegex(ValueError, "некорректное имя"):
                    package.pe_imports(self.exe)

    def test_unresolved_import_diagnostic(self):
        self.exe.write_bytes(image(delayed=(b"missing.dll",)))
        with self.assertRaisesRegex(ValueError, r"Неразрешённый импорт: модуль='otesa.exe', DLL='missing.dll', таблица=отложенная, RVA=0x1500"):
            package.collect_imports(self.exe, (self.bin,), self.root)

    def test_forbidden_msys_dlls(self):
        for name in (b"msys-2.0.dll", b"cygwin1.dll"):
            with self.subTest(name=name):
                self.exe.write_bytes(image((name,)))
                (self.bin / name.decode()).write_bytes(image())
                with self.assertRaisesRegex(ValueError, "зависимость от среды сборки"):
                    package.collect_imports(self.exe, (self.bin,), self.root)

    def test_objdump_compares_direct_only(self):
        self.exe.write_bytes(image((b"libstdc++-6.dll",), (b"delayed.dll",)))
        report = (b"Entry 1 00001000 00000028 Import Directory [parts of .idata]\n"
                  b"The Import Tables (interpreted .idata section contents)\n"
                  b"\tDLL Name: LIBSTDC++-6.DLL\n"
                  b"The Delay Import Tables\n\tDLL Name: delayed.dll\n")
        for dumped, expect_pass in ((report, True), (report.replace(b"LIBSTDC++-6.DLL", b"other.dll"), False)):
            result = subprocess.CompletedProcess([], 0, dumped, b"")
            output = io.StringIO()
            with patch.object(package.subprocess, "run", return_value=result) as command, redirect_stdout(output):
                if expect_pass:
                    self.assertEqual(len(package.inspected_imports(self.exe, "objdump")), 2)
                else:
                    with self.assertRaisesRegex(ValueError, "обычные импорты не совпали"):
                        package.inspected_imports(self.exe, "objdump")
            self.assertEqual(command.call_args.args[0][:2], ["objdump", "-p"])
            self.assertTrue(output.getvalue().startswith("objdump -p:"))
            self.assertIn("таблица=отложенная, RVA=0x1500", output.getvalue())

    def test_objdump_prints_before_inspector_failure(self):
        self.exe.write_bytes(image((b"invalid path.dll",)))
        report = (b"Entry 1 00001000 00000028 Import Directory\n"
                  b"The Import Tables (interpreted .idata section contents)\n"
                  b"\tDLL Name: invalid path.dll\n")
        result = subprocess.CompletedProcess([], 0, report, b"")
        output = io.StringIO()
        with patch.object(package.subprocess, "run", return_value=result), redirect_stdout(output):
            with self.assertRaisesRegex(ValueError, "некорректное имя"):
                package.inspected_imports(self.exe, "objdump")
        self.assertIn("'invalid path.dll'", output.getvalue())

    def test_objdump_unavailable_table(self):
        for report in ("unrecognized output", "Entry 1 00001000 00000028 Import Directory\n"):
            with self.subTest(report=report):
                with self.assertRaisesRegex(ValueError, "objdump"):
                    package.objdump_direct_imports(report)
        self.assertEqual(package.objdump_direct_imports("Entry 1 00000000 00000000 Import Directory\n"), set())


if __name__ == "__main__":
    unittest.main()
