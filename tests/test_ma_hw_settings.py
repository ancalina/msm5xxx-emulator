"""DLL-free PE validation and settings checks; no Windows code is executed."""
import importlib.util
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch


MODULE = Path(__file__).resolve().parents[1] / "src/msm5xxx_emulator/qemu/ma_hw.py"
spec = importlib.util.spec_from_file_location("ma_hw", MODULE)
hw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hw)


def image(exports=None):
    names = sorted(hw.HW_EXPORTS if exports is None else exports)
    data = bytearray(0xA00)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x14C, 2)
    struct.pack_into("<HH", data, 0x94, 0xE0, 0x2102)
    struct.pack_into("<H", data, 0x98, 0x10B)
    struct.pack_into("<I", data, 0xD4, 0x200)
    struct.pack_into("<I", data, 0xF4, 16)
    struct.pack_into("<II", data, 0xF8, 0x2000, 0x600)
    for pos, name, va, raw, size, flags in (
            (0x178, b".text", 0x1000, 0x200, 0x200, 0x60000020),
            (0x1A0, b".edata", 0x2000, 0x400, 0x600, 0x40000040)):
        data[pos:pos + len(name)] = name
        struct.pack_into("<IIII", data, pos + 8, size, va, size, raw)
        struct.pack_into("<I", data, pos + 36, flags)
    struct.pack_into("<IIIII", data, 0x414, len(names), len(names), 0x2040, 0x2080, 0x20C0)
    cursor = 0x4E0
    for i, name in enumerate(names):
        struct.pack_into("<I", data, 0x440 + 4 * i, 0x1000 + i)
        struct.pack_into("<I", data, 0x480 + 4 * i, cursor + 0x1C00)
        struct.pack_into("<H", data, 0x4C0 + 2 * i, i)
        encoded = name.encode("ascii") + b"\0"
        data[cursor:cursor + len(encoded)] = encoded
        cursor += len(encoded)
    return data


class MAHardwareSettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dll = self.root / "test, hardware.dll"
        self.dll.write_bytes(image())
        self.helper = self.root / "helper.exe"
        self.helper.write_bytes(b"test placeholder; never executed")

    def test_valid_pe_and_escaped_machine_properties(self):
        self.assertEqual(hw.validate_hw_dll(str(self.dll)), self.dll.resolve())
        with patch.object(hw.sys, "platform", "win32"):
            properties = hw.ma_hw_machine_properties(
                {"helper": str(self.helper), "ma5": str(self.dll)}, "ma5")
        self.assertIn("test,, hardware.dll", properties)
        self.assertIn("ma5-hw-dll=", properties)
        self.assertNotIn("ma-hw-wine", properties)

    def test_architecture_truncation_and_exports(self):
        mutations = []
        for offset, value in ((0x84, 0x8664), (0x98, 0x20B)):
            data = image()
            struct.pack_into("<H", data, offset, value)
            mutations.append(data)
        mutations += [image()[:0x410], image(hw.HW_EXPORTS - {"Hw_Generate"})]
        data = image()
        struct.pack_into("<I", data, 0x440, 0x2001)  # forwarded function
        mutations.append(data)
        data = image()
        struct.pack_into("<H", data, 0x4C0, 0xFFFF)  # invalid ordinal
        mutations.append(data)
        data = image()
        struct.pack_into("<I", data, 0x440, 0x7FFFFFFF)  # unbacked code
        mutations.append(data)
        data = image()
        struct.pack_into("<I", data, 0x41C, 0xFFFFFFFE)  # function table RVA
        mutations.append(data)
        for data in mutations:
            with self.subTest(length=len(data)):
                self.dll.write_bytes(data)
                with self.assertRaises(ValueError):
                    hw.validate_hw_dll(str(self.dll))

    def test_absent_and_malformed_settings(self):
        self.assertEqual(hw.validate_ma_hw_settings({}), {})
        self.assertEqual(hw.ma_hw_machine_properties({}, "ma5"), "")
        for value in ([], None, {"extra": "x"}, {"helper": str(self.helper)},
                      {"ma5": str(self.dll)}, {"ma5": "a\0b"}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                hw.validate_ma_hw_settings(value)
        with patch.object(hw.sys, "platform", "linux"), patch.object(hw.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ValueError, "Wine"):
                hw.validate_ma_hw_settings({"helper": str(self.helper), "ma5": str(self.dll)})

    def test_translated_generations_and_missing_file(self):
        with patch.object(hw.sys, "platform", "win32"):
            for generation in ("ma2", "ma3"):
                settings = {"helper": str(self.helper), generation: str(self.dll)}
                properties = hw.ma_hw_machine_properties(settings, generation)
                self.assertIn(generation + "-hw-dll=", properties)
                self.assertIn("test,, hardware.dll", properties)
                self.assertEqual(hw.ma_hw_machine_properties(settings, "ma5"), "")
        self.dll.unlink()
        with self.assertRaises(ValueError):
            hw.validate_hw_dll(str(self.dll))

    @unittest.skipUnless(os.environ.get("MSM5XXX_MA_HW_DLL"), "optional user DLL not set")
    def test_optional_user_dll_exports(self):
        hw.validate_hw_dll(os.environ["MSM5XXX_MA_HW_DLL"])


if __name__ == "__main__":
    unittest.main()
