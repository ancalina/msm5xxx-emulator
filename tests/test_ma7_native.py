"""Exercise real ELF validation and the asynchronous native bridge with a test DLL."""
from __future__ import annotations
import ctypes as C
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "native/qemu"
spec = importlib.util.spec_from_file_location("ma7_settings", ROOT / "src/msm5xxx_emulator/qemu/ma_hw.py")
hw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hw)


@unittest.skipUnless(os.name == "posix" and shutil.which("cc"), "POSIX C toolchain required")
class NativeMA7Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name)
        cls.fake = cls.directory / "fake.so"
        cls.missing = cls.directory / "missing.so"
        for target, extra in ((cls.fake, []), (cls.missing, ["-DFAKE_OMIT_SETINFO"])):
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                            *extra, str(ROOT / "tests/native/ma7_fake.c"), "-o", str(target)], check=True, capture_output=True)
        binary = cls.directory / "bridge.so"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-pthread",
                        "-DMSM5XXX_MA7_NATIVE", "-DMSM5XXX_MA7_TEST_MACHINE=62",
                        *[str(NATIVE / x) for x in ("msm5xxx-ma-hw-bridge.c", "msm5xxx-ma7-native.c", "msm5xxx-ma7-hw-translate.c")],
                        "-ldl", "-o", str(binary)], check=True, capture_output=True)
        cls.lib = C.CDLL(str(binary))
        cls.lib.msm5xxx_ma_hw_new_ma7.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_uint, C.c_uint64]
        cls.lib.msm5xxx_ma_hw_new_ma7.restype = C.c_void_p
        for name in ("free", "ready", "available"):
            getattr(cls.lib, "msm5xxx_ma_hw_" + name).argtypes = [C.c_void_p]
        cls.lib.msm5xxx_ma_hw_ready.restype = C.c_bool
        cls.lib.msm5xxx_ma_hw_available.restype = C.c_size_t
        cls.lib.msm5xxx_ma_hw_bus.argtypes = [C.c_void_p, C.c_uint64, C.c_uint, C.c_uint, C.c_uint, C.c_bool]
        cls.lib.msm5xxx_ma_hw_advance.argtypes = [C.c_void_p, C.c_uint64]
        cls.lib.msm5xxx_ma_hw_read.argtypes = [C.c_void_p, C.POINTER(C.c_int16), C.c_size_t, C.POINTER(C.c_uint64)]
        cls.lib.msm5xxx_ma_hw_read.restype = C.c_size_t
        cls.lib.msm5xxx_ma_hw_error.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
        cls.lib.msm5xxx_ma7_native_validate.argtypes = [C.c_char_p, C.c_char_p, C.c_size_t]
        cls.lib.msm5xxx_ma7_native_validate.restype = C.c_bool

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.log = self.root / "calls.log"
        self.environment = patch.dict(os.environ, {"MA7_FAKE_LOG": str(self.log)})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def create(self, library=None, fallback=None, rom=None):
        bridge = self.lib.msm5xxx_ma_hw_new_ma7(os.fsencode(library or self.fake),
                os.fsencode(fallback) if fallback else None, os.fsencode(rom) if rom else None,
                44100, 10_000_000_000)
        self.assertTrue(bridge)
        self.addCleanup(self.lib.msm5xxx_ma_hw_free, bridge)
        return bridge

    def error(self, bridge):
        error = C.create_string_buffer(256)
        self.lib.msm5xxx_ma_hw_error(bridge, error, len(error))
        return error.value.decode()

    def wait(self, condition):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if condition(): return
            time.sleep(0.002)
        self.fail("native render thread did not reach expected state")

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def key_on(self, bridge, ns=10_000_000_000):
        # MA5 immediate FIFO: register5 (FM0 channel/key), value0x40=KEYON.
        for offset, value in ((0, 2), (128, 0x85), (128, 0xC0)):
            self.lib.msm5xxx_ma_hw_bus(bridge, ns, offset, 1, value, True)

    def test_missing_exports_rejected_before_constructor(self):
        marker = self.root / "constructor"
        with patch.dict(os.environ, {"MA7_FAKE_CONSTRUCTOR_FILE": str(marker)}):
            bridge = self.create(self.missing)
            self.wait(lambda: bool(self.error(bridge)))
            self.assertIn("exports", self.error(bridge))
            self.assertFalse(marker.exists())
            self.assertFalse(self.lib.msm5xxx_ma_hw_ready(bridge))

    def test_packaged_fallback_after_import_load_failure(self):
        bridge = self.create(self.missing, fallback=self.fake)
        self.wait(lambda: self.lib.msm5xxx_ma_hw_ready(bridge))
        self.assertFalse(self.error(bridge))
        self.assertTrue(any(line.startswith("init 48000 0") for line in self.calls()))

    def test_idle_and_pause_do_not_call_generate(self):
        bridge = self.create()
        self.wait(lambda: self.lib.msm5xxx_ma_hw_ready(bridge))
        self.lib.msm5xxx_ma_hw_advance(bridge, 10_100_000_000)
        self.wait(lambda: self.lib.msm5xxx_ma_hw_available(bridge) == 4410)
        self.assertFalse(any(line.startswith("generate") for line in self.calls()))
        count = len(self.calls())
        time.sleep(0.03)
        self.assertEqual(len(self.calls()), count)
        output = (C.c_int16 * 8820)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(bridge, output, 4410, None), 4410)
        self.assertEqual(set(output), {0})

    def test_active_generation_preserves_horizon_and_stereo(self):
        bridge = self.create()
        self.wait(lambda: self.lib.msm5xxx_ma_hw_ready(bridge))
        self.key_on(bridge)
        self.lib.msm5xxx_ma_hw_advance(bridge, 10_010_000_000)
        self.wait(lambda: self.lib.msm5xxx_ma_hw_available(bridge) == 441)
        generated = [int(line.split()[2]) for line in self.calls() if line.startswith("generate")]
        self.assertEqual(sum(generated), 480)
        self.assertTrue(all(n <= 480 for n in generated))
        output = (C.c_int16 * 882)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(bridge, output, 441, None), 441)
        self.assertTrue(any(output))
        self.assertTrue(all(output[i] == -output[i + 1] for i in range(0, len(output), 2)))
        before = len(self.calls())
        time.sleep(0.03)
        self.assertEqual(len(self.calls()), before)

    def test_late_event_and_underrun_leave_fallback_pcm_untouched(self):
        bridge = self.create()
        self.key_on(bridge)
        self.lib.msm5xxx_ma_hw_advance(bridge, 10_010_000_000)
        self.wait(lambda: self.lib.msm5xxx_ma_hw_available(bridge) == 441)
        output = (C.c_int16 * 882)()
        self.lib.msm5xxx_ma_hw_read(bridge, output, 441, None)
        fallback = (C.c_int16 * 882)(*([123] * 882))
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(bridge, fallback, 441, None), 0)
        self.assertEqual(list(fallback), [123] * 882)
        self.assertIn("underrun", self.error(bridge))

    def test_invalid_rom_disables_only_native_backend(self):
        rom = self.root / "short.bin"
        rom.write_bytes(b"wrong")
        bridge = self.create(rom=rom)
        self.wait(lambda: bool(self.error(bridge)))
        self.assertIn("16384", self.error(bridge))
        self.assertFalse(self.lib.msm5xxx_ma_hw_ready(bridge))

    def test_initialization_failure_preserves_fallback(self):
        with patch.dict(os.environ, {"MA7_FAKE_INIT_FAIL": "1"}):
            bridge = self.create()
            self.wait(lambda: bool(self.error(bridge)))
        self.assertIn("Hw_Initialize", self.error(bridge))
        self.assertFalse(self.lib.msm5xxx_ma_hw_ready(bridge))
        fallback = (C.c_int16 * 20)(*([321] * 20))
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(bridge, fallback, 10, None), 0)
        self.assertEqual(list(fallback), [321] * 20)

    def test_reset_keeps_preceding_audio_and_services_pending_dump(self):
        bridge = self.create()
        self.key_on(bridge)
        # A reset changes translator state before emitting native reset bytes.
        # The preceding 5 ms must be generated before applying that reset.
        for offset, value in ((0, 4), (128, 0x80)):
            self.lib.msm5xxx_ma_hw_bus(bridge, 10_005_000_000, offset, 1, value, True)
        self.lib.msm5xxx_ma_hw_advance(bridge, 10_010_000_000)
        self.wait(lambda: self.lib.msm5xxx_ma_hw_available(bridge) == 441)
        generated = [int(line.split()[2]) for line in self.calls() if line.startswith("generate")]
        self.assertEqual(generated, [240, 240])
        calls = self.calls()
        first_generate = next(i for i, line in enumerate(calls) if line.startswith("generate"))
        reset_write = next(i for i in range(first_generate + 1, len(calls)) if calls[i] == "write 2 128")
        next_generate = next(i for i in range(reset_write + 1, len(calls)) if calls[i].startswith("generate"))
        self.assertLess(first_generate, reset_write)
        self.assertLess(reset_write, next_generate)
        output = (C.c_int16 * 882)()
        self.assertEqual(self.lib.msm5xxx_ma_hw_read(bridge, output, 441, None), 441)
        self.assertTrue(any(output[:400]))
        # Even after a full source reset, native Generate must service pending
        # DAMP/envelope state; we do not claim a reset has drained release tails.
        self.assertTrue(any(output[444:]))

    def test_python_elf_architecture_exports_and_machine_options(self):
        data = bytearray(self.fake.read_bytes())
        path = self.root / "library, name.so"
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "aarch64"):
            hw.validate_ma7_library(str(path))
        struct.pack_into("<H", data, 18, 183)
        path.write_bytes(data)
        self.assertEqual(hw.validate_ma7_library(str(path)), path.resolve())
        rom = self.root / "voices.bin"
        rom.write_bytes(bytes(16384))
        settings = {"ma7": str(path), "ma7_fallback": str(path), "ma5_rom": str(rom)}
        for generation in ("ma2", "ma3", "ma5"):
            properties = hw.ma_hw_machine_properties(settings, generation)
            self.assertIn("ma7-hw-so=", properties)
            self.assertIn("library,, name.so", properties)
            self.assertIn("ma7-ma5-rom=", properties)
            self.assertNotIn("wine", properties)
        missing = bytearray(self.missing.read_bytes())
        struct.pack_into("<H", missing, 18, 183)
        path.write_bytes(missing)
        with self.assertRaisesRegex(ValueError, "Hw_SetInfo"):
            hw.validate_ma7_library(str(path))
        for contents in (data[:63], b"MZ" + data[2:], data[:100]):
            path.write_bytes(contents)
            with self.assertRaises(ValueError): hw.validate_ma7_library(str(path))

    def test_rejects_undefined_hidden_or_data_export(self):
        original = bytearray(self.fake.read_bytes())
        struct.pack_into("<H", original, 18, 183)
        shoff = struct.unpack_from("<Q", original, 40)[0]
        shnum = struct.unpack_from("<H", original, 60)[0]
        for index in range(shnum):
            entry = shoff + index * 64
            if struct.unpack_from("<I", original, entry + 4)[0] == 11:
                offset, size = struct.unpack_from("<QQ", original, entry + 24)
                link = struct.unpack_from("<I", original, entry + 40)[0]
                names_at = struct.unpack_from("<Q", original, shoff + link * 64 + 24)[0]
                for at in range(offset, offset + size, 24):
                    name = struct.unpack_from("<I", original, at)[0] + names_at
                    end = original.index(0, name)
                    if original[name:end] == b"Hw_Generate":
                        symbol = at
                        break
                break
        path = self.root / "bad.so"
        for where, replacement in ((symbol + 4, b"\x11"), (symbol + 5, b"\x02"), (symbol + 6, b"\0\0")):
            data = bytearray(original)
            data[where:where + len(replacement)] = replacement
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Hw_Generate"):
                hw.validate_ma7_library(str(path))

    @unittest.skipUnless(os.environ.get("MSM5XXX_MA7_LIBRARY"), "optional user library not set")
    def test_optional_user_library(self):
        hw.validate_ma7_library(os.environ["MSM5XXX_MA7_LIBRARY"])


if __name__ == "__main__":
    unittest.main()
