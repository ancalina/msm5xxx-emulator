"""Run the real C client and helper together with synthetic exported hardware."""
import ctypes as C
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "native/qemu"
spec = importlib.util.spec_from_file_location("ma_hw_helper_fixture", Path(__file__).with_name("test_ma_hw_helper.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


@unittest.skipUnless(os.name == "posix" and shutil.which("cc"), "requires POSIX and cc")
class MAHardwareRoundtripTests(unittest.TestCase):
    def test_real_client_helper_scheduler_and_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            fake = directory / "fake.c"
            fake.write_text(fixture.FAKE)
            dll = directory / "fake.so"
            helper = directory / "helper"
            client = directory / "client.so"
            commands = [
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", str(fake), "-o", str(dll)],
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-DMSM5XXX_MAHW_TEST_RUNTIME",
                 str(NATIVE / "msm5xxx-ma-hw-helper.c"), "-pthread", "-ldl", "-o", str(helper)],
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-pthread",
                 str(NATIVE / "msm5xxx-ma-hw-bridge.c"), "-o", str(client)],
            ]
            for command in commands:
                subprocess.run(command, check=True, capture_output=True)
            lib = C.CDLL(str(client))
            lib.msm5xxx_ma_hw_new.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_uint, C.c_uint, C.c_uint64]
            lib.msm5xxx_ma_hw_new.restype = C.c_void_p
            lib.msm5xxx_ma_hw_free.argtypes = [C.c_void_p]
            lib.msm5xxx_ma_hw_bus.argtypes = [C.c_void_p, C.c_uint64, C.c_uint, C.c_uint, C.c_uint, C.c_bool]
            lib.msm5xxx_ma_hw_advance.argtypes = [C.c_void_p, C.c_uint64]
            lib.msm5xxx_ma_hw_available.argtypes = [C.c_void_p]
            lib.msm5xxx_ma_hw_available.restype = C.c_size_t
            lib.msm5xxx_ma_hw_read.argtypes = [C.c_void_p, C.POINTER(C.c_int16), C.c_size_t, C.POINTER(C.c_uint64)]
            lib.msm5xxx_ma_hw_read.restype = C.c_size_t
            lib.msm5xxx_ma_hw_ready.argtypes = [C.c_void_p]
            lib.msm5xxx_ma_hw_ready.restype = C.c_bool
            lib.msm5xxx_ma_hw_error.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
            origin = 10 ** 15
            bridge = lib.msm5xxx_ma_hw_new(os.fsencode(helper), os.fsencode(dll), b"", 44100, 5, origin)
            self.assertTrue(bridge)
            try:
                lib.msm5xxx_ma_hw_bus(bridge, origin, 0, 1, 2, True)
                lib.msm5xxx_ma_hw_bus(bridge, origin, 128, 1, 10, True)
                lib.msm5xxx_ma_hw_bus(bridge, origin + 5_000_000, 128, 1, 20, True)
                lib.msm5xxx_ma_hw_advance(bridge, origin + 10_000_000)
                deadline = time.monotonic() + 3
                while lib.msm5xxx_ma_hw_available(bridge) < 441 and time.monotonic() < deadline:
                    time.sleep(0.005)
                error = C.create_string_buffer(128)
                lib.msm5xxx_ma_hw_error(bridge, error, len(error))
                self.assertEqual(error.value, b"")
                pcm = (C.c_int16 * 882)()
                first = C.c_uint64()
                self.assertEqual(lib.msm5xxx_ma_hw_read(bridge, pcm, 441, C.byref(first)), 441)
                self.assertEqual(first.value, 0)
                self.assertEqual(list(pcm), [10, -10] * 220 + [20, -20] * 221)
                # A late bus event makes the real client drop this helper; reads
                # then leave the caller's existing native PCM buffer intact.
                lib.msm5xxx_ma_hw_bus(bridge, origin, 128, 1, 30, True)
                self.assertFalse(lib.msm5xxx_ma_hw_ready(bridge))
                fallback = (C.c_int16 * 4)(101, -101, 202, -202)
                self.assertEqual(lib.msm5xxx_ma_hw_read(bridge, fallback, 2, None), 0)
                self.assertEqual(list(fallback), [101, -101, 202, -202])
            finally:
                lib.msm5xxx_ma_hw_free(bridge)


if __name__ == "__main__":
    unittest.main()
