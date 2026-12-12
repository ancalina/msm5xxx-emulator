"""Synthetic coverage for the iOS matrix bridge and key routing."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MatrixBridgeTests(unittest.TestCase):
    def test_assignment_contact_and_key_routing(self):
        shared = load("matrix_shared", ROOT / "android/app/src/main/python/msm5xxx_android_runtime.py")
        with patch.dict(sys.modules, {"msm5xxx_android_runtime": shared}), tempfile.TemporaryDirectory() as folder:
            runtime = load("matrix_ios", ROOT / "ios/python/msm5xxx_ios_runtime.py")
            transport = SimpleNamespace(config=SimpleNamespace(firmware_sha256="synthetic"),
                matrix_input_profile={}, _sideband_input_producer=lambda bit, code: None,
                _matrix_input_position=lambda bit, code: (0x31, 0, 0) if bit == 11 else None,
                matrix_grid=lambda: {"rows": 1, "columns": 1, "codes": [[0]]},
                key_matrix_position=lambda bit, code: None, can_set_key=lambda *args: False,
                set_matrix_contact=Mock(return_value=True), set_key_contact=Mock(return_value=True),
                set_key=Mock(return_value=True))
            shared._session = transport
            runtime._session_spec = {"firmware": "synthetic"}
            with patch("msm5xxx_emulator.backend.session.LAST_CONFIG", Path(folder) / "last_config.json"):
                def call(method, **values):
                    return json.loads(runtime.matrix_request(json.dumps({"method": method, **values})))
                self.assertEqual(call("key_default", bit=11, mappings={"11": 0x42}), 0x31)
                self.assertIsNone(call("key_default", bit=0))
                self.assertEqual(call("matrix")["codes"], [[0]])
                self.assertEqual(len(call("layout", all_keys=True, language="ko")["keys"]), 29)
                call("set", row=0, column=0, bit=0)
                self.assertIn(0, call("keys"))
                self.assertEqual(call("bindings")[0]["source"], "user")
                self.assertTrue(call("contact", row=0, column=0, pressed=True))
                runtime.set_session_key(json.dumps({"bit": 0, "event_code": None, "pressed": True}))
                transport.set_key_contact.assert_called_once_with(0, 0, 0, True)
                runtime.set_session_key(json.dumps({"bit": 0, "event_code": None, "pressed": False}))
                transport.set_key.assert_called_once_with(0, False)
                call("reset")
                self.assertEqual(call("bindings"), [])
