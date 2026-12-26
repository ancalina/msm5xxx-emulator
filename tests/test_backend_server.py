import io
import json
import os
import tempfile
import unittest
from pathlib import Path


class BackendServerTests(unittest.TestCase):
    """Protocol framing and the methods that need no firmware or QEMU."""

    def run_lines(self, *requests):
        from msm5xxx_emulator.backend import server
        source = io.StringIO("".join(json.dumps(r) + "\n" for r in requests) + "not json\n")
        sink = io.StringIO()
        server.serve(server.Backend(Path("/nonexistent/qemu")), source, sink)
        return [json.loads(line) for line in sink.getvalue().splitlines()]

    def setUp(self):
        self.state = tempfile.TemporaryDirectory()
        from msm5xxx_emulator.backend import session
        self.saved = session.LAST_CONFIG
        session.LAST_CONFIG = Path(self.state.name) / "last_config.json"

    def tearDown(self):
        from msm5xxx_emulator.backend import session
        session.LAST_CONFIG = self.saved
        self.state.cleanup()

    def test_framing_errors_and_order(self):
        replies = self.run_lines({"id": 1, "method": "hello"}, {"id": 2, "method": "no.such"},
                                 {"id": 3, "method": "session.state"}, {"id": 4, "method": "hello", "params": {"x": 1}})
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4, None])
        self.assertEqual(replies[0]["result"]["protocol"], 1)
        self.assertEqual(replies[1]["error"]["code"], "unknown_method")
        self.assertEqual(replies[2]["error"]["code"], "no_session")
        self.assertEqual(replies[3]["error"]["code"], "bad_params")
        self.assertEqual(replies[4]["error"]["code"], "bad_request")

    def test_uim_card_setting_defaults_present_and_accepts_boolean(self):
        from msm5xxx_emulator.backend.server import Backend
        backend = Backend(Path('/nonexistent/qemu'))
        self.assertTrue(backend.settings_get()['uim_card_present'])
        backend.settings_set('uim_card_present', False)
        self.assertFalse(backend.settings_get()['uim_card_present'])
        with self.assertRaises(Exception):
            backend.settings_set('uim_card_present', 'false')

    def test_invalid_saved_uim_pin_is_not_replaced_with_default(self):
        from msm5xxx_emulator.backend import session
        session.save_setting('uim_pin', 'bad')
        with self.assertRaises(ValueError):
            session.setting('uim_pin')

    def test_layout_covers_every_key_once(self):
        layout = self.run_lines({"id": 1, "method": "ui.layout"})[0]["result"]
        self.assertEqual(sorted(k["bit"] for k in layout["keys"]), list(range(28)))
        by_bit = {key["bit"]: key for key in layout["keys"]}
        self.assertEqual(by_bit[23]["column_span"], 3)
        self.assertNotIn(28, by_bit)
        self.assertEqual(by_bit[5]["group"], "navigation")
        self.assertEqual(layout["navigation"], {"row": 1, "column": 2, "column_span": 4, "row_span": 3})
        self.assertEqual(layout["key_hold_ms"], 150)
        self.assertEqual({m["key"] for m in layout["metrics"]}, {"run", "pc", "lcd", "frame"})

    def test_cell_reason_reports_rejection_and_receive_only_limit(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from msm5xxx_emulator.backend import server
        backend = server.Backend(Path("/nonexistent/qemu"))
        transport = SimpleNamespace(
            process=Mock(poll=lambda: None), config=SimpleNamespace(chipset="MSM5000"),
            decoder=Mock(display_snapshot=lambda: (1, 1, b"\0\0\0"), input_error=None),
            virtual_cell_reject_reason=None, virtual_cell_limit_reason=None)
        session = Mock(transport=transport, fold_state=lambda: None)
        session.metrics.side_effect = lambda: {"virtual_cell": "configured", "run": "0"}
        with patch.object(backend, "_session", return_value=session), patch.object(server, "setting", return_value=True):
            for reject, limit, expected in (("tick-image-mismatch", None, "tick-image-mismatch"),
                    (None, "receive-only:tx-unmatched", "receive-only:tx-unmatched"), (None, None, None)):
                transport.virtual_cell_reject_reason = reject
                transport.virtual_cell_limit_reason = limit
                self.assertEqual(backend.session_state()["virtual_cell_reason"], expected)
            with patch.object(server, "setting", return_value=False):
                self.assertIsNone(backend.session_state()["virtual_cell_reason"])

    def test_settings_round_trip_and_validation(self):
        replies = self.run_lines(
            {"id": 1, "method": "settings.set", "params": {"key": "virtual_network", "value": True}},
            {"id": 2, "method": "settings.set", "params": {"key": "virtual_network", "value": "yes"}},
            {"id": 3, "method": "settings.set", "params": {"key": "network_start_time", "value": "2026-13-40 99:99"}},
            {"id": 4, "method": "settings.get"})
        self.assertNotIn("error", replies[0])
        self.assertEqual(replies[1]["error"]["code"], "invalid_setting")
        self.assertEqual(replies[2]["error"]["code"], "network_time_error")
        self.assertIs(replies[3]["result"]["virtual_network"], True)

    def test_battery_setting_range_and_default(self):
        replies = self.run_lines(
            {"id": 1, "method": "settings.get"},
            {"id": 2, "method": "settings.set", "params": {"key": "battery_level", "value": 50}},
            {"id": 3, "method": "settings.set", "params": {"key": "battery_level", "value": 101}},
            {"id": 4, "method": "settings.set", "params": {"key": "battery_level", "value": True}},
            {"id": 5, "method": "settings.get"})
        self.assertEqual(replies[0]['result']['battery_level'], -1)
        self.assertNotIn('error', replies[1])
        self.assertEqual([r['error']['code'] for r in replies[2:4]], ['invalid_setting'] * 2)
        self.assertEqual(replies[4]['result']['battery_level'], 50)

    def test_start_distinguishes_native_keys_from_manual_mappings(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from msm5xxx_emulator.backend import server
        native = {1, 5}
        mapped = {0}
        transport = Mock()
        transport.can_set_key.side_effect = lambda bit: bit in native
        transport.config = SimpleNamespace(model="Example", verified_model="Example", chipset="MSM5000",
                                           width=128, height=128, firmware_sha256="a" * 64)
        session = Mock()
        session.transport = None
        session.firmware = Path("example.bin")
        session.start.return_value = transport
        session.key_available.side_effect = lambda bit: bit in native | mapped
        backend = server.Backend(Path("qemu"))
        backend.session = session
        with patch.object(server, "remember_boot"):
            result = backend.session_start()
        self.assertEqual(set(result["keys"]), native | mapped)
        self.assertEqual(set(result["native_keys"]), native)
        # Clearing a manual-only key can now disable it without disturbing native keys.
        mapped.clear()
        self.assertNotIn(0, result["native_keys"])
        self.assertTrue(native.issubset(result["native_keys"]))

    def test_key_default_ignores_override(self):
        from types import SimpleNamespace
        from msm5xxx_emulator.backend.server import Backend
        from msm5xxx_emulator.backend.session import Session
        from msm5xxx_emulator.detection.devices.input.event_projection import _matrix_input_position

        profile = dict(grammar="pair-row-halfword-seven-v1", rows=7, columns=4,
                       no_key=15, event_codes=[0x31] + [0] * 27,
                       row_wire_order=[6, 0, 3, 1, 5, 2, 4],
                       single_key_column_sense=[11, 7, 14, 13])
        transport = SimpleNamespace(matrix_input_profile=profile)
        transport._matrix_input_position = lambda bit, code: _matrix_input_position(transport, bit, code)
        transport._sideband_input_producer = lambda bit, code: {"event": 0x51} if bit == 7 else None
        backend = Backend(Path("qemu"))
        backend.session = Session(backend.qemu, Path("synthetic.bin"))
        backend.session.config = SimpleNamespace(firmware_sha256="a" * 64)
        backend.session.transport = transport
        self.assertEqual(backend.session_key_default(11), 0x31)
        self.assertEqual(backend.session_key_default(7), 0x51)
        profile["end_status_levels"] = [0, 1]
        self.assertEqual(backend.session_key_default(7), 0x51)
        self.assertIsNone(backend.session_key_default(0))
        backend.session_set_key_mapping(11, "0x42")
        self.assertEqual(backend.session_key_mapping(11), 0x42)
        self.assertEqual(backend.session_key_default(11), 0x31)
        backend.session_set_key_mapping(11, "049", clear_if_default=True)
        self.assertEqual(backend.session_key_mapping(11), 0x49)
        backend.session_set_key_mapping(11, "49", clear_if_default=True)
        self.assertIsNone(backend.session_key_mapping(11))

    def test_backend_imports_no_ui_toolkit(self):
        import subprocess
        import sys
        code = "import sys, msm5xxx_emulator.backend.server; print('tkinter' in sys.modules)"
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                             env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")})
        self.assertEqual(out.stdout.strip(), "False", out.stderr)

    def test_keys_refresh_after_mapping_is_added_and_cleared(self):
        from types import SimpleNamespace
        from msm5xxx_emulator.backend import server
        from msm5xxx_emulator.backend.session import Session

        backend = server.Backend(Path("/nonexistent/qemu"))
        backend.session = Session(backend.qemu, Path("firmware.bin"))
        backend.session.config = SimpleNamespace(firmware_sha256="a" * 64)
        backend.session.transport = SimpleNamespace(can_set_key=lambda bit: bit == 1, matrix_grid=lambda: None)
        self.assertEqual(backend.session_keys(), [1])
        backend.session_set_key_mapping(2, "0x2A")
        self.assertEqual(backend.session_keys(), [1, 2])
        backend.session_set_key_mapping(2, "")
        self.assertEqual(backend.session_keys(), [1])
        backend.session.transport = None
        self.assertEqual(backend.session_keys(), [])
        self.assertEqual(server.METHODS["session.keys"], "session_keys")


if __name__ == "__main__":
    unittest.main()
