"""Synthetic driver events, matrix sweeps and calibration cache validation."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from msm5xxx_emulator.qemu.key_calibration import load_calibration, save_calibration
from msm5xxx_emulator.qemu.transport import qemu_state_directory
from tools.calibrate_keys import CalibrationGuest, calibrate, sweep, verify_end


class CalibrationTests(unittest.TestCase):
    def test_content_cache_requires_matching_scanner_and_unique_events(self):
        with tempfile.TemporaryDirectory() as folder:
            def directory(identity):
                return qemu_state_directory(Path(folder), SimpleNamespace(firmware_sha256=identity * 64))
            profile = dict(grammar="scan", rows=4, columns=3)
            codes = list(b"1234567890PQ")
            first = directory('a')
            self.assertIsNone(load_calibration(first, None))
            for bad in (codes[:-1], codes[:-1] + [True], codes[:-1] + [48], [0] * 12):
                with self.assertRaises(ValueError):
                    save_calibration(first, profile, bad)
            save_calibration(first, profile, codes)
            self.assertIs(load_calibration(directory('b'), profile), profile)
            for other in (dict(profile, grammar="new"), dict(profile, rows=3, columns=4),
                          dict(profile, firmware_key_table={"tier": "proven"})):
                self.assertIs(load_calibration(first, other), other)
            self.assertEqual(load_calibration(first, profile)["firmware_key_table"]["codes"], codes)
            (first / "key-calibration.json").write_text("{")
            self.assertIs(load_calibration(first, profile), profile)

    def test_content_cache_keeps_events_outside_standard_tokens(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = dict(grammar="scan", rows=4, columns=4)
            codes = list(b"1234567890PQ") + [0x60, 0x61, 0x62, 0x63]
            state = qemu_state_directory(Path(folder), SimpleNamespace(firmware_sha256="c" * 64))
            save_calibration(state, profile, codes)
            cached = load_calibration(state, profile)
            self.assertEqual(cached["firmware_key_table"]["codes"], codes)
            self.assertEqual(cached["firmware_key_table"]["codes"][12:], [0x60, 0x61, 0x62, 0x63])

    def test_only_the_observed_register_is_read_at_the_driver_store(self):
        guest = object.__new__(CalibrationGuest)
        guest.registers = {"pc": 15, "r7": 7}
        guest.point = 0x200, 7
        guest.remote = Mock()
        guest.remote.continue_execution.side_effect = ["T05", "T02"]
        guest.remote.command.side_effect = ["00020000", "36000000"]
        guest._resume_virtual()
        self.assertEqual(guest.events, [ord("6")])
        self.assertEqual([c.args for c in guest.remote.command.call_args_list], [("pf",), ("p7",)])
        self.assertEqual([c.args for c in guest.remote.breakpoint.call_args_list],
                         [(0x200, False), (0x200, True)])
        guest.remote.step.assert_called_once()

    def test_reverse_sweep_requires_consistent_contacts_and_releases(self):
        guest = Mock(matrix_input_profile={}, input_host_events=0, input_rejections=0, _virtual_paused=True)
        def transition(*args):
            guest.input_host_events += 1
            return True
        guest.set_matrix_contact.side_effect = transition
        guest.matrix_grid.return_value = {"rows": 2, "columns": 2}
        events = [[49], [255], [50], [], [51, 51], [], [], []]
        guest.advance.side_effect = events + [[], [], [51], [], [50], [], [49], []]
        self.assertEqual(sweep(guest, None, False), [49, 50, 51, 0])
        contacts = [(0, 0), (1, 0), (0, 1), (1, 1)]
        self.assertEqual([c.args for c in guest.set_matrix_contact.call_args_list],
                         [(*cell, down) for cell in contacts + contacts[::-1] for down in (True, False)])
        guest.advance.side_effect = events + [[52], []]
        with self.assertRaisesRegex(ValueError, "unstable"):
            sweep(guest, None, False)
        guest.advance.side_effect = [[52, 51], []]
        with self.assertRaisesRegex(ValueError, "conflicting"):
            sweep(guest, None, False)
        guest.matrix_input_profile["firmware_key_table"] = {"codes": [49, 50, 51, 0]}
        guest.advance.side_effect = events
        self.assertEqual(sweep(guest, None, True), [49, 50, 51, 0])
        guest.advance.side_effect = [[50], []] + events[2:]
        with self.assertRaisesRegex(ValueError, "comparison failed"):
            sweep(guest, None, True)

    def test_sweep_keeps_event_outside_standard_tokens(self):
        guest = Mock(matrix_input_profile={}, input_host_events=0, input_rejections=0,
                     _virtual_paused=True)
        guest.set_matrix_contact.side_effect = lambda *args: setattr(
            guest, "input_host_events", guest.input_host_events + 1) or True
        guest.matrix_grid.return_value = {"rows": 2, "columns": 2}
        guest.advance.side_effect = [[0x62], [], [], [], [], [], [], [], [], [], [], [], [], [], [0x62], []]
        self.assertEqual(sweep(guest, None, False), [0x62, 0, 0, 0])

    @patch("tools.calibrate_keys.save_calibration")
    @patch("tools.calibrate_keys.sweep")
    @patch("tools.calibrate_keys.CalibrationGuest", autospec=True)
    def test_incomplete_measurement_never_replaces_saved_calibration(self, start, scan, save):
        guest = start.return_value
        guest.config = SimpleNamespace(firmware_sha256="a" * 64)
        guest.matrix_input_profile = {}
        guest._status_key.return_value = None
        guest._sideband_input_producer.return_value = None
        for missing in (b"1234567890P", b"1234567890Q", b"123456789PQ"):
            scan.return_value = list(missing)
            self.assertFalse(calibrate(None, None, False)["cached"])
        save.assert_not_called()
        scan.return_value = list(b"1234567890PQ")
        self.assertTrue(calibrate(None, None, False)["cached"])
        save.assert_called_once()

    def test_end_requires_observed_event_on_matrix_and_both_status_routes(self):
        matrix = Mock(spec=CalibrationGuest)
        matrix._status_key.return_value = None
        matrix._sideband_input_producer.return_value = None
        self.assertFalse(verify_end(matrix, None, [0x50]))
        self.assertTrue(verify_end(matrix, None, [0x50, 0x51]))

        for endpoint in (0, 1):
            with self.subTest(endpoint=endpoint):
                guest = Mock(spec=CalibrationGuest)
                guest._status_key.return_value = (endpoint, 0x04, 0)
                guest._sideband_input_producer.return_value = None
                guest.can_set_key.return_value = True
                guest.advance.side_effect = [[], [0x51], []]
                self.assertTrue(verify_end(guest, None, [0x50]))
                self.assertEqual([c.args[2:] for c in guest.advance.call_args_list],
                                 [(((7, True),),), (((7, False),),), ()])
