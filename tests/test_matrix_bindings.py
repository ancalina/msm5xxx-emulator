"""Firmware-scoped role persistence, API validation and physical held contacts."""
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.backend import server, session
from msm5xxx_emulator.qemu.transport import Transport


class MatrixBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = patch.object(session, 'LAST_CONFIG', Path(self.tmp.name) / 'last_config.json')
        self.settings.start()
        self.backend = server.Backend(Path('qemu'))
        self.s = self.backend.session = session.Session(Path('qemu'), Path('copy.bin'))
        self.s.config = SimpleNamespace(firmware_sha256='a' * 64)
        self.t = self.s.transport = object.__new__(Transport)
        self.t.matrix_input_profile = dict(
            grammar='halfword-five-column-rows-v1', rows=6, columns=5, no_key=31,
            event_codes=list(b'123456789*0#') + [0] * 18,
            row_wire_order=[2, 3, 4, 5, 1, 0], single_key_column_sense=[30, 29, 27, 23, 15])
        self.t._sideband_input_producer = lambda bit, code: None
        self.t.decoder = SimpleNamespace(input_error='')
        self.t.matrix_held, self.t.sideband_held = {}, set()
        self.packets = []
        self.t.input_socket = SimpleNamespace(sendall=self.packets.append)

    def tearDown(self):
        self.settings.stop()
        self.tmp.cleanup()

    def test_assignment_overrides_detection_and_releases_original_contact_after_edit(self):
        self.assertIn(dict(bit=11, row=0, column=0, source='detected'), self.s.matrix_bindings())
        self.backend.session_set_matrix_binding(5, 4, 11)
        self.assertTrue(self.backend.session_key(11, True))
        self.assertEqual(self.t.matrix_held[11], (0, 5, 4))
        self.assertTrue(self.backend.session_key(11, True))  # autorepeat is idempotent
        self.backend.session_set_matrix_binding(4, 4, 11)
        self.assertTrue(self.backend.session_key(11, False))
        self.assertEqual(self.t.matrix_held, {})
        self.assertEqual(self.packets, [bytes((0x80, 1, 5, 15)), bytes((0x80, 0, 0, 0))])
        self.assertTrue(self.backend.session_key(11, True))
        self.assertEqual(self.t.matrix_held[11], (0, 4, 4))
        self.assertTrue(self.backend.session_key(11, False))
        self.backend.session_set_matrix_binding(4, 4)
        self.assertTrue(self.backend.session_key(11, True))
        self.assertEqual(self.t.matrix_held[11], (ord('1'), 0, 0))

    def test_observed_table_drives_contacts_below_both_user_overrides(self):
        from msm5xxx_emulator.qemu.key_calibration import load_calibration, save_calibration

        profile = self.t.matrix_input_profile
        directory = Path(self.tmp.name)
        save_calibration(directory, profile, list(b"0213456789PQ") + [0] * 18)
        self.t.matrix_input_profile = load_calibration(directory, profile)
        self.assertEqual(self.t.matrix_grid()["codes"][2][0], ord("1"))
        self.assertTrue(self.backend.session_key(11, True))
        self.assertEqual(self.t.matrix_held[11], (ord("1"), 2, 0))
        self.assertTrue(self.backend.session_key(11, False))
        self.assertEqual(self.packets, [bytes((0x80, 1, 2, 30)), bytes((0x80, 0, 0, 0))])
        with patch.object(self.t, "_sideband_input_producer", return_value={"event": 0x51}):
            self.assertIsNone(self.t.key_matrix_position(7))
        self.s.save_key_event(11, ord("2"))
        self.assertIn(dict(bit=11, row=1, column=0, source="key_mapping"), self.s.matrix_bindings())
        self.backend.session_set_matrix_binding(5, 4, 11)
        self.assertTrue(self.backend.session_key(11, True))
        self.assertEqual(self.t.matrix_held[11], (0, 5, 4))

    def test_code_referenced_table_keeps_saved_mapping_and_editor_override(self):
        self.t.matrix_input_profile["firmware_key_table"] = {
            "tier": "code-referenced", "rows": 6, "columns": 5,
            "width": 1, "codes": list(b"123456789*0#") + [0] * 18,
        }
        self.s.save_key_event(11, ord("2"))
        binding = next(item for item in self.s.matrix_bindings() if item["bit"] == 11)
        self.assertEqual((binding["row"], binding["column"], binding["source"]),
                         (1, 0, "key_mapping"))
        self.backend.session_set_matrix_binding(5, 4, 11)
        self.assertTrue(self.backend.session_key(11, True))
        self.assertEqual(self.t.matrix_held[11], (0, 5, 4))

    def test_hidden_key_visibility_reassignment_reset_and_sha_identity(self):
        self.assertNotIn(28, self.backend.session_keys())
        roles = self.backend.ui_layout(all_keys=True)['keys']
        self.assertEqual(len(roles), 29)
        shortcut = next(role for role in roles if role['bit'] == 28)
        self.assertIsNone(shortcut['row'])
        self.assertIsNone(shortcut['column'])
        self.backend.session_set_matrix_binding(5, 4, 28)
        self.assertIn(28, self.backend.session_keys())
        self.assertNotIn(28, [k['bit'] for k in self.backend.ui_layout()['keys']])
        copy = session.Session(Path('qemu'), Path('another-copy.bin'))
        copy.config, copy.transport = self.s.config, self.t
        self.assertEqual(copy.matrix_assignments(), {28: (5, 4)})
        copy.config = SimpleNamespace(firmware_sha256='b' * 64)
        self.assertEqual(copy.matrix_assignments(), {})
        self.s.save_key_event(5, ord('2'))
        self.backend.session_set_matrix_binding(5, 4, 27)
        self.assertEqual(self.s.matrix_assignments(), {27: (5, 4)})
        self.backend.session_reset_matrix_bindings()
        self.assertEqual(self.s.matrix_assignments(), {})
        self.assertEqual(self.s.key_event(5), ord('2'))
        self.assertNotIn(27, self.backend.session_keys())
        self.assertTrue(any(b['source'] == 'key_mapping' and b['bit'] == 5 for b in self.s.matrix_bindings()))

    def test_api_framing_strict_validation_and_no_settings_loss(self):
        session.save_setting('ui_language', 'en')
        self.backend.session_set_matrix_binding(5, 4, 28)
        requests = [dict(id=i, method='session.set_matrix_binding', params=params) for i, params in enumerate([
            dict(row=True, column=0, bit=1), dict(row=0, column=0, bit=True),
            dict(row=-1, column=0, bit=1), dict(row=6, column=0, bit=1),
            dict(row=0, column=5, bit=1), dict(row=0, column=0, bit=29),
            dict(row='0', column=0, bit=1), dict(row=0, column=0, bit=1.0)])]
        requests.append(dict(id=8, method='session.matrix_bindings'))
        sink = io.StringIO()
        with patch.object(self.s, 'stop'):
            server.serve(self.backend, io.StringIO(''.join(json.dumps(r) + '\n' for r in requests)), sink)
        replies = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertEqual([r['error']['code'] for r in replies[:8]], ['invalid_matrix_binding'] * 8)
        self.assertIn(dict(bit=28, row=5, column=4, source='user'), replies[8]['result'])
        self.assertEqual(session.saved_settings()['ui_language'], 'en')
        self.assertEqual(self.s.matrix_assignments(), {28: (5, 4)})
        self.s.transport = None
        self.assertEqual(self.s.matrix_bindings(), [])
        with self.assertRaisesRegex(server.Failure, 'invalid_matrix_binding'):
            self.backend.session_set_matrix_binding(0, 0, 1)
        self.s.config = None
        with self.assertRaisesRegex(server.Failure, 'detection_not_ready'):
            self.backend.session_reset_matrix_bindings()

    def test_one_key_rule_send_failure_and_corrupt_saved_cells(self):
        self.backend.session_set_matrix_binding(5, 4, 28)
        self.assertTrue(self.s.set_key(11, True))
        self.assertFalse(self.s.set_key(28, True))
        self.assertFalse(self.s.set_key(28, False))
        self.assertIn(11, self.t.matrix_held)
        self.assertTrue(self.s.set_key(11, False))
        with patch.object(self.t.input_socket, 'sendall', side_effect=OSError('closed')):
            self.assertFalse(self.s.set_key(28, True))
        self.assertEqual(self.t.matrix_held, {})
        self.assertIn('closed', self.t.decoder.input_error)
        session.update_settings(lambda data: data.__setitem__('matrix_keymaps', {'a' * 64: {
            '0': [True, 1], '1': [6, 0], '2': [0, 5], '3': 'bad', '99': [0, 0], '28': [5, 4]}}))
        self.assertEqual(self.s.matrix_assignments(), {28: (5, 4)})
        self.assertEqual(self.backend.session_matrix()['codes'][5][4], 0)
