"""Optional slots use unused physical table cells, never a firmware identity."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input.event_projection import (
    _matrix_input_position, extra_key_events,
)
from msm5xxx_emulator.detection.devices.input.transport_projection import matrix_input_command


class ExtraKeysTests(unittest.TestCase):
    def owner(self, extras=()):
        events = list(b'123456789*0#') + list(extras)
        events += [0] * (30 - len(events))
        return SimpleNamespace(matrix_input_profile=dict(
            grammar='halfword-five-column-rows-v1', rows=6, columns=5,
            no_key=31, event_codes=events, row_wire_order=[2, 3, 4, 5, 1, 0],
            single_key_column_sense=[30, 29, 27, 23, 15]))

    def test_core_only_and_missing_table_leave_layout_unchanged(self):
        self.assertEqual(extra_key_events(self.owner()), {})
        self.assertEqual(extra_key_events(SimpleNamespace(matrix_input_profile=None)), {})
        self.assertIsNone(_matrix_input_position(self.owner(), 25, None))

    def test_unique_unused_cells_get_stable_generic_slots(self):
        owner = self.owner([0x88, 0x87])
        self.assertEqual(extra_key_events(owner), {23: 0x87, 24: 0x88})
        self.assertEqual(_matrix_input_position(owner, 23, None), (0x87, 1, 2))
        self.assertEqual(matrix_input_command(owner.matrix_input_profile,
            _matrix_input_position(owner, 23, None), True), bytes((0x80, 1, 1, 27)))
        self.assertEqual(matrix_input_command(owner.matrix_input_profile, None, False), bytes((0x80, 0, 0, 0)))

    def test_duplicates_fillers_invalid_wiring_and_capacity(self):
        owner = self.owner([0x87, 0x87, 0xff, 31])
        self.assertEqual(extra_key_events(owner), {})
        owner = self.owner(range(0x80, 0x87))
        self.assertEqual(extra_key_events(owner), dict(zip(range(23, 29), range(0x80, 0x86))))
        owner.matrix_input_profile['row_wire_order'] = [0] * 6
        self.assertEqual(extra_key_events(owner), {})

    def test_core_contact_exclusion(self):
        owner = self.owner([0x87, 0x88])
        owner.matrix_input_profile['token_cells'] = [
            dict(event=0x87, row=0, column=2, token='X'),
            dict(event=0x88, row=1, column=2, token='Y')]
        self.assertEqual(extra_key_events(owner), {23: 0x87, 24: 0x88})
        from msm5xxx_emulator.detection.devices.input import event_projection
        original = event_projection._evidenced_matrix_position
        with patch.object(event_projection, '_evidenced_matrix_position',
                          side_effect=lambda self, bit, code: (0x87, 0, 2) if bit == 0 and code is None else original(self, bit, code)):
            self.assertEqual(extra_key_events(owner), {23: 0x88})

    def test_named_extra_keys_keep_their_slot(self):
        owner = self.owner([0x87, 0x88, 0x89])
        owner.matrix_input_profile['handset_key_events'] = {0: 0x87, 24: 0x89}
        self.assertEqual(extra_key_events(owner), {24: 0x89, 23: 0x88})
        self.assertEqual(_matrix_input_position(owner, 24, None)[0], 0x89)

    def test_encoded_contacts_use_tokens_and_unique_physical_codes(self):
        owner = SimpleNamespace(matrix_input_profile=dict(
            grammar='encoded-two-port-keypad-v1', rows=0, no_key=255,
            event_tokens=[ord('1'), 0x87], event_codes=[0x21, 0x42]))
        self.assertEqual(extra_key_events(owner), {23: 0x87})
        self.assertEqual(matrix_input_command(owner.matrix_input_profile,
            _matrix_input_position(owner, 23, None), True), bytes((0x80, 1, 2, 2)))
        with self.assertRaises(ValueError):
            matrix_input_command(dict(grammar='encoded-two-port-keypad-v1',
                event_tokens=[256], event_codes=[0x42]), (256, 2, 2), True)
        owner.matrix_input_profile['event_codes'][1] = 0x21
        self.assertEqual(extra_key_events(owner), {})

    def test_final_layout_spans_and_navigation_in_both_languages(self):
        from msm5xxx_emulator.gui.locale import UI_TEXT
        for language in ('ko', 'en'):
            data = UI_TEXT[language]
            self.assertEqual(data['_navigation_layout'], [1, 2, 4, 3])
            entries = data['_layout'] + data['_extra_layout']
            self.assertEqual(len({item[0] for item in entries}), 28)
            by_label = {item[0]: item[1:] for item in entries}
            self.assertEqual(by_label['soft-left'], [0, 1, 3])
            self.assertEqual(by_label['soft-right'], [0, 4, 3])
            for index, label in enumerate(('통화', '취소', '종료')):
                self.assertEqual(by_label[label], [4, 1 + index * 2, 2])
            for index, label in enumerate('123456789*0#'):
                self.assertEqual(by_label[label], [5 + index // 3, 1 + index % 3 * 2, 2])
            self.assertEqual(by_label['OK'], [1, 1, 1, 'navigation'])
            self.assertEqual(by_label['shortcut-1'], [2, 1, 1])
            self.assertEqual(by_label['shortcut-2'], [1, 6, 1])
            self.assertEqual(by_label['shortcut-3'], [2, 6, 1])
            self.assertNotIn('shortcut-4', by_label)
            occupied = {(row, column) for row in (1, 2) for column in range(2, 6)}
            for _, row, column, *options in entries:
                if len(options) > 1:  # nested navigation has its own coordinate space
                    continue
                for cell in range(column, column + (options[0] if options else 1)):
                    self.assertNotIn((row, cell), occupied)
                    occupied.add((row, cell))

    def test_backend_layout_and_contact_transport(self):
        from msm5xxx_emulator.backend.server import Backend
        from msm5xxx_emulator.qemu.transport import Transport
        from pathlib import Path
        owner = self.owner([0x87])
        transport = Transport.__new__(Transport)
        transport.matrix_input_profile = owner.matrix_input_profile
        transport._sideband_input_producer = lambda bit, code: None
        transport.decoder = SimpleNamespace(input_error='')
        transport.matrix_held, transport.sideband_held = {}, set()
        packets = []
        transport.input_socket = SimpleNamespace(sendall=packets.append)
        backend = Backend(Path('qemu'))
        self.assertEqual(len(backend.ui_layout()['keys']), 28)
        backend.session = SimpleNamespace(transport=transport)
        self.assertEqual([key['bit'] for key in backend.ui_layout()['keys'] if key['bit'] >= 23], list(range(23, 28)))
        keys = backend.ui_layout()['keys']
        self.assertEqual(len(keys), 28)
        self.assertEqual([(key['row'], key['column']) for key in keys if key['bit'] == 23], [(0, 1)])
        from msm5xxx_emulator.gui.locale import UI_TEXT
        for language in ('ko', 'en'):
            with patch('msm5xxx_emulator.backend.server._language', return_value=language):
                key = next(key for key in backend.ui_layout()['keys'] if key['bit'] == 23)
            self.assertEqual(key['accessible_name'], UI_TEXT['ko']['_key_text'][language]['soft-left'])
        self.assertTrue(transport.set_key(23, True))
        self.assertTrue(transport.set_key(23, False))
        self.assertEqual(packets, [bytes((0x80, 1, 0, 27)), bytes((0x80, 0, 0, 0))])


class SharedCallKeyTests(unittest.TestCase):
    def test_clear_send_end_follow_shared_event_codes(self):
        profile = {"grammar": "byte-row-six-keypad-v1", "rows": 2, "no_key": 0xFF,
                   "event_codes": [0x31, 0x52, 0x50, 0x51, 0x32, 0x50]}
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_matrix_input_position(owner, 2, None), (0x52, 1, 0))
        self.assertIsNone(_matrix_input_position(owner, 3, None))  # duplicated code: ambiguous
        self.assertEqual(_matrix_input_position(owner, 7, None), (0x51, 1, 1))
        profile["provisional_mappings"] = {}  # digit-only evidence does not gate call keys
        self.assertEqual(_matrix_input_position(owner, 2, None), (0x52, 1, 0))
        profile["back_mapping_status"] = "rejected"
        self.assertIsNone(_matrix_input_position(owner, 2, None))  # evidence-gated grammar decides

    def test_code_referenced_table_maps_defaults_and_manual_event(self):
        profile = {
            "grammar": "unclassified-matrix-v1", "rows": 2, "columns": 2,
            "no_key": 0xFF, "labels_verified": False,
            "event_codes": [0x21, 0x22, 0x23, 0x24],
            "firmware_key_table": {
                "tier": "code-referenced", "rows": 2, "columns": 2,
                "width": 1, "codes": [0x31, 0x50, 0x51, 0x32],
            },
        }
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_matrix_input_position(owner, 11, None), (0x31, 0, 0))
        self.assertEqual(_matrix_input_position(owner, 3, None), (0x50, 1, 0))
        self.assertEqual(_matrix_input_position(owner, 7, None), (0x51, 0, 1))
        self.assertEqual(_matrix_input_position(owner, 11, 0x32), (0x32, 1, 1))
        self.assertEqual(_matrix_input_position(owner, 11, 0x22), (0x22, 1, 0))
        profile["firmware_key_table"]["tier"] = "data-only"
        self.assertIsNone(_matrix_input_position(owner, 11, None))

    def test_code_referenced_table_uses_existing_default_key_events(self):
        profile = {
            "grammar": "direct-low-nibble-6-row-v1",
            "event_sink_family": "samsung-filtered-ring32-event-queue-v1",
            "rows": 2, "columns": 2, "no_key": 0xFF,
            "labels_verified": False,
            "firmware_key_table": {
                "tier": "code-referenced", "rows": 2, "columns": 2,
                "width": 1, "codes": [0x5B, 0x31, 0x50, 0x51],
            },
        }
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_matrix_input_position(owner, 0, None), (0x5B, 0, 0))
        self.assertEqual(_matrix_input_position(owner, 3, None), (0x50, 0, 1))

    def test_code_referenced_table_overrides_extra_key_projection(self):
        profile_events = list(b"123456789*0#") + [0x87, 0x88] + [0] * 16
        table_codes = list(b"123456789*0#") + [0x88, 0x87] + [0] * 16
        profile = {
            "grammar": "halfword-five-column-rows-v1", "rows": 6, "columns": 5,
            "no_key": 31, "event_codes": profile_events,
            "row_wire_order": [2, 3, 4, 5, 1, 0],
            "single_key_column_sense": [30, 29, 27, 23, 15],
            "handset_key_events": {23: 0x87},
            "firmware_key_table": {
                "tier": "code-referenced", "rows": 6, "columns": 5,
                "width": 1, "codes": table_codes,
            },
        }
        owner = SimpleNamespace(matrix_input_profile=profile)
        self.assertEqual(_matrix_input_position(owner, 23, None), (0x87, 1, 2))


class MatrixContactTests(unittest.TestCase):
    def transport(self, profile):
        from msm5xxx_emulator.qemu.transport import Transport
        t = object.__new__(Transport)
        t.matrix_input_profile = profile
        t.matrix_held, t.sideband_held = {}, set()
        t.decoder = SimpleNamespace(input_error="")
        t.packets = []
        t.input_socket = SimpleNamespace(sendall=t.packets.append)
        return t

    def test_grid_and_one_contact_at_a_time(self):
        profile = {"grammar": "byte-row-six-keypad-v1", "rows": 2, "no_key": 0xFF,
                   "row_wire_order": [0, 1], "column_senses": [0xE, 0xD],
                   "event_codes": [0x31, 0x52, 0xFF, 0x50]}
        t = self.transport(profile)
        with patch("msm5xxx_emulator.qemu.transport.matrix_senses", return_value=[0xE, 0xD]), \
                patch("msm5xxx_emulator.qemu.transport.matrix_input_command",
                      side_effect=lambda profile, position, pressed: bytes((0x80, int(pressed), *(position[1:] if position else (0, 0))))):
            self.assertEqual(t.matrix_grid(), {"rows": 2, "columns": 2, "codes": [[0x31, 0xFF], [0x52, 0x50]]})
            self.assertTrue(t.set_matrix_contact(1, 1, True))
            self.assertFalse(t.set_matrix_contact(0, 0, True))
            self.assertFalse(t.set_matrix_contact(0, 0, False))
            self.assertIn(-1, t.matrix_held)
            self.assertTrue(t.set_matrix_contact(1, 1, False))
            self.assertFalse(t.set_matrix_contact(1, 1, False))
            self.assertFalse(t.set_matrix_contact(2, 0, True))
        self.assertEqual(t.packets, [bytes((0x80, 1, 1, 1)), bytes((0x80, 0, 0, 0))])

    def test_no_matrix(self):
        self.assertIsNone(self.transport(None).matrix_grid())
        self.assertIsNone(self.transport({"grammar": "encoded-two-port-keypad-v1"}).matrix_grid())
