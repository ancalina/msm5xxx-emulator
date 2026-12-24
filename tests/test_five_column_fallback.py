"""A static scanner candidate cannot mask a matching electrical proof."""
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from msm5xxx_emulator.detection.devices.input.machine import (
    project_five_column_fallback,
)
from msm5xxx_emulator.detection.devices.input import row_fallback_projection


class FiveColumnFallbackTests(unittest.TestCase):
    def setUp(self):
        self.profile = dict(descriptor=0x01002000, sense_address=0x0300072c,
            rows=6, columns=5, event_table=0x800,
            event_codes=list(b"123456789*0#") + [0] * 18,
            single_key_column_sense=[30, 29, 27, 23, 15])
        direct = deepcopy(self.profile)
        direct["descriptor_pointer"] = direct.pop("descriptor")
        direct["register"] = direct.pop("sense_address")
        self.owner = SimpleNamespace(matrix_input_profile=None,
            decoder=SimpleNamespace(direct_input_profile=direct),
            config=SimpleNamespace(detection_notes=[]))

    def project(self, **options):
        with patch("msm5xxx_emulator.detection.devices.input.row_fallback_projection.five_column_row_property",
                   return_value=("matrix-halfword-five-wires=synthetic", self.profile)):
            return project_five_column_fallback(self.owner, "machine", b"",
                                                **options)

    def test_input_entry_points_exclude_bytes_outside_physical_nor(self):
        from msm5xxx_emulator.detection.devices.input.machine import select_inputs,project_external_input
        self.owner.config.flash_size=4
        self.owner.config.load_address=0
        with patch('msm5xxx_emulator.detection.devices.input.row_fallback_projection.five_column_row_property',
                   return_value=('matrix-halfword-five-wires=synthetic',self.profile)) as finder:
            project_five_column_fallback(self.owner,'machine',b'goodRAM tail')
            self.assertEqual(finder.call_args.args[0],b'good')
        self.owner.matrix_input_profile=None
        with patch('msm5xxx_emulator.detection.devices.input.machine.find_seven_row_input_profile',
                   side_effect=RuntimeError('checked prefix')) as finder:
            with self.assertRaisesRegex(RuntimeError,'checked prefix'):
                select_inputs(self.owner,b'goodRAM tail',None,'machine',False,False,False,False,None,None)
            finder.assert_called_once_with(b'good',0)
        self.owner.decoder.direct_input_profile=None
        with patch('msm5xxx_emulator.detection.devices.input.row_fallback_projection.external_row_property',
                   return_value=(None,None)) as finder:
            project_external_input(self.owner,'machine,external-cs09=on',b'goodRAM tail')
            self.assertEqual(finder.call_args.args[0],b'good')

    def test_matching_unadmitted_candidate_uses_source_proven_wiring(self):
        self.assertEqual(self.project(),
            "machine,matrix-halfword-five-wires=synthetic")
        self.assertIs(self.owner.matrix_input_profile, self.profile)

    def test_electrical_fallback_does_not_require_event_labels(self):
        physical = dict(self.profile, admission='electrical-wiring-only', event_codes=[])
        physical.pop('event_table')
        with patch('msm5xxx_emulator.detection.devices.input.row_fallback_projection.five_column_row_property',
                   return_value=(None, None)), patch(
                   'msm5xxx_emulator.detection.devices.input.row_fallback_projection.five_column_wiring_property',
                   return_value=('matrix-halfword-five-wires=synthetic', physical)):
            self.assertEqual(project_five_column_fallback(self.owner, 'machine', b''),
                             'machine,matrix-halfword-five-wires=synthetic')
            self.assertIs(self.owner.matrix_input_profile, physical)
            self.owner.matrix_input_profile = None
            self.owner.decoder.direct_input_profile['descriptor_pointer'] += 4
            self.assertEqual(project_five_column_fallback(self.owner, 'machine', b''), 'machine')

    def test_admitted_input_and_explicit_claim_retain_precedence(self):
        self.assertEqual(self.project(input_claimed=True), "machine")
        self.owner.matrix_input_profile = {"grammar": "existing"}
        self.assertEqual(self.project(), "machine")
        self.assertEqual(self.owner.matrix_input_profile, {"grammar": "existing"})
        self.owner.matrix_input_profile = None
        self.owner.config.board_status_input = object()
        self.assertEqual(self.project(), "machine")

    def test_different_static_descriptor_or_events_cannot_be_replaced(self):
        for field in tuple(self.owner.decoder.direct_input_profile):
            with self.subTest(field=field):
                saved = deepcopy(self.owner.decoder.direct_input_profile)
                self.owner.decoder.direct_input_profile[field] = None
                self.assertEqual(self.project(), "machine")
                self.assertIsNone(self.owner.matrix_input_profile)
                self.owner.decoder.direct_input_profile = saved

    def test_clock_needs_matching_loaded_proof_and_no_existing_owner(self):
        timer = {"route_source": "reset-owned-two-bank-group-v1"}
        with patch("msm5xxx_emulator.detection.devices.input.row_fallback_projection.row_timer_profile",
                   return_value=("source-clock", timer)):
            machine = self.project(loaded_image=b"synthetic loaded bytes")
        self.assertIn(",rex-static-c80=source-clock", machine)
        self.assertEqual(self.owner.matrix_input_profile["scanner_timer"], timer)

    def test_changed_loaded_route_or_claimed_irq_does_not_enable_clock(self):
        with patch("msm5xxx_emulator.detection.devices.input.row_fallback_projection.row_timer_profile",
                   side_effect=[("source-clock", {}), (None, None)]):
            self.assertNotIn("rex-static-c80", self.project(loaded_image=b"changed"))
        self.assertFalse(hasattr(self.owner, "rex_c80_profile"))
        self.owner.matrix_input_profile = None
        self.owner.rex_w1c_profile = "existing-owner"
        with patch("msm5xxx_emulator.detection.devices.input.row_fallback_projection.row_timer_profile",
                   side_effect=AssertionError("existing IRQ keeps its owner")):
            self.assertNotIn("rex-static-c80", self.project(loaded_image=b"loaded"))
        self.assertEqual(self.owner.rex_w1c_profile, "existing-owner")


if __name__ == "__main__":
    unittest.main()
