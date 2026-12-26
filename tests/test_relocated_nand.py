"""Synthetic good-block stage selection and boot plan ownership."""

import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain


class RelocatedNandTests(unittest.TestCase):
    def setUp(self):
        self.probe = device_domain('storage.boot_nand_probe')
        self.image = bytearray(4 * 32 * 528)
        self.record = (11, 22, 16384)
        struct.pack_into('<5I', self.image, 16384, 11, 22, 2, 0, 16384)
        self.image[65536:] = b'\xff' * 2048

    def test_header_and_each_first_pair_of_markers_are_required(self):
        profile = self.probe._stage(self.image, 4, self.record)
        self.assertEqual((profile['stage_source'], profile['stage_size']), (32768, 16384))
        for pos in (16384, 16388, 16392, 16396, 16400, 66053, 66069, 66565, 66581):
            changed = self.image.copy()
            changed[pos] ^= 1
            self.assertIsNone(self.probe._stage(changed, 4, self.record))
        self.assertIsNone(self.probe._stage(self.image[:-1], 4, self.record))

    def test_relocated_driver_and_display_must_agree_on_loaded_bytes(self):
        image = bytes(self.image)
        storage = device_domain('storage.boot_nand')
        cfg = SimpleNamespace(image_kind='firmware', file_size=len(image),
            load_address=0, entry=0, image_offset=0, ram_base=0x01000000,
            flash_size=0x01000000, ram_size=0x00800000)
        profile = dict(self.probe._stage(image, 4, self.record), identity_status=0x12348000)
        panel = dict(command_port=0x30000000, data_port=0x30000080, evidence=profile['evidence'])
        with patch.object(storage, 'find_byte_boot', return_value=profile), \
             patch.object(storage, 'find_nand_indexed44', return_value=panel) as writer:
            plan = storage.machine_plan(image, image, cfg)
            binding = device_domain('storage.boot_nand_projection').project(plan)
            self.assertIn('bootstrap-nand-byte-marker=1', binding.machine)
            self.assertEqual(binding.machine.count('bootstrap-nand-id-status='), 1)
            self.assertIn('bootstrap-nand-id-status=305430528', binding.machine)
            self.assertEqual([claim.start for claim in plan.capabilities[0].claims
                              if claim.shared_resource == 'indexed44-stream'],
                             [0x30000000, 0x30000080])
            for pos in (1000, 16384, 40000, 66581):
                other = self.image.copy()
                other[pos] ^= 1
                self.assertFalse(storage.machine_plan(image, bytes(other), cfg).capabilities)
            writer.return_value = None
            self.assertFalse(storage.machine_plan(image, image, cfg).capabilities)
