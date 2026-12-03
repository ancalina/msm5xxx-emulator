import os
from pathlib import Path
import unittest

from msm5xxx_emulator.detection.registry import device_domain
find_kp_legacy_scanner = device_domain('input.lg_kp').find_kp_legacy_scanner
from msm5xxx_emulator.detection.arm import thumb_bl_target
from msm5xxx_emulator.detection import detect
from msm5xxx_emulator.qemu.decoder import QemuDecoder
from msm5xxx_emulator.qemu.transport import qemu_kp_low5_property, qemu_lg_matrix_irq_property


class LGKPLegacyScannerTest(unittest.TestCase):
    def test_firmware_scanner_and_negative_mutations(self):
        root = Path(os.environ.get("MSM5XXX_TEST_FIRMWARE_ROOT", "/nonexistent"))
        for model in ("LG-KP2000", "LG-KP2006"):
            with self.subTest(model=model):
                path = root / (model + ".bin")
                if not path.exists():
                    self.skipTest("private LG firmware not available")
                image = path.read_bytes()
                scanner = find_kp_legacy_scanner(image)
                self.assertIsNotNone(scanner)
                self.assertEqual(scanner["descriptor_pointer"], 0x010bd680)
                self.assertEqual((scanner['row_ports'], scanner['row_masks'],
                                  scanner['row_wire_order'], scanner['row_active_level']),
                                 ([0x03000728, 0x03000720], [0x1e, 0x600],
                                  [0, 1, 2, 3, 5, 4], 0))
                self.assertEqual(scanner["single_key_column_sense"], [30, 29, 27, 23, 15])
                config = detect(path)
                config.model = None
                decoder = QemuDecoder(config)
                profile = decoder.direct_input_profile
                self.assertEqual(decoder.direct_input_detection, "accepted")
                self.assertIsNotNone(qemu_kp_low5_property(image, config, profile))
                self.assertTrue(qemu_lg_matrix_irq_property(config, profile).startswith('3000c80:3000c94:200:'))
                self.assertEqual(set(decoder.direct_input_positions), set(range(11, 23)))
                altered = dict(profile)
                altered["timer_bridge"] = None
                self.assertIsNone(qemu_kp_low5_property(image, config, altered))
                self.assertIsNone(qemu_lg_matrix_irq_property(config, altered))
                altered = dict(profile)
                altered["timer_bridge"] = {**profile["timer_bridge"], "irq_route": {}}
                self.assertIsNone(qemu_kp_low5_property(image, config, altered))
                altered = dict(profile)
                altered["single_key_column_sense"] = [29, 30, 27, 23, 15]
                self.assertIsNone(qemu_kp_low5_property(image, config, altered))
                helper = thumb_bl_target(image, scanner["function"] + 0x5a)
                for offset in (0x0c, 0x26, 0x42):
                    changed = bytearray(image)
                    changed[helper + offset] ^= 1
                    self.assertIsNone(find_kp_legacy_scanner(changed))
                for offset in (0x50, 0x86, 0x116, 0x182, 0x19c,
                               0x1b8, 0x1cc, 0x1d0):
                    changed = bytearray(image)
                    changed[scanner["function"] + offset] ^= 1
                    self.assertIsNone(find_kp_legacy_scanner(changed),
                                      hex(offset))
