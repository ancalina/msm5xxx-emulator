import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.registry import device_domain

nand_indexed44 = device_domain('display.nand_indexed44')


class NandIndexedWriterTests(unittest.TestCase):
    def test_asset_packet_must_fit_exact_dimensions(self):
        stage = bytearray(32)
        struct.pack_into('<HHH', stage, 4, 2, 2, 4)
        self.assertTrue(nand_indexed44._asset(bytes(stage), 4, 2, 2))
        self.assertFalse(nand_indexed44._asset(bytes(stage), 4, 3, 2))
        struct.pack_into('<H', stage, 8, 5)
        self.assertFalse(nand_indexed44._asset(bytes(stage), 4, 2, 2))

    def test_cursor_must_pack_y_above_x_and_write_both_halfwords(self):
        # Synthetic Thumb cursor with two literal-backed screen ports.
        ports = (0x1000, 0x2000)
        code = [0x2321, 0x4a03, 0x8013, 0x0209, 0x4308, 0x4a02, 0x8010, 0x4770]
        def cursor(words):
            facts = facts_for(struct.pack('<8H2I', *words, *ports))
            return nand_indexed44._cursor(facts, CodeAddress(0), ports)
        self.assertTrue(cursor(code))
        for index in (0, 3, 6):
            modified = code.copy()
            modified[index] ^= 1
            self.assertFalse(cursor(modified))

    def test_writer_requires_a_unique_callback(self):
        stage = bytes(256)
        writer = (120, 140, (0x30000000, 0x30000080))
        with patch.object(nand_indexed44, 'loaded_stage', return_value=(stage, [])), \
             patch.object(nand_indexed44, '_callbacks', return_value=[(CodeAddress(8),)]), \
             patch.object(nand_indexed44, '_panel', return_value=[writer]) as panel:
            self.assertEqual(nand_indexed44.find_nand_indexed44(stage)['height'], 140)
            panel.return_value = [writer, writer]
            self.assertIsNone(nand_indexed44.find_nand_indexed44(stage))
