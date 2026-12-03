import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.boot_extent import boot_copy_tail_nor_extent


class BootCopyTailExtentTests(unittest.TestCase):
    def image(self):
        image = bytearray(0x210000)
        image[0xe8:0x168] = bytes.fromhex(
            "1c429fe5010014e318e29f1518e29f0514ff2fe178470000"
            "10429fe5010014e30ce29f150ce29f0514ff2fe178470000"
            "04429fe5010014e300e29f1500e29f0514ff2fe178470000"
            "000050e31c00001ad7f021e3b4d19fe5dbf021e3e4d19fe5"
            "d3f021e3e0d19fe5e0419fe5010014e3dce19f15dce19f05"
            "14ff2fe178470000"
        )
        image[0xfd0:0x1088] = bytes.fromhex(
            "01202d490870002008702c4800682c49096846182b480568"
            "28480468b44203d305e004340435f9e728682060f9e70120"
            "21490870002008702348006823490968461821480468b442"
            "02d304e00434fae700202060fae701201749087000200870"
            "1b4800681b49096846181b48056818480468b44203d305e0"
            "04340435f9e728682060f9e701200c490870002008701348"
            "006813490968461810480468b44202d304e00434fae70020"
            "2060fae701200249087000200870f746"
        )
        struct.pack_into("<I", image, 0, 0xea000038)
        struct.pack_into("<3I", image, 0x338, 0xfd1, 0x164, 0x168)
        struct.pack_into("<3I", image, 0x10a0, 0x10024, 0x10028, 0x10020)
        struct.pack_into("<3I", image, 0x10020, 0x1ff000, 0x01000000, 0x3000)
        return image

    def test_consumed_tail_is_nor_and_requires_the_reset_copy(self):
        image = self.image()
        self.assertEqual(boot_copy_tail_nor_extent(bytes(image)), 0x400000)
        self.assertEqual(boot_copy_tail_nor_extent(bytes(image), 4), 0)
        self.assertEqual(boot_copy_tail_nor_extent(bytes(image[:0x201000])), 0)
        for offset in (0, 0x150, 0x338, 0xfd0, 0x104e, 0x10a8, 0x10024):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertEqual(boot_copy_tail_nor_extent(bytes(changed)), 0, offset)
