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

    def test_nv_relative_reader_binds_the_full_amd_device(self):
        from msm5xxx_emulator.detection.devices.storage.boot_primary import find_tail_primary_profile
        image = self.image()
        image[0x38608:0x38670] = bytes.fromhex(
            '88b516481649006b096840004018f02255235b01c1184a81aa234b81552715239b01c318'
            '9f8290234b81078800ab1f80408858804a810b480be0a0318a8800ab1b889a4204d100aa'
            '5288c9888a4203d0043001680029f0d1006888bd946f14001009000120090001'
        )
        descriptor = 0x146f14
        struct.pack_into('<2I', image, 0x1ff920, descriptor, 0)
        struct.pack_into('<40I', image, descriptor + 4, 23, *([0x10000] * 15), *([0x2000] * 8), *([0] * 16))
        struct.pack_into('<5I', image, descriptor + 0xa4, 0x22500001, 0, 1, 0x180000, 0x80000)
        struct.pack_into('<6I', image, descriptor + 0xb8, 0x385cd, 0x38701, 0x38671, 0x386d5, 0x38825, 0x388f1)
        self.assertEqual(find_tail_primary_profile(bytes(image), 0x1000000, 0x80000),
                         (0, 0x400000, ((63, 0x10000), (8, 0x2000)), 1, 0x2250))
        for offset in (0x38608, 0x38664, 0x1ff920, descriptor + 0xa4, descriptor + 0xc0):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertIsNone(find_tail_primary_profile(bytes(changed), 0x1000000, 0x80000), offset)
