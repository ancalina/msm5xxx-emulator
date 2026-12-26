import struct
import unittest

from msm5xxx_emulator.detection.chip_layout import chip_layout, display_family
from msm5xxx_emulator.detection.devices.boot.capture import classify_image


def words(*ops):
    return struct.pack(f'<{len(ops)}I', *ops)


def kind(image):
    return classify_image(image, 0, None, [])


class BootEvidenceTests(unittest.TestCase):
    def test_displaced_vectors_need_reset_code_and_pool(self):
        vectors = words(0xea000006, *([0xeafffffe] * 7))
        image = bytes(512) + vectors + words(0xe59f001c, 0xe1a0d000, *([0] * 7), 0x90004000)
        self.assertEqual(kind(image), 'firmware')
        self.assertEqual(kind(image[:-1]), 'data/non-bootable')
        self.assertEqual(kind(image.replace(words(0xea000006), words(0xea000007))), 'data/non-bootable')

    def test_banked_stack_call_requires_target(self):
        image = bytes(48) + words(0xe321f0d3, 0xe1a06000, 0xe3a00602, 0xe1a0d000,
                                  0xe321f0db, 0xe1a0d000, 0xe321f0d7, 0xe1a0d000,
                                  0xe321f0d3, 0xe1a00006, 0xe59f5000, 0xe12fff35, 0x80008001)
        self.assertEqual(kind(image), 'firmware')
        self.assertEqual(kind(image[:-4]), 'data/non-bootable')
        self.assertEqual(kind(image + b'DumpNow DCC Loader. Compile flags:'), 'auxiliary/debug-loader')

    def test_copy_loops_install_vectors(self):
        loop = (0xe0812002, 0xe4903004, 0xe4813004, 0xe1510002, 0x3afffffb)
        image = words(0xe59f2040, 0xe0820000, 0xe59f103c, 0xe59f203c, *loop,
                      0xe59f1028, 0xe59f2028, *loop, 0xe59ff014, 0,
                      80, 0x40000000, 32, 0, 32, 0x50000000)
        image = image.ljust(112, b'\x00') + words(*range(0xea000006, 0xea00000e))
        self.assertEqual(kind(image), 'firmware')
        self.assertEqual(kind(image[:-4]), 'data/non-bootable')

    def test_cpu_and_register_evidence_is_display_only(self):
        control = words(0xee110f10, 0xe3800d40, 0xee010f10)
        loop = words(0xe59f0008, 0xe3a01001, 0xe5801000, 0xeafffffb, 0x8003400c)
        layout = chip_layout(control + loop)
        family, confidence, evidence = display_family(layout, control + loop, 'MSM5000', 'medium')
        self.assertEqual((family, confidence), ('MSM6xxx-class', 'medium'))
        self.assertIn('0x8003400c', evidence)
        self.assertEqual(layout.family, 'unknown')
        for partial in (control, loop, control + loop[:-4], control + loop[:-4] + words(0x80000000)):
            self.assertEqual(display_family(layout, partial, 'MSM5xxx', 'unknown')[0], 'unknown')
