import struct
import unittest

from msm5xxx_emulator.detection.devices.external_bus.boot_config import (
    _controller_tail, boot_config_inputs, config_boot_features,
)


class BootInputsTest(unittest.TestCase):
    def test_controller_address_and_register_writes(self):
        mov = lambda reg, imm: 0x2000 | reg << 8 | imm
        store = lambda reg, base, offset: 0x6000 | (offset // 4) << 6 | base << 3 | reg
        shift = lambda dest, source, amount: amount << 6 | source << 3 | dest
        words = (mov(1, 1), store(1, 0, 4), mov(2, 0xc7), shift(2, 2, 23),
                 store(1, 2, 0), mov(3, 0), store(3, 2, 8), store(1, 0, 0x2c))
        image = struct.pack('<8H', *words)
        self.assertTrue(_controller_tail(image, 0))
        altered = list(words)
        altered[2] = mov(2, 0xc6)
        self.assertFalse(_controller_tail(struct.pack('<8H', *altered), 0))

    def test_reset_input_and_high_call_are_linked(self):
        image = bytearray(0x200)
        struct.pack_into('<I', image, 0, 0xea000006)
        struct.pack_into('<6I', image, 0x20, 0xe59f00d8, 0xe5901000,
                         0xe2011010, 0xe59f00d0, 0xe12fff30, 0xeafffffe)
        struct.pack_into('<2I', image, 0x100, 0x48000050, 0xffff0121)
        struct.pack_into('<4H', image, 0x120, 0x490f, 0x2001, 0x7008, 0x4770)
        struct.pack_into('<I', image, 0x160, 0xffff1a20)
        self.assertEqual(boot_config_inputs(bytes(image)), frozenset({0x48000050}))
        self.assertEqual(config_boot_features(bytes(image)), (True, False))
        for address, mask in ((0x60000044, 1), (0x80005320, 0x10)):
            other = bytearray(image)
            struct.pack_into('<I', other, 0x100, address)
            struct.pack_into('<I', other, 0x28, 0xe2011000 | mask)
            self.assertEqual(boot_config_inputs(bytes(other)), frozenset({address}))
        struct.pack_into('<I', image, 0x160, 0x1234)
        self.assertEqual(config_boot_features(bytes(image)), (False, False))
        struct.pack_into('<I', image, 0x28, 0xe2011008)
        self.assertFalse(boot_config_inputs(bytes(image)))
