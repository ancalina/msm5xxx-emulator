"""Relocation-safe protocol signatures and bounded reset-switch decoding."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from test_gpio_pmic import _function, _bl, _h, _literal_load
from msm5xxx_emulator.detection.registry import device_domain
_body = device_domain('external_bus.pmic_control')._body
_defaults = device_domain('external_bus.pmic_control')._defaults


class PmicControlTests(unittest.TestCase):
    def test_existing_serial_owner_keeps_its_native_property(self):
        fragment = device_domain('sbi.projection').runtime_fragment
        control = Mock(return_value='pmic-control=0:0000000000000000')
        with patch.dict(fragment.__globals__, runtime_properties=lambda *args: (None, None, None),
                        control_property=control):
            config = SimpleNamespace(external_bus={'machine_properties': {
                'experimental-contract-gpio-pmic-serial': True}})
            self.assertEqual(fragment(b'original', b'loaded', config), ('', ()))
            control.assert_not_called()
            config.external_bus = None
            self.assertEqual(fragment(b'original', b'loaded', config),
                             (',pmic-control=0:0000000000000000', ()))

    def test_signature_keeps_gpio_bits_and_ignores_relocation(self):
        image = bytearray(0x2000)
        _function(image, 0x400, 'write', 0x200, 0x100)
        _function(image, 0x800, 'write', 0x600, 0x180)
        original = _body(bytes(image), 0x400)
        relocated = _body(bytes(image), 0x800)
        self.assertEqual(original[0], relocated[0])
        # Change a GPIO9 shift to GPIO8 in the second complete body.
        at = next(i.address for i in relocated[1] if i.op_str == 'r3, r3, #9')
        struct.pack_into('<H', image, at, 0x021b)
        self.assertNotEqual(original[0], _body(bytes(image), 0x800)[0])

    def test_reset_switch_checks_each_arm_and_return(self):
        image = bytearray(0x100)
        # push; cmp selector,9; bhs invalid; adr table; load index; scale; jump
        struct.pack_into('<7H', image, 0, 0xb510, 0x2809, 0xd212,
                         0xa302, 0x5c1b, 0x005b, 0x449f)
        image[16:25] = bytes([16] * 9)  # PC at add = 16; arm at 48
        struct.pack_into('<2H', image, 48, 0x2418, 0xe005)  # return 24; b64
        struct.pack_into('<4H', image, 64, 0x1c20, 0xbc10, 0xbc08, 0x4718)
        defaults = _defaults(bytes(image), 0)
        self.assertEqual(defaults[0], [24] * 8)
        image[20] = 80  # selector4 jumps outside the bounded return arms
        self.assertIsNone(_defaults(bytes(image), 0))
