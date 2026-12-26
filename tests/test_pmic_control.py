"""Relocation-safe protocol signatures and bounded reset-switch decoding."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from test_gpio_pmic import _function, _bl, _h, _literal_load
from msm5xxx_emulator.detection.registry import device_domain
_body = device_domain('external_bus.pmic_control')._body
_defaults = device_domain('external_bus.pmic_control')._defaults
_gpio_serial_descriptor = device_domain('external_bus.pmic_control')._gpio_serial_descriptor


class PmicControlTests(unittest.TestCase):
    def test_existing_serial_owner_keeps_its_native_property(self):
        fragment = device_domain('sbi.projection').runtime_fragment
        control = Mock(return_value='pmic-control=0:0000000000000000')
        with patch.dict(fragment.__globals__, runtime_properties=lambda *args: (None, None),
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

    def test_gpio_serial_descriptor_is_resolved_from_its_consumer(self):
        image = bytearray(0x100)
        raw = 0x20
        descriptor = len(image) + 0x1000
        region = {'load': raw - 0x10, 'exec': descriptor - 0x10,
                  'size': 0x40, 'evidence': {'table_offset': 4}}
        ports = (0x03000724, 0x03000730, 0x03000728)
        for offset, value in zip((0x10, 0x18, 0x20), ports):
            struct.pack_into('<I', image, raw + offset, value)
        memory = {'regions': [region]}
        with patch('msm5xxx_emulator.detection.devices.external_bus.pmic_control.detect_linker_memory_map',
                   return_value=(memory, 'accepted')):
            self.assertEqual(_gpio_serial_descriptor(bytes(image), descriptor),
                             (raw, region, ports))
            struct.pack_into('<I', image, raw + 0x18, ports[0])
            self.assertIsNone(_gpio_serial_descriptor(bytes(image), descriptor))
