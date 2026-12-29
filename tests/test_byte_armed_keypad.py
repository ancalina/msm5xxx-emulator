import os
import copy
from pathlib import Path
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection import detect
from msm5xxx_emulator.detection.devices.input.machine import byte_armed_rex_property
from msm5xxx_emulator.detection.registry import device_domain
byte_armed_keypad_source = device_domain('input.byte_armed_keypad').byte_armed_keypad_source
from msm5xxx_emulator.qemu.decoder import QemuDecoder


class ByteArmedKeypadTest(unittest.TestCase):
    def test_rex_route_reuses_existing_controller_owner(self):
        for owner in ('chip-irq-controller=3000c80:3', 'rex-irq=3000620:3000628:30006e0:200:4c4b40',
                      'rex-static-c80=existing', 'rex-byte-armed-c80=existing'):
            self.assertIsNone(byte_armed_rex_property('msm5xxx-poc,' + owner, None, b'', None, None))
        self.assertIsNone(byte_armed_rex_property('msm5xxx-poc', (0x03000c80, 3), b'', None, None))

    def test_scanner_timer_and_overlay_source(self):
        root = Path(os.environ.get("MSM5XXX_TEST_FIRMWARE_ROOT", "/nonexistent"))
        path = root / "LG-SV130.bin"
        if not path.exists():
            self.skipTest("private byte-armed C80 firmware not available")
        image = path.read_bytes()
        config = detect(path)
        config.model = None
        decoder = QemuDecoder(config)
        profile = decoder.direct_input_profile
        self.assertTrue(byte_armed_keypad_source(image, config, profile))
        self.assertEqual(byte_armed_rex_property('msm5xxx-poc', None, image, config, profile),
                         'rex-byte-armed-c80=de5d00:3000c80:3000c94:200:4c4b40:1800000:3460:'
                         '1a3c398:3800068:27c:183c548:e3a4:3')
        self.assertFalse(byte_armed_keypad_source(image, SimpleNamespace(model=None), profile))
        changed_config = copy.copy(config)
        changed_config.overlays = []
        self.assertFalse(byte_armed_keypad_source(image, changed_config, profile))
        changed_config.overlays = config.overlays + config.overlays
        self.assertFalse(byte_armed_keypad_source(image, changed_config, profile))
        changed_config = copy.copy(config)
        changed_config.rex_tick_address += 2
        self.assertFalse(byte_armed_keypad_source(image, changed_config, profile))
        for offset in (0x18, 0x6064, 0x00da1530, 0xe414, 0x82098,
                       0x820b2, 0x8218c, 0x82194, 0x822ba, 0x822d8):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertFalse(byte_armed_keypad_source(changed, config, profile), hex(offset))
        altered = dict(profile)
        altered['timer_bridge'] = {**profile['timer_bridge'], 'irq_route': {}}
        self.assertFalse(byte_armed_keypad_source(image, config, altered))
