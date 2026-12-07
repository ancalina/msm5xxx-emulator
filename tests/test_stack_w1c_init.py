"""Two-bank controller initializer bodies, synthetic data."""
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.contracts import _normalized_thumb_sha256
from msm5xxx_emulator.detection.devices.rex import stack_w1c
from test_external_devices import _thumb_bl, put16


class ControllerInitializerTests(unittest.TestCase):
    def test_acknowledge_load_follows_the_matched_body(self):
        image = bytearray(b'\xc0\x46' * 0x100)
        for offset in (2, 8, 26, 30, 42, 58, 66, 72, 78):
            put16(image, offset, *_thumb_bl(offset, 0x180))
        digest, _ = _normalized_thumb_sha256(bytes(image), 0, 84)
        with patch.dict(stack_w1c._INIT_BODIES, {digest: 48}):
            self.assertEqual(stack_w1c._acknowledge_load(bytes(image), 0), 48)
            put16(image, 82, 0x2000)
            self.assertIsNone(stack_w1c._acknowledge_load(bytes(image), 0))


if __name__ == '__main__':
    unittest.main()
