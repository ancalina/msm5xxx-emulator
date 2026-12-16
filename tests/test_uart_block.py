"""UART layout selection requires a literal load and register access."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from msm5xxx_emulator.detection.registry import device_domain
from test_ready_plan import poll_image

block = device_domain('uart_console.block')


class UARTBlockSelectionTest(unittest.TestCase):
    def test_ready_signature_scanned_only_without_captured_evidence(self):
        image = poll_image()
        with patch.object(block, '_thumb_status_access', return_value=False):
            for config in (None, SimpleNamespace(flash_size=1)):
                self.assertEqual(block.machine_properties(image, config), ['uart-block=1'])
            # Detection found no ready-poll class: trust it instead of rescanning the whole dump.
            self.assertEqual(block.machine_properties(image, SimpleNamespace(ready_poll=None)), [])

    def test_reuses_captured_ready_poll_profile(self):
        image = poll_image()
        profile = block._required_find_ready_poll_profile(image)
        self.assertIsNotNone(profile)
        config = SimpleNamespace(ready_poll=profile)
        with patch.object(block, '_required_find_ready_poll_profile',
                          side_effect=AssertionError('ready-poll profile rescanned')):
            self.assertEqual(block.machine_properties(image, config), ['uart-block=1'])

    def test_literal_and_access(self):
        config = SimpleNamespace(ready_poll=None)
        for status, expected in ((0x030007b4, ['uart-block=1']),
                                 (0x03000f14, ['uart-block=2']),
                                 (0x03000e94, []), (0x03000b14, [])):
            image = bytearray(64)
            image[0:2] = (0x4803).to_bytes(2, 'little')  # ldr r0, [pc, #12]
            image[2:4] = (0x7a01).to_bytes(2, 'little')  # ldrb r1, [r0, #8]
            image[16:20] = (status - 8).to_bytes(4, 'little')
            self.assertEqual(block.machine_properties(bytes(image), config), expected)
            image[2:4] = b'\x00\x00'
            self.assertEqual(block.machine_properties(bytes(image), config), [])
