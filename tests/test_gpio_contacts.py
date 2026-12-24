"""Contact API uses source-qualified pins and native levels, not sent state."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import unittest

from msm5xxx_emulator.backend.session import Session
from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.qemu.transport import Transport, HOST_BOARD_STATUS


class GPIOContactTests(unittest.TestCase):
    def test_native_readback_admission_validation_and_fold(self):
        transport = Transport.__new__(Transport)
        transport.config = SimpleNamespace(
            board_status_input=BoardStatusInput(0x03000720, 1, 1),
            board_gpio_status_profile=(0x03000720, 1, 1))
        transport.board_status_snapshot = {"level": 1}
        transport._board_gpio_status_irq_source_closed = False
        transport.input_socket = Mock()
        transport.decoder = SimpleNamespace(input_error="")
        session = Session(Path("qemu"), Path("image.bin"))
        self.assertEqual(session.list_contacts(), [])
        self.assertFalse(session.set_contact_level(0, False))
        session.transport = transport
        self.assertEqual(session.list_contacts(), [])
        transport._board_gpio_status_irq_source_closed = True
        self.assertEqual(session.list_contacts(), [{"pin": 0, "role": None, "level": True}])
        for pin, level in [(True, False), (1, False), (0, 0), (0, "low")]:
            self.assertFalse(session.set_contact_level(pin, level))
        transport.input_socket.sendall.assert_not_called()
        self.assertTrue(session.set_contact_level(0, False))
        transport.input_socket.sendall.assert_called_once_with(bytes((HOST_BOARD_STATUS, 0, 0, 0)))
        self.assertTrue(session.list_contacts()[0]["level"])
        transport.board_status_snapshot = {"level": 0}
        self.assertFalse(session.list_contacts()[0]["level"])
        self.assertTrue(transport.set_fold(True))
        transport.input_socket.sendall.assert_called_with(bytes((HOST_BOARD_STATUS, 1, 0, 0)))
        transport.input_socket.sendall.side_effect = OSError("closed")
        self.assertFalse(session.set_contact_level(0, False))
        self.assertEqual(transport.decoder.input_error, "QEMU board input transport failed: closed")
