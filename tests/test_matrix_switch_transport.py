"""A physical switch and auxiliary key can coexist with a held matrix cell."""
import struct
from types import SimpleNamespace
import unittest
from unittest import mock

from msm5xxx_emulator.qemu.transport import Transport


class MatrixSwitchTransportTests(unittest.TestCase):
    def test_virtual_input_is_rejected_while_guest_runs(self):
        target = Transport.__new__(Transport)
        target._virtual_time = True
        target._virtual_paused = False
        target.decoder = SimpleNamespace(input_error='')
        target.input_socket = mock.Mock()
        self.assertFalse(target._set_board_input_level(0, 1))
        target.input_socket.sendall.assert_not_called()
        target._virtual_paused = True
        self.assertTrue(target._set_board_input_level(0, 1))
        target.input_socket.sendall.assert_called_once()

    def test_virtual_peer_is_read_before_resume_without_host_input(self):
        target = Transport.__new__(Transport)
        target._virtual_time = True
        target.config = SimpleNamespace(board_status_input=SimpleNamespace(address=0x0300072c, mask=16))
        target.matrix_input_profile = dict(grammar='table-row-halfword-seven-v1',
            switch_input_native=True, switch_input_contract={'grammar': 'table-matrix-switch-v1'},
            switch_input=dict(address=0x03000728, mask=2, default=2, active_level=1, width=1))
        target._network_monitor = mock.Mock()
        target._network_monitor.board_status_peer.return_value = (0x03000728, 2, 2)
        target.input_socket = mock.Mock()
        target._initialize_virtual_peer()
        target._replay_record(bytes((10, 16, 16, 0)) + struct.pack('<III', 0x0300072c, 0, 0))
        self.assertTrue(target.can_set_matrix_switch())
        self.assertEqual(target.board_status_peer_snapshot['events'], 0)
        target.input_socket.sendall.assert_not_called()
        target.board_status_peer_snapshot = None
        target._network_monitor.board_status_peer.return_value = (0x03000668, 2, 2)
        target._initialize_virtual_peer()
        self.assertFalse(target.can_set_matrix_switch())

    def test_default_low_peer_can_assert_a_separate_high_input(self):
        target = Transport.__new__(Transport)
        target.matrix_input_profile = dict(grammar='table-row-halfword-seven-v1',
            switch_input_native=True, switch_input_contract={'grammar': 'rom-row-bit2-switch-v1'},
            switch_input=dict(address=0x03000664, mask=4, default=0, active_level=1, width=1,
                              source='rom-row-bit2-switch-v1'))
        target.board_status_peer_snapshot = dict(address=0x03000664, mask=4)
        target._set_board_input_level = mock.Mock(return_value=True)
        self.assertTrue(target.set_matrix_switch(True))
        self.assertTrue(target.set_matrix_switch(False))
        self.assertEqual(target._set_board_input_level.call_args_list,
                         [mock.call(4, 1), mock.call(0, 1)])
        target.matrix_input_profile['switch_input']['mask'] = 2
        self.assertFalse(target.can_set_matrix_switch())

    def test_peer_readback_and_commands_do_not_replace_the_primary_contact(self):
        target = Transport.__new__(Transport)
        target.config = SimpleNamespace(board_status_input=None)
        target.matrix_input_profile = dict(grammar='table-row-halfword-seven-v1',
            rows=7, columns=4, no_key=15, sense_address=0x0300072c,
            auxiliary_status=dict(address=0x0300072c, mask=16, level=16, width=2,
                active_level=0, source='copied-row-bit4-status-v1', candidate_codes=[0x51, 0x5e]),
            status_input_contract={'grammar': 'copied-row-bit4-status-v1'},
            switch_input=dict(address=0x03000728, mask=2, default=2, active_level=1, width=1),
            switch_input_contract={'grammar': 'table-matrix-switch-v1'}, switch_input_native=True)
        target.board_status_snapshot = None
        target.board_status_peer_snapshot = None
        target._board_status_peer_initializing = False
        target.decoder = SimpleNamespace(input_error='')
        target.input_socket = mock.Mock()
        target.matrix_held = {('matrix-cell', 2, 1): (0, 2, 1)}
        def record(endpoint, address, mask, level, events):
            target._replay_record(bytes((10, level, mask, endpoint)) +
                                 struct.pack('<III', address, events, 0))
        self.assertFalse(target.set_matrix_switch(True))
        record(0, 0x0300072c, 16, 16, 0)
        record(0, 0x0300072c, 16, 16, 0)
        self.assertEqual(target.input_socket.sendall.call_args_list,
                         [mock.call(bytes((0x81, 2, 1, 0)))])
        self.assertFalse(target.can_set_matrix_switch())
        record(1, 0x03000668, 2, 2, 1)
        record(2, 0x03000728, 2, 2, 1)
        self.assertFalse(target.can_set_matrix_switch())
        record(1, 0x03000728, 2, 2, 1)
        self.assertTrue(target.can_set_matrix_switch())
        self.assertFalse(target.can_set_fold())
        self.assertTrue(target.set_matrix_switch(False))
        self.assertTrue(target.set_auxiliary_input(True))
        self.assertTrue(target.set_matrix_switch(True))
        record(1, 0x03000728, 2, 0, 2)
        self.assertEqual(target.board_status_snapshot['level'], 16)
        self.assertEqual(target.board_status_snapshot['events'], 0)
        self.assertEqual(target.board_status_peer_snapshot['level'], 0)
        self.assertEqual(len(target.matrix_held), 1)
        self.assertEqual(target.input_socket.sendall.call_args_list[-3:], [
            mock.call(bytes((0x81, 0, 1, 0))), mock.call(bytes((0x81, 0, 0, 0))),
            mock.call(bytes((0x81, 2, 1, 0)))])
        self.assertFalse(target.set_matrix_switch(1))
        target.matrix_input_profile['switch_input_native'] = False
        self.assertFalse(target.can_set_matrix_switch())
        self.assertFalse(target.set_matrix_switch(True))


if __name__ == '__main__':
    unittest.main()
