"""Synthetic electrical ownership and native ordering."""
import unittest

from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties


class BoardInputsTest(unittest.TestCase):
    def test_independent_inputs_do_not_consume_contact_slots(self):
        end = BoardStatusInput(0x100, 16, 16, "end", "debounce", 0)
        fold = BoardStatusInput(0x104, 2, 0, "fold", "poll", 0)
        dte = BoardStatusInput(0x100, 4, 4, "dte", "ioctl", 0)
        self.assertEqual(board_properties([end, dte, fold]), [
            "board-status-input=100:10:10", "sio-dte-idle=100:4:4",
            "board-status-input-peer=104:2:0"])
        self.assertEqual(board_properties([fold], peer=True), ["board-status-input-peer=104:2:0"])
        self.assertEqual(len({fold, BoardStatusInput(0x104, 2, 0)}), 1)
        with self.assertRaises(ValueError):
            board_properties([end, fold, end])
