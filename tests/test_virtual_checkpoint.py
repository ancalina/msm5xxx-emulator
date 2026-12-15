import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

from msm5xxx_emulator.qemu.transport import Transport


class VirtualCheckpointTests(unittest.TestCase):
    def test_virtual_mode_requires_fixed_icount_shift(self):
        with self.assertRaisesRegex(ValueError, 'requires icount shift 6'):
            Transport(Path('unused'), Path('unused'), virtual_time=True, icount_shift=5)

    def test_pause_drains_then_injects_and_arms_next_deadline(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_deadline = 5
        t._virtual_paused = False
        t._virtual_condition = threading.Condition()
        t._virtual_activity = 0
        t._virtual_busy = False
        t._virtual_input_acks = 0
        t.matrix_input_profile = {}
        t.matrix_held = {}
        t.sideband_held = set()
        t.input_rejections = 0
        t.process = Mock()
        t.process.poll.return_value = None
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 5
        t._network_monitor.flush_virtual_lcd.return_value = 0
        t.input_send_started_ns = 0
        def key(bit, pressed):
            self.assertEqual((bit, pressed), (3, True))
            t.input_send_started_ns = 1
            t._virtual_input_acks += 1
            return True
        t.set_key = key
        self.assertEqual(t.virtual_pause(5, threading.Event(), [(3, True)]), 5)
        t._network_monitor.wait_virtual_pause.assert_called_once_with(t.process)
        t.virtual_continue(15)
        t._network_monitor.arm_virtual_pause.assert_called_once_with(15)
        t._network_monitor.resume_virtual.assert_called_once()
        with self.assertRaises(ValueError):
            t.virtual_continue(15)
        with self.assertRaises(ValueError):
            t.virtual_pause(5, threading.Event())

    def test_checkpoint_rejects_a_late_stop(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_paused = False
        t._virtual_deadline = 5
        t._virtual_condition = threading.Condition()
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 70
        t.process = Mock()
        with self.assertRaisesRegex(RuntimeError, 'virtual 70, expected 5'):
            t.virtual_pause(5, threading.Event())

    def test_checkpoint_waits_for_native_output_to_drain(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_paused = False
        t._virtual_deadline = 5
        t._virtual_condition = threading.Condition()
        t._virtual_busy = False
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 68
        t._network_monitor.flush_virtual_lcd.side_effect = [4, 0, 0, 0, 0]
        t.process = Mock()
        t.process.poll.return_value = None
        self.assertEqual(t.virtual_pause(5, threading.Event()), 68)
        self.assertGreaterEqual(t._network_monitor.flush_virtual_lcd.call_count, 2)
