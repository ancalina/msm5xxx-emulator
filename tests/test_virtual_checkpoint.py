import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from msm5xxx_emulator.qemu.transport import Transport


class VirtualCheckpointTests(unittest.TestCase):
    def test_virtual_mode_requires_fixed_icount_shift(self):
        with self.assertRaisesRegex(ValueError, 'requires icount shift 6'):
            Transport(Path('unused'), Path('unused'), virtual_time=True, icount_shift=5)

    def test_virtual_battery_must_be_scheduled(self):
        with self.assertRaisesRegex(ValueError, 'scheduled battery'):
            Transport(Path('unused'), Path('unused'), virtual_time=True, battery_level=50)
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_paused = False
        with self.assertRaisesRegex(ValueError, 'paused guest'):
            t.set_battery_level(50)

    def test_failed_resume_does_not_allow_input_in_unknown_run_state(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_paused = True
        t._virtual_deadline = 5
        t._network_monitor = Mock()
        t._network_monitor.resume_virtual.side_effect = RuntimeError('connection lost')
        with self.assertRaisesRegex(RuntimeError, 'connection lost'):
            t.virtual_continue(15)
        self.assertFalse(t._virtual_paused)

    def test_virtual_mode_rejects_host_timed_audio_hardware(self):
        with self.assertRaisesRegex(ValueError, 'host-timed audio hardware'):
            Transport(Path('unused'), Path('unused'), virtual_time=True,
                      ma_hw_backend={'helper': 'unused'})

    def test_virtual_replay_does_not_poll_battery_by_wall_time(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._battery_pending = True
        t._battery_level = 50
        t._battery_next_update = 0
        t._apply_battery = Mock()
        t.audio_socket = None
        t.input_socket, t.lcd_socket = object(), object()
        t.process = Mock()
        t.process.poll.side_effect = [None, 0]
        with patch('msm5xxx_emulator.qemu.transport.select.select', return_value=([], [], [])):
            t.replay(threading.Event())
        t._apply_battery.assert_not_called()

    def test_pause_drains_then_injects_and_arms_next_deadline(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_deadline = 5
        t._virtual_paused = False
        t._virtual_condition = threading.Condition()
        t._virtual_activity = 0
        t._virtual_busy = False
        t.matrix_input_profile = {}
        t.matrix_held = {}
        t.sideband_held = set()
        t.input_rejections = 0
        t.input_host_events = 0
        t.process = Mock()
        t.process.poll.return_value = None
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 5
        t._network_monitor.flush_virtual_lcd.return_value = 0
        t.input_send_started_ns = 0
        def key(bit, pressed):
            self.assertEqual((bit, pressed), (3, True))
            self.assertTrue(t._virtual_paused)
            t.input_send_started_ns = 1
            t.input_host_events += 1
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

    def test_end_key_waits_for_its_own_status_port(self):
        t = object.__new__(Transport)
        t._virtual_time, t._virtual_paused, t._virtual_busy = True, False, False
        t._virtual_deadline = 5
        t._virtual_condition = threading.Condition()
        # Release a remapped contact first, then use End's own board pin.
        t.matrix_held, t.sideband_held = {}, {7}
        t.input_host_events = t.input_rejections = 0
        t.matrix_input_profile = dict(end_status_levels=(1, 0), end_status_endpoint=1)
        t.board_status_snapshot = None
        t.board_status_peer_snapshot = dict(level=0, events=0, rejections=0)
        t.process = Mock()
        t.process.poll.return_value = None
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 5
        t._network_monitor.flush_virtual_lcd.return_value = 0
        def acknowledge(packet):
            if not t.input_host_events:
                self.assertEqual(packet, bytes((0x80, 0, 0, 0)))
                t.input_host_events += 1
                return
            self.assertEqual(packet, bytes((0x81, 1, 1, 0)))
            t.board_status_peer_snapshot = dict(events=1, rejections=0)
        t.input_socket = Mock(sendall=acknowledge)
        t.decoder = Mock()
        self.assertEqual(t.virtual_pause(5, threading.Event(), [(7, False), (7, True)]), 5)

    def test_unrelated_input_ack_does_not_complete_scheduled_key(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_paused = False
        t._virtual_deadline = 5
        t._virtual_condition = threading.Condition()
        t._virtual_busy = False
        t.matrix_input_profile = {}
        t.matrix_held = {}
        t.sideband_held = set()
        t.input_host_events = 0
        t.input_rejections = 0
        t.process = Mock()
        t.process.poll.return_value = None
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 5
        t._network_monitor.flush_virtual_lcd.return_value = 0
        sent = threading.Event()
        done = threading.Event()
        stop = threading.Event()
        errors = []
        t.set_key = lambda bit, pressed: sent.set() or True

        def run():
            try:
                t.virtual_pause(5, stop, [(3, True)])
            except Exception as error:
                errors.append(error)
            finally:
                done.set()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            self.assertTrue(sent.wait(2))
            with t._virtual_condition:
                t._virtual_condition.notify_all()
            self.assertFalse(done.wait(0.05))
            with t._virtual_condition:
                t.input_host_events += 1
                t._virtual_condition.notify_all()
            self.assertTrue(done.wait(2))
            self.assertEqual(errors, [])
        finally:
            stop.set()
            with t._virtual_condition:
                t._virtual_condition.notify_all()
            thread.join(2)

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

    def test_checkpoint_waits_for_audio_consumer_capacity(self):
        t = object.__new__(Transport)
        t._virtual_time = True
        t._virtual_paused = False
        t._virtual_deadline = 5
        t._virtual_condition = threading.Condition()
        t._virtual_busy = False
        t.audio_socket = object()
        available = threading.Event()
        t._native_audio_has_capacity = available.is_set
        t._network_monitor = Mock()
        t._network_monitor.virtual_time_ns.return_value = 5
        t._network_monitor.flush_virtual_lcd.return_value = 0
        t.process = Mock()
        t.process.poll.return_value = None
        done = threading.Event()
        errors = []
        def pause():
            try:
                t.virtual_pause(5, threading.Event())
            except Exception as error:
                errors.append(error)
            finally:
                done.set()
        thread = threading.Thread(target=pause)
        thread.start()
        try:
            self.assertFalse(done.wait(0.15))
            available.set()
            with t._virtual_condition:
                t._virtual_condition.notify_all()
            self.assertTrue(done.wait(2))
            self.assertEqual(errors, [])
        finally:
            available.set()
            thread.join(2)
