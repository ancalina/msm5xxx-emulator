from test_qemu_input_transport import *
from test_qemu_input_transport import _thumb_bl_bytes, _complete_byte_gpio_fixture, _assert_byte_gpio_owners_return


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
    def test_secondary_display_refresh_follows_primary_not_metrics(self) -> None:
        window = MODULE.LiveWindow.__new__(MODULE.LiveWindow)
        window.emulator = object()
        window._refresh_secondary_display = mock.Mock()
        with mock.patch.object(MODULE.Window, '_refresh_display') as primary:
            window._refresh_display()
        primary.assert_called_once_with()
        window._refresh_secondary_display.assert_called_once_with(window.emulator)
        window.emulator = None
        window._refresh_secondary_display.reset_mock()
        with mock.patch.object(MODULE.Window, '_refresh_display'):
            window._refresh_display()
        window._refresh_secondary_display.assert_not_called()


    def test_input_ack_preempts_lcd_replay_batch(self) -> None:
        stop = MODULE.threading.Event()
        seen: list[int] = []
        input_record = bytes([MODULE.INPUT_TELEMETRY]) + bytes(15)
        lcd_record = bytes([MODULE.LCD_WRITE]) + bytes(15)

        class Stream:
            def __init__(self, record: bytes, finish: bool = False) -> None:
                self.record = record
                self.finish = finish

            def recv(self, size: int) -> bytes:
                self.assert_size = size
                if self.finish:
                    stop.set()
                return self.record

        transport = object.__new__(MODULE.Transport)
        transport.input_socket = Stream(input_record)
        transport.lcd_socket = Stream(lcd_record, True)
        transport.process = SimpleNamespace(poll=lambda: None)
        transport._replay_records = lambda records: seen.extend(
            records[offset] for offset in range(0, len(records), MODULE.RECORD_SIZE))

        with mock.patch.object(
                MODULE.select, "select",
                return_value=([transport.lcd_socket,
                               transport.input_socket], [], [])):
            transport.replay(stop)

        self.assertEqual(seen, [MODULE.INPUT_TELEMETRY, MODULE.LCD_WRITE])
        self.assertEqual(transport.input_socket.assert_size, 4096)
        self.assertEqual(transport.lcd_socket.assert_size, 4096)


