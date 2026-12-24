"""Synthetic sound interrupt callback that serves the chip and signals a task."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.audio.ma5_gpio_irq import _SPANS
from msm5xxx_emulator.detection.devices.audio.ma5_gpio_irq.contracts import _Reject
from msm5xxx_emulator.detection.devices.audio.ma5_gpio_irq.task_signal import task_signal_route
from test_legacy_keypad import branch, literal

ISR, CALLBACK, INSTALL, SENSE, WRAPPER, DISPATCH = 0x100, 0x180, 0x200, 0x280, 0x340, 0x380
SELECT, READ, WRITE, REGISTRAR, LEAF = 0x500, 0x520, 0x540, 0x560, 0x580
ENTRIES = {'select': SELECT, 'dataread': READ, 'write': WRITE}
CONTEXT, PIN = 0x01003000, 40


def emit(image, at, items):
    for item in items:
        if isinstance(item, tuple):
            branch(image, at, item[0])
            at += 4
        else:
            struct.pack_into('<H', image, at, item)
            at += 2


def driver(sensed_pin=PIN, extended=0x10, installs=1):
    image = bytearray(0x800)
    for leaf in (SELECT, READ, WRITE, REGISTRAR, LEAF):
        struct.pack_into('<H', image, leaf, 0x4770)
    emit(image, ISR, [0xb5b0, 0x2101, 0x2000, (SELECT,), 0x1c04, (READ,), 0x1c05, (WRITE,), 0x2102, 0x2000 | extended,
        (SELECT,), (READ,), 0x1c07, (WRITE,), 0x1c28, (WRAPPER,), 0x2103, 0x1c20, (SELECT,), 0xbcb0, 0xbc08, 0x4718])
    emit(image, CALLBACK, [0xb500, (LEAF,), (ISR,), 0x2101, 0x0309, 0, (LEAF,), 0xbc08, 0x4718])
    literal(image, CALLBACK + 14, 0, CALLBACK + 0x20, 0x01005000)
    for index in range(installs):
        at = INSTALL + index * 0x40
        emit(image, at, [0x2100, 0x2000 | sensed_pin, 0xb500, (SENSE,), 0x2100,
            0x2000 | PIN, 0, (REGISTRAR,), 0xbc08, 0x4718])
        literal(image, at + 14, 2, at + 0x20, CALLBACK | 1)
    for at, role in ((SENSE, 'sense'), (WRAPPER, 'chip_wrapper')):
        code, calls, literals, _ = _SPANS[role][0]
        image[at:at + len(code) // 2] = bytes.fromhex(code)
        for offset in calls:
            branch(image, at + offset, DISPATCH if role == 'chip_wrapper' else LEAF)
        for offset in literals:
            literal(image, at + offset, 3, at + 0x80, 0x01002000)
    emit(image, DISPATCH, [0, 0x6809, 0x4770])  # ldr r1, [r1]; bx lr
    literal(image, DISPATCH, 1, DISPATCH + 0x20, CONTEXT)
    return image


class TaskSignalTests(unittest.TestCase):
    def route(self, image):
        return task_signal_route(bytes(image), ENTRIES, {'entry': REGISTRAR})

    def test_links_installer_callback_isr_and_context(self):
        found = self.route(driver())
        self.assertEqual((found['pin'], found['context']), (PIN, CONTEXT))
        self.assertEqual([found[name]['entry'] for name in ('install', 'callback', 'isr', 'wrapper', 'sense')],
                         [INSTALL, CALLBACK, ISR, WRAPPER, SENSE])

    def test_other_pins_registers_and_duplicates_are_rejected(self):
        for change in ({'sensed_pin': 5}, {'extended': 0x11}, {'installs': 2}):
            with self.subTest(change=change), self.assertRaises(_Reject):
                self.route(driver(**change))

    def test_truncated_images_are_rejected(self):
        image = driver()
        for end in range(0, REGISTRAR, 0x10):
            with self.subTest(end=end), self.assertRaises(_Reject):
                self.route(image[:end])


if __name__ == '__main__':
    unittest.main()
