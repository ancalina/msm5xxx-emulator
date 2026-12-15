"""Synthetic graph for the byte-pulse watchdog with an interrupt-locked halt."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain

halt = device_domain('watchdog.halt')
leaf = device_domain('watchdog.leaf')
rules = device_domain('watchdog.rules')


def fixture(shift=0, count=0x2B, called=True):
    data = bytearray(0x2000 + shift)
    service, task, wait, stop, veneer = (0x100 + shift, 0x400 + shift, 0x800 + shift, 0xA00 + shift, 0xC00 + shift)
    other = 0xE00 + shift
    pools = {}

    def half(at, value):
        struct.pack_into('<H', data, at, value)

    def literal(at, reg, value):
        local = max(((at + 4) & ~3) + 0x100, pools.get(at & ~0x3FF, 0))
        pools[at & ~0x3FF] = local + 4
        half(at, 0x4800 | reg << 8 | ((local - ((at + 4) & ~3)) // 4))
        struct.pack_into('<I', data, local, value)

    def bl(at, target):
        delta = target - at - 4
        struct.pack_into('<HH', data, at, 0xF000 | ((delta >> 12) & 0x7FF), 0xF800 | ((delta >> 1) & 0x7FF))

    for off, op, _ in leaf._SERVICE_SPEC.words:
        half(service + off, op)
    literal(service + 0, 0, 0x01002000)
    literal(service + 8, 1, 0x03000700)
    for off, op in halt._TASK.items():
        half(task + off, op)
    half(task + halt._COUNT, 0x2A00 | count)
    timer = 0x01005000
    values = {0x06: 0x01004000, 0x14: timer, 0x36: 0x01006000, 0x46: timer, 0x4A: 0x1800 + shift}
    for off, reg in halt._LITERALS.items():
        literal(task + off, reg, values[off])
    for off in halt._CALLS:
        bl(task + off, service if off in (0x1C, 0x68) else wait if off == 0x16 else other)
    for off, op in rules._WAIT.items():
        half(wait + off, op)
    bl(wait + 8, other + 4)
    bl(wait + 14, other + 8)
    # PUSH {lr}; BL interrupt lock; B next; B self.
    half(stop, 0xB500)
    bl(stop + 2, veneer)
    half(stop + 6, 0xE7FF)
    half(stop + 8, 0xE7FE)
    struct.pack_into('<HH5I', data, veneer, 0x4778, 0, 0xE10F0000, 0xE38010C0, 0xE121F001, 0xE20000C0, 0xE12FFF1E)
    if called:
        bl(other + 0x20, stop)
    return bytes(data), service, task, stop


class HaltWatchdogTests(unittest.TestCase):
    def test_relocated_graph_closes(self):
        for shift in (0, 0x40):
            data, service, task, stop = fixture(shift)
            profile = halt.find_halt_watchdog_profile(data)
            self.assertIsNotNone(profile)
            self.assertEqual((profile['register'], profile['service_address'], profile['task_address'], profile['halt_address'], profile['report_count']),
                (0x03000700, service, task, stop, 0x2B))
            self.assertEqual(rules.find_watchdog_profile(data)[1], 'watchdog-byte-pulse-periodic-and-halt-owner-closed')

    def test_mutations_reject(self):
        data, service, task, stop = fixture()
        self.assertIsNone(halt.find_halt_watchdog_profile(fixture(called=False)[0]))
        self.assertIsNone(halt.find_halt_watchdog_profile(fixture(count=0)[0]))
        # Report table store, self-branch and the IRQ/FIQ mask bit each matter.
        for at, fmt, value in ((task + 0x50, '<H', 0x5CA9), (stop + 8, '<H', 0xE7FD), (0xC00 + 8, '<I', 0xE3C010C0)):
            mutated = bytearray(data)
            struct.pack_into(fmt, mutated, at, value)
            self.assertIsNone(halt.find_halt_watchdog_profile(bytes(mutated)))
        self.assertIsNone(halt.find_halt_watchdog_profile(data[:task + 0x40]))


if __name__ == '__main__':
    unittest.main()
