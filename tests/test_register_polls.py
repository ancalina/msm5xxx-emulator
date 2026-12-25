"""Synthetic ARM and Thumb local register loops."""
import struct
import unittest

from msm5xxx_emulator.detection.register_access import RegisterAccess
from msm5xxx_emulator.detection.fact_register_polls import register_polls


class RegisterPollTests(unittest.TestCase):
    def test_carry_exit_through_timeout(self):
        # Load via literal, shift bit 5 into C, exit if set, count down and retry.
        image = struct.pack('<8HI', 0x4803, 0x8801, 0x0989, 0xd201,
                            0x3a01, 0xd1fa, 0x4770, 0, 0x03000110)
        poll, = register_polls(image)
        self.assertEqual((poll.read.address, poll.read.pc, poll.branch,
                          poll.mask, poll.comparison, poll.value),
                         (0x03000110, 2, 6, 32, '==', 32))

    def test_arm_mask_compare(self):
        # ldr r1,[r0] / and r1,r1,#12 / cmp r1,#8 / bne start / bx lr
        image = struct.pack('<5I', 0xe5901000, 0xe201100c, 0xe3510008,
                            0x1afffffb, 0xe12fff1e)
        read = RegisterAccess(0, 'arm', 0x04800020, 4, 'read')
        poll, = register_polls(image, [read])
        self.assertEqual((poll.mask, poll.comparison, poll.value), (12, '==', 8))

    def test_payload_and_unrelated_counter_are_not_a_poll(self):
        read = RegisterAccess(0, 'thumb', 0x03000200, 1, 'read')
        # A guarded store rejoins the counter before the back edge.
        image = struct.pack('<7H', 0x7801, 0x2900, 0xd000, 0x7019,
                            0x3a01, 0xd1f9, 0x4770)
        self.assertEqual(register_polls(image, [read]), ())

    def test_reload_jumps_to_shared_header(self):
        # cmp r2,#0 / beq exit / ldrh r2,[r0] / lsls r2,r2,#20 / b header
        image = struct.pack('<6H', 0x2a00, 0xd002, 0x8802, 0x0512, 0xe7fa, 0x4770)
        read = RegisterAccess(4, 'thumb', 0x03000110, 2, 'read')
        poll, = register_polls(image, [read])
        self.assertEqual((poll.branch, poll.mask, poll.value), (2, 0xfff, 0))

    def test_reused_base_with_preloaded_mask(self):
        # strb r1,[r0] / movs r2,#16 / ldrb r1,[r0,#1] / tst r1,r2 / beq load
        image = struct.pack('<6H', 0x7001, 0x2210, 0x7841, 0x4211, 0xd0fc, 0x4770)
        store = RegisterAccess(0, 'thumb', 0x03000110, 1, 'write')
        poll, = register_polls(image, [store])
        self.assertEqual((poll.read.address, poll.mask, poll.value), (0x03000111, 16, 16))

    def test_second_predicate_after_early_exit(self):
        # Low bit set exits. Otherwise jump around bx lr and retry while bit 1 is set.
        image = struct.pack('<7H', 0x7801, 0x084a, 0xd300, 0x4770,
                            0x088a, 0xd2f9, 0x4770)
        read = RegisterAccess(0, 'thumb', 0x03000100, 1, 'read')
        self.assertEqual([(p.mask, p.value) for p in register_polls(image, [read])],
                         [(1, 1), (2, 0)])

    def test_dispatch_before_reload_does_not_split_the_exit_mask(self):
        # An event drain conditionally services a source before reloading.
        image = struct.pack('<7H', 0x084a, 0xd300, 0x7011, 0x7801,
                            0x2900, 0xd1f9, 0x4770)
        read = RegisterAccess(6, 'thumb', 0x03000200, 1, 'read')
        poll, = register_polls(image, [read])
        self.assertEqual((poll.branch, poll.mask, poll.value), (10, 255, 0))

    def test_consecutive_samples_share_retry_label(self):
        # ldrh / lsls #27 / lsrs #30 / bne retry / ldrh / lsls #29 / bmi retry
        image = struct.pack('<8H', 0x8801, 0x06c9, 0x0f89, 0xd1fb,
                            0x8801, 0x0749, 0xd4f8, 0x4770)
        reads = [RegisterAccess(at, 'thumb', 0x03000100, 2, 'read') for at in (0, 8)]
        self.assertEqual([(p.mask, p.value) for p in register_polls(image, reads)],
                         [(0x18, 0), (4, 0)])

    def test_shared_forward_dispatch_is_not_a_retry(self):
        # Two branches around a store lead to the same event-register reload.
        image = struct.pack('<9H', 0x084a, 0xd302, 0x2800, 0xd000, 0x7011,
                            0x7801, 0x2900, 0xd1f7, 0x4770)
        read = RegisterAccess(10, 'thumb', 0x03000200, 1, 'read')
        poll, = register_polls(image, [read])
        self.assertEqual((poll.branch, poll.mask, poll.value), (14, 255, 0))
