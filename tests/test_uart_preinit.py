"""A bounded source excerpt proves the pre-init UART contract, not a boot image."""
import unittest
from msm5xxx_emulator.detection.devices.uart_console import find_uart_console_profile
from msm5xxx_emulator.detection.devices.uart_console.legacy_simple import find_preinit_fifo_profile
from msm5xxx_emulator.detection.devices.uart_console.projection import qemu_uart_console_property

# SPH-N300 VB21 18c86aa91b89: supplied bytes [0xe38, 0xf98).
SOURCE = bytes.fromhex("""
90b407480179090907d20027054a01211170177004792309fad390bcf7460000
b007000300060003f0b5424e822030818020308100273781b7803f4931803180
3e490f703e4931803180b78037803d4c27713d4ac0251571af21117210731920
20703a4b1f703a4b022018730820187330221a7310221a731a73d02018732022
1a731a7374201870324a40201073fff7b7ff3771377027712b4a1571b2211172
7d2010731c222270284b1f701f731e221a72284a1773264b34221a70ff221a71
30221a7310221a731a7320221a731a7301261e7304221a731b4a157111721073
1c202070194b1f701f731e221a72194a1773174b34221a70ff221a7130221a73
10221a731a7320221a731a731e7304221a731149d00208801879400808d3301c
0e4a191c0b7a107017700b795b08f9d2f0bd0000400700037f03000050070003
7d030000e0070003d0070003c0070003b0070003a00700032007000300060003
""")

class UARTPreinitTests(unittest.TestCase):
    def test_complete_initializer_selects_fifo(self):
        profile, reason = find_uart_console_profile(SOURCE)
        self.assertEqual(reason, 'accepted')
        self.assertEqual((profile['primary_entry'], profile['init_entry']), (0, 40))
        self.assertEqual(profile['layout'], 'register-lsr')
        self.assertEqual(qemu_uart_console_property(profile, len(SOURCE)),
                         ('experimental-uart-register-file=30007ac', None))
        profile['fifo_address'] += 4
        self.assertEqual(qemu_uart_console_property(profile, len(SOURCE)),
                         (None, 'inconsistent-register-aliases'))

    def test_incomplete_or_ambiguous_source_does_not_bind(self):
        for offset in (4, 32, 142, SOURCE.index(bytes.fromhex('b221')), 280 + 13):
            with self.subTest(offset=offset):
                changed=bytearray(SOURCE);changed[offset] ^= 1
                self.assertIsNone(find_preinit_fifo_profile(bytes(changed))[0])
        self.assertIsNone(find_preinit_fifo_profile(SOURCE[:-4])[0])
        self.assertEqual(find_preinit_fifo_profile(SOURCE + SOURCE),
                         (None, 'console-preinit-fifo-ambiguous'))
