"""Synthetic single-wire card traffic and local test-card records."""
from pathlib import Path
from types import SimpleNamespace
import struct
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.core.board_inputs import board_properties
from msm5xxx_emulator.detection.devices.input.uim import find_uim_input
from msm5xxx_emulator.devices.uim import prepare_card, validate_profile


class UIMTest(unittest.TestCase):
    def test_second_uart_requires_both_gpio_outputs(self):
        layout = SimpleNamespace(uart_secondary=SimpleNamespace(base=0x03000e8c))
        image = bytearray(196)
        # Synthetic Thumb driver with MR2 written through r7, data in r2,
        # followed by two GPIO descriptor writes using r5 as the base.
        code = [0x4f27, 0x223e, 0x3f30, 0x703a, 0x46c0, 0x46c0,
                0x4d25, 0x2640, 0x8ba9, 0x4331, 0x83a9, 0x8ba9, 0x692a, 0x8011]
        code += [0x46c0] * 6
        code += [0x89a9, 0x2301, 0x025b, 0x4399, 0x81a9, 0x89a9, 0x682a, 0x8011]
        struct.pack_into(f'<{len(code)}H', image, 0, *code)
        struct.pack_into('<II', image, 160, 0x03000ec0, 0x01008000)
        self.assertIsNone(find_uim_input(image, None, True))
        for present in (False, True):
            pin = find_uim_input(image, layout, present)
            self.assertIsNotNone(pin)
            self.assertEqual(board_properties([pin]), ['uim-card=' + ('on' if present else 'off')])
        for pos in (2, 14, 44, 160):
            image[pos] ^= 1
            self.assertIsNone(find_uim_input(image, layout, True))
            image[pos] ^= 1

    def test_card_state_and_range_checks(self):
        for invalid in ({'uim_sid': True}, {'uim_nid': 65536}, {'uim_pin': '１２３４'},
                        {'uim_mdn': '12'}, {'uim_sms': 'abc'}, {'uim_phonebook': 'bad'},
                        {'uim_phonebook': 'a|1\n' * 17}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_profile(invalid)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            card = prepare_card(root, {'uim_pin': '1111'})
            data = bytearray(card.read_bytes())
            self.assertEqual(data[13:33], bytes(20))  # No assigned identity.
            data[12] = 0
            data[49:52] = b'ABC'
            card.write_bytes(data)
            prepare_card(root, {'uim_pin': '1111', 'uim_sid': 9, 'uim_sms': '0301'})
            data = card.read_bytes()
            self.assertEqual(data[12], 0)
            self.assertEqual(data[49:52], b'ABC')
            self.assertEqual(data[561:563], b'\x03\x01')
            other = prepare_card(root, {})
            self.assertNotEqual(other, card)
            self.assertEqual(other.read_bytes()[49:52], b'\xff' * 3)
            self.assertEqual(prepare_card(root, {'uim_pin': '1111'}), card)
            self.assertEqual(card.read_bytes()[12], 0)
            self.assertEqual(card.read_bytes()[49:52], b'ABC')
            card.write_bytes(b'truncated')
            with self.assertRaises(ValueError):
                prepare_card(root, {})
            self.assertEqual(card.read_bytes(), b'truncated')

    def test_t0_file_access_pin_and_record_updates(self):
        root = Path(__file__).resolve().parents[1] / 'native/qemu'
        harness = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "msm5xxx-uim.h"
static MSM5xxxUIM card;
static uint8_t r[MSM5XXX_UIM_REPLY_MAX];
static unsigned saves;
static bool store(void *p, const MSM5xxxUIMImage *image) {
    (void)p; (void)image;
    saves++;
    return true;
}
static void header(int ins, int p1, int p2, int n, int len) {
    uint8_t cmd[] = {0xa0, ins, p1, p2, n};
    for (int i = 0; i < 5; ++i)
        assert(msm5xxx_uim_tx(&card, cmd[i], r) == (i == 4 ? (size_t)len : 0));
    if (len != 2) assert(r[0] == ins);
}
static void sw(unsigned code) { assert(r[0] == code >> 8 && r[1] == (code & 255)); }
static void select_file(unsigned id, unsigned result) {
    header(0xa4, 0, 0, 2, 1);
    assert(!msm5xxx_uim_tx(&card, id >> 8, r));
    assert(msm5xxx_uim_tx(&card, id, r) == 2);
    sw(result);
}
static void verify(int digit, unsigned result) {
    header(0x20, 0, 1, 8, 1);
    for (int i = 0; i < 8; ++i)
        assert(msm5xxx_uim_tx(&card, i < 4 ? digit : 0xff, r) == (i == 7 ? 2 : 0));
    sw(result);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *in = fopen(argv[1], "rb");
    assert(in && fread(&card.image, sizeof(card.image), 1, in) == 1);
    assert(fgetc(in) == EOF); fclose(in);
    card.save = store;
    assert(msm5xxx_uim_reset(&card, r) == 2 && r[0] == 0x3b && r[1] == 0);
    select_file(0x2fe2, 0x9f0f);
    header(0xc0, 0, 0, 15, 18); assert(r[9] == 0x0f);
    header(0xb0, 0, 0, 10, 13);
    assert(!card.verified && r[1] == 0xff && r[10] == 0xff && r[11] == 0x90);
    select_file(0x6f22, 0x9404);
    select_file(0x7f25, 0x9f16);
    header(0xc0, 0, 0, 22, 25);
    assert(r[5] == 0x7f && r[6] == 0x25 && r[16] == 13 && r[19] == 0x83 && r[23] == 0x90);
    select_file(0x6f22, 0x9f0f);
    header(0xb0, 0, 0, 10, 2); sw(0x9804);
    verify('2', 0x9804); verify('1', 0x9000);
    header(0xb0, 0, 0, 10, 13);
    assert(r[8] & 0x80);
    header(0xb0, 0, 9, 2, 2); sw(0x9402);
    select_file(0x6f46, 0x9f0f);
    header(0xb0, 0, 0, 1, 4); assert(r[1] == 0 && r[2] == 0x90);
    select_file(0x6f36, 0x9f0f);
    header(0xb0, 0, 0, 1, 4); assert(r[1] == 0 && r[2] == 0x90);
    select_file(0x6f21, 0x9f0f);
    header(0xb2, 2, 4, 2, 2); sw(0x9402);
    header(0xb2, 0, 2, 2, 5);
    header(0xb2, 0, 2, 2, 5);
    select_file(0x6f28, 0x9f0f);
    header(0xb2, 1, 4, 5, 8);
    assert(r[1] == 12 && r[3] == 34 && r[6] == 0x90);
    select_file(0x6f44, 0x9f0f);
    header(0xb2, 1, 4, 11, 14); assert(r[1] == 10 && r[2] == 0x11);
    select_file(0x6f3c, 0x9f0f);
    header(0xb2, 1, 4, 255, 258); assert(r[1] == 3 && r[256] == 0x90);
    select_file(0x7f10, 0x9f16);
    select_file(0x6f3a, 0x9f0f);
    header(0xc0, 0, 0, 15, 18); assert(r[14] == 1 && r[15] == 32);
    header(0xb2, 1, 4, 32, 35); assert(r[1] == 'A' && r[21] == 0x21);
    header(0xdc, 2, 4, 32, 1);
    for (int i = 0; i < 32; ++i) assert(msm5xxx_uim_tx(&card, 0x55, r) == (i == 31 ? 2 : 0));
    sw(0x9000); assert(saves == 3);
    header(0xb2, 2, 4, 32, 35); assert(r[1] == 0x55);
    header(0xb2, 0, 3, 32, 35); assert(r[1] == 'A');
    header(0xb2, 0, 2, 32, 35); assert(r[1] == 0x55);
    header(0xb2, 0, 4, 32, 35); assert(r[1] == 0x55);
    header(0xb2, 17, 4, 32, 2); sw(0x9402);
    header(0xde, 0, 0, 8, 1);
    for (int i = 0; i < 8; ++i) assert(msm5xxx_uim_tx(&card, 0, r) == (i == 7 ? 2 : 0));
    sw(0x9000);
    header(0x88, 0, 0, 16, 2); sw(0x6d00);
    msm5xxx_uim_reset(&card, r);
    verify('3', 0x9804); verify('3', 0x9804); verify('3', 0x9840);
    msm5xxx_uim_reset(&card, r); verify('1', 0x9840);
    assert(!card.verified);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            card = prepare_card(tmp, {'uim_pin': '1111', 'uim_mdn': '1' * 10,
                                     'uim_imsi': '1' * 15, 'uim_min': '1' * 10,
                                     'uim_sid': 12, 'uim_nid': 34,
                                     'uim_phonebook': 'A|123', 'uim_sms': '03'})
            (tmp / 'check.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-I', root, tmp / 'check.c', root / 'msm5xxx-uim.c',
                            root / 'msm5xxx-uart.c', '-o', tmp / 'check'], check=True)
            subprocess.run([tmp / 'check', card], check=True)
