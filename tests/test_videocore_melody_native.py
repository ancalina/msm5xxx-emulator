import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-videocore.c'

HARNESS = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define VC_MELODY_DEFAULT_MS 1000
static uint32_t ldl_be_p(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}
%s
int main(int argc, char **argv)
{
    static uint8_t data[4096];
    for (int i = 1; i < argc; i++) {
        size_t size = 0;
        for (const char *p = argv[i]; *p; p += 2) {
            unsigned byte;
            sscanf(p, "%%2x", &byte);
            data[size++] = byte;
        }
        printf("%%u\n", vc_melody_ms(data, size));
    }
    return 0;
}
'''


def chunk(name: bytes, body: bytes) -> bytes:
    return name + struct.pack('>I', len(body)) + body


def melody(sequence: bytes, form: int = 2, unit: int = 2) -> bytes:
    track = bytes((form, 0, unit, unit)) + bytes(16) + chunk(b'Mtsu', b'\xf0\x01\xf7') + chunk(b'Mtsq', sequence)
    return chunk(b'MMMD', chunk(b'CNTI', bytes(5)) + chunk(b'MTR\x05', track) + bytes(2))


@unittest.skipUnless(shutil.which('gcc'), 'needs gcc')
class VideocoreMelodyTests(unittest.TestCase):
    def test_melody_lasts_until_its_end_mark(self) -> None:
        end = b'\x00\xff\x2f\x00'
        # Two-byte delay, notes with and without velocity, controls, a system
        # message and an empty event: 200 + 10 + 5 ticks.
        full = (b'\x81\x48\x90\x3c\x40\x81\x00' b'\x0a\x80\x3c\x05' b'\x00\xb0\x07\x64' b'\x00\xc0\x01'
                b'\x00\xe0\x00\x40' b'\x00\xf0\x02\x43\xf7' b'\x05\xff\x00') + end
        cases = [
            (melody(full), 215 * 4),
            (melody(b'\x0a\xff\x2f\x00', unit=0x10), 100),
            (melody(full, form=1), 1000),     # compressed
            (melody(full[:-4]), 1000),        # no end mark
            (melody(full)[:60], 1000),        # cut short
            (melody(b'\x01\x90'), 1000),      # event without its data
            (b'MMMD', 1000),
            (b'RIFF' + bytes(40), 1000),
        ]
        source = SOURCE.read_text(encoding='utf-8')
        code = re.search(r'static uint32_t vc_smaf_number\(.*?(?=/\* Every started melody)', source, re.S).group(0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'melody.c'
            program = Path(tmp) / ('melody.exe' if os.name == 'nt' else 'melody')
            path.write_text(HARNESS % code, encoding='utf-8')
            subprocess.run(['gcc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-o', str(program), str(path)],
                           check=True, capture_output=True, text=True)
            result = subprocess.run([str(program), *(data.hex() for data, _ in cases)],
                                    check=True, capture_output=True, text=True)
        self.assertEqual([int(line) for line in result.stdout.split()], [ms for _, ms in cases])


if __name__ == '__main__':
    unittest.main()
