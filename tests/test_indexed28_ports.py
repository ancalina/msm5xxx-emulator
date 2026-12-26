"""Exact window transactions and byte-controller LCD wiring."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from msm5xxx_emulator.detection.registry import device_domain

origin = device_domain('display.indexed28_writer')._window_origin

class Indexed28PortsTests(unittest.TestCase):
    def test_source_window_origin_requires_matching_bounds_cursor_and_ports(self):
        for command, data, y in ((0x28000000, 0x28000100, 0),
                                 (0x30000000, 0x30000100, 80)):
            writes = tuple(item for index, value in enumerate((0, 239, y, y + 319))
                           for item in ((command, 0x210 + index), (data, value)))
            cursor = ((command, 0x200), (data, 0), (command, 0x201), (data, y))
            self.assertEqual(origin(writes, cursor, 240, 320, command, data), (0, y))
            self.assertIsNone(origin(writes, cursor[:-1] + ((data, y + 1),),
                                     240, 320, command, data))
            self.assertIsNone(origin(writes, cursor, 239, 320, command, data))
            self.assertIsNone(origin(writes, cursor, 240, 320, command, data + 2))
            self.assertIsNone(origin(writes[:-1] + ((data, 512),), cursor,
                                     240, 320, command, data))

    def test_native_byte_wiring_preserves_default_and_rejects_unknown_apertures(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'ports.c'
            binary = Path(directory) / 'ports'
            source.write_text('''#include <assert.h>
#include "msm5xxx-boot-lcd-ports.h"
int main(void) {
 assert(msm5xxx_boot_byte_lcd_valid(0));
 assert(msm5xxx_boot_byte_lcd_valid(0x30000100));
 assert(msm5xxx_boot_byte_lcd_valid(0x30000080));
 assert(msm5xxx_boot_byte_lcd_port(0x30000080, false) == 0x30000000);
 assert(msm5xxx_boot_byte_lcd_port(0x30000080, true) == 0x30000080);
 assert(!msm5xxx_boot_byte_lcd_valid(0x30040000));
 assert(msm5xxx_boot_byte_lcd_port(0, false) == 0x28000000);
 assert(msm5xxx_boot_byte_lcd_port(0, true) == 0x28000100);
 assert(msm5xxx_boot_byte_lcd_port(0x30000100, false) == 0x30000000);
 assert(msm5xxx_boot_byte_lcd_port(0x30000100, true) == 0x30000100);
 return 0;
}
''')
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-I', str(root / 'native/qemu'), str(source), '-o', str(binary)], check=True)
            subprocess.run([str(binary)], check=True)
