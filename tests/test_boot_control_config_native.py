"""Reset configuration registers enforce widths and proven readback."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_protected_nor_native import function


class BootControlConfigNativeTest(unittest.TestCase):
    def test_output_widths_read_fault_and_reset(self):
        source = (Path(__file__).resolve().parents[1] /
                  'native/qemu/msm5xxx-boot-control.c').read_text()
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef int MemTxAttrs;
#define MEMTX_OK 0
#define MEMTX_DECODE_ERROR 1
typedef struct { uint32_t value; unsigned width; bool readable; bool byte_write;
                 const uint32_t *status_source; } MSM5xxxBootControlRegister;
typedef struct { MSM5xxxBootControlRegister registers[16]; } MSM5xxxBootControl;
''' + '\n'.join(function(source, name) for name in (
            'boot_control_read', 'boot_control_write', 'boot_control_reset')) + r'''
int main(void) {
    MSM5xxxBootControl control = {0};
    MSM5xxxBootControlRegister *word = &control.registers[0];
    MSM5xxxBootControlRegister *byte = &control.registers[1];
    MSM5xxxBootControlRegister *status = &control.registers[2];
    uint64_t value = 0xdeadbeef;
    word->width = 4;
    byte->width = 1;
    assert(boot_control_read(word, 0, &value, 4, 0) == MEMTX_DECODE_ERROR);
    assert(value == 0xdeadbeef);
    assert(boot_control_write(word, 0, 0x11111, 4, 0) == MEMTX_OK);
    assert(word->value == 0x11111);
    assert(boot_control_write(word, 0, 0, 2, 0) == MEMTX_DECODE_ERROR);
    assert(boot_control_write(word, 1, 0, 4, 0) == MEMTX_DECODE_ERROR);
    assert(word->value == 0x11111);
    word->readable = true;
    assert(boot_control_read(word, 0, &value, 4, 0) == MEMTX_OK);
    assert(value == 0x11111);
    assert(boot_control_read(word, 0, &value, 2, 0) == MEMTX_DECODE_ERROR);
    word->byte_write = true;
    assert(boot_control_write(word, 0, 0x66, 1, 0) == MEMTX_OK);
    assert(word->value == 0x11166);
    assert(boot_control_write(word, 1, 0x77, 1, 0) == MEMTX_DECODE_ERROR);
    assert(boot_control_write(byte, 0, 0, 1, 0) == MEMTX_OK);
    assert(boot_control_write(byte, 0, 1, 4, 0) == MEMTX_DECODE_ERROR);
    status->width = 1;
    status->readable = true;
    status->status_source = &byte->value;
    assert(boot_control_read(status, 0, &value, 1, 0) == MEMTX_OK && value == 0);
    assert(boot_control_write(byte, 0, 1, 1, 0) == MEMTX_OK);
    assert(boot_control_read(status, 0, &value, 1, 0) == MEMTX_OK && value == 1);
    boot_control_reset(&control);
    assert(word->value == 0 && word->width == 4);
    assert(boot_control_read(word, 0, &value, 4, 0) == MEMTX_OK && value == 0);
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(code)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra',
                            '-Wno-unused-parameter', '-Werror',
                            str(path / 'test.c'), '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)
