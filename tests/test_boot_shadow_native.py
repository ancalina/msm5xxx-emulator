from pathlib import Path
import subprocess
import tempfile
import unittest

from test_protected_nor_native import function


class BootShadowNativeTest(unittest.TestCase):
    def test_writable_shadow_and_bounds(self):
        source = (Path(__file__).resolve().parents[1] /
                  'native/qemu/msm5xxx-poc-boot-shadow.c').read_text()
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define BOOT_SHADOW_SIZE 0x3000
#define BOOT_SHADOW_EXTENDED 0x4000
#define BOOT_SHADOW_RAM 2
#define MEMTX_OK 0
#define MEMTX_DECODE_ERROR 1
#define OBJECT(s) (s)
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef int MemTxAttrs;
typedef struct { const uint8_t *boot_source; uint8_t data[BOOT_SHADOW_EXTENDED];
                 uint8_t written[BOOT_SHADOW_EXTENDED]; int mode; unsigned size; } MSM5xxxBootShadow;
typedef struct { MSM5xxxBootShadow *shadow; } MSM5xxxPOCMachineState;
static MSM5xxxBootShadow *boot_shadow_state(MSM5xxxPOCMachineState *s, bool create)
{ (void)create; return s->shadow; }
''' + '\n'.join(function(source, name) for name in (
            'boot_shadow_read', 'boot_shadow_write', 'boot_shadow_reset')) + r'''
int main(void) {
    uint8_t boot[BOOT_SHADOW_EXTENDED] = { 0x12, 0x34, 0x56, 0x78 };
    MSM5xxxBootShadow shadow = { .boot_source = boot, .mode = BOOT_SHADOW_RAM, .size = BOOT_SHADOW_SIZE };
    MSM5xxxPOCMachineState machine = { .shadow = &shadow };
    uint64_t value = 0;
    assert(boot_shadow_read(&shadow, 0, &value, 4, 0) == MEMTX_OK);
    assert(value == 0x78563412);
    assert(boot_shadow_write(&shadow, 1, 0xbbaa, 2, 0) == MEMTX_OK);
    assert(boot_shadow_read(&shadow, 0, &value, 4, 0) == MEMTX_OK);
    assert(value == 0x78bbaa12 && boot[1] == 0x34 && boot[2] == 0x56);
    assert(boot_shadow_write(&shadow, BOOT_SHADOW_SIZE - 1, 0, 2, 0) == MEMTX_DECODE_ERROR);
    assert(boot_shadow_read(&shadow, BOOT_SHADOW_SIZE, &value, 1, 0) == MEMTX_DECODE_ERROR);
    shadow.size = BOOT_SHADOW_EXTENDED;
    boot[BOOT_SHADOW_SIZE] = 0x23;
    assert(boot_shadow_read(&shadow, BOOT_SHADOW_SIZE, &value, 4, 0) == MEMTX_OK && value == 0x23);
    assert(boot_shadow_write(&shadow, BOOT_SHADOW_SIZE, 1, 1, 0) == MEMTX_OK);
    assert(boot_shadow_write(&shadow, BOOT_SHADOW_EXTENDED, 1, 1, 0) == MEMTX_DECODE_ERROR);
    boot_shadow_reset(&machine);
    assert(boot_shadow_read(&shadow, BOOT_SHADOW_SIZE, &value, 1, 0) == MEMTX_OK && value == 0x23);
    assert(boot_shadow_read(&shadow, 0, &value, 4, 0) == MEMTX_OK);
    assert(value == 0x78563412);
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(code)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-parameter', str(path / 'test.c'),
                            '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)
