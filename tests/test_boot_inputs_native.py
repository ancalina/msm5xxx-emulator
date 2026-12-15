from pathlib import Path
import subprocess
import tempfile
import unittest

from test_protected_nor_native import function


class BootInputsNativeTest(unittest.TestCase):
    def test_reset_inputs_and_controller_latches(self):
        source = (Path(__file__).resolve().parents[1] /
                  'native/qemu/msm5xxx-poc-boot-inputs.c').read_text()
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define MEMTX_OK 0
#define MEMTX_DECODE_ERROR 1
#define OBJECT(s) (s)
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef int MemTxAttrs;
typedef struct MSM5xxxBootInputs {
    uint32_t gpio[3], controller[12], auxiliary[3], mode;
} MSM5xxxBootInputs;
typedef struct { MSM5xxxBootInputs *inputs; unsigned kind; } BootInputPort;
typedef struct { MSM5xxxBootInputs *inputs; } MSM5xxxPOCMachineState;
static MSM5xxxBootInputs *boot_inputs_state(MSM5xxxPOCMachineState *s, bool create)
{ (void)create; return s->inputs; }
''' + '\n'.join(function(source, name) for name in (
            'boot_inputs_register', 'boot_inputs_read', 'boot_inputs_write',
            'boot_inputs_reset')) + r'''
int main(void) {
    MSM5xxxBootInputs inputs = {0};
    MSM5xxxPOCMachineState machine = { .inputs = &inputs };
    BootInputPort gpio = { .inputs = &inputs, .kind = 0 };
    BootInputPort strap = { .inputs = &inputs, .kind = 1 };
    BootInputPort status = { .inputs = &inputs, .kind = 2 };
    BootInputPort ctrl = { .inputs = &inputs, .kind = 3 };
    BootInputPort aux = { .inputs = &inputs, .kind = 4 };
    uint64_t value = 0;
    assert(boot_inputs_read(&gpio, 0x40, &value, 2, 0) == MEMTX_OK && value == 0x200);
    assert(boot_inputs_read(&gpio, 0x44, &value, 4, 0) == MEMTX_OK && value == 0x200);
    assert(boot_inputs_read(&gpio, 0x50, &value, 4, 0) == MEMTX_OK && value == 0x1f);
    assert(boot_inputs_write(&gpio, 0x50, 0, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&gpio, 0x50, &value, 4, 0) == MEMTX_OK && value == 0x1f);
    assert(boot_inputs_read(&strap, 0, &value, 4, 0) == MEMTX_OK && value == 0);
    assert(boot_inputs_read(&status, 0, &value, 4, 0) == MEMTX_OK && value == 0x10);
    assert(boot_inputs_write(&status, 0, 0, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&status, 0, &value, 4, 0) == MEMTX_OK && value == 0x10);
    assert(boot_inputs_write(&gpio, 0, 0x12345678, 4, 0) == MEMTX_OK);
    assert(boot_inputs_write(&gpio, 2, 0xabcd, 2, 0) == MEMTX_OK);
    assert(boot_inputs_read(&gpio, 0, &value, 4, 0) == MEMTX_OK && value == 0xabcd5678);
    assert(boot_inputs_write(&ctrl, 0x2c, 1, 4, 0) == MEMTX_OK);
    assert(boot_inputs_write(&aux, 8, 7, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&ctrl, 0x10, &value, 4, 0) == MEMTX_DECODE_ERROR);
    boot_inputs_reset(&machine);
    assert(boot_inputs_read(&ctrl, 0x2c, &value, 4, 0) == MEMTX_OK && value == 0);
    assert(boot_inputs_read(&aux, 8, &value, 4, 0) == MEMTX_OK && value == 0);
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(code)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-parameter', str(path / 'test.c'),
                            '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)
