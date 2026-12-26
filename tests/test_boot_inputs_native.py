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
typedef struct { unsigned size; hwaddr base; } MemoryRegion;
typedef struct MSM5xxxBootInputs MSM5xxxBootInputs;
typedef struct { MemoryRegion region; MSM5xxxBootInputs *inputs; unsigned kind; } BootInputPort;
struct MSM5xxxBootInputs {
    BootInputPort ports[12];
    MemoryRegion page_buffer;
    uint32_t gpio[3], controller[12], auxiliary[0x280 / 4], mode;
    uint32_t bus_output, pin_output[3], timing[0x8c / 4], static_config, bank_timing[12];
    uint32_t bus_control[9], pin_masks[4];
};
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define QEMU_BUILD_BUG_ON(e) _Static_assert(!(e), "table length")
#define memory_region_init_ram(mr, owner, name, length, err) ((mr)->size = (length))
#define memory_region_init_io(mr, owner, ops, arg, name, length) ((mr)->size = (length))
#define memory_region_add_subregion_overlap(sys, addr, mr, pri) ((mr)->base = (addr))
typedef struct { MSM5xxxBootInputs *inputs; } MSM5xxxPOCMachineState;
static MSM5xxxBootInputs *boot_inputs_state(MSM5xxxPOCMachineState *s, bool create)
{ (void)create; return s->inputs; }
''' + source[source.index('#define BOOT_INPUT_GPIO'):source.index('typedef struct')] + '\n'.join(
            function(source, name) for name in (
            'boot_inputs_register', 'boot_inputs_read', 'boot_inputs_write',
            'boot_inputs_reset', 'boot_inputs_init')) + r'''
int main(void) {
    MSM5xxxBootInputs inputs = {0};
    MSM5xxxPOCMachineState machine = { .inputs = &inputs };
    BootInputPort gpio = { .inputs = &inputs, .kind = 0 };
    BootInputPort strap = { .inputs = &inputs, .kind = 1 };
    BootInputPort status = { .inputs = &inputs, .kind = 2 };
    BootInputPort ctrl = { .inputs = &inputs, .kind = 3 };
    BootInputPort aux = { .inputs = &inputs, .kind = 4 };
    BootInputPort output = { .inputs = &inputs, .kind = 5 };
    BootInputPort pins = { .inputs = &inputs, .kind = 6 };
    BootInputPort timing = { .inputs = &inputs, .kind = 7 };
    BootInputPort config = { .inputs = &inputs, .kind = 8 };
    BootInputPort bank = { .inputs = &inputs, .kind = 9 };
    BootInputPort bus = { .inputs = &inputs, .kind = 10 };
    BootInputPort masks = { .inputs = &inputs, .kind = 11 };
    uint64_t value = 0;
    boot_inputs_init(&machine);
    assert(!inputs.page_buffer.size && !inputs.ports[4].region.size);
    inputs.mode = BOOT_PAGE_BUFFER | BOOT_DRAM_CONTROL;
    boot_inputs_init(&machine);
    assert(inputs.page_buffer.base == 0x64000000 && inputs.page_buffer.size == 0x210);
    assert(inputs.ports[4].region.base == 0x63800000 && inputs.ports[4].region.size == 0x280);
    assert(!inputs.ports[3].region.size && !inputs.ports[5].region.size);
    inputs.mode = BOOT_STATIC_CONFIG;
    boot_inputs_init(&machine);
    assert(inputs.ports[10].region.base == 0x60000000 && !inputs.ports[11].region.size);
    inputs.mode |= BOOT_PIN_MASKS;
    boot_inputs_init(&machine);
    assert(inputs.ports[11].region.base == 0x88008030 && inputs.ports[11].region.size == 16);
    assert(boot_inputs_write(&bus, 8, 0x11223344, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&bus, 8, &value, 1, 0) == MEMTX_OK && value == 0x44);
    assert(boot_inputs_write(&bus, 0x14, 1, 1, 0) == MEMTX_OK);
    assert(boot_inputs_write(&bus, 0x20, 7, 2, 0) == MEMTX_OK);
    assert(boot_inputs_write(&bus, 0x20, 7, 4, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_write(&bus, 0x18, 7, 4, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_write(&timing, 0x28, 7, 1, 0) == MEMTX_OK);
    assert(boot_inputs_write(&timing, 0x29, 7, 1, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_write(&timing, 0x88, 7, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&timing, 0x54, &value, 1, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_write(&masks, 12, 0xf123, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&masks, 12, &value, 4, 0) == MEMTX_OK && value == 0xf123);
    assert(boot_inputs_write(&masks, 12, 0, 2, 0) == MEMTX_DECODE_ERROR);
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
    unsigned offsets[] = { 0x20, 0x24, 0x28, 0x30, 0x58, 0x100, 0x124,
                           0x140, 0x164, 0x200, 0x228, 0x24c, 0x274 };
    unsigned gaps[] = { 4, 0x1c, 0x2c, 0x5c, 0x108, 0x180, 0x218, 0x278, 0x280 };
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(*offsets); i++) {
        assert(boot_inputs_write(&aux, offsets[i], i + 1, 4, 0) == MEMTX_OK);
    }
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(*offsets); i++) {
        assert(boot_inputs_read(&aux, offsets[i], &value, 4, 0) == MEMTX_OK && value == i + 1);
    }
    for (unsigned i = 0; i < sizeof(gaps) / sizeof(*gaps); i++) {
        assert(boot_inputs_write(&aux, gaps[i], 1, 4, 0) == MEMTX_DECODE_ERROR);
        assert(boot_inputs_read(&aux, gaps[i], &value, 4, 0) == MEMTX_DECODE_ERROR);
    }
    assert(boot_inputs_write(&aux, 0x22, 0x1234, 2, 0) == MEMTX_OK);
    assert(boot_inputs_read(&aux, 0x20, &value, 4, 0) == MEMTX_OK && value == 0x12340001);
    assert(boot_inputs_write(&aux, 0x23, 1, 2, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_write(&output, 0, 17, 4, 0) == MEMTX_OK);
    assert(boot_inputs_write(&pins, 8, 7, 4, 0) == MEMTX_OK);
    assert(boot_inputs_write(&pins, 4, 7, 4, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_write(&timing, 8, 123, 4, 0) == MEMTX_OK);
    assert(boot_inputs_write(&config, 0, 4, 2, 0) == MEMTX_OK);
    assert(boot_inputs_write(&config, 0, 0, 4, 0) == MEMTX_DECODE_ERROR);
    assert(boot_inputs_read(&config, 0, &value, 2, 0) == MEMTX_OK && value == 4);
    assert(inputs.bus_output == 17 && inputs.pin_output[2] == 7 && inputs.timing[2] == 123);
    assert(boot_inputs_write(&bank, 0x2c, 0x55, 4, 0) == MEMTX_OK);
    assert(boot_inputs_read(&bank, 0x2c, &value, 4, 0) == MEMTX_OK && value == 0x55);
    assert(boot_inputs_read(&bank, 0x30, &value, 4, 0) == MEMTX_DECODE_ERROR);
    boot_inputs_reset(&machine);
    assert(inputs.bank_timing[11] == 0);
    assert(!inputs.pin_masks[3] && !inputs.timing[0x88 / 4] && !inputs.bus_control[8]);
    assert(!(inputs.bus_output | inputs.pin_output[2] | inputs.timing[2] | inputs.static_config));
    assert(boot_inputs_read(&aux, 0x20, &value, 4, 0) == MEMTX_OK && value == 0);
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
