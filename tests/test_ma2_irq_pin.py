"""Polled MA2 interrupt request: property checks and the active-low level."""
from pathlib import Path
import subprocess
import tempfile
import unittest

HARNESS = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef struct { bool rejected, pending; } MA2;
typedef struct { void *cpu; bool audio_ma2; int audio_core_lock; MA2 ma2_audio; } MSM5xxxPOCMachineState;
typedef MSM5xxxPOCMachineState Object;
typedef int Error, ObjectClass;
#define MSM5XXX_POC_MACHINE(o) (o)
#define MSM5XXX_POC_MSM_BASE UINT32_C(0x03000000)
#define error_setg(errp, ...) (failures++)
#define error_fatal (*(Error **)NULL)
#define qemu_mutex_lock(l) (++*(l))
#define qemu_mutex_unlock(l) (--*(l))
#define msm5xxx_ma2_rejected(a) ((a)->rejected)
#define msm5xxx_ma2_irq_pending(a) ((a)->pending)
#define object_class_property_add_str(...) ((void)0)
#define g_strdup strdup
#define g_strdup_printf(...) NULL
static int failures, attached;
static bool (*level)(void *);
static int qemu_strtou64(const char *s, const char **end, int base, uint64_t *value) {
    *value = strtoull(s, (char **)end, base);
    return *end == s ? -EINVAL : 0;
}
static void msm5xxx_poc_gpio_pad_attach_pin(MSM5xxxPOCMachineState *s, uint32_t address, uint32_t mask, bool active_high,
                                            void *sync, bool (*read)(void *), void *opaque, Error **errp) {
    assert(address == 0x03000670 && mask == 2 && !active_high && !sync && opaque == s);
    level = read;
    attached++;
}
''', r'''
int main(void) {
    MSM5xxxPOCMachineState machine = { 0 };
    const char *bad[] = { "", "3000670", "3000670:", "3000670:0", "3000670:3", "3000670:100", "3000670:2:1", "300065f:2",
                          "3000780:2" };
    machine.audio_ma2 = true;
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) irq_pin_set(&machine, bad[i], NULL);
    assert(failures == sizeof(bad) / sizeof(*bad));
    irq_pin_init(&machine);
    assert(!attached);
    irq_pin_set(&machine, "3000670:2", NULL);
    machine.cpu = &machine;
    irq_pin_set(&machine, "3000670:4", NULL);
    assert(failures == sizeof(bad) / sizeof(*bad) + 1);
    irq_pin_init(&machine);
    assert(attached == 1 && !level(&machine));
    machine.ma2_audio.pending = true;
    assert(level(&machine));
    machine.ma2_audio.rejected = true;
    assert(!level(&machine) && !machine.audio_core_lock);
    machine.audio_ma2 = false;
    irq_pin_init(&machine);
    assert(attached == 1);
    return 0;
}
'''


class Ma2IrqPinTests(unittest.TestCase):
    def test_property_and_level(self):
        native = Path(__file__).resolve().parents[1] / 'native/qemu'
        source = (native / 'msm5xxx-poc-ma2-irq-pin.c').read_text()
        logic = source[source.index('static struct {'):source.index('static MSM5xxxPOCBlock')]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(HARNESS[0] + logic + HARNESS[1])
            subprocess.run(['cc', '-std=gnu11', '-Wno-unused-function', str(path / 'test.c'), '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)


if __name__ == '__main__':
    unittest.main()
