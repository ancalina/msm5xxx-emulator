"""Synthetic register-timer tests for the native REX IRQ model."""
from native_source import read_native_source
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

from test_matrix_wires_native import _function


@unittest.skipUnless(shutil.which(os.environ.get("CC", "cc")), "C compiler unavailable")
class RexTimerIrqNativeTests(unittest.TestCase):
    def test_timer_expiry_raises_pending_without_an_idle_pc(self):
        source = read_native_source(Path(__file__).resolve().parents[1] /
                                   "native/qemu/msm5xxx-poc.c")
        function = _function(source, "msm5xxx_poc_rex_irq_tick")
        program = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#define QEMU_CLOCK_VIRTUAL 0
typedef struct {
    bool rex_irq_armed, rex_irq_c80, rex_irq_route_active;
    uint16_t rex_irq_pending[3], rex_irq_mask;
    uint64_t rex_irq_interval, rex_irq_next, rex_irq_ticks;
} MSM5xxxPOCMachineState;
static uint64_t now_ns;
static unsigned updates, schedules;
static uint64_t qemu_clock_get_ns(int clock) { (void)clock; return now_ns; }
static void msm5xxx_poc_rex_static_gate(MSM5xxxPOCMachineState *s) { (void)s; }
static void msm5xxx_poc_rex_irq_schedule(MSM5xxxPOCMachineState *s)
{ (void)s; schedules++; }
static void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s) { (void)s; }
static void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s)
{ (void)s; updates++; }
""" + function + r"""
int main(void)
{
    MSM5xxxPOCMachineState s = {0};
    s.rex_irq_armed = true;
    s.rex_irq_mask = 0x0200;
    s.rex_irq_interval = 5000000;
    now_ns = 20000000;
    msm5xxx_poc_rex_irq_tick(&s);
    assert(s.rex_irq_pending[0] == 0x0200);
    assert(s.rex_irq_ticks == 1 && s.rex_irq_next == 25000000);
    assert(updates == 1 && schedules == 0);
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="rex-timer-irq-") as directory:
            root = Path(directory)
            (root / "test.c").write_text(program)
            compiled = subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O1",
                "-Wall", "-Wextra", "-Werror", str(root / "test.c"), "-o", str(root / "test")],
                capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(root / "test")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
