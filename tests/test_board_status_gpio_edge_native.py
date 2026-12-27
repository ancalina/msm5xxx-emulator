"""Run the native GPIO latch of a board contact with small guest register banks."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_matrix_gpio_native import _function

HARNESS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#define MSM5XXX_POC_MSM_BASE 0x03000000
typedef struct {
    bool ma5_irq_configured;
    uint32_t board_status_input_address;
    uint8_t rex_irq_backing[0x40];
    uint16_t ma5_gpio_pending[3];
    unsigned updates;
} MSM5xxxPOCMachineState;
static uint64_t msm5xxx_poc_backing_read(const uint8_t *b, uint64_t at, unsigned size)
{
    assert(size == 2);
    return b[at] | b[at + 1] << 8;
}
static void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s) { s->updates++; }
%s
int main(void)
{
    MSM5xxxPOCMachineState s = {true, 0x03000720};
    s.rex_irq_backing[0x24] = 0x08;                    /* pin 3 enabled, falling */
    msm5xxx_poc_board_status_gpio_edge(&s, 0x3a, 0x32);
    assert(s.ma5_gpio_pending[0] == 0x08 && s.updates == 1);
    s.ma5_gpio_pending[0] = 0;
    msm5xxx_poc_board_status_gpio_edge(&s, 0x32, 0x3a); /* wrong direction */
    msm5xxx_poc_board_status_gpio_edge(&s, 0x3a, 0x3a); /* no change */
    msm5xxx_poc_board_status_gpio_edge(&s, 0x3a, 0x1a); /* pin 5 is not enabled */
    assert(!s.ma5_gpio_pending[0]);
    s.rex_irq_backing[0x30] = 0x08;                    /* now rising */
    msm5xxx_poc_board_status_gpio_edge(&s, 0x32, 0x3a);
    assert(s.ma5_gpio_pending[0] == 0x08 && !s.ma5_gpio_pending[1] && !s.ma5_gpio_pending[2]);
    s.ma5_gpio_pending[0] = 0;
    s.board_status_input_address = 0x0300072c;         /* another register */
    msm5xxx_poc_board_status_gpio_edge(&s, 0x32, 0x3a);
    s.board_status_input_address = 0x03000720;
    s.ma5_irq_configured = false;
    msm5xxx_poc_board_status_gpio_edge(&s, 0x32, 0x3a);
    assert(!s.ma5_gpio_pending[0]);
    return 0;
}
'''


class BoardStatusGpioEdgeTests(unittest.TestCase):
    def test_enabled_edges_latch_their_pin(self):
        source = (Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-input.c').read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'edge.c'
            path.write_text(HARNESS.replace('%s', _function(source, 'msm5xxx_poc_board_status_gpio_edge')))
            subprocess.run(['cc', '-std=c11', '-Wall', '-Werror', str(path), '-o', str(path.with_suffix(''))], check=True)
            subprocess.run([str(path.with_suffix(''))], check=True)


if __name__ == '__main__':
    unittest.main()
