"""Exercise byte GPIO matrices through the common wire-sensing model."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from native_source import read_native_source


def _function(source, name):
    match = re.search(r"^(?:static )?[^\n;{]*\b" + re.escape(name) + r"\s*\(", source, re.M)
    if match is None:
        raise AssertionError(f"native function missing: {name}")
    brace = source.index("{", match.end())
    depth = 0
    for index in range(brace, len(source)):
        depth += (source[index] == "{") - (source[index] == "}")
        if depth == 0:
            return source[match.start():index + 1] + "\n"
    raise AssertionError(f"native function is incomplete: {name}")


class MatrixGpioNativeTests(unittest.TestCase):
    def test_row_latches_and_direction_share_halfword_model(self):
        source = read_native_source(Path(__file__).resolve().parents[1] /
                                    "native/qemu/msm5xxx-poc.c")
        functions = "\n".join(_function(source, "msm5xxx_poc_" + name) for name in (
            "matrix_wire_control_register", "matrix_wire_outputs_enabled",
            "matrix_wire_sense", "matrix_gpio_read"))
        harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#define MSM5XXX_POC_MSM_BASE 0x03000000
#define MSM5XXX_POC_MSM_SIZE 0x1000
#define MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW UINT8_MAX
typedef uint64_t hwaddr;
typedef struct {
    uint32_t matrix_input_address, matrix_input_wire_port[3];
    uint32_t matrix_input_wire_control[3];
    uint32_t matrix_input_rows, matrix_input_no_key, matrix_input_row;
    uint32_t matrix_input_sense, matrix_input_sideband_mask;
    uint32_t matrix_input_active_reads, matrix_input_rejections;
    uint16_t matrix_input_wire_mask[3];
    bool matrix_input_wire_decoder;
    bool matrix_contact_input_enabled;
    uint32_t matrix_contact_input_address, matrix_contact_input_mask;
    uint8_t matrix_input_wire_row_map[8];
    uint32_t matrix_input_wire_row_map_enabled;
    uint32_t matrix_input_wire_sense_bitmap_enabled;
    bool matrix_input_pressed;
} MSM5xxxPOCMachineState;
static uint8_t backing[0x1000];
static uint64_t msm5xxx_poc_halfword_backing_read(
        MSM5xxxPOCMachineState *s, hwaddr offset, unsigned size)
{
    (void)s;
    assert(size == 1 || size == 2);
    return backing[offset] | (size == 2 ? (uint64_t)backing[offset + 1] << 8 : 0);
}
static uint16_t msm5xxx_poc_matrix_wire_backing_read(
        MSM5xxxPOCMachineState *s, uint32_t address)
{
    return msm5xxx_poc_halfword_backing_read(
        s, address - MSM5XXX_POC_MSM_BASE, 2);
}
""" + functions + r"""
int main(void) {
    MSM5xxxPOCMachineState s = {0};
    const unsigned ports[] = {0x660, 0x660, 0x660, 0x664, 0x664, 0x668, 0x668};
    const unsigned bits[] = {1, 2, 0x80, 1, 0x80, 1, 0x80};
    s.matrix_input_address = 0x03000694;
    s.matrix_input_rows = 7;
    s.matrix_input_no_key = 15;
    s.matrix_input_wire_port[0] = 0x03000660;
    s.matrix_input_wire_mask[0] = 0x83;
    s.matrix_input_wire_control[0] = 0x0300066c;
    s.matrix_input_wire_port[1] = 0x03000664;
    s.matrix_input_wire_mask[1] = 0x81;
    s.matrix_input_wire_control[1] = 0x03000670;
    s.matrix_input_wire_port[2] = 0x03000668;
    s.matrix_input_wire_mask[2] = 0x81;
    s.matrix_input_wire_control[2] = 0x03000674;
    backing[0x694] = 0xa0;
    backing[0x660] = 0xff; backing[0x664] = 0xff; backing[0x668] = 0xff;
    backing[0x66c] = 0x83; backing[0x670] = 0x81; backing[0x674] = 0x81;
    s.matrix_input_pressed = true;
    for (unsigned row = 0; row < 7; row++) {
        s.matrix_input_row = row;
        for (unsigned column = 0; column < 4; column++) {
            s.matrix_input_sense = 15 ^ (1U << column);
            assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xaf);
            backing[ports[row]] &= ~bits[row];
            assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) ==
                   (0xa0 | s.matrix_input_sense));
            backing[ports[row]] |= bits[row];
        }
    }
    /* An input pin leaves the guest's sense-register backing unchanged. */
    backing[0x660] &= ~1U;
    backing[0x66c] &= ~1U;
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xa0);
    backing[0x66c] |= 1U;
    /* The independent contact remains readable without any row drive. */
    s.matrix_input_sideband_mask = 0x10;
    s.matrix_input_row = UINT8_MAX;
    s.matrix_input_pressed = false;
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xbf);
    s.matrix_input_pressed = true;
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xaf);
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0x1001, 1) == 0);
    return 0;
}
"""
        self.assertNotIn("get_pc", functions)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gpio.c"
            path.write_text(harness)
            executable = Path(directory) / "gpio"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            str(path), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
