"""Synthetic electrical and resource tests for the native matrix wiring."""
from native_source import read_native_source
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.detection.devices.input.transport_projection.contacts import (
    qemu_matrix_contact_property,
    qemu_halfword_wire_property,
)

SOURCE = Path(__file__).resolve().parents[1] / "native/qemu/msm5xxx-poc.c"
INPUT_SOURCE = Path(__file__).resolve().parents[1] / "native/qemu/msm5xxx-poc-input.c"


def _function(source, name):
    match = re.search(
        r"^(?:static\s+)?(?:(?:bool|void|int|unsigned|"
        r"uint(?:8|16|32|64)_t)\s+|char\s*\*\s*)" +
        re.escape(name) + r"\s*\(", source, re.M)
    if match is None:
        raise AssertionError(f"native function missing: {name}")
    brace = source.index("{", match.end())
    depth = 0
    for index in range(brace, len(source)):
        depth += (source[index] == "{") - (source[index] == "}")
        if depth == 0:
            return source[match.start():index + 1] + "\n"
    raise AssertionError(f"native function is incomplete: {name}")


class MatrixWireProjectionTests(unittest.TestCase):
    def test_emits_only_register_layout(self):
        self.assertEqual(qemu_halfword_wire_property(
            [0x03000724], [0x3a13]),
            "matrix-halfword-wires=3000724:3a13:0:0")
        self.assertEqual(qemu_halfword_wire_property(
            [0x03000660, 0x03000664], [0x7, 0x38], five_columns=True),
            "matrix-halfword-five-wires=3000660:7:3000664:38")
        self.assertEqual(qemu_halfword_wire_property(
            [0x03000728, 0x03000724], [0x1f, 0x4000],
            five_columns=True, row_wire_order=[0, 1, 2, 3, 5, 4],
            senses=[30, 29, 27, 23]),
            "matrix-halfword-five-wires=3000728:1f:3000724:4000:453210:68800000")
        self.assertEqual(qemu_matrix_contact_property(0x0300072c),
                         "matrix-contact-input=300072c:10:10")
        self.assertIsNone(qemu_matrix_contact_property(0x80))


@unittest.skipUnless(shutil.which(os.environ.get("CC", "cc")), "C compiler unavailable")
class MatrixWireNativeTests(unittest.TestCase):
    def test_scanner_sites_can_precede_the_wire_properties(self):
        source = read_native_source(INPUT_SOURCE)
        setter = _function(source, "msm5xxx_poc_set_matrix_halfword_wire_sites")
        program = r"""
#include <assert.h>
#include <glib.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
typedef struct {
    void *cpu;
    bool matrix_input_wires;
    bool matrix_input_gpio;
    unsigned matrix_input_wire_pc_site_count;
    uint32_t matrix_input_wire_pc_sites[8];
} MSM5xxxPOCMachineState;
typedef MSM5xxxPOCMachineState Object;
typedef gchar Error;
#define MSM5XXX_POC_MACHINE(object) ((MSM5xxxPOCMachineState *)(object))
static int qemu_strtou64(const char *value, const char **end, int base,
                         uint64_t *result)
{
    char *tail;
    unsigned long long parsed = strtoull(value, &tail, base);
    if (tail == value) return -1;
    *end = tail;
    *result = parsed;
    return 0;
}
static void error_setg(Error **errp, const char *message)
{ if (errp) *errp = g_strdup(message); }
""" + setter + r"""
int main(void)
{
    MSM5xxxPOCMachineState state = {0};
    Error *error = NULL;
    msm5xxx_poc_set_matrix_halfword_wire_sites(
        (Object *)&state, "1000:2000", &error);
    assert(!error);
    assert(state.matrix_input_wire_pc_site_count == 2);
    assert(state.matrix_input_wire_pc_sites[0] == 0x1000);
    assert(state.matrix_input_wire_pc_sites[1] == 0x2000);
    state.matrix_input_wires = true;
    assert(state.matrix_input_wires && !state.matrix_input_gpio);
    assert(state.matrix_input_wire_pc_site_count == 2);
    msm5xxx_poc_set_matrix_halfword_wire_sites(
        (Object *)&(MSM5xxxPOCMachineState){0}, "1000:1000", &error);
    assert(error);
    g_free(error);
    error = NULL;
    msm5xxx_poc_set_matrix_halfword_wire_sites(
        (Object *)&(MSM5xxxPOCMachineState){0}, "1001:2000", &error);
    assert(error);
    g_free(error);
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "check.c").write_text(program)
            flags = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "--libs", "glib-2.0"], text=True))
            subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall",
                            "-Wextra", "-Werror", str(path / "check.c"),
                            "-o", str(path / "check"), *flags], check=True)
            subprocess.run([str(path / "check")], check=True)

    def test_electrical_contacts_and_independent_gpio_owners(self):
        source = read_native_source(SOURCE)
        sensing = "\n".join(_function(source, "msm5xxx_poc_" + name) for name in (
            "matrix_wire_register",
            "matrix_wire_registers", "matrix_wire_complete_rows",
            "matrix_wire_third_port_valid",
            "matrix_wire_board_status_descriptor_valid",
            "matrix_wire_backing_read", "matrix_wire_board_shared", "matrix_halfword_backing_read",
            "matrix_wire_control_register", "matrix_wire_registers_valid",
            "matrix_wire_outputs_enabled", "matrix_wire_read_site",
            "matrix_wire_sense",
            "matrix_wire_boot_contact_shared"))
        conflicts = _function(source, "msm5xxx_poc_matrix_wires_conflict")
        writing = _function(source, "msm5xxx_poc_matrix_halfword_write")
        fields = sorted(set(re.findall(r"s->(\w+)", sensing + conflicts)) |
                        {"boot_contact_pc", "gpio_ready_bit21"})
        declarations = "\n".join(
            ("uint8_t " if field == "matrix_input_wire_row_map" else
             "uint16_t " if field == "matrix_input_wire_mask" else "uint32_t ") +
            field + ("[3]" if field in ("matrix_input_wire_port",
                                         "matrix_input_wire_mask", "matrix_input_wire_control") else
                     "[8]" if field == "matrix_input_wire_pc_sites" else
                     "[8]" if field == "matrix_input_wire_row_map" else "") + ";"
            for field in fields)
        size = re.search(r"^#define MSM5XXX_POC_EEPROM_GPIO_SIZE\s+(.+)$", source, re.M).group(1)
        program = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define MSM5XXX_POC_MSM_BASE 0x03000000
#define MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW UINT8_MAX
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
typedef uint32_t hwaddr;
""" + "#define MSM5XXX_POC_EEPROM_GPIO_SIZE " + size + "\n" + \
            "typedef struct {\n" + declarations + "\n} MSM5xxxPOCMachineState;\n" + r"""
static bool msm5xxx_poc_matrix_wires_conflict(MSM5xxxPOCMachineState *s);
static uint8_t backing[0x1000];
static unsigned last_write_offset;
static void msm5xxx_poc_board_status_input_write(MSM5xxxPOCMachineState *s,
        uint32_t offset, uint64_t value, unsigned size)
{ (void)offset; (void)size; s->board_status_input_backing =
    (value & ~s->board_status_input_mask) |
    (s->board_status_input_backing & s->board_status_input_mask); }
static void msm5xxx_poc_halfword_backing_write(MSM5xxxPOCMachineState *s,
        uint32_t offset, uint64_t value, unsigned size)
{ (void)s; (void)value; assert(size == 2); last_write_offset = offset; }
static uint64_t msm5xxx_poc_halfword_backing_read(MSM5xxxPOCMachineState *s,
                                                uint32_t offset, unsigned size)
{ (void)s; assert(size == 2); return backing[offset] | backing[offset + 1] << 8; }
static void output(unsigned offset, uint16_t value)
{ backing[offset] = value; backing[offset + 1] = value >> 8; }
""" + sensing + conflicts + writing + r"""
static MSM5xxxPOCMachineState matrix(void)
{
    MSM5xxxPOCMachineState s = {0};
    s.matrix_input_wires = true;
    s.matrix_input_rows = 6;
    s.matrix_input_no_key = 0xf;
    s.matrix_input_address = 0x0300072c;
    s.matrix_input_wire_port[0] = 0x03000720;
    s.matrix_input_wire_mask[0] = 0x0e00;
    s.matrix_input_wire_port[1] = 0x03000728;
    s.matrix_input_wire_mask[1] = 0x000e;
    return s;
}
static MSM5xxxPOCMachineState matrix660(void)
{
    MSM5xxxPOCMachineState s = {0};
    s.matrix_input_wires = true;
    s.matrix_input_rows = 6;
    s.matrix_input_no_key = 0xf;
    s.matrix_input_address = 0x0300066c;
    s.matrix_input_wire_port[0] = 0x03000660;
    s.matrix_input_wire_mask[0] = 0x0007;
    s.matrix_input_wire_port[1] = 0x03000664;
    s.matrix_input_wire_mask[1] = 0x0038;
    return s;
}
static MSM5xxxPOCMachineState matrix660_driven(void)
{
    MSM5xxxPOCMachineState s = matrix660();
    s.matrix_input_wire_sense_override = 0x0300066c;
    s.matrix_input_wire_control[0] = 0x03000670;
    s.matrix_input_wire_control[1] = 0x03000674;
    output(0x670, 0x7); output(0x674, 0x38);
    return s;
}
int main(void)
{
    const unsigned senses[] = {14, 13, 11, 7};
    const unsigned ports[] = {0x720, 0x720, 0x720, 0x728, 0x728, 0x728};
    const unsigned bits[] = {9, 10, 11, 1, 2, 3};
    MSM5xxxPOCMachineState s = matrix();
    uint16_t value;
    {
        MSM5xxxPOCMachineState gated = matrix660();
        assert(msm5xxx_poc_matrix_wire_read_site(&gated, 0x3000));
        gated.matrix_input_wire_pc_site_count = 2;
        gated.matrix_input_wire_pc_sites[0] = 0x1000;
        gated.matrix_input_wire_pc_sites[1] = 0x2000;
        assert(msm5xxx_poc_matrix_wire_read_site(&gated, 0x1000));
        assert(msm5xxx_poc_matrix_wire_read_site(&gated, 0x2000));
        assert(!msm5xxx_poc_matrix_wire_read_site(&gated, 0x3000));
    }
    {
        MSM5xxxPOCMachineState rows = {0};
        rows.matrix_input_rows = 6;
        rows.matrix_input_wire_mask[2] = 0x80;
        msm5xxx_poc_matrix_wire_complete_rows(&rows);
        assert(rows.matrix_input_rows == 7);
        rows.matrix_input_gpio = true;
        msm5xxx_poc_matrix_wire_complete_rows(&rows);
        assert(rows.matrix_input_rows == 7);
    }
    {
        MSM5xxxPOCMachineState three = {0};
        three.matrix_input_wires = true;
        three.matrix_input_address = 0x0300072c;
        three.matrix_input_rows = 7;
        three.matrix_input_wire_port[0] = 0x03000728;
        three.matrix_input_wire_mask[0] = 0x3;
        three.matrix_input_wire_port[1] = 0x03000724;
        three.matrix_input_wire_mask[1] = 0x18;
        three.matrix_input_wire_port[2] = 0x03000720;
        three.matrix_input_wire_mask[2] = 0xe0;
        assert(msm5xxx_poc_matrix_wire_third_port_valid(&three));
        three.matrix_input_wire_port[2] = 0x03000728;
        three.matrix_input_wire_mask[2] = 1;
        assert(!msm5xxx_poc_matrix_wire_third_port_valid(&three));
        three.matrix_input_wire_port[2] = 0x03000660;
        three.matrix_input_wire_mask[2] = 0x20;
        assert(!msm5xxx_poc_matrix_wire_third_port_valid(&three));
        three.matrix_input_gpio = true;
        three.matrix_input_address = 0x03000694;
        three.matrix_input_wire_port[0] = 0x0300066c;
        three.matrix_input_wire_mask[0] = 0x62;
        three.matrix_input_wire_port[1] = 0x03000668;
        three.matrix_input_wire_mask[1] = 0x6;
        three.matrix_input_wire_port[2] = 0x03000664;
        three.matrix_input_wire_mask[2] = 0x80;
        assert(msm5xxx_poc_matrix_wire_third_port_valid(&three));
    }
    {
        MSM5xxxPOCMachineState status = {0};
        status.matrix_input_wires = true;
        status.matrix_input_address = 0x0300072c;
        status.matrix_input_wire_port[0] = 0x03000720;
        status.matrix_input_wire_mask[0] = 0x20;
        status.board_status_input_enabled = true;
        status.board_status_input_address = 0x03000720;
        status.board_status_input_mask = 0x10;
        status.board_status_input_descriptor = 0x010005bc;
        assert(msm5xxx_poc_matrix_wire_board_status_descriptor_valid(
            &status, 0x01000000, 0x02000000));
        status.board_status_input_mask = 0x20;
        assert(!msm5xxx_poc_matrix_wire_board_status_descriptor_valid(
            &status, 0x01000000, 0x02000000));
    }
    {
        MSM5xxxPOCMachineState before_drive = matrix660();
        before_drive.matrix_input_wire_control[0] = 0x03000670;
        before_drive.matrix_input_wire_control[1] = 0x03000674;
        before_drive.matrix_input_pressed = true;
        before_drive.matrix_input_row = 0;
        before_drive.matrix_input_sense = 14;
        output(0x66c, 0xa5f8);
        assert(!msm5xxx_poc_matrix_wire_outputs_enabled(&before_drive));
        assert(msm5xxx_poc_matrix_wire_sense(&before_drive, 0xa5f8, &value));
        assert(value == 0xa5f8);
    }
    {
        MSM5xxxPOCMachineState source_proved_latch = matrix660();
        source_proved_latch.matrix_input_wire_port[0] = 0x03000660;
        source_proved_latch.matrix_input_wire_mask[0] = 0x20;
        source_proved_latch.matrix_input_wire_port[1] = 0x03000668;
        source_proved_latch.matrix_input_wire_mask[1] = 0x1f;
        source_proved_latch.matrix_input_pressed = true;
        source_proved_latch.matrix_input_row = 0;
        source_proved_latch.matrix_input_sense = 14;
        output(0x660, 0xffdf); output(0x668, 0xffff);
        output(0x66c, 0xa5f8);
        assert(msm5xxx_poc_matrix_wire_outputs_enabled(&source_proved_latch));
        assert(msm5xxx_poc_matrix_wire_sense(&source_proved_latch, 0xa5f8,
                                             &value));
        assert(value == 0xa5fe);
        source_proved_latch.matrix_input_pressed = false;
        assert(msm5xxx_poc_matrix_wire_sense(&source_proved_latch, 0xa5f8,
                                             &value));
        assert(value == 0xa5ff);
    }
    {
        /* A single latch drives five active-low columns. All low is the
         * presence test. Each subsequent low pin selects just one column. */
        MSM5xxxPOCMachineState scan = {0};
        scan.matrix_input_wires = true;
        scan.matrix_input_no_key = 31;
        scan.matrix_input_rows = 5;
        scan.matrix_input_wire_port[0] = 0x03000728;
        scan.matrix_input_wire_mask[0] = 31;
        scan.matrix_input_address = msm5xxx_poc_matrix_wire_registers(
            scan.matrix_input_wire_port[0], 0);
        assert(scan.matrix_input_address == 0x0300072c);
        for (unsigned column = 0; column < 5; column++) {
            scan.matrix_input_row = column;
            scan.matrix_input_pressed = true;
            for (unsigned row = 0; row < 5; row++) {
                scan.matrix_input_sense = 31 ^ (1u << row);
                output(0x728, 0);
                assert(msm5xxx_poc_matrix_wire_sense(&scan, 0xa5e0, &value));
                assert(value == (0xa5e0 | scan.matrix_input_sense));
                for (unsigned i = 0; i < 5; i++) {
                    output(0x728, 31 ^ (1u << i));
                    assert(msm5xxx_poc_matrix_wire_sense(&scan, 0xa5e0, &value));
                    assert(value == (i == column ?
                        (0xa5e0 | scan.matrix_input_sense) : 0xa5ff));
                }
            }
            scan.matrix_input_pressed = false;
            output(0x728, 0);
            assert(msm5xxx_poc_matrix_wire_sense(&scan, 0xa5e0, &value));
            assert(value == 0xa5ff);
        }
    }
    {
        MSM5xxxPOCMachineState five = matrix660_driven();
        five.matrix_input_no_key = 0x1f;
        five.matrix_input_pressed = true;
        five.matrix_input_row = 0;
        five.matrix_input_sense = 15;
        five.matrix_contact_input_enabled = true;
        five.matrix_contact_input_address = 0x0300066c;
        five.matrix_contact_input_mask = 0x10;
        five.matrix_input_sideband_mask = 0x10;
        output(0x66c, 0xa5ff); output(0x670, 0x7); output(0x674, 0x38);
        output(0x660, 0xfffe);
        assert(msm5xxx_poc_matrix_wire_sense(&five, 0xa5ff, &value));
        assert(value == 0xa5ef);
        five.matrix_input_row = UINT8_MAX;
        output(0x660, 0xffff);
        assert(msm5xxx_poc_matrix_wire_sense(&five, 0xa5ff, &value));
        assert(value == 0xa5ef);
    }
    {
        MSM5xxxPOCMachineState mode = matrix660();
        assert(msm5xxx_poc_matrix_wire_registers_valid(&mode));
        mode.matrix_input_wire_sense_override = 0x03000670;
        assert(!msm5xxx_poc_matrix_wire_registers_valid(&mode));
        mode.matrix_input_wire_control[0] = 0x03000670;
        mode.matrix_input_wire_control[1] = 0x03000674;
        assert(msm5xxx_poc_matrix_wire_registers_valid(&mode));
        output(0x66c, 0xffff); output(0x670, 0); output(0x674, 0xffff);
        assert(!msm5xxx_poc_matrix_wire_outputs_enabled(&mode));
        output(0x670, mode.matrix_input_wire_mask[0]);
        assert(msm5xxx_poc_matrix_wire_outputs_enabled(&mode));
        mode.matrix_input_wire_control[1]++;
        assert(!msm5xxx_poc_matrix_wire_registers_valid(&mode));
        mode.matrix_input_wire_control[1]--;
        mode.matrix_input_wire_port[1] = 0;
        assert(!msm5xxx_poc_matrix_wire_registers_valid(&mode));
        mode.matrix_input_wire_control[1] = 0;
        assert(msm5xxx_poc_matrix_wire_registers_valid(&mode));
        mode.matrix_input_wires = false;
        assert(!msm5xxx_poc_matrix_wire_registers_valid(&mode));
        mode.matrix_input_wires = true;
        mode.matrix_input_wire_port[0] = 0x03000674;
        mode.matrix_input_wire_control[0] = 0x03000664;
        mode.matrix_input_wire_mask[0] = 1;
        mode.matrix_input_wire_mask[1] = 0;
        mode.matrix_input_rows = 1;
        mode.matrix_input_row = 0;
        mode.matrix_input_pressed = true;
        mode.matrix_input_sense = 14;
        assert(msm5xxx_poc_matrix_wire_registers_valid(&mode));
        output(0x674, 1); output(0x664, 0);
        assert(msm5xxx_poc_matrix_wire_sense(&mode, 0xffff, &value));
        assert(value == 0xfffe);
        output(0x664, 1);
        assert(msm5xxx_poc_matrix_wire_sense(&mode, 0xffff, &value));
        assert(value == 0xffff);
        memset(backing, 0, sizeof(backing));
    }
    {
        MSM5xxxPOCMachineState mode = matrix660();
        mode.matrix_input_wire_mask[0] = 0x4200;
        mode.matrix_input_wire_mask[1] = 0x6412;
        mode.matrix_input_wire_control[0] = 0x0300066c;
        mode.matrix_input_wire_control[1] = 0x03000670;
        /* Real reset GPIO readback, before the keypad enables its first row. */
        output(0x66c, 0x49f7); output(0x670, 0x6d12);
        assert(!msm5xxx_poc_matrix_wire_outputs_enabled(&mode));
        output(0x66c, 0x49f7 | 0x4200);
        assert(msm5xxx_poc_matrix_wire_outputs_enabled(&mode));
        for (unsigned bank = 0; bank < 2; bank++) {
            unsigned address = bank ? 0x670 : 0x66c;
            unsigned mask = mode.matrix_input_wire_mask[bank];
            for (unsigned bit = 1; bit <= 0x8000; bit <<= 1) {
                if (!(mask & bit)) { continue; }
                output(address, (uint16_t)~bit);
                assert(!msm5xxx_poc_matrix_wire_outputs_enabled(&mode));
                output(address, 0xffff);
            }
        }
        mode.matrix_input_wire_port[0] = 0x03000674;
        mode.matrix_input_wire_mask[0] = 0x401f;
        mode.matrix_input_wire_mask[1] = 0;
        output(0x674, 0);
        assert(msm5xxx_poc_matrix_wire_outputs_enabled(&mode));
    }
    output(0x72c, 0x0e00); output(0x734, 0x000e);
    for (unsigned row = 0; row < 6; row++) {
        for (unsigned column = 0; column < 4; column++) {
            s.matrix_input_pressed = true;
            s.matrix_input_row = row;
            s.matrix_input_sense = senses[column];
            output(0x720, 0xffff); output(0x728, 0xffff);
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c4, &value));
            assert(value == 0xa5cf);
            output(ports[row], (uint16_t)~(1U << bits[row]));
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c4, &value));
            assert(value == (0xa5c0 | senses[column]));
            /* Additional low outputs do not disconnect the held contact. */
            output(0x720, 0); output(0x728, 0);
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c4, &value));
            assert(value == (0xa5c0 | senses[column]));
            s.matrix_input_pressed = false;
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c4, &value));
            assert(value == 0xa5cf);
        }
    }
    /* Three pins carry a line number: zero drives every line, a number releases its own line. */
    {
        MSM5xxxPOCMachineState numbered = s;
        numbered.matrix_input_wire_decoder = true;
        numbered.matrix_input_wire_port[0] = 0x03000728;
        numbered.matrix_input_wire_mask[0] = 7;
        numbered.matrix_input_wire_mask[1] = 0;
        numbered.matrix_input_rows = 3;
        msm5xxx_poc_matrix_wire_complete_rows(&numbered);
        assert(numbered.matrix_input_rows == 7);
        for (unsigned number = 0; number < 8; number++) {
            output(0x728, 0xfff8 | number);
            numbered.matrix_input_pressed = true;
            numbered.matrix_input_row = 4;
            numbered.matrix_input_sense = 13;
            assert(msm5xxx_poc_matrix_wire_sense(&numbered, 0xa5c4, &value));
            assert(value == (number == 5 ? 0xa5cf : 0xa5cd));
            numbered.matrix_input_pressed = false;
            assert(msm5xxx_poc_matrix_wire_sense(&numbered, 0xa5c4, &value));
            assert(value == 0xa5cf);
        }
    }
    /* IDA-confirmed seven-row scan: GPIO724 drives 0x3a13, GPIO72c senses 4 active-low columns. */
    {
        const unsigned row_bits[] = {1, 2, 0x10, 0x200, 0x800, 0x1000, 0x2000};
        MSM5xxxPOCMachineState actual = matrix();
        actual.matrix_input_address = 0x0300072c;
        actual.matrix_input_rows = 7;
        actual.matrix_input_wire_port[0] = 0x03000724;
        actual.matrix_input_wire_mask[0] = 0x3a13;
        actual.matrix_input_wire_port[1] = 0;
        actual.matrix_input_wire_mask[1] = 0;
        output(0x730, 0x3a13);
        for (unsigned row = 0; row < ARRAY_SIZE(row_bits); row++) {
            actual.matrix_input_pressed = true;
            actual.matrix_input_row = row;
            for (unsigned column = 0; column < 4; column++) {
                actual.matrix_input_sense = senses[column];
                output(0x724, 0xffff);
                assert(msm5xxx_poc_matrix_wire_sense(&actual, 0xa5c0, &value));
                assert(value == 0xa5cf);
                output(0x724, (uint16_t)~row_bits[row]);
                assert(msm5xxx_poc_matrix_wire_sense(&actual, 0xa5c0, &value));
                assert(value == (uint16_t)(0xa5c0 | senses[column]));
            }
            actual.matrix_input_pressed = false;
            assert(msm5xxx_poc_matrix_wire_sense(&actual, 0xa5c0, &value));
            assert(value == 0xa5cf);
        }
    }
    /* The source row lookup maps logical rows 4 and 5 onto wires 5 and 4. */
    {
        MSM5xxxPOCMachineState remapped = matrix();
        remapped.matrix_input_no_key = 31;
        remapped.matrix_input_rows = 6;
        remapped.matrix_input_wire_port[0] = 0x03000728;
        remapped.matrix_input_wire_mask[0] = 0x1f;
        remapped.matrix_input_wire_port[1] = 0x03000724;
        remapped.matrix_input_wire_mask[1] = 0x4000;
        remapped.matrix_input_wire_row_map_enabled = true;
        output(0x734, 0x001f); output(0x730, 0x4000);
        const uint8_t row_map[] = {0, 1, 2, 3, 5, 4};
        memcpy(remapped.matrix_input_wire_row_map, row_map, sizeof(row_map));
        remapped.matrix_input_pressed = true;
        remapped.matrix_input_sense = 15;
        remapped.matrix_input_row = 4;
        output(0x728, 0xffff); output(0x724, 0xbfff);
        assert(msm5xxx_poc_matrix_wire_sense(&remapped, 0xa5c0, &value));
        assert(value == 0xa5cf);
        output(0x728, 0xffef); output(0x724, 0xffff);
        assert(msm5xxx_poc_matrix_wire_sense(&remapped, 0xa5e0, &value));
        assert(value == 0xa5ff);
        remapped.matrix_input_row = 5;
        assert(msm5xxx_poc_matrix_wire_sense(&remapped, 0xa5e0, &value));
        assert(value == 0xa5ef);
    }
    /* Both copied seven-row layouts conduct through every active row set. */
    const unsigned table_masks[] = {0x3b03, 0x3a83};
    for (unsigned m = 0; m < ARRAY_SIZE(table_masks); m++) {
        unsigned pins[7], count = 0;
        s = matrix();
        s.matrix_input_rows = 7;
        s.matrix_input_wire_port[0] = 0x03000724;
        s.matrix_input_wire_mask[0] = table_masks[m];
        s.matrix_input_wire_port[1] = s.matrix_input_wire_mask[1] = 0;
        output(0x730, table_masks[m]);
        for (unsigned bit = 0; bit < 16; bit++) {
            if (table_masks[m] & (1U << bit)) { pins[count++] = 1U << bit; }
        }
        assert(count == 7);
        for (unsigned row = 0; row < 7; row++) {
            for (unsigned col = 0; col < 4; col++) {
                s.matrix_input_row = row;
                s.matrix_input_sense = senses[col];
                for (unsigned selected = 0; selected < 128; selected++) {
                    uint16_t latch = 0xffff;
                    for (unsigned i = 0; i < 7; i++) {
                        if (selected & (1U << i)) { latch &= ~pins[i]; }
                    }
                    output(0x724, latch);
                    s.matrix_input_pressed = true;
                    assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c8, &value));
                    assert(value == (0xa5c0 | ((selected & (1U << row)) ? senses[col] : 15)));
                    s.matrix_input_pressed = false;
                    assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c8, &value));
                    assert(value == 0xa5cf);
                }
            }
        }
    }
    s = matrix();
    s.matrix_input_pressed = true; s.matrix_input_row = 6;
    assert(!msm5xxx_poc_matrix_wire_sense(&s, 0, &value));
    s.matrix_input_row = 0; s.matrix_input_sense = 0;
    assert(!msm5xxx_poc_matrix_wire_sense(&s, 0, &value));
    s = matrix();
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.eeprom_gpio_enabled = true;
    s.eeprom_gpio_base = 0x03000720;
    s.eeprom_data_offset = s.eeprom_clock_offset = 0;
    s.eeprom_direction_offset = 0x0c;
    s.eeprom_data_mask = 2; s.eeprom_clock_mask = 1;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.eeprom_data_offset = 0x0c;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.eeprom_data_offset = 0; s.eeprom_clock_offset = 0x0c;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.eeprom_clock_offset = 0; s.eeprom_direction_offset = 1;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix();
    s.board_status_input_enabled = true;
    s.board_status_input_address = 0x03000720; s.board_status_input_mask = 4;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.board_status_input_address++; s.board_status_input_mask = 2;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix(); s.raw_nand_main_enabled = true;
    s.raw_nand_ready_address = 0x03000720; s.raw_nand_ready_mask = 2;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.raw_nand_ready_address++; assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix(); s.small_nand_enabled = true;
    s.small_nand_ready_address = 0x03000720; s.small_nand_ready_mask = 2;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.small_nand_ready_address++; assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix(); s.gpio_ready_bit21 = true;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.experimental_contract_gpio_bit9_low = true;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.matrix_input_wire_mask[0] = 0x100;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix(); s.experimental_contract_gpio_pmic_serial = true;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.matrix_input_wire_mask[0] = 0x100;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix(); s.board_status_input_enabled = true;
    s.board_status_input_address = 0x0300072c; s.board_status_input_mask = 16;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.matrix_contact_input_enabled = true;
    s.matrix_contact_input_mask = 16;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.matrix_contact_input_enabled = false;
    s.board_status_input_mask = 17;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix();
    s.boot_contact_enabled = true;
    s.boot_contact_address = 0x0300072c;
    s.boot_contact_pc = 0x300;
    s.boot_contact_mask = 4;
    s.boot_contact_width = 1;
    assert(msm5xxx_poc_matrix_wire_boot_contact_shared(&s));
    s.matrix_input_pressed = true;
    s.matrix_input_row = 0;
    s.matrix_input_sense = 11;
    output(0x720, (uint16_t)~0x200U);
    output(0x728, 0xffff);
    assert(msm5xxx_poc_matrix_wire_sense(&s, 0x5a0f, &value));
    assert(value == 0x5a0b);
    output(0x720, 0xffff);
    assert(msm5xxx_poc_matrix_wire_sense(&s, 0x5a0f, &value));
    assert(value == 0x5a0f);
    s.boot_contact_pc = 0x100;
    assert(msm5xxx_poc_matrix_wire_boot_contact_shared(&s));
    s.boot_contact_pc = 0x300;
    s.boot_contact_mask = 0x10;
    assert(!msm5xxx_poc_matrix_wire_boot_contact_shared(&s));
    s = matrix();
    s.matrix_contact_input_enabled = true;
    s.matrix_contact_input_address = 0x0300072c;
    s.matrix_contact_input_mask = 0x10;
    s.matrix_contact_input_level = 0x10;
    output(0x72c, 0xa5c0);
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xa5d0);
    s.matrix_input_pressed = true;
    s.matrix_input_row = 2;
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xa5d0);
    s.matrix_input_row = MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW;
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xa5c0);
    s.small_nand_enabled = true;
    s.small_nand_ready_address = 0x0300072c;
    s.small_nand_ready_mask = 0x10;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.matrix_contact_input_enabled = false;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix660_driven();
    s.matrix_contact_input_enabled = true;
    s.matrix_contact_input_address = 0x0300066c;
    s.matrix_contact_input_mask = 0x10;
    s.matrix_contact_input_level = 0x10;
    output(0x66c, 0xa5cf);
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xa5df);
    backing[0x66c] = 0x34; backing[0x66d] = 0x12;
    backing[0x72c] = 0xcd; backing[0x72d] = 0xab;
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0x1234);
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) != 0xabcd);
    msm5xxx_poc_matrix_halfword_write(&s, 0, 0x1234, 2);
    assert(last_write_offset == 0x66c);
    assert(msm5xxx_poc_matrix_wire_registers(0x03000660, 0x03000664) ==
           0x0300066c);
    assert(msm5xxx_poc_matrix_wire_registers(0x03000720, 0x03000728) ==
           0x0300072c);
    assert(msm5xxx_poc_matrix_wire_registers(0x03000660, 0x03000728) == 0);
    const unsigned ports660[] = {0x660, 0x660, 0x660, 0x664, 0x664, 0x664};
    const unsigned bits660[] = {0, 1, 2, 3, 4, 5};
    output(0x670, 0x7); output(0x674, 0x38);
    s.matrix_input_pressed = true;
    for (unsigned row = 0; row < 6; row++) {
        for (unsigned column = 0; column < 4; column++) {
            s.matrix_input_row = row;
            s.matrix_input_sense = senses[column];
            output(0x660, 0xffff); output(0x664, 0xffff);
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0x5a00, &value));
            assert(value == 0x5a0f);
            output(ports660[row], (uint16_t)~(1U << bits660[row]));
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0x5a00, &value));
            assert(value == (0x5a00 | senses[column]));
        }
    }
    s = matrix660_driven();
    msm5xxx_poc_matrix_halfword_write(&s, 0, 0x1234, 2);
    assert(last_write_offset == 0x66c);
    s.board_status_input_enabled = true;
    s.board_status_input_address = 0x0300072c;
    s.board_status_input_mask = 1;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s.board_status_input_address = 0x0300066c;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    output(0x66c, 0xabcd);
    s.board_status_input_backing = 0;
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xabcc);
    s.board_status_input_backing = 1;
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xabcd);
    msm5xxx_poc_matrix_halfword_write(&s, 0, 0x1234, 2);
    assert((s.board_status_input_backing & 1) == 1);
    assert(last_write_offset == 0x66c);
    s.board_status_input_descriptor = 0x100;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    /* A separate bit-4 input shares the register, outside the four columns. */
    s = matrix660_driven();
    s.board_status_input_enabled = true;
    s.board_status_input_address = s.matrix_input_address;
    s.board_status_input_mask = 16;
    s.board_status_input_backing = 16;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    output(0x66c, 0x5a00);
    output(0x660, 0xffff); output(0x664, 0xffff);
    assert(msm5xxx_poc_matrix_wire_sense(&s,
        msm5xxx_poc_matrix_halfword_backing_read(&s,0,2), &value));
    assert(value == 0x5a1f);
    s.matrix_input_pressed = true; s.matrix_input_row = 0; s.matrix_input_sense = 14;
    output(0x660, 0xfffe);
    assert(msm5xxx_poc_matrix_wire_sense(&s,
        msm5xxx_poc_matrix_halfword_backing_read(&s,0,2), &value));
    assert(value == 0x5a1e);
    s.board_status_input_backing = 0;
    assert(msm5xxx_poc_matrix_wire_sense(&s,
        msm5xxx_poc_matrix_halfword_backing_read(&s,0,2), &value));
    assert(value == 0x5a0e);
    s.matrix_input_pressed = false;
    assert(msm5xxx_poc_matrix_wire_sense(&s,
        msm5xxx_poc_matrix_halfword_backing_read(&s,0,2), &value));
    assert(value == 0x5a0f);
    msm5xxx_poc_matrix_halfword_write(&s, 0, 0xffff, 2);
    assert(!(s.board_status_input_backing & 16));
    assert(!(msm5xxx_poc_matrix_halfword_backing_read(&s,0,2) & 16));
    s.board_status_input_mask = 17;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix();
    assert(msm5xxx_poc_matrix_halfword_backing_read(&s, 0, 2) == 0xabcd);
    msm5xxx_poc_matrix_halfword_write(&s, 0, 0x1234, 2);
    assert(last_write_offset == 0x72c);
    /* Five columns share the same row latches, including arbitrary row sets. */
    const unsigned five_senses[] = {30, 29, 27, 23, 15};
    for (unsigned bank = 0; bank < 2; bank++) {
        s = bank ? matrix660_driven() : matrix();
        s.matrix_input_no_key = 31;
        s.matrix_input_pressed = true;
        if (bank) { output(0x670, 0x7); output(0x674, 0x38); }
        else { output(0x72c, 0x0e00); output(0x734, 0x000e); }
        const unsigned *row_ports = bank ? ports660 : ports;
        const unsigned *row_bits = bank ? bits660 : bits;
        for (unsigned row = 0; row < 6; row++) {
            s.matrix_input_row = row;
            for (unsigned column = 0; column < 5; column++) {
                s.matrix_input_sense = five_senses[column];
                for (unsigned selected = 0; selected < 64; selected++) {
                    output(bank ? 0x660 : 0x720, 0xffff);
                    output(bank ? 0x664 : 0x728, 0xffff);
                    for (unsigned other = 0; other < 6; other++) {
                        if (selected & (1U << other)) {
                            unsigned offset = row_ports[other];
                            uint16_t latch = backing[offset] | backing[offset + 1] << 8;
                            output(offset, latch & ~(1U << row_bits[other]));
                        }
                    }
                    assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c2, &value));
                    unsigned low = selected & (1U << row) ? five_senses[column] : 31;
                    assert(value == (0xa5c0 | low));
                }
            }
        }
        for (unsigned sense = 0; sense < 64; sense++) {
            bool valid = false;
            for (unsigned column = 0; column < 5; column++) {
                valid |= sense == five_senses[column];
            }
            s.matrix_input_sense = sense;
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0, &value) == valid);
        }
        s.matrix_contact_input_enabled = true;
        s.matrix_contact_input_mask = 0x10;
        s.board_status_input_enabled = true;
        s.board_status_input_address = s.matrix_input_address;
        s.board_status_input_mask = 16;
        assert(!msm5xxx_poc_matrix_wires_conflict(&s));
        s.board_status_input_mask = 32;
        assert(!msm5xxx_poc_matrix_wires_conflict(&s));
        s.board_status_input_mask = 33;
        assert(msm5xxx_poc_matrix_wires_conflict(&s));
    }

    /* Active-high enable and low fixed drive must both conduct. */
    for (unsigned bank = 0; bank < 3; bank++) {
    s = matrix();
    unsigned enable_port = bank ? 0x674 : 0x734;
    unsigned rows = bank == 2 ? 5 : 6;
    s.matrix_input_wire_port[0] = MSM5XXX_POC_MSM_BASE + enable_port;
    s.matrix_input_wire_port[1] = 0;
    s.matrix_input_wire_mask[0] = bank == 2 ? 0x1f : bank ? 0x401f : 0x21f;
    s.matrix_input_wire_mask[1] = 0;
    s.matrix_input_rows = rows;
    s.matrix_input_no_key = 31;
    s.matrix_input_pressed = true;
    const unsigned enable_bits[] = {1, 2, 4, 8, 16, bank ? 16384 : 512};
    const unsigned active_senses[] = {30, 29, 27, 23, 15};
    assert(msm5xxx_poc_matrix_wire_register(0x03000734) == 0x0300072c);
    for (unsigned enable = 0; enable < 64; enable++) {
        for (unsigned drive = 0; drive < 64; drive++) {
            unsigned enable_word = 0, drive_word = 0;
            for (unsigned row = 0; row < rows; row++) {
                if (enable & (1U << row)) enable_word |= enable_bits[row];
                if (drive & (1U << row)) drive_word |= enable_bits[row];
            }
            output(enable_port, enable_word);
            output(enable_port-12, drive_word);
            for (unsigned row = 0; row < rows; row++) {
                s.matrix_input_row = row;
                for (unsigned col = 0; col < 5; col++) {
                    s.matrix_input_sense = active_senses[col];
                    assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c0, &value));
                    bool conducts = (enable & (1U << row)) && !(drive & (1U << row));
                    assert(value == (0xa5c0 | (conducts ? active_senses[col] : 31)));
                }
            }
            s.matrix_input_pressed = false;
            assert(msm5xxx_poc_matrix_wire_sense(&s, 0xa5c0, &value));
            assert(value == 0xa5df);
            s.matrix_input_pressed = true;
        }
    }
    }
    s.board_status_input_enabled = true;
    s.board_status_input_address = 0x03000668;
    s.board_status_input_mask = 1;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.board_status_input_mask = 0x20;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="matrix-wires-") as temporary:
            path = Path(temporary)
            (path / "test.c").write_text(program)
            compiled = subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
                            str(path / "test.c"), "-o", str(path / "test")], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(path / "test")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
