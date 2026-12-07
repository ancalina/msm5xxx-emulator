"""Synthetic electrical and resource tests for the native matrix wiring."""
from native_source import read_native_source
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "native/qemu/msm5xxx-poc.c"


def _function(source, name):
    match = re.search(r"^static [^\n;{]*\b" + re.escape(name) + r"\s*\(", source, re.M)
    if match is None:
        raise AssertionError(f"native function missing: {name}")
    brace = source.index("{", match.end())
    depth = 0
    for index in range(brace, len(source)):
        depth += (source[index] == "{") - (source[index] == "}")
        if depth == 0:
            return source[match.start():index + 1] + "\n"
    raise AssertionError(f"native function is incomplete: {name}")


@unittest.skipUnless(shutil.which(os.environ.get("CC", "cc")), "C compiler unavailable")
class MatrixWireNativeTests(unittest.TestCase):
    def test_electrical_contacts_and_independent_gpio_owners(self):
        source = read_native_source(SOURCE)
        sensing = "\n".join(_function(source, "msm5xxx_poc_" + name) for name in (
            "matrix_wire_register", "matrix_wire_field_count_valid", "matrix_wire_site",
            "matrix_wire_registers", "matrix_wire_backing_read", "matrix_wire_board_shared", "matrix_halfword_backing_read",
            "matrix_wire_control_register", "matrix_wire_registers_valid",
            "matrix_wire_outputs_enabled", "matrix_wire_sense", "matrix_contact_site_valid", "matrix_wire_contact",
            "matrix_wire_boot_contact_shared", "matrix_wire_boot_value"))
        conflicts = _function(source, "msm5xxx_poc_matrix_wires_conflict")
        writing = _function(source, "msm5xxx_poc_matrix_halfword_write")
        fields = sorted(set(re.findall(r"s->(\w+)", sensing + conflicts)) | {"gpio_ready_bit21"})
        declarations = "\n".join(
            ("uint16_t " if field == "matrix_input_wire_mask" else "uint32_t ") +
            field + ("[3]" if field in ("matrix_input_wire_port",
                                         "matrix_input_wire_mask", "matrix_input_wire_control") else
                     "[8]" if field == "matrix_input_wire_sites" else "") + ";"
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
    s.matrix_input_halfword = true;
    s.primary_nor_size = 0x1000;
    s.matrix_input_rows = 6;
    s.matrix_input_no_key = 0xf;
    s.matrix_input_address = 0x0300072c;
    s.matrix_input_wire_port[0] = 0x03000720;
    s.matrix_input_wire_mask[0] = 0x0e00;
    s.matrix_input_wire_port[1] = 0x03000728;
    s.matrix_input_wire_mask[1] = 0x000e;
    s.matrix_input_wire_site_count = 2;
    s.matrix_input_wire_sites[0] = 0x100;
    s.matrix_input_wire_sites[1] = 0x102;
    return s;
}
static MSM5xxxPOCMachineState matrix660(void)
{
    MSM5xxxPOCMachineState s = {0};
    s.matrix_input_wires = true;
    s.matrix_input_halfword = true;
    s.primary_nor_size = 0x1000;
    s.matrix_input_rows = 6;
    s.matrix_input_no_key = 0xf;
    s.matrix_input_address = 0x0300066c;
    s.matrix_input_wire_port[0] = 0x03000660;
    s.matrix_input_wire_mask[0] = 0x0007;
    s.matrix_input_wire_port[1] = 0x03000664;
    s.matrix_input_wire_mask[1] = 0x0038;
    s.matrix_input_wire_site_count = 4;
    s.matrix_input_wire_sites[0] = 0x100;
    s.matrix_input_wire_sites[1] = 0x102;
    s.matrix_input_wire_sites[2] = 0x200;
    s.matrix_input_wire_sites[3] = 0x202;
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
    assert(!msm5xxx_poc_matrix_wire_field_count_valid(6));
    assert(msm5xxx_poc_matrix_wire_field_count_valid(7));
    assert(msm5xxx_poc_matrix_wire_field_count_valid(9));
    assert(msm5xxx_poc_matrix_wire_field_count_valid(13));
    assert(!msm5xxx_poc_matrix_wire_field_count_valid(15));
    assert(!msm5xxx_poc_matrix_wire_field_count_valid(8));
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
    /* Both copied seven-row layouts conduct through every active row set. */
    const unsigned table_masks[] = {0x3b03, 0x3a83};
    for (unsigned m = 0; m < ARRAY_SIZE(table_masks); m++) {
        unsigned pins[7], count = 0;
        s = matrix();
        s.matrix_input_rows = 7;
        s.matrix_input_wire_port[0] = 0x03000724;
        s.matrix_input_wire_mask[0] = table_masks[m];
        s.matrix_input_wire_port[1] = s.matrix_input_wire_mask[1] = 0;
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
    s.experimental_matrix_contact_enabled = true;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.experimental_matrix_contact_enabled = false;
    s.board_status_input_mask = 17;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix();
    s.boot_contact_enabled = true;
    s.boot_contact_address = 0x0300072c;
    s.boot_contact_pc = 0x300;
    s.boot_contact_mask = 4;
    s.boot_contact_width = 1;
    assert(msm5xxx_poc_matrix_wire_boot_contact_shared(&s));
    assert(msm5xxx_poc_matrix_wire_boot_value(&s, 0x5a00, 0x300, 1, &value));
    assert(value == 0x5a04 && s.boot_contact_releases == 1);
    s.matrix_input_pressed = true;
    s.matrix_input_row = 0;
    s.matrix_input_sense = 11;
    output(0x720, (uint16_t)~0x200U);
    output(0x728, 0xffff);
    assert(msm5xxx_poc_matrix_wire_boot_value(&s, 0x5a00, 0x300, 1, &value));
    assert(value == 0x5a00 && s.boot_contact_releases == 1);
    output(0x720, 0xffff);
    assert(msm5xxx_poc_matrix_wire_boot_value(&s, 0x5a00, 0x300, 1, &value));
    assert(value == 0x5a04 && s.boot_contact_releases == 2);
    assert(!msm5xxx_poc_matrix_wire_boot_value(&s, 0x5a00, 0x302, 1, &value));
    assert(!msm5xxx_poc_matrix_wire_boot_value(&s, 0x5a00, 0x300, 2, &value));
    s.boot_contact_pc = 0x100;
    assert(!msm5xxx_poc_matrix_wire_boot_contact_shared(&s));
    s.boot_contact_pc = 0x300;
    s.boot_contact_mask = 0x10;
    assert(!msm5xxx_poc_matrix_wire_boot_contact_shared(&s));
    s = matrix();
    s.experimental_matrix_contact_enabled = true;
    s.experimental_matrix_contact_site = 0x300;
    s.experimental_matrix_contact_level = 0x10;
    assert(msm5xxx_poc_matrix_contact_site_valid(&s));
    s.experimental_matrix_contact_site = 0x100;
    assert(!msm5xxx_poc_matrix_contact_site_valid(&s));
    s.experimental_matrix_contact_site = 0x301;
    assert(!msm5xxx_poc_matrix_contact_site_valid(&s));
    s.experimental_matrix_contact_site = 0x1000;
    assert(!msm5xxx_poc_matrix_contact_site_valid(&s));
    s.experimental_matrix_contact_site = 0x300;
    assert(msm5xxx_poc_matrix_wire_contact(&s, 0xa5c0, 0x300,
        0x0300072c, 0x0300072c, &value));
    assert(value == 0xa5d0);
    assert(!msm5xxx_poc_matrix_wire_contact(&s, 0xa5c0, 0x302,
        0x0300072c, 0x0300072c, &value));
    assert(msm5xxx_poc_matrix_wire_contact(&s, 0xa5c0, 0x300,
        0x0300066c, 0x0300072c, &value));
    assert(value == 0xa5c0 && s.matrix_input_rejections == 1);
    s.small_nand_enabled = true;
    s.small_nand_ready_address = 0x0300072c;
    s.small_nand_ready_mask = 0x10;
    assert(msm5xxx_poc_matrix_wires_conflict(&s));
    s.experimental_matrix_contact_enabled = false;
    assert(!msm5xxx_poc_matrix_wires_conflict(&s));
    s = matrix660();
    s.experimental_matrix_contact_enabled = true;
    s.experimental_matrix_contact_site = 0x300;
    s.experimental_matrix_contact_level = 0x10;
    assert(msm5xxx_poc_matrix_wire_contact(&s, 0xa5cf, 0x300,
        0x0300066c, 0x0300066c, &value));
    assert(value == 0xa5df);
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
    assert(msm5xxx_poc_matrix_wire_site(&s, 0x200));
    assert(!msm5xxx_poc_matrix_wire_site(&s, 0x204));
    const unsigned ports660[] = {0x660, 0x660, 0x660, 0x664, 0x664, 0x664};
    const unsigned bits660[] = {0, 1, 2, 3, 4, 5};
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
    s = matrix660();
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
    s = matrix660();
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
        s = bank ? matrix660() : matrix();
        s.matrix_input_no_key = 31;
        s.matrix_input_pressed = true;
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
        s.experimental_matrix_contact_enabled = true;
        s.experimental_matrix_contact_site = 0x300;
        assert(!msm5xxx_poc_matrix_contact_site_valid(&s));
        s.experimental_matrix_contact_enabled = false;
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
