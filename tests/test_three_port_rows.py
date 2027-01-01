"""Synthetic evidence for the interrupt-woken three-port keypad scanner."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from native_source import read_native_source
from nor_fixtures import copy_consumer_fixture
from test_dispatch_rows import HOST_INPUT, _Thumb, _put16, _put32
from test_matrix_wires_native import SOURCE, _function
from test_startup_entry import reset_entry_fixture
from msm5xxx_emulator.detection.devices.input.event_projection import (
    _matrix_input_position, _sideband_input_producer)
from msm5xxx_emulator.detection.devices.input.three_port_rows import three_port_row_property
from msm5xxx_emulator.detection.devices.input.transport_projection.halfword import (
    matrix_input_command, sideband_input_command)

RAM = 0x01000000
DESCRIPTOR = RAM + 0x180
IRQ_TABLE = RAM + 0x400
LINE = 19
PORTS = ((0x00, 0x0c, 0x06), (0x10, 0x1c, 0x30), (0x20, 0x2c, 0x07))  # pointer, shadow, mask
WIRES = ((2, 0x01), (2, 0x02), (2, 0x04), (1, 0x20), (1, 0x10), (0, 0x04), (0, 0x02))
EVENTS = b"\x61\x62\x63\x64\x65\x66\x00" b"1470abc" b"2589def" b"36*#ghi"
SCANNER, CLEAR, REGISTRAR, ISR, SINK, SLIDE, HANDLER = 0x420, 0xa00, 0xa80, 0xb00, 0xb80, 0xc00, 0xc40


def _store(code, port, active=0):
    pointer, shadow, mask = PORTS[port]
    code.emit(0x8829 | shadow // 2 << 6)        # LDRH r1,[r5,#shadow]
    code.emit(0x2200 | mask)
    code.emit(0x4311 if active is not None else 0x4391)
    if active:
        code.emit(0x2200 | active)
        code.emit(0x4391)                       # BICS r1,r2
    code.emit(0x8029 | shadow // 2 << 6)
    code.emit(0x682a | pointer // 4 << 6)       # LDR r2,[r5,#pointer]
    code.emit(0x8011)


def _fixture(*, wires=WIRES, isr_scans=True, irq_status=0x03000c80, high_event=0x86):
    image = bytearray(0x3000)
    consumer, copy = copy_consumer_fixture()
    image[0x100:len(consumer)] = consumer[0x100:]
    image[:0x100] = reset_entry_fixture()[:0x100]
    _put32(image, 0x80, RAM + 0x1000)
    struct.pack_into("<5I", image, copy.table, 0x1000, RAM, 0x1000, RAM + 0x1000, 0x40)
    for offset, value in ((0, 0x03000720), (8, 0x0300072c), (0x10, 0x03000724),
                          (0x20, 0x03000728), (0x34, 0x0300072c)):
        _put32(image, 0x1180 + offset, value)
    struct.pack_into("<3I", image, 0x1400 + LINE * 28, irq_status, 0x03000c94, 0x2000)
    for column, raw in enumerate((14, 13, 11, 7)):
        image[0x2000 + raw] = column
    image[0x2010:0x2010 + 28] = EVENTS

    code = _Thumb(image, SCANNER)
    code.pool = 0x7c0
    code.emit(0xb5f8)                           # PUSH {r3-r7,lr}
    code.literal(2, DESCRIPTOR)
    for word in (0x2700, 0x6b50, 0x8800, 0x0940):
        code.emit(word)                         # r7=0; contact level -> carry
    code.branch("rows", 2)
    code.emit(0x276f)
    code.jump("finish")
    code.label("rows")
    code.bl(CLEAR)
    code.literal(5, DESCRIPTOR)
    for word in (0x6b68, 0x8800, 0x0700, 0x0f00, 0x280f):
        code.emit(word)
    code.branch("pressed", 1)
    code.jump("finish")
    code.label("pressed")
    code.emit(0x2400)
    code.label("row")
    for row, (port, bit) in enumerate(wires):
        if row < 6:
            code.emit(0x2c00 | row)
            code.branch(f"row{row}", 1)
        for index in range(3):
            _store(code, index, bit if index == port else 0)
        if row < 6:
            code.jump("sample")
            code.label(f"row{row}")
    code.label("sample")
    for word in (0x6b68, 0x8800, 0x0700, 0x0f00, 0x280f):
        code.emit(word)
    code.branch("next", 0)
    code.literal(1, 0x2000)
    for word in (0x5c08, 0x00c3, 0x1a18, 0x3110, 0x1840, 0x5d07):
        code.emit(word)                         # r7 = events[map[raw] * 7 + row]
    code.jump("finish")
    code.label("next")
    for word in (0x3401, 0x0624, 0x0e24, 0x2c07):
        code.emit(word)
    code.branch("finish", 10)
    code.jump("row")
    code.label("finish")
    code.bl(CLEAR)
    code.emit(0x1c38)
    code.bl(SINK)
    code.literal(1, ISR | 1)
    code.emit(0x2000 | LINE)
    code.bl(REGISTRAR)
    for word in (0xbcf8, 0xbc08, 0x4718):
        code.emit(word)
    assert code.pc <= 0x7c0
    code.finish()

    code = _Thumb(image, CLEAR)
    code.pool = CLEAR + 0x70
    code.emit(0xb520)
    code.literal(5, DESCRIPTOR)
    for port in range(3):
        _store(code, port, None)
    for word in (0xbc20, 0xbc08, 0x4718):
        code.emit(word)

    _put16(image, REGISTRAR + 0x28, 0x201c)
    code = _Thumb(image, REGISTRAR + 0x2a)
    code.pool = REGISTRAR + 0x60
    code.literal(1, IRQ_TABLE)
    for word in (0x4360, 0x1840):
        code.emit(word)
    _put16(image, REGISTRAR + 0x3a, 0x6147)     # STR r7,[r0,#0x14]

    code = _Thumb(image, ISR)
    code.emit(0xb500)
    code.emit(0x2100)
    code.emit(0x2000 | LINE)
    code.bl(REGISTRAR)
    code.bl(SCANNER if isr_scans else SINK)

    code = _Thumb(image, SLIDE)
    code.pool = SLIDE + 0x30
    code.literal(0, DESCRIPTOR)
    for word in (0x6840, 0x8800, 0x0840, 0xd301, 0x2001, 0xe000, 0x2000, 0x7248):
        code.emit(word)
    code.bl(HANDLER)
    code = _Thumb(image, HANDLER)
    code.emit(0x2a00)
    code.branch("high", 1)
    code.emit(0x2087)
    code.bl(SINK)
    code.emit(0x4770)
    code.label("high")
    code.emit(0x2000 | high_event)
    code.bl(SINK)
    code.emit(0x4770)
    code.finish()
    return bytes(image)


def _detect(image, **config):
    return three_port_row_property(image, SimpleNamespace(**{"load_address": 0, "ram_base": RAM,
        "ram_size": 0x2000, "flash_size": len(image), "board_status_input": None, **config}))


class ThreePortRowTests(unittest.TestCase):
    def test_wiring_interrupt_contact_and_slide_come_from_code(self):
        value, profile = _detect(_fixture())
        self.assertEqual(value.split(",")[0].split("=")[1].split(":"),
                         ["3000720", "6", "3000724", "30"])
        self.assertEqual(value.split(",")[1:], ["matrix-halfword-third-port=3000728:7",
            "matrix-contact-input=300072c:10:10",
            f"matrix-key-irq={IRQ_TABLE + LINE * 28 + 0x14:x}:{ISR | 1:x}:2000",
            "board-status-input=3000720:1:1"])
        self.assertEqual(profile["row_wire_order"], [4, 5, 6, 3, 2, 1, 0])
        transport = SimpleNamespace(matrix_input_profile=profile)
        # '8' is row 2 on sense bit 2, '0' is row 3 on sense bit 1.
        for bit, wire, sense in ((18, 6, 11), (21, 3, 13)):
            position = _matrix_input_position(transport, bit, None)
            self.assertEqual(matrix_input_command(profile, position, True), bytes((HOST_INPUT, 1, wire, sense)))
        end = _sideband_input_producer(transport, 7, None)
        self.assertEqual((end["event"], sideband_input_command(end, True)), (0x6f, bytes((HOST_INPUT, 1, 0xff, 0x10))))
        self.assertIsNone(_sideband_input_producer(transport, 6, None))

    def test_unproven_parts_are_rejected(self):
        for change in ({"wires": WIRES[:6] + WIRES[:1]}, {"isr_scans": False}, {"irq_status": 0x03000c84}):
            with self.subTest(change):
                self.assertEqual(_detect(_fixture(**change)), (None, None))
        self.assertEqual(_detect(_fixture(), board_status_input=object()), (None, None))
        self.assertNotIn("board-status-input", _detect(_fixture(high_event=0x87))[0])

    @unittest.skipUnless(shutil.which("gcc"), "C compiler unavailable")
    def test_native_rows_contact_and_interrupt(self):
        source = read_native_source(SOURCE)
        start = source.index("static void msm5xxx_poc_matrix_key_irq(MSM5xxxPOCMachineState *s)\n{")
        code = "".join(_function(source, "msm5xxx_poc_" + name) for name in (
            "matrix_wire_control_register", "matrix_wire_outputs_enabled",
            "matrix_wire_sense"))
        code += source[start:source.index("\n}\n", start) + 3]
        program = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#define MSM5XXX_POC_MSM_BASE 0x03000000
#define MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW UINT8_MAX
typedef struct {
    bool matrix_input_wires, matrix_contact_input_enabled, matrix_input_pressed, rex_irq_route_active;
    uint32_t matrix_contact_input_address, matrix_input_address, matrix_input_rejections;
    uint32_t matrix_input_wire_port[3], matrix_input_wire_control[3], matrix_key_irq_slot, matrix_key_irq_callback;
    bool matrix_input_wire_decoder;
    uint16_t matrix_input_wire_mask[3], matrix_key_irq_mask, rex_irq_pending[3];
    uint8_t matrix_input_wire_row_map[8];
    bool matrix_input_wire_row_map_enabled;
    uint8_t matrix_contact_input_mask, matrix_contact_input_level, matrix_input_sideband_mask;
    uint8_t matrix_input_row, matrix_input_rows, matrix_input_sense, matrix_input_no_key;
} MSM5xxxPOCMachineState;
static uint16_t port[8];
static uint32_t installed;
static unsigned updates;
static uint16_t msm5xxx_poc_matrix_wire_backing_read(MSM5xxxPOCMachineState *s, uint32_t address)
{ (void)s; return port[(address - 0x03000720) / 4]; }
static uint32_t msm5xxx_poc_guest_u32(uint32_t address) { assert(address == 0x1000100); return installed; }
static void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s) { (void)s; updates++; }
''' + code + r'''
int main(void)
{
    MSM5xxxPOCMachineState s = {
        .matrix_input_wires = true, .matrix_contact_input_enabled = true, .rex_irq_route_active = true,
        .matrix_contact_input_address = 0x0300072c, .matrix_contact_input_mask = 0x10,
        .matrix_contact_input_level = 0x10,
        .matrix_input_address = 0x0300072c, .matrix_input_sideband_mask = 0x10,
        .matrix_input_wire_port = {0x03000720, 0x03000724, 0x03000728},
        .matrix_input_wire_mask = {6, 0x30, 7}, .matrix_input_rows = 7, .matrix_input_no_key = 15,
        .matrix_key_irq_slot = 0x1000100, .matrix_key_irq_callback = 0x201, .matrix_key_irq_mask = 0x2000,
    };
    uint16_t value;

    port[0] = port[1] = port[2] = 0xffff;
    port[3] = 0x0006; port[4] = 0x0030; port[5] = 0x0007;
    port[2] = 0xfffb; /* Only the last row is driven. */
    s.matrix_input_pressed = true;
    s.matrix_input_sense = 11;
    for (unsigned row = 0; row < 7; row++) {
        s.matrix_input_row = row;
        assert(msm5xxx_poc_matrix_wire_sense(&s, 0, &value) && value == (row == 6 ? 11 : 15));
    }
    s.matrix_input_row = MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW;
    s.matrix_input_sense = 0x10;
    assert(msm5xxx_poc_matrix_wire_sense(&s, 0, &value) && value == 15);
    msm5xxx_poc_matrix_key_irq(&s); /* Scanner not installed: no line. */
    assert(!s.rex_irq_pending[0] && !updates);
    installed = 0x201;
    msm5xxx_poc_matrix_key_irq(&s);
    assert(s.rex_irq_pending[0] == 0x2000 && updates == 1);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "check.c"
            path.write_text(program)
            binary = path.with_suffix(".exe")
            subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", path, "-o", binary], check=True)
            subprocess.run([binary], check=True)


if __name__ == "__main__":
    unittest.main()
