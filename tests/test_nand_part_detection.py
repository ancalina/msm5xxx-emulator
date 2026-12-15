"""Synthetic tests for code-evidenced standard-part NAND selection."""
from __future__ import annotations

from pathlib import Path
import re
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.storage.block import machine_properties
from msm5xxx_emulator.detection.devices.storage.nand_part import find_nand_part_profile


def _thumb_bl(from_pc: int, to_pc: int) -> bytes:
    disp = to_pc - (from_pc + 4)
    hi = 0xF000 | ((disp >> 12) & 0x7FF)
    lo = 0xF800 | ((disp >> 1) & 0x7FF)
    return struct.pack("<2H", hi, lo)


def _thumb_ldr_lit(pc: int, reg: int, pool_off: int) -> int:
    aligned = (pc + 4) & ~3
    imm8 = (pool_off - aligned) // 4
    assert 0 <= imm8 <= 0xFF and pool_off % 4 == 0
    return 0x4800 | (reg << 8) | imm8


def _base_config(**overrides) -> SimpleNamespace:
    defaults = {
        "load_address": 0,
        "flash_size": 0x800000,
        "secondary_flash_address": 0x800000,
        "secondary_flash_size": 0x800000,
        "ram_base": 0x1000000,
        "ram_size": 0x800000,
        "ram_bootstrap_profile": None,
        "upper_flash_address": None,
        "eeprom_profile": None,
        "boot_nand_profile": None,
        "native_nand_profile": None,
        "board_status_input": None,
        "matrix_input_profile": None,
        "direct_input_profile": None,
        "ready_poll_profile": None,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _build_synthetic_driver(*, bus_width: int, active_high: bool, blocks: int) -> bytearray:
    """Assemble tiny synthetic Thumb routines matching generic NAND code evidence."""
    image = bytearray(b"\xff" * 0x1000)
    cle = 0x01A00000
    ale = 0x01900000
    data = 0x01800000
    gpio = 0x03000720

    # 0x0100: wait_ready(void) -> polls gpio bit 5 (mask 0x20)
    # 0x0120: status_70(void) -> writes 0x70 to cle, reads data
    # 0x0140: erase_block(row) -> writes 0x60 to cle, 2 rows to ale, 0xd0 to cle, calls wait & status
    # 0x0200: page_io(buf, page) -> uses 0x00/0x50/0x80/0x10, accesses data at x8/x16, shift >>5, blocks bound
    pool_base = 0x0300
    struct.pack_into("<5I", image, pool_base, cle, ale, data, gpio, blocks)

    # wait_ready @ 0x0100
    w_ins = [
        0xB500,                                    # push {lr}
        _thumb_ldr_lit(0x0102, 0, pool_base + 12), # ldr r0, =gpio
        0x8801,                                    # ldrh r1, [r0]
        0x0989,                                    # lsrs r1, r1, #6 (bit 5 -> C)
        0xD3FC if active_high else 0xD2FC,         # bcc/bcs 0x0104 (loop while busy)
        0xBD00,                                    # pop {pc}
    ]
    for i, ins in enumerate(w_ins):
        struct.pack_into("<H", image, 0x0100 + i * 2, ins)

    # status_70 @ 0x0120
    s_ins = [
        0xB500,                                    # push {lr}
        _thumb_ldr_lit(0x0122, 1, pool_base),      # ldr r1, =cle
        _thumb_ldr_lit(0x0124, 2, pool_base + 8),  # ldr r2, =data
        0x2070,                                    # movs r0, #0x70
        0x7008,                                    # strb r0, [r1]
        0x7810,                                    # ldrb r0, [r2]
        0xBD00,                                    # pop {pc}
    ]
    for i, ins in enumerate(s_ins):
        struct.pack_into("<H", image, 0x0120 + i * 2, ins)

    # erase_block @ 0x0140
    e_off = 0x0140
    e_head = [
        0xB510,                                    # push {r4, lr}
        0x0004,                                    # movs r4, r0
        _thumb_ldr_lit(0x0144, 1, pool_base),      # ldr r1, =cle
        _thumb_ldr_lit(0x0146, 2, pool_base + 4),  # ldr r2, =ale
        0x2060,                                    # movs r0, #0x60
        0x7008,                                    # strb r0, [r1]
        0x7014,                                    # strb r4, [r2]
        0x0A20,                                    # lsrs r0, r4, #8
        0x7010,                                    # strb r0, [r2]
        0x20D0,                                    # movs r0, #0xd0
        0x7008,                                    # strb r0, [r1]
    ]
    for ins in e_head:
        struct.pack_into("<H", image, e_off, ins)
        e_off += 2
    image[e_off:e_off + 4] = _thumb_bl(e_off, 0x0100)
    e_off += 4
    image[e_off:e_off + 4] = _thumb_bl(e_off, 0x0120)
    e_off += 4
    struct.pack_into("<H", image, e_off, 0xBD10)  # pop {r4, pc}

    # page_io @ 0x0200 (neighbor prover for width + shift >>5 + blocks bound)
    rw_ins = 0x8818 if bus_width == 2 else 0x7818  # ldrh/ldrb r0, [r3]
    p_ins = [
        0xB500,                                    # push {lr}
        _thumb_ldr_lit(0x0202, 1, pool_base),      # ldr r1, =cle
        _thumb_ldr_lit(0x0204, 2, pool_base + 4),  # ldr r2, =ale
        _thumb_ldr_lit(0x0206, 3, pool_base + 8),  # ldr r3, =data
        _thumb_ldr_lit(0x0208, 0, pool_base + 16), # ldr r0, =blocks
        0x2000,                                    # movs r0, #0x00
        0x7008,                                    # strb r0, [r1]
        0x2000,                                    # movs r0, #0x00
        0x7010,                                    # strb r0, [r2]
        0x7010,                                    # strb r0, [r2]
        0x7010,                                    # strb r0, [r2]
        0x0940,                                    # lsrs r0, r0, #5
        rw_ins,                                    # ldrh/ldrb r0, [r3]
        0xBD00,                                    # pop {pc}
    ]
    for i, ins in enumerate(p_ins):
        struct.pack_into("<H", image, 0x0200 + i * 2, ins)
    return image


class NandPartDetectionTests(unittest.TestCase):
    def test_x16_active_high_and_block_property(self):
        img = bytes(_build_synthetic_driver(bus_width=2, active_high=True, blocks=0x800))
        cfg = _base_config()
        profile = find_nand_part_profile(img, cfg)
        self.assertIsNotNone(profile)
        self.assertEqual(profile["data_address"], 0x01800000)
        self.assertEqual(profile["ale_address"], 0x01900000)
        self.assertEqual(profile["cle_address"], 0x01A00000)
        self.assertEqual(profile["ready_address"], 0x03000720)
        self.assertEqual(profile["ready_mask"], 0x20)
        self.assertTrue(profile["ready_active_high"])
        self.assertEqual(profile["blocks"], 0x800)
        self.assertEqual(profile["bus_width"], 2)
        self.assertEqual(
            machine_properties(img, cfg),
            ["nand-part=1800000:1900000:1a00000:3000720:20:1:800:200:10:20:2"],
        )

    def test_x8_active_low_selection(self):
        img = bytes(_build_synthetic_driver(bus_width=1, active_high=False, blocks=0x400))
        cfg = _base_config()
        profile = find_nand_part_profile(img, cfg)
        self.assertIsNotNone(profile)
        self.assertFalse(profile["ready_active_high"])
        self.assertEqual(profile["bus_width"], 1)
        self.assertEqual(profile["blocks"], 0x400)
        self.assertEqual(
            machine_properties(img, cfg),
            ["nand-part=1800000:1900000:1a00000:3000720:20:0:400:200:10:20:1"],
        )

    def test_disjoint_board_status_input_allowed_same_bit_rejected(self):
        img = bytes(_build_synthetic_driver(bus_width=2, active_high=True, blocks=0x400))
        cfg_ok = _base_config(board_status_input={"address": 0x03000720, "mask": 0x10})
        self.assertIsNotNone(find_nand_part_profile(img, cfg_ok))
        cfg_overlap = _base_config(board_status_input={"address": 0x03000720, "mask": 0x20})
        self.assertIsNone(find_nand_part_profile(img, cfg_overlap))
        cfg_obj_overlap = _base_config(board_status_input=SimpleNamespace(address=0x03000720, mask=0x20))
        self.assertIsNone(find_nand_part_profile(img, cfg_obj_overlap))
        cfg_nor = _base_config(flash_size=0x2000000)
        self.assertIsNone(find_nand_part_profile(img, cfg_nor))
        cfg_upper = _base_config(upper_flash_address=0x00800000)
        self.assertIsNone(find_nand_part_profile(img, cfg_upper))

    def test_non_nand_image_returns_empty(self):
        cfg = _base_config()
        self.assertIsNone(find_nand_part_profile(b"\x00" * 0x1000, cfg))
        self.assertEqual(machine_properties(b"\x00" * 0x1000, cfg), [])

    def test_lcd_port_claim_skips_unowned_small_nand_port_and_keeps_owners(self):
        repo = Path(__file__).resolve().parents[1]
        flash_src = (repo / "native/qemu/msm5xxx-poc-flash.c").read_text()
        display_src = (repo / "native/qemu/msm5xxx-poc-display.c").read_text()
        bases_match = re.search(
            r"const hwaddr msm5xxx_poc_lcd_bases\[MSM5XXX_POC_LCD_PORTS\]\s*=\s*\{[^}]+\};",
            display_src,
        )
        helpers_match = re.search(
            r"static bool msm5xxx_poc_addr_in_lcd_port\(.*?^static bool msm5xxx_poc_lcd_claimed_by_small_nand\(.*?^\}",
            flash_src,
            re.S | re.M,
        )
        self.assertIsNotNone(bases_match)
        self.assertIsNotNone(helpers_match)
        self.assertIn("msm5xxx_poc_lcd_claimed_by_small_nand(s, j)", flash_src)
        harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include "msm5xxx-companion-link.h"
typedef uint64_t hwaddr;
#define MSM5XXX_POC_LCD_PORTS 4
#define MSM5XXX_POC_LCD_SIZE 0x1000
{bases_match.group(0)}
typedef struct {{
    bool small_nand_enabled;
    bool small_nand_split_ports;
    uint32_t small_nand_data, small_nand_ale, small_nand_cle;
    uint32_t companion_base;
    bool ready_poll_enabled;
    bool ready_poll_control_enabled;
    uint32_t ready_status_address;
    uint32_t ready_control_address;
    int fake_ma5_port;
}} MSM5xxxPOCMachineState;
static int msm5xxx_poc_ma5_shared_lcd_port(const MSM5xxxPOCMachineState *s) {{
    return s->fake_ma5_port;
}}
{helpers_match.group(0)}
int main(void) {{
    MSM5xxxPOCMachineState s = {{
        .small_nand_enabled = true,
        .small_nand_split_ports = true,
        .small_nand_data = 0x02800000,
        .small_nand_ale = 0x02900000,
        .small_nand_cle = 0x02a00000,
        .fake_ma5_port = -1,
    }};
    assert(!msm5xxx_poc_lcd_claimed_by_small_nand(&s, 0));
    assert(msm5xxx_poc_lcd_claimed_by_small_nand(&s, 1));
    assert(!msm5xxx_poc_lcd_claimed_by_small_nand(&s, 2));
    s.companion_base = 0x02800000;
    assert(!msm5xxx_poc_lcd_claimed_by_small_nand(&s, 1));
    s.companion_base = 0;
    s.fake_ma5_port = 1;
    assert(!msm5xxx_poc_lcd_claimed_by_small_nand(&s, 1));
    s.fake_ma5_port = -1;
    s.ready_poll_enabled = true;
    s.ready_status_address = 0x02800004;
    assert(!msm5xxx_poc_lcd_claimed_by_small_nand(&s, 1));
    return 0;
}}
"""
        with tempfile.TemporaryDirectory(prefix=".nand-lcd-claim-") as directory:
            c_path = Path(directory) / "check.c"
            exe_path = Path(directory) / "check"
            c_path.write_text(harness)
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wshadow",
                    "-I",
                    str(repo / "native/qemu"),
                    str(c_path),
                    "-o",
                    str(exe_path),
                ],
                check=True,
                timeout=30,
            )
            subprocess.run([str(exe_path)], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
