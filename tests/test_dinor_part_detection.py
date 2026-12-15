"""Synthetic code-evidence tests for generic DINOR flash bank selection."""
from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.storage.block import (
    machine_properties as block_machine_properties,
)
from msm5xxx_emulator.detection.devices.storage.dinor_part import (
    find_dinor_part_profile,
)


def _movs(rd: int, imm8: int) -> int:
    return 0x2000 | ((rd & 7) << 8) | (imm8 & 0xFF)


def _adds_reg(rd: int, rn: int, imm3: int = 0) -> int:
    return 0x1C00 | ((imm3 & 7) << 6) | ((rn & 7) << 3) | (rd & 7)


def _lsrs_imm(rd: int, rm: int, imm5: int) -> int:
    return 0x0800 | ((imm5 & 0x1F) << 6) | ((rm & 7) << 3) | (rd & 7)


def _lsls_imm(rd: int, rm: int, imm5: int) -> int:
    return 0x0000 | ((imm5 & 0x1F) << 6) | ((rm & 7) << 3) | (rd & 7)


def _ands(rdn: int, rm: int) -> int:
    return 0x4000 | ((rm & 7) << 3) | (rdn & 7)


def _bics(rdn: int, rm: int) -> int:
    return 0x4380 | ((rm & 7) << 3) | (rdn & 7)


def _strh_0(rt: int, rn: int) -> int:
    return 0x8000 | ((rn & 7) << 3) | (rt & 7)


def _cmp_reg(rn: int, rm: int) -> int:
    return 0x4280 | ((rm & 7) << 3) | (rn & 7)


def _push(regs: int, lr: bool = False) -> int:
    return 0xB400 | (0x0100 if lr else 0) | (regs & 0xFF)


def _pop(regs: int, pc: bool = False) -> int:
    return 0xBC00 | (0x0100 if pc else 0) | (regs & 0xFF)


def _bl(src_pc: int, dst_pc: int) -> tuple[int, int]:
    offset = dst_pc - (src_pc + 4)
    hi = 0xF000 | ((offset >> 12) & 0x7FF)
    lo = 0xF800 | ((offset >> 1) & 0x7FF)
    return hi, lo


def _b_cond(cond: int, src_pc: int, dst_pc: int) -> int:
    imm8 = ((dst_pc - (src_pc + 4)) >> 1) & 0xFF
    return 0xD000 | ((cond & 0xF) << 8) | imm8


def _b_uncond(src_pc: int, dst_pc: int) -> int:
    imm11 = ((dst_pc - (src_pc + 4)) >> 1) & 0x7FF
    return 0xE000 | imm11


def _ldr_pc(rt: int, pc: int, pool_addr: int) -> int:
    base = (pc + 4) & ~3
    imm8 = (pool_addr - base) >> 2
    assert 0 <= imm8 <= 0xFF and (pool_addr & 3) == 0
    return 0x4800 | ((rt & 7) << 8) | imm8


_BX_LR = 0x4770


def _build_synthetic_dinor_image(
    *,
    bank_base: int = 0x12000000,
    shift: int = 16,
    mask: int = 0x3F,
    split_threshold: int | None = None,
    low_mask: int = 0x7F,
    cmd_60: int = 0x60,
    cmd_ac: int = 0xAC,
    cmd_7b: int = 0x7B,
    probe_val: int = 0xF3,
    prog_cmd: int = 0x41,
    erase_cmd: int = 0x20,
    include_erase: bool = True,
    include_program: bool = True,
    image_size: int = 0x1000,
) -> bytearray:
    buf = bytearray(b"\xff" * image_size)
    pos = 0x100

    def emit16(val: int) -> int:
        nonlocal pos
        at = pos
        struct.pack_into("<H", buf, pos, val & 0xFFFF)
        pos += 2
        return at

    # Reserve literal pool after code at 0x300
    struct.pack_into("<I", buf, 0x300, bank_base)
    if split_threshold is not None:
        struct.pack_into("<I", buf, 0x304, split_threshold)

    # Probe function: write probe_val to 0x0 and bank_base
    probe_entry = pos
    emit16(_movs(1, 0))
    emit16(_movs(0, probe_val))
    emit16(_strh_0(0, 1))
    ldr_pc = pos
    emit16(_ldr_pc(1, ldr_pc, 0x300))
    emit16(_strh_0(0, 1))
    emit16(_BX_LR)

    # Unlock leaf helper
    unlock_entry = pos
    if split_threshold is not None:
        ldr_t = pos
        emit16(_ldr_pc(1, ldr_t, 0x304))
        emit16(_cmp_reg(0, 1))
        b_hi_pc = emit16(0)
        emit16(_movs(1, low_mask))
        b_done_pc = emit16(0)
        hi_label = pos
        emit16(_movs(1, mask))
        struct.pack_into("<H", buf, b_hi_pc, _b_cond(0x2, b_hi_pc, hi_label))  # CS/HS
        struct.pack_into("<H", buf, b_done_pc, _b_uncond(b_done_pc, pos))
    else:
        emit16(_movs(1, mask))

    emit16(_movs(2, cmd_60))
    emit16(_strh_0(2, 0))
    emit16(_lsrs_imm(2, 0, shift))
    emit16(_adds_reg(3, 2, 0))
    emit16(_ands(3, 1))
    emit16(_strh_0(3, 0))
    emit16(_movs(3, cmd_ac))
    emit16(_strh_0(3, 0))
    emit16(_bics(1, 2))
    emit16(_strh_0(1, 0))
    emit16(_movs(1, cmd_7b))
    emit16(_strh_0(1, 0))
    emit16(_BX_LR)

    # Erase caller
    if include_erase:
        emit16(_push(1 << 4, lr=True))
        emit16(_adds_reg(4, 0, 0))
        hi, lo = _bl(pos, unlock_entry)
        emit16(hi)
        emit16(lo)
        emit16(_movs(0, erase_cmd))
        emit16(_strh_0(0, 4))
        emit16(_movs(0, 0xD0))
        emit16(_strh_0(0, 4))
        emit16(_movs(0, 0x70))
        emit16(_strh_0(0, 4))
        emit16(_movs(0, 0x50))
        emit16(_strh_0(0, 4))
        emit16(_movs(0, 0xFF))
        emit16(_strh_0(0, 4))
        emit16(_pop(1 << 4, pc=True))

    # Program caller
    if include_program:
        emit16(_push(1 << 4, lr=True))
        emit16(_adds_reg(4, 0, 0))
        hi, lo = _bl(pos, unlock_entry)
        emit16(hi)
        emit16(lo)
        emit16(_movs(0, prog_cmd))
        emit16(_strh_0(0, 4))
        emit16(_movs(0, 0x70))
        emit16(_strh_0(0, 4))
        emit16(_movs(0, 0xFF))
        emit16(_strh_0(0, 4))
        emit16(_pop(1 << 4, pc=True))

    return buf


class DinorPartDetectionTests(unittest.TestCase):
    def test_synthetic_dinor_part_and_block_property(self):
        image = bytes(_build_synthetic_dinor_image())
        profile = find_dinor_part_profile(image)
        self.assertIsNotNone(profile)
        self.assertEqual(profile["bank_base"], 0x12000000)
        self.assertEqual(profile["bank_size"], 0x400000)
        self.assertEqual(profile["sector_size"], 0x10000)
        self.assertEqual(profile["packed_id"], 0)
        self.assertIn("dinor-part=12000000:400000:10000:0", block_machine_properties(image, None))

    def test_split_threshold_custom_sector_shift_and_mirroring(self):
        image = bytes(
            _build_synthetic_dinor_image(
                bank_base=0x14000000,
                shift=17,
                mask=0x1F,
                split_threshold=0x14000000,
                low_mask=0x7F,
                prog_cmd=0x40,
                image_size=0x100000,
            )
        )
        # Replicate 4x as power-of-2 mirrored flash image
        mirrored = image * 4
        profile = find_dinor_part_profile(mirrored)
        self.assertIsNotNone(profile)
        self.assertEqual(profile["bank_base"], 0x14000000)
        self.assertEqual(profile["sector_size"], 0x20000)
        self.assertEqual(profile["bank_size"], 0x400000)
        self.assertEqual(profile["sector_shift"], 17)

    def test_protocol_mutations_and_conflicts_reject(self):
        for kwargs in (
            {"cmd_60": 0x61},
            {"cmd_ac": 0xAA},
            {"cmd_7b": 0x7A},
            {"probe_val": 0x90},
            {"include_erase": False},
            {"include_program": False},
        ):
            bad = bytes(_build_synthetic_dinor_image(**kwargs))
            self.assertIsNone(find_dinor_part_profile(bad), kwargs)

        good = bytes(_build_synthetic_dinor_image())
        self.assertIsNone(
            find_dinor_part_profile(good, SimpleNamespace(nand_enabled=True))
        )
        self.assertIsNone(
            find_dinor_part_profile(good, SimpleNamespace(upper_flash_address=0x01000000))
        )
        self.assertIsNone(
            find_dinor_part_profile(
                good, SimpleNamespace(ram_base=0x12100000, ram_size=0x100000)
            )
        )
        self.assertIsNone(
            find_dinor_part_profile(good, SimpleNamespace(flash_size=0x13000000))
        )


if __name__ == "__main__":
    unittest.main()
