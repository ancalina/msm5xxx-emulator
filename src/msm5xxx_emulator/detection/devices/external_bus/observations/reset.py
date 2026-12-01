from __future__ import annotations

from msm5xxx_emulator.detection.layout_queries.ram import (
    PAGE, _EXTENTS, _RAM_PATTERN, _u16, _u32, _find_all, _thumb_literal,
    _reset_called, _BODY_FIELD_PTRS, _table_from_body, _arm_branch_delta,
    _arm_immediate, _ram_test_body_shape, _ram_command_entry,
    _ram_byte_command_entry, _high_ram_layout, _reset_copy_covers_upper_half,
    _reset_banked_stacks, detect_external_ram)

_HIGH_RAM_TEST_PREFIX = bytes.fromhex("54019fe5000090e50110a0e30020a0e3")
_UART_BASE = 0x03000B10
_DOG = 0x030006D0
_GPIO720 = 0x03000720
_STATUS_BASE = 0x0B000400


def _thumb_b_target(word: int, at: int) -> int | None:
    if word & 0xF800 != 0xE000:
        return None
    delta = (word & 0x7FF) << 1
    if delta & 0x800:
        delta -= 0x1000
    return at + 4 + delta

def _thumb_bl_target(image: bytes, at: int) -> int | None:
    from . import facts_for
    if at < 0 or at + 4 > len(image) or at & 1:
        return None
    return facts_for(image).thumb_call_target(at)

def _movs_imm(word: int, immediate: int) -> int | None:
    """Destination register of ``MOVS Rd, #immediate``, else None."""
    if word & 0xF800 == 0x2000 and (word & 0xFF) == immediate:
        return (word >> 8) & 7
    return None

def _is_lsl_reg(word: int, register: int, shift: int) -> bool:
    return word == ((shift & 31) << 6) | (register << 3) | register

_EXTERNAL_LCD_STORE_OFFSETS = frozenset((0, 1, 2, 3, 4, 0x78, 0x80, 0x82, 0xFA))

def _is_narrow_store(word: int, base: int) -> bool:
    """``STRB``/``STRH Rt, [Rn, #imm]`` with Rn == base."""
    if ((word >> 3) & 7) != base:
        return False
    return word & 0xF800 in (0x7000, 0x8000)

def _narrow_store_offset(word: int, base: int) -> int | None:
    if ((word >> 3) & 7) != base:
        return None
    imm5 = (word >> 6) & 31
    if word & 0xF800 == 0x7000:
        return imm5
    if word & 0xF800 == 0x8000:
        return imm5 * 2
    return None


def _cs_store_sites(image: bytes) -> list[int]:
    """Thumb tail that writes the 0x0A000080 chip-select block.

    The two pool loads are the only varying immediates. Both must be the
    chip-select pointer, and the same pointer is stored through earlier
    in the function at offset +0x20.
    """
    from . import _thumb_literal, _u16, struct
    sites = []
    anchor = bytes.fromhex("01210904")
    start = 0
    while True:
        at = image.find(anchor, start)
        if at < 0:
            break
        start = at + 2
        if at & 1 or at + 16 > len(image):
            continue
        words = struct.unpack_from("<8H", image, at)
        if words[2] & 0xF800 != 0x4800 or (words[2] >> 8) & 7 != 2:
            continue
        if words[3] != 0x6311 or words[4] != 0x2107:
            continue
        if words[5] & 0xF800 != 0x4800 or (words[5] >> 8) & 7 != 2:
            continue
        if words[6] != 0x3230 or words[7] != 0x7211:
            continue
        if (_thumb_literal(image, at + 4, 2) != 0x0A000080 or _thumb_literal(image, at + 10, 2) != 0x0A000080):
            continue
        window = image[max(0, at - 0x80):at]
        linked = False
        for back in range(0, len(window) - 4, 2):
            pc = max(0, at - 0x80) + back
            if pc & 1:
                continue
            load = _u16(image, pc)
            store = _u16(image, pc + 2)
            if (load & 0xF800 == 0x4800 and (load >> 8) & 7 == 2 and store == 0x6211 and _thumb_literal(image, pc, 2) == 0x0A000080):
                linked = True
                break
        if linked:
            sites.append(at)
    return sites

def _cs_ctrl_sites(image: bytes) -> list[int]:
    """Program the 0x0A000080 chip-select block from reset.

    The closed shape stores zero through +0x20, +0x28 and +0x24, then
    reloads the same pointer, adds 0x40, and stores a config word at
    +0x10. One image inserts ``MOVS r0, #0`` between the first store
    and the other two. This is the block the 0x0A000000 window has to
    accept when the later ``movs #1; lsl #16`` tail is absent.
    """
    from . import _thumb_literal, _u16
    sites = []
    for needle in (bytes.fromhex("086288624862"), bytes.fromhex("0862002088624862")):
        start = 0
        while True:
            at = image.find(needle, start)
            if at < 0:
                break
            start = at + 2
            if at & 1 or at < 2:
                continue
            load = at - 2
            if (_u16(image, load) & 0xF800 != 0x4800 or (_u16(image, load) >> 8) & 7 != 1):
                continue
            if _thumb_literal(image, load, 1) != 0x0A000080:
                continue
            window_end = min(len(image) - 6, at + 0x30)
            linked = False
            for pc in range(at + 2, window_end, 2):
                word = _u16(image, pc)
                if not (word & 0xF800 == 0x4800 and (word >> 8) & 7 == 1 and _thumb_literal(image, pc, 1) == 0x0A000080):
                    continue
                add = _u16(image, pc + 2)
                store = _u16(image, pc + 4)
                # ADDS r1, #0x40; STR Rt, [r1, #0x10]
                if (add == 0x3140 and store & 0xF800 == 0x6000 and (store >> 3) & 7 == 1 and (store >> 6) & 31 == 4):
                    linked = True
                    break
            if linked:
                sites.append(load)
    return sites


def _high_ram_controller_boot(image: bytes) -> bool:
    """Identify a reset stack and controller writes without BSP strings."""
    import struct
    from . import _literal_window_accesses_many, _reset_called, _thumb_reset_function_end
    from msm5xxx_emulator.detection.facts import source_prefix
    if len(image) < 8:
        return False
    vector = struct.unpack_from('<I', image, 0)[0]
    if vector & 0xFF000000 != 0xEA000000:
        return False
    delta = (vector & 0xFFFFFF) << 2
    if delta & 0x2000000:
        delta -= 0x4000000
    reset = 8 + delta
    if not 0 <= reset < min(len(image) - 8, 0x10000) or reset & 3:
        return False
    stack = False
    for pc in range(reset, min(reset + 0x400, len(image) - 8), 4):
        word, following = struct.unpack_from('<2I', image, pc)
        if not (word & 0xFFFFF000 == 0xE59FD000 or
                word & 0xFFFFF000 == 0xE59F0000 and following == 0xE1A0D000):
            continue
        literal = pc + 8 + (word & 0xFFF)
        if literal <= len(image) - 4 and 0x14000000 <= struct.unpack_from('<I', image, literal)[0] < 0x15000000:
            stack = True
            break
    if not stack:
        return False
    targets = _reset_called(image)
    if not targets:
        return False
    accesses = _literal_window_accesses_many(source_prefix(image, 0x10000), (0x0A000000,))[0x0A000000]
    for target in targets:
        if not target & 1:
            continue
        start = target & ~1
        end = _thumb_reset_function_end(image, start)
        if end is not None and any(item['thumb'] and item['operation'] == 'write' and
                                   0x0A000080 <= item['address'] < 0x0A000100 and
                                   start <= item['load'] <= item['use'] < end for item in accesses):
            return True
    return False

