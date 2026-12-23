"""File-system NOR bank programmed through AMD unlock bypass.

The file-system device layer stores a bank base in one global and a flash
descriptor in another, then calls the descriptor's program and erase entries.
Base, sector map, size and ID all come from that code and its descriptor.
"""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

# movs r0,#imm; lsls r0,r0,#n; str r0,[r5]; bl getter; str r0,[r6]; cmp r0,#0
_BIND = re.compile(rb"(?=(.)\x20([\x00\x40\x80\xc0])([\x00-\x07])\x28\x60"
                   rb".[\xf0-\xf7].[\xf8-\xff]\x30\x60\x00\x28)", re.S)
_GETTER = bytes.fromhex("00487047")  # ldr r0,[pc,#0]; bx lr
# ldr r0,[r6]; adds r2,r5,#0; adds r0,#0xc0; ldr r3,[r0]
_PROGRAM_CALL = bytes.fromhex("30682a1cc0300368")
_ID, _PROGRAM, _ERASE = 0xA4, 0xC0, 0xC4
_RECORD_SIZE = 0xD4
_MAX_SECTORS = (_ID - 8) // 4
# Command halfwords in execution order.
_PROGRAM_STEPS = (
    0x21AA, 0x8151,          # AA -> bank+0xAAA
    0x2155, 0x8291,          # 55 -> bank+0x554
    0x2120, 0x8151,          # 20 -> bank+0xAAA (unlock bypass)
    0x21A0, 0x8039, 0x803E,  # A0, data -> cell
    0x2190, 0x8039, 0x2100, 0x8039,  # 90, 00 (bypass reset)
)
_ERASE_STEPS = (
    0x23AA, 0x814B, 0x2255, 0x82BA,  # AA, 55
    0x2580, 0x814D,                  # 80
    0x814B, 0x82BA,                  # AA, 55
    0x2230, 0x814A,                  # 30 -> sector
)


def _word(image, offset):
    return (struct.unpack_from("<I", image, offset)[0]
            if 0 <= offset <= len(image) - 4 else None)


def _runs(image, pointer, size, steps, literals):
    """Check the entry writes the commands in order and uses both globals."""
    start = pointer & ~1
    if not pointer & 1 or start + size > len(image):
        return False
    body = struct.unpack_from(f"<{size // 2}H", image, start)
    position = 0
    for step in steps:
        try:
            position = body.index(step, position) + 1
        except ValueError:
            return False
    loaded = {_word(image, ((start + index * 2 + 4) & ~3) + (opcode & 0xFF) * 4)
              for index, opcode in enumerate(body) if opcode & 0xF800 == 0x4800}
    return literals <= loaded


def _global(image, site, register):
    """Resolve the function-prologue literal held in r5 or r6 at the site."""
    for offset in range(site - 2, max(-1, site - 0x82), -2):
        opcode = struct.unpack_from("<H", image, offset)[0]
        if opcode >> 8 == 0x48 + register:
            return _word(image, ((offset + 4) & ~3) + (opcode & 0xFF) * 4)
        if opcode & 0xFF00 == 0xB500:  # push {...,lr}: function start
            break
    return None


def find_fs_bypass_nor_profile(image: bytes, flash_size: int):
    """Return (base, size, regions, manufacturer, device) or None."""
    if not 0 < flash_size <= len(image) or len(image) < 4:
        return None
    profiles = set()
    for match in _BIND.finditer(image):
        site = match.start()
        if site & 1:
            continue
        shift = (match[3][0] << 8 | match[2][0]) >> 6
        bank = match[1][0] << shift
        getter = facts_for(image).thumb_call_target(site + 6)
        if (getter is None or not 0 <= getter <= len(image) - 8
                or image[getter:getter + 4] != _GETTER):
            continue
        record = _word(image, (getter + 4) & ~3)
        bank_global = _global(image, site, 5)
        record_global = _global(image, site, 6)
        if (record is None or record & 3 or record + _RECORD_SIZE > len(image)
                or None in (bank_global, record_global) or bank_global == record_global):
            continue
        name, count = struct.unpack_from("<2I", image, record)
        if not 1 <= count <= _MAX_SECTORS or not 0 < name < len(image):
            continue
        end = image.find(b"\0", name, name + 64)
        if end < name + 4 or any(not 0x20 <= byte <= 0x7E for byte in image[name:end]):
            continue
        sectors = struct.unpack_from(f"<{count}I", image, record + 8)
        identity, reserved, banks, first, words = struct.unpack_from("<5I", image, record + _ID)
        manufacturer, device = identity & 0xFFFF, identity >> 16
        base, size = bank + first * 2, words * 2
        if (reserved or banks != 1 or manufacturer in (0, 0xFFFF) or device in (0, 0xFFFF)
                or base <= 0 or size <= 0 or base % size or base + size != flash_size
                or sum(sectors) != size
                or any(s < 0x1000 or s & (s - 1) for s in sectors)):
            continue
        used = {bank_global, record_global}
        program, erase = (_word(image, record + offset) for offset in (_PROGRAM, _ERASE))
        if (not _runs(image, program, 0x190, _PROGRAM_STEPS, used)
                or not _runs(image, erase, 0x7A, _ERASE_STEPS, used)):
            continue
        calls = []
        start = 0
        while (offset := image.find(_PROGRAM_CALL, start)) >= 0:
            if not offset & 1 and _global(image, offset, 6) == record_global:
                calls.append(offset)
            start = offset + 1
        if len(calls) != 1:
            continue
        regions = []
        for sector in sectors:
            if regions and regions[-1][1] == sector:
                regions[-1][0] += 1
            else:
                regions.append([1, sector])
        profiles.add((base, size, tuple(map(tuple, regions)), manufacturer, device))
    return profiles.pop() if len(profiles) == 1 else None
