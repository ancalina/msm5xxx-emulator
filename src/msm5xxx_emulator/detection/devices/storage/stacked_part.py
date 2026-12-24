"""Stacked flash/SRAM part right after the primary NOR, driven with Intel commands.

The file system driver names the flash die in a record: a list of 64 KiB
sectors, the JEDEC identifiers, one bank and the usable range.  A format
routine erases every sector of that range with an erase routine that issues
20h/D0h/70h and waits for status bit 15, so each byte lane of the bus holds
its own x8 die.  The flash die starts at the end of the primary NOR; the rest
of the chip select window, up to board RAM, is the SRAM die.
"""
from __future__ import annotations

import struct

from ...facts import facts_for
from ...signatures import find_all

_SECTOR = 0x10000
_ERASE = bytes.fromhex("2020" "3880" "d020" "3880" "7020" "3880")
_BUSY = 0x0C12  # LSRS r2,r2,#16 on the status halfword: carry is bit 15.


def _uses_program_commands(image: bytes, entry: int) -> bool:
    """MOVS #0x40 (word program) and MOVS #0x70 (read status) in one routine."""
    words = {struct.unpack_from("<H", image, at)[0] for at in range(entry, min(entry + 0x120, len(image) - 1), 2)}
    return any(word & 0xF8FF == 0x2040 for word in words) and any(word & 0xF8FF == 0x2070 for word in words)


def _step(image: bytes, facts, start: int, add: int, register: int) -> int | None:
    """Value of the loop increment: MOVS r,#1; LSLS r,#16, or LDR r,=0xffff; ADDS r,#1."""
    for at in range(start, add, 2):
        first, second = struct.unpack_from("<2H", image, at)
        if first == 0x2001 | register << 8 and second == (register * 9 | 16 << 6):
            return _SECTOR
        if (first & 0xF800 == 0x4800 and first >> 8 & 7 == register and facts.thumb_literal_value(at, register) == 0xFFFF
                and 0x3001 | register << 8 in struct.unpack_from("<4H", image, at + 2)):
            return _SECTOR
    return None


def _erase_loops(image: bytes, facts) -> set[tuple[int, int]]:
    """(first, end) of loops that erase every 64 KiB sector through the erase routine."""
    erase = {at - 0x1E for at in find_all(image, _ERASE) if at >= 0x1E and not at & 1
             and struct.unpack_from("<H", image, at + 0x18)[0] & 0xFFC0 == 0x8800
             and struct.unpack_from("<H", image, at + 0x1A)[0] & 0xFFC0 == _BUSY & 0xFFC0}
    loops = set()
    for at in range(0, len(image) - 0x14, 2):
        first, shift = struct.unpack_from("<2H", image, at)
        register = first >> 8 & 7
        if first & 0xF800 != 0x2000 or shift != (register * 9 | 16 << 6):
            continue
        # base = imm << 16; loop: LSRS r0,base,#1; BL erase; base += 64 KiB; CMP base,#n << m; BLO loop
        for loop in range(at + 4, at + 0x12, 2):
            if (struct.unpack_from("<H", image, loop)[0] != 0x0800 | 1 << 6 | register << 3
                    or facts.thumb_call_target(loop + 2) not in erase):
                continue
            for add in range(loop + 6, loop + 0x10, 2):
                step, bound, scale, compare, branch = struct.unpack_from("<5H", image, add)
                if (step & 0xFE00 != 0x1800 or step & 7 != register or step >> 3 & 7 != register
                        or bound & 0xFF00 != 0x2300 or scale & 0xF83F != 0x001B or compare != 0x4298 | register
                        or branch & 0xFF00 != 0xD300 or add + 12 + ((branch & 0xFF ^ 0x80) - 0x80) * 2 != loop):
                    continue
                if _step(image, facts, at, add, step >> 6 & 7) == _SECTOR:
                    loops.add(((first & 0xFF) << 16, (bound & 0xFF) << (scale >> 6 & 31)))
    return loops


def find_stacked_intel_part(image: bytes, flash_size: int, ram_base: int):
    """Return (flash_base, flash_size, id0, id1, sram_base, sram_size) or None."""
    if not 0 < flash_size <= len(image) or flash_size & (flash_size - 1) or ram_base <= flash_size:
        return None
    facts = facts_for(image)
    records = set()
    for at in range(0, len(image) - 0x40, 4):
        name, count = struct.unpack_from("<2I", image, at)
        if not 8 <= count <= 0x80 or not 0 < name < len(image) or at + 8 + count * 4 + 0x24 > len(image):
            continue
        if struct.unpack_from(f"<{count}I", image, at + 8) != (_SECTOR,) * count:
            continue
        info = at + 8 + count * 4
        id0, id1, reserved, banks, usable, size, *callbacks = struct.unpack_from("<2H4I6I", image, info)
        if (reserved or banks != 1 or size != count * _SECTOR or id0 in (0, 0xFFFF) or id1 in (0, 0xFFFF)
                or any(not pointer & 1 or pointer >= len(image) for pointer in callbacks)
                or not _uses_program_commands(image, callbacks[1] - 1)):
            continue
        records.add((id0, id1, usable, size))
    if len(records) != 1:
        return None
    id0, id1, usable, size = records.pop()
    end = usable + size
    # One 64 KiB block at the start of the die stays outside the file system.
    if _erase_loops(image, facts) != {(usable, end)} or usable != flash_size + _SECTOR or end > ram_base:
        return None
    # shortcut: use the remaining chip-select window as SRAM; upgrade when
    # code or board wiring provides a decoded SRAM extent.
    sram = ram_base - end
    # shortcut: the SRAM extent is the rest of the window; read it from the board when a second image shows it.
    if not 0x80000 <= sram <= 0x400000 or sram % _SECTOR:
        return None
    return flash_size, end - flash_size, id0, id1, end, sram
