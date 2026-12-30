"""File-system NOR bank programmed through AMD unlock bypass.

The file-system device layer stores a bank base in one global and a flash
descriptor in another, then calls the descriptor's program and erase entries.
Base, sector map, size and ID all come from that code and its descriptor.
"""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.signatures import find_all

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


# Fixed-sector variant with a constant status getter instead of an ID probe.
_SLOTS = 128
_RECORD = 8 + _SLOTS * 4
_SECTOR = 0x10000
# Bus cycles of each callback in program order, as Thumb immediates and stores.
_WRITER = (
    "aa273d015b195f81",          # AA at +AAA
    "1525ad017f19bb82",          # 55 at +554
    "55256d017f197b81",          # 20 at +AAA: unlock bypass
    "a02323802180",              # A0, data
    "9020208000202080",          # 90, 00 after a failed word
    "9020308000203080",          # 90, 00: leave bypass
)
_ERASER = (
    "aa23180108184381",          # AA at +AAA
    "55221527bf01c9198a82",      # 55 at +554
    "8027478143818a8230214181",  # 80, AA, 55, 30
)
_SUSPEND = ("b0203880",)
_RESUME = ("30200880",)


def _ordered(image: bytes, start: int, end: int, fragments: tuple[str, ...]) -> bool:
    for fragment in fragments:
        code = bytes.fromhex(fragment)
        found = image.find(code, start, end)
        while found >= 0 and found & 1:
            found = image.find(code, found + 1, end)
        if found < 0:
            return False
        start = found + len(code)
    return True


def _profile(image: bytes, entry: int, flash_size: int, ram_base: int, ram_size: int):
    if entry & 3 or entry < 0 or entry + _RECORD + 0x30 > flash_size:
        return None
    name, count = struct.unpack_from("<2I", image, entry)
    if not 0 < count <= _SLOTS or not 0 < name < flash_size:
        return None
    name_end = image.find(b"\0", name, min(name + 48, flash_size))
    if name_end < name + 4 or any(not 0x20 <= byte <= 0x7E for byte in image[name:name_end]):
        return None
    sectors = struct.unpack_from(f"<{_SLOTS}I", image, entry + 8)
    if any(size != _SECTOR for size in sectors[:count]) or any(sectors[count:]):
        return None
    identity, reserved, banks, base_words, size_words, *callbacks = struct.unpack_from("<12I", image, entry + _RECORD)
    manufacturer, device = identity & 0xFFFF, identity >> 16
    base, size = base_words * 2, size_words * 2
    if (reserved or banks != 1 or manufacturer in (0, 0xFFFF) or device in (0, 0xFFFF) or size != count * _SECTOR or
            not 0 < base < base + size <= flash_size or base % _SECTOR):
        return None
    if any(not pointer & 1 or not 0 < pointer < flash_size - 0x180 for pointer in callbacks):
        return None
    _initialise, _reader, writer, eraser, status, suspend, resume = (pointer - 1 for pointer in callbacks)
    if not (_ordered(image, writer, writer + 0x138, _WRITER) and _ordered(image, eraser, eraser + 0x70, _ERASER)
            and _ordered(image, suspend, suspend + 0x80, _SUSPEND) and _ordered(image, resume, resume + 0x20, _RESUME)):
        return None
    # A constant getter next to the status callback names the RAM copy of this
    # record, so the driver never reads the chip's autoselect codes.
    if status < 8 or image[status - 8:status - 4] != _GETTER:
        return None
    copy = struct.unpack_from("<I", image, status - 4)[0]
    if copy & 3 or not ram_base <= copy <= ram_base + ram_size - _RECORD - 0x30:
        return None
    return base, size, _SECTOR, manufacturer, device


def find_bypass_fs_nor(image: bytes, flash_size: int, ram_base: int, ram_size: int) -> tuple[int, int, int, int, int] | None:
    """Return (base, size, sector, manufacturer, device) of the one partition."""
    if not isinstance(image, (bytes, bytearray)) or not 0 < flash_size <= len(image):
        return None
    profiles = set()
    # One bank follows the reserved word. Verify the sector list, status
    # getter and all command callbacks before accepting its geometry.
    for reserved in find_all(image, struct.pack("<II", 0, 1)):
        profile = _profile(image, reserved - _RECORD - 4, flash_size, ram_base, ram_size)
        if profile is not None:
            profiles.add(profile)
    return profiles.pop() if len(profiles) == 1 else None


def partial_bypass_bank(image: bytes, limit: int):
    """Recover the writable interval when the descriptor itself is absent."""
    from .descriptor_bank import _mov_shift
    from ...compact_image import _checksum_plan

    # r4 = 2 * descriptor->start + chip_base + offset. Both failed
    # comparisons branch to the same exit, before the unlock cycles.
    checks = bytes.fromhex('5b693f685b00df197c18')
    sites = [p for p in find_all(image, checks) if not p & 1]
    if len(sites) != 1:
        return None
    at = sites[0]
    facts = facts_for(image)
    if (at < 0x26 or image[at - 0x26:at - 0x24] != b'\xf0\xb4' or
            image[at - 0x22:at - 0x16] != bytes.fromhex('8f181b68ff3301339c696400') or
            image[at + 14:at + 18] != bytes.fromhex('9c4200d2') or
            image[at + 22:at + 26] != bytes.fromhex('9c4200d9') or
            at + 28 > len(image)):
        return None
    below, above = (struct.unpack_from('<H', image, at + off)[0] for off in (18, 26))
    start = _mov_shift(image, at + 10, at + 12, 3)
    last = facts.thumb_literal_value(at + 20, 3)
    if (not start or last is None or not len(image) <= start <= last < limit or
            start % _SECTOR or (last + 1) % _SECTOR or not 0xe000 <= above < below < 0xe400 or
            below - above != 4 or at + 22 + (below - 0xe000) * 2 >= len(image)):
        return None
    plan = _checksum_plan(image)
    if not plan or plan[0][-1][0] != last + 1 or plan[0][-1][1] > limit:
        return None
    # Program and erase dereference the same RAM descriptor and chip base.
    record = facts.thumb_literal_value(at - 0x24, 3)
    chip = facts.thumb_literal_value(at - 2, 7)
    if (record is None or chip is None or (chip | record) & 3 or chip == record or
            not limit <= min(chip, record) <= max(chip, record) < 0x02000000 or
            not _ordered(image, at + 28, at + 0x130, ('aa231d017f197b81', *_WRITER[1:]))):
        return None
    erasers = [p for p in find_all(image, bytes.fromhex('0068ff300130406979084018'))
               if not p & 1 and p >= 2 and facts.thumb_literal_value(p - 2, 0) == record
               and facts.thumb_literal_value(p + 16, 1) == chip
               and _ordered(image, p + 18, p + 0x40, _ERASER)]
    if len(erasers) != 1:
        return None
    # shortcut: unknown IDs and the common 64 KiB erase unit, replace when a
    # supplied sector table can be linked to the same driver.
    return start, last + 1 - start, _SECTOR, 0xffff, 0xffff
