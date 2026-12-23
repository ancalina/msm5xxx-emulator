"""File-system partition inside the boot NOR, selected by an autoselect probe.

The driver reads the manufacturer and device codes at the partition its flash
records describe, then looks for them in a list of such records. An array that
does not answer autoselect ends in the firmware's fatal-error path. Partition,
sector map and codes all come from the records that this code uses.
"""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.signatures import find_all

_BL = rb".[\xf0-\xf7].[\xf8-\xff]"
# r7 = [bank cell] + record.first_word * 2; F0; AA/55/90 at +AAA/+554; read
# both codes; F0; then compare them with record+N+4/+6 for every listed record.
_PROBE = re.compile(
    rb".\x48\x90\xb5.\x49(..)\x09\x68\x40\x00\x47\x18" + _BL +
    rb"\x00\x04\x00\x0c\xf0\x23\x3b\x80\xaa\x22\x11\x01\x79\x18\x4a\x81"
    rb"\x55\x22\x15\x24\xa4\x01\x3c\x19\xa2\x82\x90\x22\x4a\x81\x39\x88\x7a\x88"
    rb"\x3b\x80\x12\x04\x0a\x43\x17\x1c\x00\x28\x01\xd1" + _BL +
    rb".\x48\x07\xe0(.)\x31\x8a\x88\xc9\x88\x09\x04\x11\x43\xb9\x42\x03\xd0"
    rb"\x04\x30\x01\x68\x00\x29\xf4\xd1\x00\x68", re.S)
_PROBE_CORE = bytes.fromhex("aa22110179184a8155221524a4013c19a28290224a813988")
_PROBE_CORE_OFFSET = 26
_LIST_LITERAL = 0x44  # ldr r0,=record list, from the probe entry
# bank cell = 0; record cell = 0; record cell = probe(); zero is fatal.
_OWNER = re.compile(rb".\x4f.\x4c\x00\x20\x38\x60\x20\x60" + _BL +
                    rb"\x20\x60\x00\x28", re.S)
_OWNER_CORE = bytes.fromhex("002038602060")
_OWNER_CORE_OFFSET = 4
# Command halfwords in execution order, with the unlock address arithmetic.
_PROGRAM_STEPS = (
    0x27AA, 0x013D, 0x815F,          # AA -> bank+0xAAA
    0x2355, 0x2515, 0x01AD, 0x82BB,  # 55 -> bank+0x554
    0x2320, 0x2555, 0x016D, 0x817B,  # 20 -> bank+0xAAA (unlock bypass)
    0x23A0, 0x8023, 0x8021,          # A0, data -> cell
    0x2090, 0x8030, 0x2000, 0x8030,  # 90, 00 (bypass reset)
)
_ERASE_STEPS = (
    0x23AA, 0x0118, 0x8143,          # AA
    0x2255, 0x2715, 0x01BF, 0x828A,  # 55
    0x2780, 0x8147,                  # 80
    0x8143, 0x828A,                  # AA, 55
    0x2130, 0x8141,                  # 30 -> sector
)


def _matches(image, pattern, core, offset):
    """Match a pattern only where its fixed core occurs, at even addresses."""
    for position in find_all(image, core):
        start = position - offset
        if start >= 0 and not start & 1 and (match := pattern.match(image, start)):
            yield match


def _word(image, offset):
    return (struct.unpack_from("<I", image, offset)[0]
            if 0 <= offset <= len(image) - 4 else None)


def _literal(image, site):
    opcode = struct.unpack_from("<H", image, site)[0]
    return _word(image, ((site + 4) & ~3) + (opcode & 0xFF) * 4)


def _runs(image, pointer, size, steps, cells):
    """Check the entry writes the commands in order and uses both cells."""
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
    return cells <= {_literal(image, start + index * 2)
                     for index, opcode in enumerate(body) if opcode & 0xF800 == 0x4800}


def _record(image, record, codes, cells, limit):
    """Return (base, size, sector size, manufacturer, device) of one record."""
    if record < 0 or record + codes + 0x24 > len(image):
        return None
    name, count = struct.unpack_from("<2I", image, record)
    if not 1 <= count <= (codes - 8) // 4 or not 0 < name < len(image):
        return None
    end = image.find(b"\0", name, name + 64)
    if end < name + 4 or any(not 0x20 <= byte <= 0x7E for byte in image[name:end]):
        return None
    sectors = struct.unpack_from(f"<{count}I", image, record + 8)
    manufacturer, device, reserved, banks, first, words = struct.unpack_from(
        "<2H4I", image, record + codes)
    program, erase = struct.unpack_from("<2I", image, record + codes + 0x1C)
    base, size = first * 2, words * 2
    if (reserved or banks != 1 or manufacturer in (0, 0xFFFF) or device in (0, 0xFFFF)
            or base <= 0 or sum(sectors) != size or base + size > limit
            or len(set(sectors)) != 1 or sectors[0] < 0x1000
            or sectors[0] & (sectors[0] - 1) or base % sectors[0]
            or not _runs(image, program, 0x128, _PROGRAM_STEPS, cells)
            or not _runs(image, erase, 0x66, _ERASE_STEPS, cells)):
        return None
    return base, size, sectors[0], manufacturer, device


def find_fs_probe_nor_profile(image: bytes, flash_size: int):
    """Return one bounded AMD x16 bank profile or None."""
    limit = min(flash_size, len(image))  # a short dump still seeds the partition
    probes = list(_matches(image, _PROBE, _PROBE_CORE, _PROBE_CORE_OFFSET))
    if len(probes) != 1:
        return None
    probe = probes[0].start()
    first_load = struct.unpack("<H", probes[0][1])[0]
    codes = probes[0][2][0] + 4
    if first_load & 0xF83F != 0x6800 or (first_load >> 6 & 31) * 4 != codes + 0xC:
        return None
    bank_cell = _literal(image, probe + 4)
    owners = {_literal(image, match.start() + 2)
              for match in _matches(image, _OWNER, _OWNER_CORE, _OWNER_CORE_OFFSET)
              if facts_for(image).thumb_call_target(match.start() + 10) == probe
              and _literal(image, match.start()) == bank_cell}
    if len(owners) != 1 or None in owners or bank_cell in owners:
        return None
    cells = owners | {bank_cell}
    # reserved = 0 and banks = 1 follow the codes in every record.
    records = {}
    for match in re.finditer(rb"(?=\x00{4}\x01\x00{3})", image):
        record = match.start() - codes - 4
        if not record & 3 and (profile := _record(image, record, codes, cells, limit)):
            records[record] = profile
    # The probe walks a RAM copy of this zero-terminated list. The listed parts
    # share one geometry, so any would do; answer with the codes it tries first.
    lists = []
    for record in records:
        head = image.find(struct.pack("<I", record))
        while head >= 0:
            entries = []
            while (entry := _word(image, head + len(entries) * 4)) in records:
                entries.append(entry)
            if not head & 3 and entry == 0 and set(entries) == set(records):
                lists.append(entries)
            head = image.find(struct.pack("<I", record), head + 1)
    geometry = {profile[:3] for profile in records.values()}
    if (len(lists) != 1 or len(geometry) != 1 or _literal(image, probe) not in records
            or (_literal(image, probe + _LIST_LITERAL) or 0) & 3):
        return None
    base, size, sector_size, id0, id1 = records[lists[0][0]]
    return dict(signature="fs-probe-amd-x16-v1", base=base, size=size,
                sector_size=sector_size, id0=id0, id1=id1, probe=probe, record=lists[0][0])
