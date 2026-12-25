"""Mitsubishi command-set-1 file system window inside the primary NOR."""
from __future__ import annotations

import re
import struct

# probe(): [part.start * 2 + base] = 0xff before the RAM reader fetches the ID
_PROBE = re.compile(rb'.\x48\x90\xb5.\x49(\xc0\x6a|\x00\x69)\x09\x68\x40\x00\x47\x18\xff\x20\x38\x80', re.S)
# By descriptor layout: part.start less the literal, the ID offset, the program routine less the ID,
# and the comparison ([ID + 2] << 16 | [ID]) == r7
_LAYOUTS = {b'\xc0\x6a': (0x2c, 0x120, 0x18, bytes.fromhex('ff3121310a8849880904 1143b942')),
            b'\x00\x69': (0x10, 0x144, 0x1c, bytes.fromhex('ff3141318a88c9880904 1143b942'))}
# reader(): [p] = 0x90; ID = [p + 2] << 16 | [p]; [p] = 0xff
_READER = bytes.fromhex('90210180418809040288 1143ff220280')
_PAGE_PROGRAM = re.compile(rb'\x41\x23[\x00-\x3f]\x80', re.S)  # movs r3, #0x41; strh r3, [rN]
_ERASE = bytes.fromhex('20210180d0210180')


# r7 = reader(chip base); compare it with [entry + 0x224 .. 0x226] of each entry in a zero-ended table
_TABLE_COMPARE = re.compile(re.escape(bytes.fromhex('11235b01')) + rb'.\x48.\xe0' + re.escape(
    bytes.fromhex('c9188a88c98809041143b942')) + rb'.\xd0' + re.escape(bytes.fromhex('043001680029')) + rb'.\xd1', re.S)
_TOP_BOOT = struct.pack('<9I', 0x10000, *(0x2000,) * 8)


def find_page_primary_profile(image: bytes, flash_size: int):
    """Return (base, size, erase regions, manufacturer, device) or None."""
    if _READER not in image or len(image) < flash_size:
        return None
    probes = [m for m in _PROBE.finditer(image) if not m.start() & 1]
    if not probes:
        return _table_part(image, flash_size)
    if len(probes) != 1:
        return None
    probe, (start, identity, routines, compare) = probes[0].start(), _LAYOUTS[probes[0][1]]
    if compare not in image[probe:probe + 0x50]:
        return None
    pool = (probe + 4 & ~3) + image[probe] * 4
    if pool + 4 > flash_size:
        return None
    part = struct.unpack_from('<I', image, pool)[0] + start - identity - 12
    if not 0 <= part <= flash_size - identity - 0x2c:
        return None
    return _part(image, flash_size, part, identity, identity + routines)


def _table_part(image, flash_size):
    """Resolve the only linked descriptor of a driver that walks a part table in RAM."""
    if len(_TABLE_COMPARE.findall(image)) != 1:
        return None
    found, at = [], -1
    while (at := image.find(_TOP_BOOT, at + 1)) >= 0:
        part = at - 4
        while part >= 0 and struct.unpack_from('<I', image, part)[0] == 0x10000:
            part -= 4
        part -= 4
        # The initial RAM image holds the table: this descriptor, then zero.
        if part & 3 or not 0 <= part <= flash_size - 0x250 or struct.pack('<2I', part, 0) not in image:
            continue
        profile = _part(image, flash_size, part, 0x224, 0x240)
        if profile is not None:
            found.append(profile)
    return found[0] if len(found) == 1 else None


def _part(image, flash_size, part, identity, routines):
    count = struct.unpack_from('<I', image, part + 4)[0]
    manufacturer, device = struct.unpack_from('<2H', image, part + identity)
    start, words = struct.unpack_from('<2I', image, part + identity + 12)
    program, erase = (value & ~1 for value in struct.unpack_from('<2I', image, part + routines))
    if (count <= 8 or 8 + count * 4 > identity or manufacturer != 0x1c or device in (0, 0xffff) or start * 2 + words * 2 != flash_size
            or not _PAGE_PROGRAM.search(image[program:program + 0x130]) or _ERASE not in image[erase:erase + 0x70]):
        return None
    # Uniform 64 KiB blocks below eight 8 KiB boot blocks.
    sectors = struct.unpack_from(f'<{count}I', image, part + 8)
    regions = ((count - 8, 0x10000), (8, 0x2000))
    if sectors != (0x10000,) * (count - 8) + (0x2000,) * 8 or sum(sectors) != words * 2 or start * 2 & 0xffff:
        return None
    return start * 2, words * 2, regions, manufacturer, device
