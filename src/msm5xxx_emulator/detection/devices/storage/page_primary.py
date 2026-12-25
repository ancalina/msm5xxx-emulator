"""CFI01 page-program file system window inside the primary NOR."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_layouts import StartupLayoutError, layouts

# probe(): [part.start * 2 + base] = 0xff before the RAM reader fetches the ID
_PROBE = re.compile(rb'.\x48\x90\xb5.\x49\xc0\x6a\x09\x68\x40\x00\x47\x18\xff\x20\x38\x80', re.S)
# r1 = part + 0x120; match when ([r1 + 2] << 16 | [r1]) == ID
_COMPARE = bytes.fromhex('ff3121310a8849880904 1143b942')
# reader(): [p] = 0x90; ID = [p + 2] << 16 | [p]; [p] = 0xff
_READER = bytes.fromhex('90210180418809040288 1143ff220280')
_PAGE_PROGRAM = re.compile(rb'\x41[\x20-\x27][\x00-\x3f]\x80')
_ERASE = bytes.fromhex('20210180d0210180')


# r7 = reader(chip base); compare it with [entry + 0x224 .. 0x226] of each entry in a zero-ended table
_TABLE_COMPARE = re.compile(re.escape(bytes.fromhex('11235b01')) + rb'.\x48.\xe0' + re.escape(
    bytes.fromhex('c9188a88c98809041143b942')) + rb'.\xd0' + re.escape(bytes.fromhex('043001680029')) + rb'.\xd1', re.S)


def find_page_primary_profile(image: bytes, flash_size: int):
    """Return (base, size, erase regions, manufacturer, device) or None."""
    if _READER not in image or len(image) < flash_size:
        return None
    probes = [m.start() for m in _PROBE.finditer(image) if not m.start() & 1]
    if not probes:
        return _table_part(image, flash_size)
    if len(probes) != 1:
        return None
    probe = probes[0]
    if _COMPARE not in image[probe:probe + 0x50]:
        return None
    pool = (probe + 4 & ~3) + image[probe] * 4
    if pool + 4 > flash_size:
        return None
    part = struct.unpack_from('<I', image, pool)[0] - 0x100
    if not 0 <= part <= flash_size - 0x14c:
        return None
    return _part(image, flash_size, part, 0x120, 0x138)


def _table_part(image, flash_size):
    """Resolve the only linked descriptor of a driver that walks a part table in RAM."""
    walks = [m.start() for m in _TABLE_COMPARE.finditer(image) if not m.start() & 1]
    if len(walks) != 1:
        return None
    table = facts_for(image).thumb_literal_value(walks[0] + 4, 0)
    if table is None or table & 3:
        return None
    try:
        sources = {source + table - target for _, source, target, size, _ in layouts(image)
                   if target <= table <= target + size - 8}
    except StartupLayoutError:
        return None
    if len(sources) != 1:
        return None
    part, end = struct.unpack_from('<2I', image, sources.pop())
    if end or part & 3 or not 0 <= part <= flash_size - 0x250:
        return None
    return _part(image, flash_size, part, 0x224, 0x240)


def _part(image, flash_size, part, identity, routines):
    count = struct.unpack_from('<I', image, part + 4)[0]
    manufacturer, device = struct.unpack_from('<2H', image, part + identity)
    start, words = struct.unpack_from('<2I', image, part + identity + 12)
    program, erase = (value & ~1 for value in struct.unpack_from('<2I', image, part + routines))
    # The MOV immediate and STRH must use the same source register.
    page = any(not m.start() & 1 and m[0][1] & 7 == m[0][2] & 7
               for m in _PAGE_PROGRAM.finditer(image, program, program + 0x130))
    if (count <= 8 or 8 + count * 4 > identity or manufacturer != 0x1c or device in (0, 0xffff) or start * 2 + words * 2 != flash_size
            or not page or _ERASE not in image[erase:erase + 0x70]):
        return None
    # Uniform 64 KiB blocks below eight 8 KiB boot blocks.
    sectors = struct.unpack_from(f'<{count}I', image, part + 8)
    regions = ((count - 8, 0x10000), (8, 0x2000))
    if sectors != (0x10000,) * (count - 8) + (0x2000,) * 8 or sum(sectors) != words * 2 or start * 2 & 0xffff:
        return None
    return start * 2, words * 2, regions, manufacturer, device
