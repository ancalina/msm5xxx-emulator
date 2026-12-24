"""Mitsubishi command-set-1 file system window inside the primary NOR."""
from __future__ import annotations

import re
import struct

# probe(): [part.start * 2 + base] = 0xff before the RAM reader fetches the ID
_PROBE = re.compile(rb'.\x48\x90\xb5.\x49(\xc0\x6a|\x00\x6b)\x09\x68\x40\x00\x47\x18\xff\x20\x38\x80', re.S)
# By part table layout: part.start less the literal, the ID offset, and its comparison ([ID + 2] << 16 | [ID]) == r7
_LAYOUTS = {b'\xc0\x6a': (0x2c, 0x120, bytes.fromhex('ff3121310a8849880904 1143b942')),
            b'\x00\x6b': (0x30, 0xa4, bytes.fromhex('a0318a88c9880904 1143b942'))}
# reader(): [p] = 0x90; ID = [p + 2] << 16 | [p]; [p] = 0xff
_READER = bytes.fromhex('90210180418809040288 1143ff220280')
_PAGE_PROGRAM = bytes.fromhex('41233b80')
_ERASE = bytes.fromhex('20210180d0210180')


def find_page_primary_profile(image: bytes, flash_size: int):
    """Return (base, size, erase regions, manufacturer, device) or None."""
    probes = [m for m in _PROBE.finditer(image) if not m.start() & 1]
    if len(probes) != 1 or _READER not in image or len(image) < flash_size:
        return None
    probe, (start_offset, ident, compare) = probes[0].start(), _LAYOUTS[probes[0][1]]
    if compare not in image[probe:probe + 0x50]:
        return None
    pool = (probe + 4 & ~3) + image[probe] * 4
    if pool + 4 > flash_size:
        return None
    part = struct.unpack_from('<I', image, pool)[0] + start_offset - ident - 12
    if not 0 <= part <= flash_size - ident - 0x2c:
        return None
    count = struct.unpack_from('<I', image, part + 4)[0]
    manufacturer, device = struct.unpack_from('<2H', image, part + ident)
    start, words = struct.unpack_from('<2I', image, part + ident + 12)
    program, erase = (value & ~1 for value in struct.unpack_from('<2I', image, part + ident + 24))
    if (count <= 8 or count > 64 or manufacturer != 0x1c or device in (0, 0xffff) or start * 2 + words * 2 != flash_size
            or _PAGE_PROGRAM not in image[program:program + 0x118] or _ERASE not in image[erase:erase + 0x58]):
        return None
    # Uniform 64 KiB blocks below eight 8 KiB boot blocks.
    sectors = struct.unpack_from(f'<{count}I', image, part + 8)
    regions = ((count - 8, 0x10000), (8, 0x2000))
    if sectors != (0x10000,) * (count - 8) + (0x2000,) * 8 or sum(sectors) != words * 2 or start * 2 & 0xffff:
        return None
    return start * 2, words * 2, regions, manufacturer, device
