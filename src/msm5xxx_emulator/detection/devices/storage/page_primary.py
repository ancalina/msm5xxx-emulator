"""Mitsubishi command-set-1 file system window inside the primary NOR."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

# The upper chip base is stored in the same variable that the probe reads.
_UPPER_BASE = re.compile(rb'.\x4e\x01\x20([\x00\x40\x80\xc0][\x00-\x07])\x30\x60', re.S)
# Another build reads the ID inline, waits by polling and has a longer sector table.
_INLINE_PROBE = re.compile(rb'(.)\x48\x90\xb5(.)\x49\x00\x69\x09\x68\x40\x00\x40\x18\xff\x21\x01\x80\x90\x22\x02\x80'
                           rb'\x02\x88\x43\x88\x1b\x04\x1a\x43\x01\x80', re.S)
_INLINE_COMPARE = bytes.fromhex('ff3041308188c08800040843 9042')
_INLINE_PAGE_PROGRAM = bytes.fromhex('41210180')
# probe(): [part.start * 2 + base] = 0xff before the RAM reader fetches the ID
_PROBE = re.compile(rb'.\x48\x90\xb5.\x49\xc0\x6a\x09\x68\x40\x00\x47\x18\xff\x20\x38\x80', re.S)
# r1 = part + 0x120; match when ([r1 + 2] << 16 | [r1]) == ID
_COMPARE = bytes.fromhex('ff3121310a8849880904 1143b942')
# reader(): [p] = 0x90; ID = [p + 2] << 16 | [p]; [p] = 0xff
_READER = bytes.fromhex('90210180418809040288 1143ff220280')
_PAGE_PROGRAM = bytes.fromhex('41233b80')
_ERASE = bytes.fromhex('20210180d0210180')


def find_page_primary_profile(image: bytes, flash_size: int):
    """Return (base, size, erase regions, manufacturer, device) or None."""
    inline = [m for m in _INLINE_PROBE.finditer(image) if not m.start() & 1]
    if len(inline) == 1:
        return _inline_profile(image, flash_size, inline[0])
    probes = [m.start() for m in _PROBE.finditer(image) if not m.start() & 1]
    if len(probes) != 1 or _READER not in image or len(image) < flash_size:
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
    count = struct.unpack_from('<I', image, part + 4)[0]
    manufacturer, device = struct.unpack_from('<2H', image, part + 0x120)
    start, words = struct.unpack_from('<2I', image, part + 0x12c)
    program, erase = (value & ~1 for value in struct.unpack_from('<2I', image, part + 0x138))
    if (count <= 8 or count > 64 or manufacturer != 0x1c or device in (0, 0xffff) or start * 2 + words * 2 != flash_size
            or _PAGE_PROGRAM not in image[program:program + 0x118] or _ERASE not in image[erase:erase + 0x58]):
        return None
    return _boot_block_profile(image, part, count, start * 2, words * 2, manufacturer, device)


def _inline_profile(image: bytes, flash_size: int, probe: re.Match):
    """The inline-ID build; its part offsets count from the chip that ends the flash."""
    at = probe.start()
    if len(image) < flash_size or _INLINE_COMPARE not in image[at:at + 0x40]:
        return None
    facts = facts_for(image)
    literal, variable = facts.thumb_literal_value(at, 0), facts.thumb_literal_value(probe.start(2), 1)
    bases = {1 << (int.from_bytes(m[1], 'little') >> 6) for m in _UPPER_BASE.finditer(image)
             if not m.start() & 1 and facts.thumb_literal_value(m.start(), 6) == variable}
    if literal is None or variable is None or len(bases) != 1:
        return None
    chip = bases.pop()
    part = literal - 0x140
    if not 0 <= part <= flash_size - 0x168:
        return None
    count = struct.unpack_from('<I', image, part + 4)[0]
    manufacturer, device = struct.unpack_from('<2H', image, part + 0x144)
    start, words = struct.unpack_from('<2I', image, part + 0x150)
    program, erase = (value & ~1 for value in struct.unpack_from('<2I', image, part + 0x160))
    if (not 8 < count <= 79 or manufacturer != 0x1c or device in (0, 0xffff) or chip + (start + words) * 2 != flash_size
            or _INLINE_PAGE_PROGRAM not in image[program:program + 0x118] or _ERASE not in image[erase:erase + 0x70]):
        return None
    return _boot_block_profile(image, part, count, chip + start * 2, words * 2, manufacturer, device)


def _boot_block_profile(image, part, count, base, size, manufacturer, device):
    # Uniform 64 KiB blocks below eight 8 KiB boot blocks.
    sectors = struct.unpack_from(f'<{count}I', image, part + 8)
    regions = ((count - 8, 0x10000), (8, 0x2000))
    if sectors != (0x10000,) * (count - 8) + (0x2000,) * 8 or sum(sectors) != size or base & 0xffff:
        return None
    return base, size, regions, manufacturer, device
