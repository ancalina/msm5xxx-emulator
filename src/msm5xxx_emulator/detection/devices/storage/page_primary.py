"""CFI01 page-program file system window inside the primary NOR."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_layouts import StartupLayoutError, layouts

# The upper chip base is stored in the same variable that the probe reads.
_UPPER_BASE = re.compile(rb'.\x4e\x01\x20([\x00\x40\x80\xc0][\x00-\x07])\x30\x60', re.S)
# Another build reads the ID inline, waits by polling and has a longer sector table.
_INLINE_PROBE = re.compile(rb'(.)\x48\x90\xb5(.)\x49\x00\x69\x09\x68\x40\x00\x40\x18\xff\x21\x01\x80\x90\x22\x02\x80'
                           rb'\x02\x88\x43\x88\x1b\x04\x1a\x43\x01\x80', re.S)
_INLINE_COMPARE = bytes.fromhex('ff3041308188c08800040843 9042')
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
    if len(image) < flash_size:
        return partial_page_profile(image, flash_size)
    inline = [m for m in _INLINE_PROBE.finditer(image) if not m.start() & 1]
    if inline:
        return _inline_profile(image, flash_size, inline[0]) if len(inline) == 1 else None
    if _READER not in image:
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


def _inline_profile(image: bytes, flash_size: int, probe: re.Match):
    """The inline-ID build; its part offsets count from the chip that ends the flash."""
    at = probe.start()
    if _INLINE_COMPARE not in image[at:at + 0x40]:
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
    return _part(image, flash_size, part, 0x144, 0x160, chip)


def _part(image, flash_size, part, identity, routines, chip=0):
    count = struct.unpack_from('<I', image, part + 4)[0]
    manufacturer, device = struct.unpack_from('<2H', image, part + identity)
    start, words = struct.unpack_from('<2I', image, part + identity + 12)
    program, erase = (value & ~1 for value in struct.unpack_from('<2I', image, part + routines))
    base = chip + start * 2
    # The MOV immediate and STRH must use the same source register.
    page = any(not m.start() & 1 and m[0][1] & 7 == m[0][2] & 7
               for m in _PAGE_PROGRAM.finditer(image, program, program + 0x130))
    if (count <= 8 or 8 + count * 4 > identity or manufacturer != 0x1c or device in (0, 0xffff) or base + words * 2 != flash_size
            or not page or _ERASE not in image[erase:erase + 0x70]):
        return None
    # Uniform 64 KiB blocks below eight 8 KiB boot blocks.
    sectors = struct.unpack_from(f'<{count}I', image, part + 8)
    regions = ((count - 8, 0x10000), (8, 0x2000))
    if sectors != (0x10000,) * (count - 8) + (0x2000,) * 8 or sum(sectors) != words * 2 or base & 0xffff:
        return None
    return base, words * 2, regions, manufacturer, device


# The selector clears the chip base before calling the ID walk. The walk
# reads the start in words and compares the ID at (255 + imm + 4) in each part.
_SELECT = re.compile(rb'\xf0\xb5\x00\x26.\x4d\x37\x1c.\x4c\x00\x20\x2e\x60\x20\x60'
                     rb'.[\xf0-\xf7].[\xf8-\xff]\x00\x28\x02\xd1'
                     rb'.[\xf0-\xf7].[\xf8-\xff]\x20\x60\x20\x68\x00\x28', re.S)
_WORD_START = re.compile(rb'.\x48\x90\xb5.\x49\x00\x69\x09\x68\x40\x00\x47\x18\xff\x20\x38\x80', re.S)
_ID_WALK = re.compile(rb'\xff\x31(.)\x31\x8a\x88\xc9\x88\x09\x04\x11\x43\xb9\x42'
                      rb'.\xd0\x04\x30\x01\x68\x00\x29.\xd1\x00\x68', re.S)


def partial_page_profile(image: bytes, limit: int):
    """Resolve the missing top-boot bank from its selector and both callbacks."""
    if len(image) >= limit:
        return None
    facts = facts_for(image)
    selectors = [m.start() for m in _SELECT.finditer(image) if not m.start() & 1]
    if len(selectors) != 1:
        return None
    caller = selectors[0]
    probe = facts.thumb_call_target(caller + 24)
    base = facts.thumb_literal_value(caller + 4, 5)
    selected = facts.thumb_literal_value(caller + 8, 4)
    if (probe is None or probe < 0 or not _WORD_START.match(image, probe) or
            not base or not selected or (base | selected) & 3 or base == selected or
            facts.thumb_literal_value(probe + 4, 1) != base):
        return None
    anchor = facts.thumb_literal_value(probe, 0)
    walk = _ID_WALK.search(image, probe + 18, probe + 0x50)
    if not anchor or anchor & 3 or not walk or walk.start() & 1:
        return None
    descriptor = anchor + 4
    identity = 255 + walk[1][0] + 4
    part = descriptor - identity
    if (part < 0 or part & 3 or descriptor + 0x2c > len(image) or
            struct.unpack_from('<2I', image, part) != (descriptor + 0x2c, (identity - 8) // 4)):
        return None
    _, reserved, mode, start, words, _, program, erase = struct.unpack_from('<8I', image, descriptor)
    end = 2 * (start + words)
    if (reserved or mode != 2 or not len(image) < end <= limit or not start or
            not (program & erase & 1) or program >= len(image) or erase >= len(image) or
            facts.thumb_literal_value(program - 1 + 2, 3) != selected or
            facts.thumb_literal_value(program - 1 + 10, 7) != base):
        return None
    return _part(image, end, part, identity, identity + 24)
