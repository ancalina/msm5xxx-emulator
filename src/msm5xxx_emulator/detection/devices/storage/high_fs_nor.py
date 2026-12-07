"""Second x16 AMD-command NOR that the filesystem driver maps right above RAM."""
from __future__ import annotations

import re
import struct
from msm5xxx_emulator.detection.facts import facts_for

# movs r0, #n; lsls r0, r0, #s; str r0, [r4]; bl RAM test; cmp r0, #0; bne; bl probe; str r0, [r6]
_OPEN = re.compile(rb'(?=(.)\x20(.[\x00-\x07])\x20\x60.[\xf0-\xf7].[\xf8-\xff]\x00\x28.\xd1'
                   rb'.[\xf0-\xf7].[\xf8-\xff]\x30\x60)', re.S)
# ldr r0, =part; movs r1, #1; lsls r1, r1, #9; adds r0, r0, r1
_PROBE = re.compile(rb'.\x48\x01\x21\x49\x02\x40\x18', re.S)
_PART_ID = 0x220
_PARAMETER_OFFSETS = (0, 0x2000, 0x4000, 0x6000, 0x8000, 0xa000, 0xc000, 0xe000, 0xf000)


def find_high_fs_nor(image: bytes, ram_base: int, ram_size: int) -> dict | None:
    """Require the driver's base, its default part and the boot code's parameter sectors to agree."""
    opens = []
    for match in _OPEN.finditer(image):
        shift = int.from_bytes(match[2], 'little')
        if not match.start() & 1 and not shift & 0x3f:
            opens.append((match.start(), match[1][0] << (shift >> 6)))
    if len(opens) != 1 or opens[0][1] != ram_base + ram_size:
        return None
    at, base = opens[0]
    facts = facts_for(image)
    probe = facts.thumb_call_target(at + 14)
    if probe is None or _PROBE.match(image, probe) is None:
        return None
    part = facts.thumb_literal_value(probe, 0)
    if part is None or part + _PART_ID + 4 > len(image):
        return None
    count = struct.unpack_from('<I', image, part + 4)[0]
    if not 8 < count <= 0x86:
        return None
    sectors = struct.unpack_from(f'<{count}I', image, part + 8)
    # The filesystem ends where the parameter sectors, the chip's last 64 KiB, begin.
    used = sum(sectors)
    size = used + 0x10000
    parameters = struct.pack('<9I', *(base + used + offset & 0xffffffff for offset in _PARAMETER_OFFSETS))
    id0, id1 = struct.unpack_from('<2H', image, part + _PART_ID)
    if (sectors != (0x2000,) * 8 + (0x10000,) * (count - 8) or size & size - 1
            or parameters not in image or id0 in (0, 0xffff) or id1 in (0, 0xffff)):
        return None
    return {'base': base, 'size': size, 'id0': id0, 'id1': id1,
            'erase_regions': ((8, 0x2000), (count - 8, 0x10000), (8, 0x2000))}
