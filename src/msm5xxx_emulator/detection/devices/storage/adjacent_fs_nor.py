"""Bottom-boot AMD x16 NOR that the filesystem driver maps right behind the program NOR."""
from __future__ import annotations

import re
import struct
from msm5xxx_emulator.detection.facts import facts_for


def _shape(text: str) -> re.Pattern:
    """Compile hexadecimal halfwords; ``??`` matches any byte."""
    text = text.replace(' ', '')
    return re.compile(b''.join(b'(?s:.)' if text[at:at + 2] == '??' else re.escape(bytes.fromhex(text[at:at + 2]))
                               for at in range(0, len(text), 2)))


# ldr r1, =state; ldr r2, =part_pointer; *state = 0 (chip base); *part_pointer = part; state[4] = 0
_INIT = _shape('??49 0020 ??4a 0860 1060 ??48 1060 0020 0871 7047')
# end = offset + length <= part[0x234] * 2; source = part[0x230] * 2 + *state + offset
_READ = _shape('90b5 ??4b 8f18 0124 1b68 6402 1b19 5c6b 6400 a742 00d9 ??e0 ??4f 3c79 012c 03d1 0120 90bc 08bc 1847'
               '1b6b 3f68 5b00 db19 5918')
# Same bounds; 0xaa to base + 0xaaa opens the unlock-bypass sequence.
_PROGRAM = _shape('f0b4 ??4c 8f18 0125 2368 6d02 5b19 5d6b 6d00 af42 00d9 ??e0 ??4d 2f79 002f 02d0 022f 00d0 ??e0'
                  '??4d 1b6b 2f68 5b00 db19 5c18 6608 7600 aa27 3d01 5b19 5f81')
# movs r3, #0xa0; strh r3, [r4]; strh r1, [r4]
_PROGRAM_WORD = bytes.fromhex('a02323802180')
# word = part[0x230] + offset / 2; aa/55/80/aa/55/30 with the unlock cycles at 0xaaa and 0x554
_ERASE = _shape('90b5 ??4c 071c 2079 0028 0bd0 0128 05d0 0228 07d1 0120 90bc 08bc 1847 ??49 ??48 ???? ???? ??48 0121 0068'
                '4902 4018 006b 7908 4018 a060 2168 4000 4118 aa22 1001 0818 4281 5522 1523 9b01 c918 8a82 8023 4381'
                'aa23 4381 8a82 3021 4181 0120 2071 0020')
_SECTORS, _PART_ID, _BASE, _CALLBACKS = 8, 0x224, 0x230, 0x238


def find_adjacent_fs_nor(image: bytes, flash_size: int, ram_base: int, ram_size: int) -> dict | None:
    """Require the part record, its initializer and its callbacks to describe one chip at ``flash_size``."""
    facts = facts_for(image)
    parts = []
    for match in _INIT.finditer(image):
        at = match.start()
        if at & 1:
            continue
        state = facts.thumb_literal_value(at, 1)
        pointer = facts.thumb_literal_value(at + 4, 2)
        part = facts.thumb_literal_value(at + 10, 0)
        if (part is not None and not part & 3 and part + _CALLBACKS + 12 <= len(image)
                and all(value is not None and not value & 3 and ram_base <= value <= ram_base + ram_size - 8
                        for value in (state, pointer))):
            parts.append((state, pointer, part))
    if len(parts) != 1:
        return None
    state, pointer, part = parts[0]
    count = struct.unpack_from('<I', image, part + 4)[0]
    if not 8 < count <= (_PART_ID - _SECTORS) // 4:
        return None
    sectors = struct.unpack_from(f'<{count}I', image, part + _SECTORS)
    size = sum(sectors)
    id0, id1 = struct.unpack_from('<2H', image, part + _PART_ID)
    base_words, size_words, read, program, erase = struct.unpack_from('<5I', image, part + _BASE)
    if (sectors != (0x2000,) * 8 + (0x10000,) * (count - 8) or size & size - 1
            or base_words * 2 != flash_size or size_words * 2 != size
            or flash_size % size or flash_size + size > ram_base
            or id0 in (0, 0xffff) or id1 in (0, 0xffff)
            or not read & program & erase & 1):
        return None
    read, program, erase = read - 1, program - 1, erase - 1
    if (_READ.match(image, read) is None or _PROGRAM.match(image, program) is None
            or _ERASE.match(image, erase) is None
            or image.find(_PROGRAM_WORD, program, program + 0x100) < 0):
        return None
    # Every callback has to work on the chip that the initializer set up.
    if ([facts.thumb_literal_value(read + 2, 3), facts.thumb_literal_value(program + 2, 4),
         facts.thumb_literal_value(erase + 36, 0)] != [pointer] * 3
            or [facts.thumb_literal_value(read + 24, 7), facts.thumb_literal_value(program + 24, 5),
                facts.thumb_literal_value(program + 38, 5), facts.thumb_literal_value(erase + 2, 4)] != [state] * 4):
        return None
    return {'base': flash_size, 'size': size, 'id0': id0, 'id1': id1}
