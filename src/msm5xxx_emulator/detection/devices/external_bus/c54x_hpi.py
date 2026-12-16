"""Detect the TMS320C54x host port that a boot-table loader uploads through."""
from __future__ import annotations

import struct

# First word of every TI C54x boot table (8-bit parallel/HPI stream, MSB first).
BOOT_TABLE_KEY = 0x10AA
_LOADER_SPAN = 0x300
# Section open and first word, as (strobe offset, what the byte is):
# HPIC=0, HPIA=0, HPIC=XHPIA, HPIA=extension, HPIC=0, HPIA=address, HPID data.
_OPEN = ((0, 0), (2, 0), (8, 0), (10, 0), (0, 0x10), (2, 0x10), (8, None), (10, None),
         (0, 0), (2, 0), (8, None), (10, None), (4, None), (6, None))


def _half(image, at):
    return struct.unpack_from("<H", image, at)[0]


def _loader_base(image: bytes, start: int) -> int | None:
    """Follow constants through straight Thumb code to one whole section open."""
    end = min(start + _LOADER_SPAN, len(image) - 1)
    for first in range(start, end, 2):
        op = _half(image, first)
        # The port base: MOVS rB,#high; LSLS rB,rB,#shift.
        if op >> 11 != 4 or first + 4 > end:
            continue
        register, shift = op >> 8 & 7, _half(image, first + 2)
        if shift >> 11 or shift & 7 != register or shift >> 3 & 7 != register:
            continue
        base = (op & 0xFF) << (shift >> 6 & 31)
        if base & 0xFFF or not 0x02000000 <= base < 0x03000000:
            continue
        constants = {}
        if first >= 2 and _half(image, first - 2) >> 11 == 4:
            constants[_half(image, first - 2) >> 8 & 7] = _half(image, first - 2) & 0xFF
        stores = []
        for at in range(first + 4, end, 2):
            op = _half(image, at)
            if op >> 11 == 4:
                constants[op >> 8 & 7] = op & 0xFF
                if op >> 8 & 7 == register:
                    break
            elif op >> 11 == 14 and op >> 3 & 7 == register:
                # STRB rD,[rB,#offset]
                stores.append((op >> 6 & 31, constants.get(op & 7)))
                if len(stores) == len(_OPEN):
                    break
            elif op >> 13 == 0 or op >> 11 in (6, 7):
                constants.pop(op & 7 if op >> 13 == 0 else op >> 8 & 7, None)
            elif op >> 12 == 8 and op >> 11 & 1 or op >> 11 in (13, 15):
                constants.pop(op & 7, None)
        if len(stores) == len(_OPEN) and all(
                offset == want and (value is None or byte == value)
                for (offset, byte), (want, value) in zip(stores, _OPEN)):
            return base
    return None


def c54x_hpi_base(image: bytes) -> int | None:
    """Return the one chip-select base every boot-table loader agrees on."""
    if not isinstance(image, (bytes, bytearray)):
        return None
    key = struct.pack("<I", BOOT_TABLE_KEY)
    bases = set()
    literal = image.find(key)
    while literal >= 0:
        if not literal & 3:
            # LDR rD,[PC,#..] reaches at most 1020 bytes forward, and the key
            # must feed a CMP against the first table word.
            for at in range(max(0, literal - 1024) & ~1, literal - 1, 2):
                op = _half(image, at)
                if op >> 11 != 9 or ((at + 4) & ~3) + (op & 0xFF) * 4 != literal:
                    continue
                register = op >> 8 & 7
                if not any(_half(image, near) >> 6 == 0x10A and
                           register in (_half(image, near) & 7, _half(image, near) >> 3 & 7)
                           for near in range(at + 2, min(at + 10, len(image) - 1), 2)):
                    continue
                base = _loader_base(image, at)
                if base is not None:
                    bases.add(base)
        literal = image.find(key, literal + 1)
    return bases.pop() if len(bases) == 1 else None
