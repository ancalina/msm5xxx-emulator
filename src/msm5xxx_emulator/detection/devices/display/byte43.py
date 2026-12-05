"""Closed byte-wide 43/42 windows and high-byte-first RGB565 producer."""
import hashlib
import struct

from ...contracts import _normalized_thumb_sha256
from ...facts import facts_for
from ...signatures import find_all

INIT_COMMANDS = (
    0, 0x2c, 2, 1, 0x20, 1, 0x26, 1, 0x26, 9, 0x26, 0xb,
    0x26, 0xf, 0x28, 1, 0x10, 3, 0x30, 0xd, 0x40, 0x81,
    0x34, 0x10, 0x2a, 0x52, 0x42, 0, 0x7f, 0x43, 0, 0x7f,
)
_BODIES = (
    (0, 326, ('cabd4c925b67d2b66c5d8d85205b092faf2223fa622d0290d0ba46e6faaf65d7', (312,))),
    (0x146, 88, ('230d8fcf06e9512c0e70babc98476a7b114bbb8b3579f011008236400447e211', ())),
    (0x19e, 76, ('038837add9556e896483c1980b156493f9f46552d91fafdd86fc5a1bf8c7de78', ())),
    (0x1ea, 282, ('fad7b4f8285c06aba8eb04e76f7d9c8590479396f3ea103416d7341dad597f89',
                    (64, 82, 90, 106, 114, 132, 140, 172, 272))),
)


def find_byte43_profile(image, ram_base, ram_size):
    if (not isinstance(image, bytes) or type(ram_base) is not int or
            type(ram_size) is not int or not 0 <= ram_base < ram_base + ram_size <= 1 << 32):
        return None
    hits = []
    facts = facts_for(image)
    for anchor in find_all(image, bytes.fromhex('00230727bf063b702c213970')):
        start = anchor - 0x32
        if any(_normalized_thumb_sha256(image, start + off, size) != shape
               for off, size, shape in _BODIES):
            continue
        x, y, blit = start + 0x146, start + 0x19e, start + 0x1ea
        cache = facts.thumb_literal_value(x + 2, 2)
        if (cache != facts.thumb_literal_value(y + 2, 2) or
                cache != facts.thumb_literal_value(blit + 0x46, 0) or
                any(facts.thumb_literal_value(pc, reg) != 0x1c000080
                    for pc, reg in ((x + 4, 6), (y + 4, 6), (blit + 0xd6, 2))) or
                any(facts.thumb_call_target(blit + off) != target for off, target in
                    ((0x52, y), (0x5a, x), (0x6a, x), (0x72, y), (0x84, y), (0x8c, x)))):
            continue
        guards, literals, ram = [], {}, set()
        valid = True
        for off, size, shape in _BODIES:
            entry = start + off
            guards.append((entry, size, hashlib.sha256(image[entry:entry + size]).hexdigest()))
            for call in shape[1]:
                target = facts.thumb_call_target(entry + call)
                valid &= target is not None and 0 <= target < len(image)
            for pc in range(entry, entry + size, 2):
                word = struct.unpack_from('<H', image, pc)[0]
                if word & 0xf800 != 0x4800:
                    continue
                pool = ((pc + 4) & ~3) + (word & 255) * 4
                if pool > len(image) - 4:
                    valid = False
                    break
                value = struct.unpack_from('<I', image, pool)[0]
                literals[pool] = value
                if 0x10000000 <= value < 0x20000000 and value != 0x1c000080:
                    ram.add((value, value + 8))
        if valid and ram and all(ram_base <= lo < hi <= ram_base + ram_size for lo, hi in ram):
            hits.append(dict(code=tuple(guards), literals=tuple(sorted(literals.items())), ram=tuple(sorted(ram))))
    return hits[0] if len(hits) == 1 else None
