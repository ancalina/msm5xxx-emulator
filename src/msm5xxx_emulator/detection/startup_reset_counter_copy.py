"""Reset-owned I/O-pulsed word-copy initializer."""
from __future__ import annotations

import struct

from .facts import CodeAddress, facts_for
from .fact_bodies import match_thumb_contract
from .startup_capture import _normal_startup_route

# Eight word pairs per burst, a word remainder, three zero spans, then the
# fourth region. The sole call follows every data write.
_CONTRACT = {'size': 546,
 'sha256': '8e362fc839d9d833ea1558b2770f221a789c52990d0527c4c6f213e1a542deef',
 'calls': [538],
 'literals': {0: 1,
              12: 2,
              14: 3,
              18: 2,
              70: 3,
              98: 3,
              102: 3,
              134: 3,
              160: 3,
              164: 3,
              170: 3,
              216: 3,
              244: 3,
              248: 3,
              280: 3,
              304: 0,
              306: 3,
              310: 0,
              362: 3,
              390: 3,
              394: 3,
              426: 3,
              450: 0,
              454: 3,
              456: 0,
              460: 3}}
_FIELDS = {12: 0,
 14: 8,
 18: 4,
 70: 8,
 98: 16,
 102: 12,
 134: 16,
 160: 28,
 164: 20,
 170: 24,
 216: 28,
 244: 36,
 248: 32,
 280: 36,
 304: 40,
 306: 48,
 310: 44,
 362: 48,
 390: 56,
 394: 52,
 426: 56,
 454: 60,
 456: 68,
 460: 64}


def _intersects(left, right):
    return left[1] > 0 and right[1] > 0 and left[0] < right[0] + right[1] and right[0] < left[0] + left[1]


def _validated_copies(words, ram_base, ram_size, nor_end, stack):
    """Close all source/destination writes before the opaque completion call."""
    if (len(words) != 18 or any(type(value) is not int or not 0 <= value <= 0xffffffff for value in words)
            or any(type(value) is not int for value in (ram_base, ram_size, nor_end, stack))
            or ram_base < 0 or ram_size <= 0 or ram_base + ram_size > 0x100000000
            or nor_end <= 0 or not ram_base < stack <= ram_base + ram_size or stack & 3):
        return ()
    ram_end = ram_base + ram_size
    copies = [tuple(words[offset:offset + 3]) for offset in (0, 5, 10, 15)]
    zeros = [tuple(words[offset:offset + 2]) for offset in (3, 8, 13)]
    for source, target, size in copies:
        # shortcut: immutable sources below RAM; add source-view composition
        # when a proven initializer copies from an earlier RAM region.
        if (not size or (source | target | size) & 3
                or source + size > min(nor_end, ram_base)
                or not (ram_base <= target <= ram_end - size
                        or 0x03800000 <= target <= 0x03a00000 - size)):
            return ()
    for index, (target, size) in enumerate(zeros):
        if ((target | size) & 3 or target != copies[index][1] + copies[index][2]
                or not ram_base <= target <= ram_end - size):
            return ()
    data = [(target, size) for source, target, size in copies]
    if any(_intersects(left, right) for index, left in enumerate(data) for right in data[index + 1:]):
        return ()
    # Earlier clears may precede later initialized data. A later clear must
    # never destroy a copied region whose bytes we expose as initialized.
    if any(_intersects(zero, earlier) for index, zero in enumerate(zeros) for earlier in data[:index]):
        return ()
    if any(_intersects(span, (stack - 4, 4)) for span in (*data, *zeros)):
        return ()
    return tuple(copies)


def reset_counter_copy_rows(image, ram_base, ram_size, flash_size):
    if (not isinstance(image, (bytes, bytearray))
            or any(type(value) is not int for value in (ram_base, ram_size, flash_size))
            or ram_base < 0 or ram_size <= 0 or flash_size <= 0
            or ram_base + ram_size > 0x100000000):
        return ()
    image = bytes(image)
    facts = facts_for(image)
    bound = min(len(image), flash_size)

    def extract():
        try:
            root, decision, normal, entry, stacks = _normal_startup_route(image, ram_base, ram_size)
            body = match_thumb_contract(image, entry, _CONTRACT, bound, facts=facts)
            if body is None:
                return ()
            literals = body['literals']
            if literals[0] != 0x03000700 or literals[450] != 0x048000a0:
                return ()
            table = literals[12]
            if table & 3 or not 0 <= table <= bound - 72 or any(literals[offset] != table + field for offset, field in _FIELDS.items()):
                return ()
            copies = _validated_copies(struct.unpack_from('<18I', image, table), ram_base, ram_size, bound, stacks[0xe321f0d3])
            if not copies:
                return ()
            intervals = ((root, decision + 12), (normal, normal + 64))
            if any(not 0 <= start < end <= bound for start, end in intervals):
                return ()
            evidence = {(0, 4), (entry, _CONTRACT['size']), (table, 72)}
            evidence.update((start, end - start) for start, end in intervals)
            evidence.update((start, end - start) for start, end in body['pools'])
            for start, end in intervals:
                for pc in range(start, end, 4):
                    literal = facts.literal(CodeAddress(pc, 'arm'))
                    if literal is not None:
                        if not 0 <= literal.pool <= bound - 4:
                            return ()
                        evidence.add((literal.pool, 4))
            return tuple((source, target, size, tuple(sorted((*evidence, (source, size))))) for source, target, size in copies)
        except (ValueError, struct.error, IndexError, TypeError):
            return ()

    return facts.memo('reset-counter-copy-rows', (ram_base, ram_size, flash_size), extract)
