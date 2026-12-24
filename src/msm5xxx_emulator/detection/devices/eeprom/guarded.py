"""24LCxx driver that rejects every offset with bit 15 set before it touches the bus."""
from __future__ import annotations
import re

from ...facts import facts_for

# Hex code; L<r> is a literal load into register r and BL is any call.
_WRITE = ('f7b5 d545 01da BL 85b0 0f04 3f0c 1604 360c 91b0 0120 c003 3840 L1 1591 L4 0028 04d1 b819 0123 db03 1840 1cd0 L3 9f42 19d0 '
          'BL 2088 0428 07dc 0428 05dc 321c 391c L0 0023 BL 0022 04b4 331c 3a1c 1699 L0 BL 01b0 0620 16b0 03b0 f0bd')
_READ = ('f0b5 d545 01da BL 071c 0c04 240c 1504 2d0c 0120 c003 2040 L6 0028 04d1 6019 0123 db03 1840 1bd0 L3 9c42 18d0 '
         'BL L0 0088 0428 07dc 0428 05dc 2a1c 211c L0 0023 BL 0022 04b4 2b1c 221c 311c L0 BL 01b0 0620 f0bd')
CAPACITY = 0x8000


def _compiled(shape):
    parts = {'BL': b'[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]'}
    return re.compile(b''.join(
        parts.get(word) or (b'[\x00-\xff]' + re.escape(bytes([0x48 | int(word[1])])) if word[0] == 'L'
                            else re.escape(bytes.fromhex(word))) for word in shape.split()))


_SHAPES = _compiled(_WRITE), _compiled(_READ)


def find_24lcxx_guarded_driver(image: bytes) -> tuple[int, int, int] | None:
    """Return the unique (read, write, capacity) entries of the bit-15 guarded driver."""
    image = bytes(image)
    found = [[match.start() for match in shape.finditer(image) if not match.start() & 1] for shape in _SHAPES]
    if any(len(entries) != 1 for entries in found):
        return None
    write, read = found[0][0], found[1][0]
    facts = facts_for(image)
    marker = facts.thumb_literal_value(write + 0x1C, 1)
    # Both error paths reference the same terminated diagnostic string.
    if marker is None or not 0 < marker < len(image):
        return None
    end = image.find(b"\0", marker, marker + 128)
    if (end <= marker or not image[marker:end].isascii() or facts.thumb_literal_value(read + 0x1A, 6) != marker
            or facts.thumb_literal_value(write + 0x30, 3) != 0xFFFF or facts.thumb_literal_value(read + 0x2A, 3) != 0xFFFF):
        return None
    return read, write, CAPACITY
