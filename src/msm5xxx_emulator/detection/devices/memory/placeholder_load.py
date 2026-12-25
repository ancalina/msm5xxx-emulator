"""Find a menu redraw that reads pixels through a table's text-filled placeholder."""
import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows

# the shown picture becomes the "none" number, then an already open menu branches to _REDRAW
_CLEAR = re.compile(rb"\x20\x88(.)\x4b(.)\x4a\x98\x42\x03\xd0\x00\x23\x00\x01\x80\x18\x03\x73(.)\x48(.)\x4c\x00\x23\x20\x80"
                    rb".\x48.\x49\x03\x70.\x48\x00\x68\x80\x00\x0b\x58.\x48\x81\x1e\xbb\x42\x00\xd1(..)", re.S)
# r2 = table + none * 16; its frame count selects the frame, and the number just stored is drawn
_REDRAW = re.compile(rb"(.)\x4b(.)\x4c\x9a\x18\x93\x79\x25\x88\x01\x3b\x13\x73", re.S)


def find_placeholder_load(image):
    """Return the redraw code when the "none" entry's pixel pointer reaches no chip select.

    Moving the cursor in any such menu draws that entry, so the handset must survive the read.
    """
    facts = facts_for(image)
    found = []
    for match in _CLEAR.finditer(image):
        if match.start() & 1:
            continue
        none, table, again, shown = (facts.thumb_literal_value(match.start(group), register)
                                     for group, register in ((1, 3), (2, 2), (3, 0), (4, 4)))
        jump, = struct.unpack("<H", match[5])
        target = match.start(5) + 4 + ((jump & 0x7FF) << 1)
        redraw = _REDRAW.match(image, target) if jump & 0xFC00 == 0xE000 else None
        if (redraw is None or None in (none, table, shown) or again != none
                or facts.thumb_literal_value(redraw.start(1), 3) != none << 4
                or facts.thumb_literal_value(redraw.start(2), 4) != shown):
            continue
        entry = table + (none << 4)
        for _, source, start, size, *_ in thumb_word_copy_rows(image):
            offset = source + entry - start
            if (start <= entry <= start + size - 16 and offset + 16 <= len(image)
                    and struct.unpack_from("<I", image, offset)[0] >= 0x10000000):
                found.append(target)
    return found[0] if len(found) == 1 else None
