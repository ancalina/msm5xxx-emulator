"""MA-3 interrupt that is a line of the two-bank interrupt controller itself."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_layouts import linked_rows

# register(line, handler): line < 0x1d, row = table + line * 0x1c, row[5] = handler
_REGISTRAR = re.compile(rb'\xf0\xb5\x04\x1c\x0f\x1c.{4}\x05\x1c\x00\x2f.\x4e\x00\xd1\x37\x1c\x00\x2c.\xdb\x1d\x2c.\xdb'
                        rb'.{12}\x1c\x20(?P<table>.\x49)\x60\x43\x40\x18\x47\x61', re.S)
_REGISTER_CALL = re.compile(rb'(?P<handler>.\x49)(?P<line>[\x00-\x1c])\x20.[\xf0-\xf7].[\xf8-\xff]', re.S)


def find_ma3_line_irq(image: bytes, sites: dict):
    """Return (bank, mask) of the only controller line whose handler reads and writes the MA-3 ports."""
    registrars = [m for m in _REGISTRAR.finditer(image) if not m.start() & 1]
    if len(registrars) != 1:
        return None
    facts, entry = facts_for(image), registrars[0].start()
    table = facts.thumb_literal_value(registrars[0].start('table'), 1)
    if table is None or table & 3:
        return None

    def reaches(handler, kind):
        """The handler calls the short port function around one of these accesses directly."""
        calls = (facts.thumb_call_target(at) for at in range(handler, min(handler + 0x80, len(image) - 3), 2))
        return any(call is not None and 0 <= site - call < 0x10 for call in calls for site in sites.get(kind, ()))

    lines = set()
    for match in _REGISTER_CALL.finditer(image):
        at = match.start()
        if at & 1 or facts.thumb_call_target(at + 4) != entry:
            continue
        handler = facts.thumb_literal_value(at, 1)
        if handler and handler & 1 and handler < len(image) and reaches(handler - 1, 'write_0') and reaches(handler - 1, 'read_2'):
            lines.add(match['line'][0])
    if len(lines) != 1:
        return None
    row = table + lines.pop() * 0x1c
    offsets = {source + row - target for _, source, target, size, _ in linked_rows(image, row)
               if row + 0x1c <= target + size}
    if len(offsets) != 1:
        return None
    status, enable, mask = struct.unpack_from('<3I', image, offsets.pop())
    if status not in (0x03000620, 0x03000624) or enable != status + 8 or not 0 < mask <= 0x8000 or mask & mask - 1:
        return None
    return (status - 0x03000620) // 4, mask
