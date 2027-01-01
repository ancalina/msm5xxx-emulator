"""Outside panel whose initializer programs an F4..F7 window and sends RGB565 as byte pairs."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

# movs rN, #0xF4; strb rN, [port]
_WINDOW_COMMAND = re.compile(rb'\xf4[\x20-\x27].\x70', re.S)


def find_bytepair_window(image: bytes):
    """Return (port, width, height, x origin), or None unless every initializer agrees."""
    facts, found = facts_for(image), set()
    for entry in {_thumb_function_start(image, match.start()) for match in _WINDOW_COMMAND.finditer(image)
                  if not match.start() & 1}:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        if not body.complete or body.truncated or body.unresolved:
            continue
        writes = [(use.address, use.value) for use in body.accesses if use.operation == 'write' and use.width == 1]
        for at in range(len(writes) - 10):
            port = writes[at][0]
            command, pixels = writes[at:at + 9], writes[at + 9:at + 11]
            if (port is None or port & 0xFFF or not 0x02000000 <= port < 0x03000000
                    or {address for address, _ in command} != {port}
                    or [value for _, value in command[::2]] != [0xF4, 0xF5, 0xF6, 0xF7, 0xF9]
                    or pixels != [(port + 2, None)] * 2):
                continue
            x0, y0, x1, y1 = (value for _, value in command[1::2])
            if None not in (x0, y0, x1, y1) and y0 == 0 and x0 + 15 <= x1 and 15 <= y1:
                found.add((port, x1 - x0 + 1, y1 + 1, x0))
    return found.pop() if len(found) == 1 else None
