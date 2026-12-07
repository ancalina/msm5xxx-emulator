"""Sleep routine that spins until the 0x03000740 counter reads nonzero."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

# push; ldr r3, =counter; mov r7, r0; three byte samples around two RAM stores
_READER = re.compile(rb'\x90\xb5(.)\x4b\x07\x1c\x18\x78.\x4c\x01\x22\x22\x70\x19\x78\x22\x70\x1a\x78', re.S)
# add r3, sp, #0; movs r0, #2; ldrsh r0, [r3, r0]; cmp r0, #0; beq back
_RETRY = re.compile(rb'\x00\xab\x02\x20\x18\x5e\x00\x28.\xd0', re.S)
_COUNTER = (0x03000740).to_bytes(4, 'little')


def find_sleep_counter_wait(image: bytes) -> int | None:
    """Offset of the counter reader, if its caller retries while the count is zero."""
    readers = set()
    for match in _READER.finditer(image):
        at = match.start()
        literal = ((at + 6) & ~3) + 4 * match[1][0]
        if not at & 1 and image[literal:literal + 4] == _COUNTER:
            readers.add(at)
    if not readers:
        return None
    facts = facts_for(image)
    for match in _RETRY.finditer(image):
        for call in range(match.start() - 4, match.start() - 64, -2):
            target = facts.thumb_call_target(call) if call >= 0 else None
            if target in readers:
                return target
    return None
