"""Find the memory-mapped panel from its boot initializer and the frame copy that it calls."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

PORT = 0x02800000
# value = WIDTH; index = 2; value = HEIGHT, all stored through one port register
_SIZE = re.compile(rb'(.)[\x20-\x27][\x00-\x3f]\x81\x02[\x20-\x27][\x80-\xbf]\x80(.)[\x20-\x27][\x00-\x3f]\x81', re.S)


def _setup_size(accesses):
    """Return (width, height) when registers 1 and 2 are set before a cleared window and address."""
    sent = [(use.address - PORT, use.value) for use in accesses if use.operation == 'write' and use.width == 2
            and PORT <= use.address < PORT + 0x40]
    registers = {index[1]: value[1] for index, value in zip(sent, sent[1:]) if (index[0], value[0]) == (0x24, 0x28)}
    size = registers.get(1), registers.get(2)
    cleared = [(0x2c, 0), (0x30, 0), (0x0c, 0), (0x10, 0)]
    if (None in size or not all(1 < value <= 256 for value in size)
            or not any(sent[at:at + 4] == cleared for at in range(len(sent) - 3))):
        return None
    return size


def _copies_rows(image, facts, entry, width, height):
    """True for `HEIGHT` rows of pixels whose linear address grows by `WIDTH`."""
    head = image[entry:entry + 2]
    pixel = facts.thumb_literal_value(entry, head[1] & 7) if len(head) == 2 and head[1] & 0xf8 == 0x48 else None
    # adds rN, #WIDTH; lsls/lsrs rN, #16; strh rN, [address low]
    step = re.compile(re.escape(bytes([width])) + rb'[\x30-\x37].\x04.\x0c.\x80', re.S)
    rows = re.compile(re.escape(bytes([height])) + rb'[\x20-\x27]', re.S)
    return (pixel == PORT + 0x14 and rows.search(image, entry, entry + 0x20) is not None
            and step.search(image, entry, entry + 0x600) is not None)


def find_linear_gram(image: bytes):
    """Return width, height, port and evidence spans, or None unless every initializer agrees."""
    facts, sizes, spans = facts_for(image), set(), set()
    for match in _SIZE.finditer(image):
        entry = None if match.start() & 1 else _thumb_function_start(image, match.start())
        if entry is None:
            continue
        setup = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        size = _setup_size(setup.accesses) if setup.complete and not setup.truncated else None
        copies = () if size is None else {target.address for _, target in setup.calls
                                          if _copies_rows(image, facts, target.address, *size)}
        if len(copies) == 1:
            sizes.add(size)
            spans.add((entry, max(pc.address for pc in setup.instructions) + 2 - entry))
            spans.add((copies.pop(), 0x20))
    if len(sizes) != 1:
        return None
    width, height = sizes.pop()
    return {'width': width, 'height': height, 'port': PORT, 'spans': tuple(sorted(spans))}
