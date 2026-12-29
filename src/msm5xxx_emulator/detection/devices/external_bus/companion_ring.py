"""Companion processor that exchanges messages through two rings in its shared memory.

A table names the words: consumer and producer index of the command ring, the
same for the answer ring, two display bus words, the status word and both
buffers. The gate port starts the program with 1 and rings it with 2. The
program is not executed; the device reports ready, sends the boot result and
answers file requests.
"""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from .companion import _READ, _THUNK, _accessors, _in_bus, _sites, arm_immediate

RING_WINDOW = 0x80000
# PUSH; MOV r5, r1; MOV r4, r0; BL lock; ORR r1, r4, #base; STRH r5, [r1]
_WRITE = re.compile(rb"\x30\x40\x2d\xe9\x01\x50\xa0\xe1\x00\x40\xa0\xe1...\xeb(?P<base>..\x84\xe3)\xb0\x50\xc1\xe1", re.S)
_WORDS = 9
_CONSUMED, _PRODUCED, _RECEIVED, _ANSWERED, _STATUS, _COMMAND, _ANSWER = 0, 1, 2, 3, 6, 7, 8
_CODE = {
    # Wait for the running status, then read the index of the command ring.
    "produced": "00ab988a??4b9842??d1??484068????????",
    "consumed": "00ab988a??4b9842??d1??480068????????",
    "sent": "??484068998b????????",
    # The same on the answer ring, whose message is acknowledged at the end.
    "answered": "00ab188b??4b9842??d1e868????????",
    "answer": "??4e00ab998b306a490040180290029c",
    "received": "??4c998ba068????????",
    # The message the boot code waits for.
    "result": "b8781028??d1f8780e28??d100ab98880028",
    "doorbell": "0220??21c90508807047",
}


def companion_ring_property(image: bytes) -> str | None:
    """Return the machine option, or None unless both rings and the gate close."""
    if not isinstance(image, bytes):
        return None
    sites = {}
    for name, mask in _CODE.items():
        found = _sites(image, mask)
        if len(found) != 1:
            return None
        sites[name] = found[0]
    facts = facts_for(image)
    literal, call = facts.thumb_literal_value, facts.thumb_call_target
    if any(literal(sites[name] + 4, 3) != 0xAA55 for name in ("produced", "consumed", "answered")):
        return None
    tables = {literal(sites["produced"] + 10, 0), literal(sites["consumed"] + 10, 0), literal(sites["sent"], 0),
              literal(sites["answer"], 6), literal(sites["received"], 4)}
    table = tables.pop()
    if tables or table is None or table & 3 or not 0 <= table <= len(image) - _WORDS * 4:
        return None

    def accessor(name, offset):
        at = call(sites[name] + offset)
        if at is None or image[at:at + 8] != _THUNK:
            return None
        return int.from_bytes(image[at + 8:at + 12], "little")

    # The accessors run from copied code: one copy distance must fit both.
    loads = {accessor(*item) for item in (("produced", 14), ("consumed", 14), ("answered", 12))}
    stores = {accessor(*item) for item in (("sent", 6), ("received", 6))}
    if len(loads) != 1 or len(stores) != 1 or None in loads | stores:
        return None
    distance = loads.pop() - stores.pop()
    links = {(base, arm_immediate(image, match.start("base")))
             for match in _WRITE.finditer(image) if not match.start() & 3
             for start, base in _accessors(image, _READ).items() if start - match.start() == distance}
    if len(links) != 1:
        return None
    read, write = links.pop()
    words = struct.unpack_from(f"<{_WORDS}I", image, table)
    offsets = [word % RING_WINDOW for word in words]
    window = words[0] - offsets[0]
    gate = image[sites["doorbell"] + 2] << 23
    read, write = read | window, write | window
    if (len(set(words)) != _WORDS or any(word - offset != window or word & 1 for word, offset in zip(words, offsets))
            or not all(map(_in_bus, (gate, read, write))) or len({gate, read, write}) != 3):
        return None
    fields = gate, write, read, *(offsets[i] for i in (_CONSUMED, _PRODUCED, _STATUS, _ANSWERED, _COMMAND, _ANSWER))
    return "companion-ring=" + ":".join(f"{value:x}" for value in fields)
