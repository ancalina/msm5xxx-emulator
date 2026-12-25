"""Chip revision register whose value a boot check rejects below a minimum."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

_REGISTER_BLOCK, _REVISION = 0x030007A0, 0x030007AC
# revision = (raw & 0xF0) << 8 | (raw & 0xF000) >> 8 | raw & 15, read once from block[0xC] and cached
_READER = re.compile(rb".\x49(.)\x4a\x08\x79\x00\x28.\xd1\x01\x20\x08\x71(.)\x48\x80\x89\x50\x85\x50\x8d"
                     rb"\x0f\x21\x09\x03\x01\x40\x09\x0a\xf0\x23\x03\x40\x1b\x02\x19\x43\x00\x07\x00\x0f\x08\x43\x50\x85"
                     rb"\x50\x8d\x70\x47", re.S)
# below (N << 8) the check reports an unsupported chip and stops
_CHECK = re.compile(rb"\x90\xb5(.{4}).\x4f(.)\x23\x38\x80\x38\x88\x1b\x02.\x4c\x98\x42\x05\xda.{4}\x21\x1c.\x20.{4}", re.S)


def find_revision_floor(image: bytes) -> dict[str, int] | None:
    if not isinstance(image, bytes):
        return None
    facts = facts_for(image)
    readers = [match.start() for match in _READER.finditer(image) if not match.start() & 1
               and facts.thumb_literal_value(match.start(2), 0) == _REGISTER_BLOCK]
    floors = {match[2][0] << 8 for match in _CHECK.finditer(image) if not match.start() & 1
              and facts.thumb_call_target(match.start(1)) in readers}
    if len(readers) != 1 or len(floors) != 1 or not 0 < (minimum := floors.pop()) <= 0xF000:
        return None
    return {"register": _REVISION, "minimum": minimum}
