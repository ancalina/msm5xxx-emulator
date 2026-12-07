"""Packed register<<8|value LCD writer with an 8..B window setter."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

# lsls r0, r0, #8; orrs r0, r1; movs r1, #1; lsls r1, r1, #25; strh r0, [r1]; bx lr
_WRITER = bytes.fromhex('0002084301214906' '08807047')
# registers 8, 9, A and B, then register 5 = 0x10
_WINDOW = re.compile(rb'\x08\x20.{8}\x09\x20.{8}\x0a\x20.{8}\x0b\x20.{4}\x10\x21\x05\x20', re.S)


def has_register_window_writer(image: bytes) -> bool:
    writers, at = set(), image.find(_WRITER)
    while at >= 0:
        writers.add(at)
        at = image.find(_WRITER, at + 2)
    if not writers:
        return False
    facts = facts_for(image)
    return any(facts.thumb_call_target(match.start() + 2) in writers
               for match in _WINDOW.finditer(image))
