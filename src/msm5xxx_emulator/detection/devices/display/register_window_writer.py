"""Packed register<<8|value LCD writer with an 8..B window setter."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

# lsls r0, r0, #8; orrs r0, r1; movs r1, #1; lsls r1, r1, #25; strh r0, [r1]; bx lr
_WRITER = bytes.fromhex('0002084301214906' '08807047')
# registers 8, 9, A and B, then register 5 = 0x10
_WINDOW = re.compile(rb'\x08\x20.{8}\x09\x20.{8}\x0a\x20.{8}\x0b\x20.{4}\x10\x21\x05\x20.{4}', re.S)


def _window_setters(image: bytes):
    facts = facts_for(image)
    for match in _WINDOW.finditer(image):
        targets = [facts.thumb_call_target(match.start() + offset)
                   for offset in (2, 12, 22, 32, 40)]
        if (not match.start() & 1 and targets[0] is not None
                and 0 <= targets[0] <= len(image) - len(_WRITER)
                and all(target == targets[0] for target in targets)
                and image[targets[0]:targets[0] + len(_WRITER)] == _WRITER):
            yield match.start(), targets[0]


def has_register_window_writer(image: bytes) -> bool:
    return next(_window_setters(image), None) is not None


# The blitter selects a source stride for each orientation and calls the setter.
# shortcut: portrait byte strides and 256-pixel clears; upgrade for other blitters.
_GEOMETRY = re.compile(rb'.{4}\x21\x1c\x38\x1c.{4}.\x48.\x21\x49\x01'
                       rb'\x40\x18\x41\x78\x00\x29\x02\xd1'
                       rb'(.)\x21\x61\x43\x01\xe0(.)\x21\x61\x43\xc9\x19', re.S)
_CLEAR = re.compile(rb'(.)\x20\x00\x02\x01\x22\x52\x06\x00\x21'
                    rb'\x51\x80\x01\x38\xfc\xd1\x51\x80', re.S)


def register_window_geometry(image: bytes):
    """Recover the two orientation strides, corroborated by the panel clear."""
    facts = facts_for(image)
    setters = {at - 10: writer for at, writer in _window_setters(image)
               if at >= 10 and image[at - 10:at] == bytes.fromhex('90b50f1c1c1c0106090e')}
    clears = [m for m in _CLEAR.finditer(image) if not m.start() & 1]
    candidates = []
    for match in _GEOMETRY.finditer(image):
        if match.start() & 1 or facts.thumb_call_target(match.start()) not in setters:
            continue
        width, height = match.group(1)[0], match.group(2)[0]
        writer = setters[facts.thumb_call_target(match.start())]
        if not (0 < width <= height and any(
                c.group(1)[0] * 256 == width * height and any(
                    facts.thumb_call_target(site) == writer
                    for site in range(c.end(), min(c.end() + 96, len(image) - 3), 2))
                for c in clears)):
            continue
        candidates.append((width, height))
    return candidates[0] if len(candidates) == 1 else None
