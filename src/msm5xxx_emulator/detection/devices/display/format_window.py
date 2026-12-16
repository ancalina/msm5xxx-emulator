"""Byte-wide 75/15/5C window panel whose BC command selects the pixel format."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

# MOVS r2,#1; LSLS r2,r2,#25 is chip select 0x02000000; data is at +2.
PORT = 0x02000000
RGB565 = 0x28
_HEAD = re.compile(
    # Reject reversed row and column bounds, then add the column origin.
    rb"\xf0\xb5\x0e\x1c\x05\x1c\x88\x42\x03\xdd\x03\x20\xf0\xbc\x08\xbc\x18\x47\x9a\x42\x01\xdd\x04\x20\xf8\xe7"
    rb"(?P<first>.)\x32\x17\x04\x3f\x0c(?P<last>.)\x33\x1c\x04\x24\x0c.{4}.\x4b\x01\x21\xd9\x70"
    # 75, first row, last row.
    rb"\x75\x21\x01\x22\x52\x06\x11\x70\x95\x70\x96\x70"
    # 15, first column low and high, last column low and high.
    rb"\x15\x21\x11\x70\x97\x70\x39\x12\x91\x70\x94\x70\x21\x12\x91\x70", re.DOTALL)
_FORMAT = re.compile(rb"\x80\xb5\x07\x1c.{4}.\x4a\x01\x21\xd1\x70\xbc\x21\x01\x23\x5b\x06\x19\x70\x9f\x70", re.DOTALL)
# Whole-screen window followed by the pixel format in the power-on sequence.
_POWER_ON = re.compile(
    rb"\x00\x20\x88\x70(?P<column>.)\x23\x00\x22(?P<row>.)\x21(?P<window>.[\xf0-\xf7].[\xf8-\xff])"
    rb"(?P<format>.)\x20(?P<mode>.[\xf0-\xf7].[\xf8-\xff])", re.DOTALL)
# 5C, then the high and the low byte of each halfword from a byte buffer.
_PIXELS = re.compile(rb"\x5c\x20\x30\x70\x00\x20\x61\x78\x01\x30\x39\x80\x21\x78\x39\x80\xe2\x78\xe1\x1d\x15\x31\x3a\x80\xa2\x78\x3a\x80")


def _one(pattern, image):
    found = [match for match in pattern.finditer(image) if not match.start() & 1]
    return found[0] if len(found) == 1 else None


def find_format_window(image: bytes) -> dict | None:
    """Return the panel, or None unless setter, format and writer all agree."""
    if not isinstance(image, bytes):
        return None
    window, mode = _one(_HEAD, image), _one(_FORMAT, image)
    if window is None or mode is None or window["first"] != window["last"]:
        return None
    facts = facts_for(image)
    starts = [match for match in _POWER_ON.finditer(image) if not match.start() & 1
              and facts.thumb_call_target(match.start("window")) == window.start()
              and facts.thumb_call_target(match.start("mode")) == mode.start()]
    if len(starts) != 1 or starts[0]["format"][0] != RGB565:
        return None
    width, height, origin = starts[0]["column"][0] + 1, starts[0]["row"][0] + 1, window["first"][0]
    if width < 64 or height < 64:
        return None
    # A pixel loop runs on the data port that an earlier literal load put in r7.
    pixels = [match for match in _PIXELS.finditer(image) if not match.start() & 1
              and any(facts.thumb_literal_value(at, 7) == PORT + 2
                      for at in range(max(0, match.start() - 0x70), match.start(), 2) if image[at + 1] == 0x4F)]
    if not pixels:
        return None
    return {"width": width, "height": height, "port": PORT, "x_origin": origin,
            "spans": [(match.start(), match.end() - match.start()) for match in (window, mode, starts[0], *pixels)]}
