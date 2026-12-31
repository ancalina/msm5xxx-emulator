"""75/15/5C window panel whose command helper selects the register through a latch."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

FORMAT = 0x22  # 16 bits per pixel, one halfword each
# latch = 0, command at +4, latch = 1.
_COMMAND = re.compile(
    rb"\x00\x21(?P<high>.)\x22(?P<shift>[\x00-\xff][\x00-\x07])\x11\x80\x90\x80\x01\x20\x10\x80\x70\x47", re.DOTALL)
_DATA = re.compile(rb"(?P<high>.)\x21(?P<shift>[\x00-\xff][\x00-\x07])\x88\x80\x70\x47", re.DOTALL)
_CALL = rb".\x20.[\xf0-\xf7].[\xf8-\xff]"
_WINDOW = re.compile(rb"\x75" + _CALL[1:] + _CALL * 4 + rb"\x15" + _CALL[1:] + _CALL * 4, re.DOTALL)
_FORMAT = re.compile(rb"\xbc" + _CALL[1:] + bytes((FORMAT,)) + _CALL[1:], re.DOTALL)
# 5C, then one halfword per pixel from a table until both bounds are reached.
_PICTURE = re.compile(
    rb"\x5c\x20(?P<call>.[\xf0-\xf7].[\xf8-\xff]).\x4d\x00\x24\x00\x22\x38\x1c\x01\x37\x40\x00\x28\x5a"
    rb"(?P<pixel>.[\xf0-\xf7].[\xf8-\xff])\x01\x32(?P<columns>.)\x2a\xf6\xdb\x01\x34(?P<rows>.)\x2c\xf2\xdb",
    re.DOTALL)


def _port(match, register):
    """Base built by MOVS rX,#high; LSLS rX,rX,#shift, or None for another register."""
    shift = struct.unpack("<H", match["shift"])[0]
    if shift & 0xF83F != register << 3 | register:
        return None
    return match["high"][0] << (shift >> 6 & 31) & 0xFFFFFFFF


def _sequence(facts, start, count):
    """(immediate, call target) of consecutive MOVS r0,#imm; BL pairs."""
    return [(facts.image[at], facts.thumb_call_target(at + 2)) for at in range(start, start + count * 6, 6)]


def _bounds(facts, start, commands, data):
    """The rows and columns of one window setup, or None unless every call fits."""
    calls = _sequence(facts, start, 10)
    port = commands.get(calls[0][1])
    if port is None or any((commands if index in (0, 5) else data).get(target) != port
                           for index, (_, target) in enumerate(calls)):
        return None
    values = [value for value, _ in calls]
    return port, *(values[at] | values[at + 1] << 8 for at in (1, 3, 6, 8))


def find_latch_window(image: bytes) -> dict | None:
    """Return the panel, or None unless helpers, power-on window and boot picture agree."""
    if not isinstance(image, bytes):
        return None
    commands = {match.start(): port for match in _COMMAND.finditer(image)
                if not match.start() & 1 and (port := _port(match, 2)) is not None}
    if not commands:
        return None
    data = {match.start(): port for match in _DATA.finditer(image)
            if not match.start() & 1 and (port := _port(match, 1)) is not None}
    facts = facts_for(image)
    power_on, pictures, spans = set(), set(), []
    for match in _WINDOW.finditer(image):
        if match.start() & 1:
            continue
        bounds = _bounds(facts, match.start(), commands, data)
        if bounds is None:
            continue
        port, y0, y1, x0, x1 = bounds
        if _FORMAT.match(image, match.end()):
            calls = _sequence(facts, match.end(), 2)
            if commands.get(calls[0][1]) != port or data.get(calls[1][1]) != port:
                continue
            power_on.add(bounds)
            spans.append((match.start(), match.end() + 12 - match.start()))
        picture = _PICTURE.match(image, match.end())
        if (picture is not None and commands.get(facts.thumb_call_target(picture.start("call"))) == port
                and data.get(facts.thumb_call_target(picture.start("pixel"))) == port
                and (picture["columns"][0], picture["rows"][0]) == (x1 - x0 + 1, y1 - y0 + 1)):
            pictures.add(bounds)
            spans.append((match.start(), picture.end() - match.start()))
    if len(power_on) != 1 or power_on != pictures:
        return None
    port, y0, y1, x0, x1 = power_on.pop()
    width, height = x1 - x0 + 1, y1 - y0 + 1
    if not 0x02000000 <= port < 0x03000000 or y0 or not (64 <= width <= 256 and 64 <= height <= 256):
        return None
    return {"width": width, "height": height, "port": port, "x_origin": x0,
            "spans": [*spans, *((at, 16) for at in commands), *((at, 8) for at in data)]}
