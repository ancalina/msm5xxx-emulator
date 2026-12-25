"""Find the drawing setup of a second panel that takes two gray pixels per byte."""
from __future__ import annotations

import re
import struct

from ...facts import facts_for

_BL = rb"[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]"
# setup(): registers 34/35 = byte columns, 36/37 = rows, then command 8 starts the transfer.
_ADDRESS = re.compile(rb"\x00\x21\x34\x20(" + _BL + rb").\x21\x35\x20(" + _BL + rb")\x00\x21\x36\x20("
                      + _BL + rb").\x21\x37\x20(" + _BL + rb")\x08\x20(" + _BL + rb")", re.S)
# Commands 30 and 32 give the same window in pixels.
_PIXELS = re.compile(rb"\x30\x20(" + _BL + rb")\x00\x20" + _BL + rb"(.)\x20" + _BL
                     + rb"\x32\x20(" + _BL + rb")\x00\x20" + _BL + rb"(.)\x20" + _BL, re.S)
# command(value): port = n << 21; strb value, [port]; the data store is the halfword at port + 2.
_COMMAND = re.compile(rb"(.)\x21\x49\x05\x08\x70\x70\x47", re.S)
_DATA = b"\x21\x49\x05\x48\x80\x70\x47"
_VENEER = bytes.fromhex("7847c04600c09fe51cff2fe1")


def _calls(facts, image, entry, size):
    if entry is None or not 0 <= entry <= len(image) - size:
        return []
    return [target for at in range(entry, entry + size - 3, 2)
            if (target := facts.thumb_call_target(at)) is not None]


def _veneer(image, address):
    """Runtime address behind a bx pc / ldr ip / bx ip veneer."""
    if not 0 <= address <= len(image) - 16 or image[address:address + 12] != _VENEER:
        return None
    return struct.unpack_from("<I", image, address + 12)[0]


def find_gray_pair_window(image: bytes) -> tuple[int, int, int] | None:
    """Return (port, width, height). None unless one complete driver is proven."""
    facts, found = facts_for(image), set()
    for match in _ADDRESS.finditer(image):
        if match.start() & 1:
            continue
        targets = [facts.thumb_call_target(match.start(group)) for group in range(1, 6)]
        register, command = targets[0], targets[4]
        if None in targets or len(set(targets[:4])) != 1 or register == command:
            continue
        # register(index, value) sends the index first and the value last, with a delay between.
        sent = [_veneer(image, target) for target in _calls(facts, image, command, 8)]
        both = [address for target in _calls(facts, image, register, 0x18)
                if (address := _veneer(image, target)) is not None]
        if len(sent) != 1 or len(both) < 2 or both[0] != sent[0] or not both[0] & both[-1] & 1:
            continue
        width, height = (image[match.start() + 8] + 1) * 2, image[match.start() + 24] + 1
        if not any(not window.start() & 1 and window[2][0] == width - 1 and window[4][0] == height - 1
                   and facts.thumb_call_target(window.start(1)) == command
                   and facts.thumb_call_target(window.start(3)) == command
                   for window in _PIXELS.finditer(image)):
            continue
        # The stores run from a copy in RAM; their distance there must match the image.
        distance = both[-1] - both[0]
        for store in _COMMAND.finditer(image):
            data = store.start() + distance
            if (not store.start() & 1 and distance > 0
                    and image[data:data + 8] == store[1] + _DATA):
                found.add((store[1][0] << 21, width, height))
    if len(found) != 1:
        return None
    port, width, height = found.pop()
    return (port, width, height) if 0x02000000 < port < 0x03000000 else None
