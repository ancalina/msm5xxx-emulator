"""Find a 96x48 outside panel written over three GPIO outputs."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

REQUIRES = {"_descriptor_mmio_provenance": ("input.descriptor", "descriptor_mmio_provenance")}

# Pack the canvas into two bits per pixel (96 by 48), send the 0x52/0x54 start
# commands, select the panel and send 50 lines of 32 bytes.
_WRITER = re.compile(
    rb'.\x48\xf0\xb5\x00\x7e\x00\x28\x00\xd1.\xe0(?P<frame>.)\x4f\x00\x22\x00\x20'
    rb'.{42}.{8}\x30\x23.\x4e.{18}\x01\x30\x00\x06\x00\x0e\x60\x28.\xdb'
    rb'\x01\x32\x12\x06\x12\x0e\x30\x2a.\xdb'
    rb'\x00\x21\x52\x20.{4}\x00\x21\x54\x20.{4}.{4}(?P<pins>.)\x4a'
    rb'\x02\x23\x91\x89\x19\x43\x91\x81\x91\x89\x13\x68\x19\x80'
    rb'\x91\x8b\x40\x23\x19\x43\x91\x83\x91\x8b\x13\x69\x19\x80'
    rb'\x15\x1c\x91\x8d\x01\x23\x5b\x02\x99\x43\x91\x85\x91\x8d\x12\x6a\x11\x80'
    rb'\x00\x28.\xd1.{4}\x00\x24\x00\x26\x32\x20\x70\x43\xc0\x19\x00\x5d(?P<send>.{4})'
    rb'\x01\x36\x36\x06\x36\x0e\x20\x2e\xf4\xdb\x01\x34\x24\x06\x24\x0e\x32\x2c\xee\xdb', re.S)
# Eight bits, most significant first: clock low, data from bit 7, clock high.
_SENDER = bytes.fromhex(
    '30402de90050a0e10040a0e3000000eb00001fe5bc10d3e10210c1e3bc10c3e1bc10d3e1002093e5b010c2e1'
    'bc10d3e1402ec1e3801005e28111a0e1401e01e2011082e1bc10c3e1bc10d3e1002093e5b010c2e1'
    'bc10d3e1021081e3bc10c3e1bc10d3e1002093e5b010c2e1011084e2ff4001e28510a0e1ff5001e2080054e3'
    'e3ffffba')
_VENEER = bytes.fromhex('7847c04604f01fe5')
_FAST_RAM = 0x03800000


def _sender_source(image, target):
    """Follow the Thumb veneer to the copied sender and return its file offset."""
    if target is None or not 0 <= target <= len(image) - 12 or image[target:target + 8] != _VENEER:
        return None
    runtime = struct.unpack_from('<I', image, target + 8)[0]
    found, at = set(), 0
    while (at := image.find(struct.pack('<I', _FAST_RAM), at + 1, 0x10000)) >= 0:
        if at & 3 or at < 4 or at + 8 > len(image):
            continue
        source, size = struct.unpack_from('<I4xI', image, at - 4)
        offset = runtime - _FAST_RAM
        if not (source | size | runtime) & 3 and 0 < size <= 0x20000 and 0x1000 <= offset <= size - len(_SENDER) \
                and source + size <= len(image):
            found.add(source + offset)
    return found.pop() if len(found) == 1 else None


def find_gpio_serial_raster(image):
    """Return the select, clock and data masks, or None."""
    image = bytes(image)
    writers = [match for match in _WRITER.finditer(image) if not match.start() & 1]
    if len(writers) != 1:
        return None
    writer, facts = writers[0], facts_for(image)
    pins = facts.thumb_literal_value(writer.start('pins'), 2)
    source = _sender_source(image, facts.thumb_call_target(writer.start('send')))
    if type(pins) is not int or source is None:
        return None
    body = bytearray(image[source:source + len(_SENDER)])
    literal = struct.unpack_from('<I', body, 0x10)[0]
    if body[0xf] != 0xeb or literal & 0xfffff000 != 0xe51f3000:
        return None
    body[0xc:0xf] = bytes(3)
    body[0x10:0x14] = _SENDER[0x10:0x14]
    if body != _SENDER or struct.unpack_from('<I', image, source + 0x18 - (literal & 0xfff))[0] != pins:
        return None
    row = _descriptor_mmio_provenance(image, pins)
    if row is None or not 0 <= row['source'] <= len(image) - 0x24 or tuple(
            struct.unpack_from('<I', image, row['source'] + at)[0] for at in (0, 0x10, 0x20)) != (
            0x03000720, 0x03000724, 0x03000728):
        return None
    return 0x200, 2, 0x400
