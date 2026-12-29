"""Two panels behind a VideoCore host port, proved by its driver and boot picture code."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.arm import thumb_veneer_pointer
from msm5xxx_emulator.detection.capabilities import Capability, Evidence, ResourceClaim
from msm5xxx_emulator.detection.facts import facts_for

# Host port at #n << shift: +0 data, +4 address (low, high), +6 control with bit 7 ready.
# Both routines select autoincrement (0x30), store the address and move one word.
_WRITE = re.compile(rb"\x80\xb4(.)\x27(..)\xfa\x88\x30\x23\xfb\x80\xb8\x80\x00\x0c\xb8\x80\x39\x80\x08\x0c\x38\x80"
                    rb"\xf8\x88\x00\x0a\xfc\xd3\xfa\x80\x80\xbc\x70\x47", re.S)
_READ = re.compile(rb"(.)\x23(..)\x80\xb4\xd9\x88\x30\x22\xda\x80\x98\x80\x00\x0c\x98\x80\x18\x88\x1a\x1c\xd0\x88\x00\x0a\xfc\xd3"
                   rb"\x01\x20\x40\x02\x90\x80\x00\x20\x90\x80\x10\x88\x13\x88\x1b\x04\x18\x43\xd7\x88\x3b\x0a\xfc\xd3"
                   rb"\xd1\x80\x80\xbc\x70\x47", re.S)
_BL = rb"(?:.[\xf0-\xf7].[\xf8-\xff])"
# fill(display, x, y, width, height, colour): unless the VideoCore sleeps, send the 24 byte command 11.
_FILL = re.compile(rb"\x90\xb5\x87\xb0\x0a\x9f\x0b\x9c\x05\x97.\x4f\x03\x92\x02\x91\x01\x90\x04\x93\x06\x94\x38\x68" + _BL
                   + rb".\x48\x00\x68\x00\x28\x0a\xdb(.)\x49\x09\x78\x00\x29\x06\xd1\x7a\x68\x01\xab\x00\x92\x18\x22\x0b\x21"
                   + _BL + rb"\x38\x68" + _BL + rb"\x07\xb0\x90\xbc\x08\xbc\x00\x20\x18\x47", re.S)
_FILL_ASLEEP = 0x24
# movs r1, #height; str r1, [sp]; y = x = 0; movs r3, #width; movs r0, #display; bl fill
_CLEAR = re.compile(rb"(.)\x21\x00\x91(?:\x01\x92)?\x00\x22\x00\x21(.)\x23([\x00\x01])\x20(?:\x01\x92)?(?=" + _BL + rb")", re.S)
# VideoCore interrupt: unless it sleeps, look for messages and signal the task.
_HANDLER = re.compile(rb".\x48\x00\xb5\x00\x78\x00\x28\x0c\xd1(.)\x48\x00\x78\x01\x28\x08\xd0" + _BL
                      + rb"\x00\x28\x04\xd1\x01\x21\x89\x06.\x48" + _BL + rb"\x08\xbc\x18\x47", re.S)
_HANDLER_ASLEEP = 0x0A
# polarity(pin, 1); register(pin, 1, handler)
_INSTALL = re.compile(rb"\x01\x21(.)\x20" + _BL + rb"\x01\x21(.)\x20(.)\x4a(?=" + _BL + rb")", re.S)
# register() checks its GPIO number against 0..47.
_REGISTER = bytes.fromhex("f0b5071c0d1c141c002801db2f2f")


def _sites(pattern, image):
    return [match for match in pattern.finditer(image) if not match.start() & 1]


def _base(image, match):
    """Decode MOVS rB, #n; LSLS rB, rB, #shift."""
    register, shift = image[match.start(1) + 1] & 7, int.from_bytes(match[2], "little")
    return match[1][0] << (shift >> 6) if shift & 0xF83F == register * 9 and shift >> 6 < 32 else None


def find_videocore_panels(image: bytes) -> dict | None:
    """Return the port, interrupt pin and both panel sizes, or None unless all of them close."""
    if not isinstance(image, bytes):
        return None
    writers, readers = _sites(_WRITE, image), _sites(_READ, image)
    fills = _sites(_FILL, image) if writers and readers else ()
    bases = {_base(image, match) for match in (*writers, *readers)}
    if len(bases) != 1:
        return None
    base = bases.pop()
    if base is None or not 0x02000000 <= base < 0x03000000 or base & 0xFFFFF:
        return None
    facts = facts_for(image)
    # The boot code and the main program each link their own copy.
    entries = {fill.start(): facts.thumb_literal_value(fill.start() + _FILL_ASLEEP, 1) for fill in fills}
    spans = [(match.start(), len(match[0])) for match in (*writers, *readers, *fills)]
    pins = set()
    for install in _sites(_INSTALL, image):
        register = facts.thumb_call_target(install.end())
        entry = facts.thumb_literal_value(install.start(3), 2)
        handler = _HANDLER.match(image, entry & ~1) if entry is not None and entry & 1 else None
        if (install[1] == install[2] and register is not None and image.startswith(_REGISTER, register)
                and handler is not None and facts.thumb_literal_value(handler.start() + _HANDLER_ASLEEP, 0) in {*entries.values()} - {None}):
            pins.add(install[1][0])
            spans += [(install.start(), len(install[0]) + 4), (handler.start(), len(handler[0]))]
    sizes = ({}, {})
    for clear in _sites(_CLEAR, image):
        target = facts.thumb_call_target(clear.end())
        if target is not None and target not in entries:
            pointer = thumb_veneer_pointer(image, target)
            target = pointer & ~1 if pointer is not None else None
        if target in entries:
            sizes[clear[3][0]][clear[2][0], clear[1][0]] = (clear.start(), len(clear[0]) + 4)
    if len(pins) != 1 or any(len(found) != 1 for found in sizes):
        return None
    pin = pins.pop()
    (main, first), (outside, second) = (next(iter(found.items())) for found in sizes)
    if not pin < 48 or any(not 8 < side <= 256 or side & 1 for side in (*main, *outside)):
        return None
    return {"width": main[0], "height": main[1], "outside": outside, "base": base, "pin": pin,
            "spans": [*spans, first, second]}


def videocore_capability(original, loaded, cfg, matches):
    """Admit the panel pair that a VideoCore draws, with its host port and interrupt pin."""
    panel = find_videocore_panels(original)
    if not matches(panel, original, loaded, cfg):
        return None
    sizes, base = (panel['width'], panel['height'], *panel['outside']), panel['base']
    geometry = (*sizes[:2], base, *sizes[2:])
    evidence = Evidence('display-writer', ('videocore', *geometry), tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,), parameters=(('videocore', geometry),),
        properties=(('videocore-host', ':'.join(f'{value:x}' for value in (base, panel['pin'], *sizes))),),
        claims=(ResourceClaim('address', 'source-display-writer', base, base + 8),))
