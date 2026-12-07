"""Panel behind a companion processor, proved by its framed command and pixel writers."""
from __future__ import annotations

import re
from msm5xxx_emulator.detection.fact_bodies import match_thumb_shape
from msm5xxx_emulator.detection.facts import facts_for

# bl open; movs/lsls r1 (transfer size); ldr r0, [rX, #imm]; bl pixels; bl close
_PRESENT = re.compile(rb'(?=(.[\xf0-\xf7].[\xf8-\xff])(.)\x21(.[\x00-\x07]).[\x68-\x6f]'
                      rb'.[\xf0-\xf7].[\xf8-\xff].[\xf0-\xf7].[\xf8-\xff])', re.S)
# Frames {1, 2, 5, kind, plane & 7} and {1, 3, 3}, up to their shared sender call.
_OPEN = bytes.fromhex('0eb5012200ab1a7002225a7005229a70d8704807400f18716846')
_CLOSE = bytes.fromhex('0eb5012000ab18700320587098706846')
# ldrb r0, [r1, #20]; cmp r0, #0; bne; ldrb r1, [r7, #20]; ldr r0, =register; bl write
_BACKDROP = re.compile(rb'(?=\x08\x7d\x00\x28.\xd1\x39\x7d(.)\x48.[\xf0-\xf7].[\xf8-\xff])', re.S)
# Frame {0, 5, 9, address, halfword}, around its address store and up to its sender call.
_WRITE = bytes.fromhex('8eb50f1c002100ab1970052159700921997069460331')
_WRITE_VALUE = bytes.fromhex('00ab3a0adf711a726846')
_RECEIVE = bytes.fromhex('f1b583b000200026002505240027029001900090')
# Size, digest, calls and literal loads of each driver body.
_SENDER_SHAPE = (
    0x192, '01bb487384981436c29054234a73b4ec626f801525dd5f49ce1795ac0be9fba0',
    (0x14, 0x1c, 0x24, 0x2c, 0x34, 0xf6, 0x102, 0x114, 0x11c, 0x124, 0x146, 0x14e, 0x156, 0x15e, 0x166,
     0x174, 0x17c, 0x186),
    (0x10, 0x20, 0x22, 0x30, 0x38, 0x5e, 0xe6, 0xf4, 0xfa, 0x118, 0x11a, 0x136, 0x144, 0x14a, 0x15a,
     0x162, 0x16a, 0x178, 0x17a, 0x184, 0x18a))
_RECEIVER_SHAPE = (
    0x1d6, '4455637d8f56d42b7b81029b2d3ca63a6216548b5b8acf1e90ae9aa5a40c4a25',
    (0x1a, 0x22, 0x2a, 0x78, 0xbc, 0xc4, 0x126, 0x130, 0x138, 0x152, 0x15a, 0x196, 0x1a0, 0x1a8, 0x1b6,
     0x1be, 0x1c8),
    (0x18, 0x26, 0x28, 0x2e, 0x34, 0x68, 0x76, 0x80, 0xa2, 0xac, 0xba, 0xc0, 0x116, 0x124, 0x12e, 0x156,
     0x158, 0x160, 0x186, 0x194, 0x19e, 0x1a4, 0x1ac, 0x1ba, 0x1bc, 0x1c6, 0x1cc))
_PIXEL_SHAPE = (
    0x11e, '7d68bf43855faa2915a668179471e198cb9be890e405d23649c2b33a2a211335',
    (0x16, 0x1e, 0x26, 0x70, 0xe8, 0xf0, 0x104, 0x10c, 0x116),
    (0x14, 0x22, 0x24, 0x2c, 0x2e, 0x32, 0x42, 0x6e, 0x78, 0x7e, 0x98, 0xa0, 0xe6, 0xec, 0xee, 0xf8,
     0x108, 0x10a, 0x114))


def _only(items):
    return items[0] if len(items) == 1 else None


def _immediate(image, at):
    """Decode movs rX, #imm; lsls rX, rX, #shift."""
    return image[at] << (int.from_bytes(image[at + 2:at + 4], 'little') >> 6 & 31)


def _backdrop(image, facts, sender):
    """Return the register that takes the colour behind index 0, and its code spans."""
    found = []
    for match in _BACKDROP.finditer(image):
        at = match.start()
        write = facts.thumb_call_target(at + 10)
        pool = (at + 12 & ~3) + match[1][0] * 4
        if (not at & 1 and write is not None and image.startswith(_WRITE, write)
                and image.startswith(_WRITE_VALUE, write + 26)
                and facts.thumb_call_target(write + 36) == sender and pool + 4 <= len(image)):
            found.append((int.from_bytes(image[pool:pool + 4], 'little'), [(at, 14), (write, 40), (pool, 4)]))
    return _only(found)


def find_companion_panel(image: bytes):
    """Require one present path whose sender, receiver and pixel writer share a status byte."""
    if not isinstance(image, bytes) or _OPEN not in image:
        return None
    facts = facts_for(image)
    presents = []
    for match in _PRESENT.finditer(image):
        at = match.start()
        if at & 1:
            continue
        opener, pixels, closer = (facts.thumb_call_target(at + offset) for offset in (0, 10, 14))
        if (None not in (opener, pixels, closer) and image.startswith(_OPEN, opener)
                and image.startswith(_CLOSE, closer)):
            presents.append((at, opener, pixels, closer))
    present = _only(presents)
    receiver = image.find(_RECEIVE)
    if present is None or receiver < 0 or image.find(_RECEIVE, receiver + 2) >= 0:
        return None
    at, opener, pixels, closer = present
    sender = facts.thumb_call_target(opener + len(_OPEN))
    if sender is None or facts.thumb_call_target(closer + len(_CLOSE)) != sender:
        return None
    backdrop = _backdrop(image, facts, sender)
    if backdrop is None:
        return None
    bodies = []
    for entry, shape in ((sender, _SENDER_SHAPE), (receiver, _RECEIVER_SHAPE), (pixels, _PIXEL_SHAPE)):
        body = match_thumb_shape(image, entry, shape, facts=facts)
        if body is None:
            return None
        bodies.append((entry, shape[0], body))
    send, receive, pixel = (body[1] for _, _, body in bodies)
    gpio = {send[0x38], receive[0x34], receive[0x160], pixel[0x2e], pixel[0x98]}
    data = {pixel[0x42], pixel[0xa0]}
    if len(gpio) != 1 or len(data) != 1:
        return None
    base = _immediate(image, sender + 0x54)
    stride, height = image[pixels + 0xb2], image[pixels + 0xc0]
    if base != _immediate(image, receiver + 0x3c) or base + 0x20 not in data \
            or stride * height != _immediate(image, at + 4):
        return None
    spans = [(at, 18), (opener, len(_OPEN) + 4), (closer, len(_CLOSE) + 4), *backdrop[1]]
    for entry, size, body in bodies:
        spans += [(entry, size), *((start, end - start) for start, end in body[2])]
    return {'width': stride * 2, 'height': height, 'base': base, 'status': gpio.pop() + 0xc,
            'command_port': base + 0x1c, 'data_port': base + 0x3a,
            'backdrop': backdrop[0], 'spans': spans}
