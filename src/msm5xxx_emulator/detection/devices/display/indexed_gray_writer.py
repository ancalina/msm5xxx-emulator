"""Byte-wide 16-bit register writers of a gray panel, and the paged panel on the outside of the handset."""
from __future__ import annotations

import re

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

_MAIN, _OUTSIDE = 0x02000000, 0x02800000
# Every register helper starts with port[0] = 0, port[0] = register; these are the memory address and the data word.
_ADDRESS = re.compile(rb'\x02\x11\x52\x07\x52\x0f\x00\x01\x00\x06\x00\x0e\x09\x07\x09\x0f\x08\x43.{4}\x5b\x06\x19\x70\x11\x21\x19\x70\x9a\x70\x98\x70\x70\x47', re.S)
_DATA = re.compile(rb'.{4}\x49\x06\x0a\x70\x12\x22\x0a\x70.{4}\x02\x40\x12\x0a\x8a\x70\x88\x70\x70\x47', re.S)
_DRIVER = re.compile(rb'.{4}\x5b\x06\x1a\x70\x01\x22\x1a\x70\x98\x70\x99\x70\x70\x47', re.S)
# (page, column): port[0] = 0xB0 | page, 0x10 | column >> 4, column & 15
_CURSOR = re.compile(rb'\x90\xb5\x04\x1c\x0f\x1c.{4}\x21\x07\x09\x0f\xb0\x22\x11\x43.{2}\xd2\x05\x11\x70\x39\x11\x49\x07\x49\x0f\x10\x23\x19\x43'
                     rb'\x11\x70\x39\x07\x09\x0f\x11\x70', re.S)


def _only(pattern, image):
    found = [match for match in pattern.finditer(image) if not match.start() & 1]
    return found[0] if len(found) == 1 else None


def _writes(facts, entry, port, **options):
    """Return the ordered (offset, value) byte writes of one complete function."""
    body = facts.function(CodeAddress(entry, 'thumb'), budget=512, **options)
    if not body.complete or body.truncated or body.unresolved:
        return None, []
    return body, [(use.address - port, use.value)
                  for use in sorted(body.accesses, key=lambda use: use.instruction.address)
                  if use.operation == 'write' and use.width == 1 and use.address in (port, port + 2)]


def _loop_counts(image, body, site):
    """Return the immediate bounds compared right before the backward branches around a call."""
    counts = set()
    for branch, target in body.back_edges:
        low, high = image[branch - 2:branch]
        if target <= site < branch and high & 0xf8 == 0x28:
            counts.add(low)
    return counts


def _outside(facts, image, calls):
    """Return (columns, pages, spans) from the initializer that clears the outside panel."""
    cursor = _only(_CURSOR, image)
    if cursor is None:
        return None
    found = []
    # The data writer sets the cursor and sends one byte; the initializer clears every cell through it.
    for writer in {_thumb_function_start(image, site) for site, target in calls if target == cursor.start()}:
        body, sent = _writes(facts, writer, _OUTSIDE)
        if body is None or [at for at, _ in sent] != [2]:
            continue
        for site in (site for site, target in calls if target == writer):
            entry = _thumb_function_start(image, site)
            setup, commands = _writes(facts, entry, _OUTSIDE)
            values = [value for at, value in commands if at == 0]
            # Normal column order, reversed row order, and the display switched on last.
            if setup is None or values[:2] != [0xa0, 0xc8] or values[-1] != 0xaf:
                continue
            counts = sorted(_loop_counts(image, setup, site))
            if len(counts) == 2 and 0 < counts[0] <= 8 < counts[1] <= 132:
                end = max(pc.address for pc in setup.instructions) + 2
                found.append((counts[1], counts[0], ((cursor.start(), len(cursor[0])), (writer, 0x10), (entry, end - entry))))
    return found[0] if len(found) == 1 else None


def find_indexed_gray_panel(image: bytes):
    address, data, driver = (_only(pattern, image) for pattern in (_ADDRESS, _DATA, _DRIVER))
    if None in (address, data, driver):
        return None
    facts = facts_for(image)
    for match, register in ((address, 0x11), (data, 0x12), (driver, 0x01)):
        _, sent = _writes(facts, match.start(), _MAIN)
        if [at for at, _ in sent] != [0, 0, 2, 2] or [value for _, value in sent[:2]] != [0, register]:
            return None
    calls = facts.call_candidates('thumb')
    # One cell writer sets the address and sends the word.
    if not any(target == address.start() and any(other == data.start() and 0 < at - site <= 16 for at, other in calls)
               for site, target in calls):
        return None
    setups = [site for site, target in calls if target == driver.start()]
    if len(setups) != 1:
        return None
    entry = _thumb_function_start(image, setups[0])
    body = facts.function(CodeAddress(entry, 'thumb'), budget=512)
    sent = {dict(call.registers).get(a.ARM_REG_R0): dict(call.registers).get(a.ARM_REG_R0 + 1)
            for call in body.call_sites if call.site.address == setups[0]}
    # Register 1: segment direction in bit 8, eight-line groups minus one in bits 0-4.
    if set(sent) != {1} or type(sent[1]) is not int or not 0 <= sent[1] < 16:
        return None
    outside = _outside(facts, image, calls)
    if outside is None:
        return None
    columns, pages, spans = outside
    return {'width': 128, 'height': 8 * (sent[1] + 1), 'origin': (), 'outside': (columns, pages),
            'spans': (*((match.start(), len(match[0])) for match in (address, data, driver)),
                      (entry, setups[0] + 4 - entry), *spans)}
