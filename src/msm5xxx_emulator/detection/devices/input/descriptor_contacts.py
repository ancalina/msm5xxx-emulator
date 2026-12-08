"""Fold, accessory and END contacts read through a keypad's GPIO descriptor."""
from __future__ import annotations

import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_successors
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .row_execution import _word

_FOLD_OPEN, _FOLD_CLOSED = 0x06, 0x08
_ACCESSORY_ON, _ACCESSORY_OFF = 0x71, 0x72
_END = 0x51
# Host key bit to event, from menu, list and volume behavior of this driver:
# menu, up, left, OK, right, volume down, down, volume up.
_NAVIGATION = {0: 0x09, 1: 0x13, 4: 0x11, 5: 0x15, 6: 0x10, 8: 0x0e, 9: 0x12, 10: 0x0f}
_PORTS = (0x03000720, 0x03000724, 0x03000728)


def _branch(image, pc, condition):
    if _word(image, pc) & 0xff00 != condition << 8:
        return None
    targets = [target for target in _thumb_successors(image, pc, len(image)) if target != pc + 2]
    return targets[0] if len(targets) == 1 else None


def _pin_reads(image, scanner, descriptor, offset):
    """Yield the value register and end of each LDR D; LDR [D,#offset]; LDRH.

    The handset driver keeps its contact reads next to its keypad scanner.
    """
    facts = facts_for(image)
    start = max(2, (scanner & ~1) - 0x2000)
    for pc in range(start, min(scanner + 0x2000, len(image) - 0x60), 2):
        word, load = _word(image, pc), _word(image, pc + 2)
        pointer = word & 7
        if (word & 0xffc0 == 0x6800 | offset << 4 and load & 0xfff8 == 0x8800 | pointer << 3
                and facts.thumb_literal_value(pc - 2, word >> 3 & 7) == descriptor):
            yield load & 7, pc + 4


def _sent_events(image, start, end, sink):
    """Events passed as MOVS R0,#event; BL sink inside one branch arm."""
    facts = facts_for(image)
    return [_word(image, pc) & 0xff for pc in range(start, end, 2)
            if _word(image, pc) & 0xff00 == 0x2000 and _word(image, pc) != 0x20ff
            and facts.thumb_call_target(pc + 2) == sink]


def _fold_reads(image, scanner, descriptor, sink):
    """Startup tests bit 0: high sends the open event, low the closed event."""
    facts = facts_for(image)
    for value, pc in _pin_reads(image, scanner, descriptor, 4):
        level = _word(image, pc) & 7
        if _word(image, pc) != 31 << 6 | value << 3 | level:
            continue
        test = next((at for at in range(pc + 2, pc + 0x20, 2)
                     if _word(image, at) == 0x2800 | level << 8), None)
        low = _branch(image, test + 2, 0xd0) if test is not None else None
        if low is None or not test + 4 < low <= min(test + 0x30, len(image) - 0x10):
            continue
        shift = 0x0800 | 31 << 6 | level * 9
        between = [at for at in range(pc + 2, test, 2) if _word(image, at) != shift]
        if len(between) != (test - pc) // 2 - 2:
            continue
        written = []
        for at in between:
            ins = facts.decode(CodeAddress(at))
            if ins is None or ins.size != 2 or ins.id in (a.ARM_INS_B, a.ARM_INS_BX):
                break
            written.extend(ins.regs_access()[1])
        else:
            if (a.ARM_REG_R0 + level not in written and a.ARM_REG_PC not in written
                    and _sent_events(image, test + 4, low, sink) == [_FOLD_OPEN]
                    and _sent_events(image, low, low + 0xc, sink) == [_FOLD_CLOSED]):
                yield 0


def _accessory_reads(image, scanner, descriptor, sink):
    """The poll turns a low pin into 1, and 1 into the connected event."""
    facts = facts_for(image)
    for value, pc in _pin_reads(image, scanner, descriptor, 0x14):
        shift = _word(image, pc) >> 6 & 31
        if (_word(image, pc) & 0xf83f != 0x0800 | value * 9 or not 1 <= shift <= 16
                or _branch(image, pc + 2, 0xd2) != pc + 8
                or _word(image, pc + 4) != 0x2001 or _word(image, pc + 8) != 0x2000
                or _word(image, pc + 6) != 0xe000
                or _word(image, pc + 10) & 0xfff8 != 0x0600):
            continue
        state = _word(image, pc + 10) & 7
        for at in range(pc + 12, min(pc + 0x40, len(image) - 0x28), 2):
            if (_word(image, at) == 0x2000 | _ACCESSORY_ON
                    and _word(image, at + 2) == 0x2800 | state << 8
                    and _branch(image, at + 4, 0xd1) == at + 8
                    and _word(image, at + 6) == 0x2000 | _ACCESSORY_OFF
                    and any(facts.thumb_call_target(call) == sink
                            for call in range(at + 8, at + 0x20, 2))):
                yield shift - 1


def released_inputs(image, scanner, descriptor, descriptor_source, sink):
    """Return (byte address, mask, level) for an open fold and no accessory."""
    found = []
    for offset, reads in ((4, _fold_reads), (0x14, _accessory_reads)):
        pins = list(reads(image, scanner, descriptor, sink))
        port = struct.unpack_from("<I", image, descriptor_source + offset)[0]
        if len(pins) == 1 and port in _PORTS:
            mask = 1 << pins[0] % 8
            found.append((port + pins[0] // 8, mask, mask))
    return found


def navigation_events(events):
    """Name navigation keys only when the table holds the whole set once."""
    if any(events.count(event) != 1 for event in (*_NAVIGATION.values(), 0x50, 0x52)):
        return {}
    return dict(_NAVIGATION)


def end_contact(image, read, row_register, event_register):
    """A low bit 4 on the last row replaces the table event with END.

    Returns the (row, column) that closes the same wires.
    """
    value = _word(image, read) & 7
    row, event = row_register - a.ARM_REG_R0, event_register - a.ARM_REG_R0
    if (_word(image, read + 2) != 0x0800 | 5 << 6 | value * 9
            or _word(image, read + 6) != 0x2805 | row << 8
            or _word(image, read + 10) != 0x2000 | event << 8 | _END):
        return None
    table = _branch(image, read + 4, 0xd2)
    if table is None or table <= read + 10 or _branch(image, read + 8, 0xd1) != table:
        return None
    return 5, 4
