"""Fold, accessory and END contacts read through a keypad's GPIO descriptor."""
from __future__ import annotations

import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_successors
from msm5xxx_emulator.detection.contracts import match_thumb_pattern
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .row_execution import _word

_FOLD_OPEN, _FOLD_CLOSED = 0x06, 0x08
_ACCESSORY_ON, _ACCESSORY_OFF = 0x71, 0x72
_END = 0x51
# Host key bit to event, from menu, list and volume behavior of this driver:
# menu, up, left, OK, right, volume down, down, volume up.
_NAVIGATION = ({0: 0x09, 1: 0x13, 4: 0x11, 5: 0x15, 6: 0x10, 8: 0x0e, 9: 0x12, 10: 0x0f},
               {0: 0x09, 1: 0x83, 4: 0x85, 5: 0x8b, 6: 0x86, 8: 0x8a, 9: 0x84, 10: 0x89})
# The scan with an END cell sends another set; volume and list behavior name it.
END_CELL_NAVIGATION = {0: 0x09, 1: 0x14, 4: 0x12, 5: 0x16, 6: 0x11, 8: 0x0f, 9: 0x13, 10: 0x10}
# The scan beside its own fold read sends a third set, named by the same menu, list and volume behavior.
FOLD_SCAN_NAVIGATION = {0: 0x09, 1: 0x85, 4: 0x87, 5: 0x8d, 6: 0x88, 8: 0x8c, 9: 0x86, 10: 0x8b}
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
                and (facts.thumb_literal_value(pc - 2, word >> 3 & 7) == descriptor
                     or _word(image, pc - 2) & 0xf800 == 0x2000 and _word(image, pc - 2) >> 8 & 7 != word >> 3 & 7
                     and facts.thumb_literal_value(pc - 4, word >> 3 & 7) == descriptor)):
            yield load & 7, pc + 4


def _sent_events(image, start, end, sink):
    """Events passed as MOVS R0,#event; BL sink inside one branch arm."""
    facts = facts_for(image)
    return [_word(image, pc) & 0xff for pc in range(start, end, 2)
            if _word(image, pc) & 0xff00 == 0x2000 and _word(image, pc) != 0x20ff
            and facts.thumb_call_target(pc + 2) == sink]


def fold_read(image, scanner, descriptor, sink):
    """Return where startup reads bit 0 and sends the open or the closed event for it."""
    sites = list(_fold_read_sites(image, scanner, descriptor, sink))
    return sites[0] if len(sites) == 1 else None


def _fold_reads(image, scanner, descriptor, sink):
    return [0 for _ in _fold_read_sites(image, scanner, descriptor, sink)]


def _fold_read_sites(image, scanner, descriptor, sink):
    facts = facts_for(image)
    for value, pc in _pin_reads(image, scanner, descriptor, 4):
        level = _word(image, pc) & 7
        if _word(image, pc) != 31 << 6 | value << 3 | level:
            continue
        test = next((at for at in range(pc + 2, pc + 0x20, 2)
                     if _word(image, at) == 0x2800 | level << 8), None)
        if test is not None and _word(image, test + 2) & 0xf800 == 0x4800:
            test += 2  # a literal load keeps the flags
        low = _branch(image, test + 2, 0xd0) if test is not None else None
        if low is None or not test + 4 < low <= min(test + 0x40, len(image) - 0x10):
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
                yield pc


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


def _inverted_accessory_reads(image, scanner, descriptor, sink, offset=0x14, connected=0x70):
    """The scanner clears a preset 1 on a high pin and sends the connected event or the next one."""
    facts = facts_for(image)
    for value, pc in _pin_reads(image, scanner, descriptor, offset):
        shift, cleared = _word(image, pc) >> 6 & 31, _word(image, pc + 4) >> 8 & 7
        # A literal load may come before the pin state is narrowed to a byte.
        extended = _word(image, pc + 8 if _word(image, pc + 6) & 0xf800 == 0x4800 else pc + 6)
        if (_word(image, pc) & 0xf83f != 0x0800 | value * 9 or not 1 <= shift <= 16
                or _branch(image, pc + 2, 0xd3) != pc + 6
                or _word(image, pc + 4) != 0x2000 | cleared << 8
                or not any(_word(image, at) == 0x2001 | cleared << 8 for at in range(pc - 8, pc, 2))
                or extended & 0xfff8 != 0x0600 | cleared << 3):
            continue
        for at in range(pc + 8, min(pc + 0x40, len(image) - 0x28), 2):
            if (_word(image, at) == 0x2000 | connected
                    and _word(image, at + 2) == 0x2800 | (extended & 7) << 8
                    and _branch(image, at + 4, 0xd1) == at + 8
                    and _word(image, at + 6) == 0x2001 + connected
                    and any(facts.thumb_call_target(call) == sink
                            for call in range(at + 8, at + 0x28, 2))):
                yield shift - 1


def accessory_beside_fold(image, scanner, descriptor, sink):
    """Return the mask of an active-low accessory pin on the fold's own port."""
    pins = list(_inverted_accessory_reads(image, scanner, descriptor, sink, 4, _ACCESSORY_ON))
    return 1 << pins[0] if len(pins) == 1 and 0 < pins[0] < 8 else 0


def released_inputs(image, scanner, descriptor, descriptor_source, sink):
    """Return (byte address, mask, level) for an open fold and no accessory."""
    found = []
    for offset, rules in ((4, (_fold_reads,)), (0x14, (_accessory_reads, _inverted_accessory_reads))):
        pins = [pin for reads in rules for pin in reads(image, scanner, descriptor, sink)]
        port = struct.unpack_from("<I", image, descriptor_source + offset)[0]
        if len(pins) == 1 and port in _PORTS:
            mask = 1 << pins[0] % 8
            found.append((port + pins[0] // 8, mask, mask))
    return found


def navigation_events(events, sets=_NAVIGATION):
    """Name navigation keys only when the table holds one whole set once."""
    complete = [keys for keys in sets
                if all(events.count(event) == 1 for event in (*keys.values(), 0x50, 0x52))]
    return dict(complete[0]) if len(complete) == 1 else {}


def end_contact(image, read, row_register, event_register):
    """A low bit 4 on the last row replaces the table event with END.

    Returns the (row, column) that closes the same wires.
    """
    value = _word(image, read) & 7
    row, event = row_register - a.ARM_REG_R0, event_register - a.ARM_REG_R0
    if (_word(image, read + 2) != 0x0800 | 5 << 6 | value * 9
            or _word(image, read + 6) != 0x2805 | row << 8):
        return None
    end = _branch(image, read + 8, 0xd0)
    if end is not None:
        # The same test with its arms swapped: branch to END on the last row.
        table = _branch(image, read + 4, 0xd2)
        return (5, 4) if (table is not None and read + 10 <= table < end
                          and _word(image, end) == 0x2000 | event << 8 | _END) else None
    if _word(image, read + 10) != 0x2000 | event << 8 | _END:
        return None
    table = _branch(image, read + 4, 0xd2)
    if table is None or table <= read + 10 or _branch(image, read + 8, 0xd1) != table:
        return None
    return 5, 4


# Before the row scan, a low bit 4 raises wires 1, 0 and bit 14; still low means END.
_LINE_CHECK = bytes.fromhex(
    'ae480027406b0088102318409e02002826d178f163f8a94c0222a18d1143a185a18d226a1180002801d178f15ff8'
    '78f155f8a18d01221143a185a18d226a1180002801d178f152f878f148f8a18b3143a183a18b22691180002801d1'
    '78f146f8964c606b0088400901d25127b4e0')


def line_end_contact(image, first_read, descriptor, ports, order, events):
    """Return a table-free (row, column 4) cell on a wire the END check leaves low."""
    match = match_thumb_pattern(image, first_read - 6, _LINE_CHECK, (0x12, 0x2a, 0x2e, 0x44, 0x48, 0x5c),
                                ((0, 0), (0x16, 4), (0x60, 4)))
    if (match is None or set(match[1].values()) != {descriptor}
            or ports != [0x03000724, 0x03000728] or sorted(order) != list(range(6)) or len(events) != 30):
        return None
    # Wires are numbered bit 14 first, then bits 0 to 4 of the second port.
    low = [row for row, wire in enumerate(order) if wire not in (0, 1, 2)]
    raised = [row for row in range(6) if row not in low]
    if any(events[4 * 6 + row] for row in low) or not all(events[4 * 6 + row] for row in raised):
        return None
    return low[0], 4



def name_end_contact(profile):
    """Put END in the events: code, not the event table, names this contact."""
    if profile.get("end_contact") is None:
        return profile
    row, column = profile["end_contact"]
    events = list(profile["event_codes"])
    events[column * profile["rows"] + row] = 0x51
    return dict(profile, event_codes=events)
