"""Folder switch and end key read beside a latch-table keypad scanner.

The scanner first calls a debounced switch routine and then samples bit 4 of
its own sense port, which no row drives.  Both reads go through the GPIO latch
table that the keypad detector already resolved, so only code is compared.
"""
from __future__ import annotations
import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start, thumb_literal_value
from msm5xxx_emulator.detection.facts import facts_for

_GRAMMARS = ("table-row-halfword-seven-v1", "sparse-halfword-six-row-v1", "sparse-halfword-seven-row-v1")
_POINTER = 0x01000000
_OPENED, _CLOSED, _END, _HOLD = 0x5F, 0x60, 0x51, 0x5E
# Host key bits: menu 0, up 1, left 4, OK 5, right 6, volume down 8, down 9,
# volume up 10.  Two generations of the event numbering carry these keys.
_NAVIGATION = (
    {0: 0x5B, 1: 0x63, 4: 0x65, 5: 0x53, 6: 0x66, 8: 0x55, 9: 0x64, 10: 0x54},
    {0: 0x5B, 1: 0x64, 4: 0x66, 5: 0x53, 6: 0x67, 8: 0x63, 9: 0x65, 10: 0x62},
)


def navigation_events(codes) -> dict[int, int]:
    """Name the keys when the event table holds one whole numbering exactly; clear may fill two cells."""
    codes = [code for code in codes or () if type(code) is int and code and not 0x23 <= code <= 0x39]
    named = {code for events in _NAVIGATION for code in events.values()}
    matches = [events for events in _NAVIGATION if set(events.values()) == named & set(codes)
               and all(codes.count(code) == 1 for code in (*events.values(), 0x50)) and 0x52 in codes]
    return dict(matches[0]) if len(matches) == 1 else {}


def _pin_reads(image, start, end, descriptor):
    """Yield (halfword read, its register, table offset) for latch-table reads."""
    facts, pointers = facts_for(image), {}
    for at in range(start, end, 2):
        op = struct.unpack_from("<H", image, at)[0]
        target = op & 7
        if op & 0xF800 == 0x4800:
            register = op >> 8 & 7
            pointers[register] = ("table", 0) if facts.thumb_literal_value(at, register) == descriptor else None
        elif op & 0xF800 == 0x6800 and pointers.get(op >> 3 & 7) == ("table", 0):
            pointers[target] = ("port", (op >> 6 & 0x1F) * 4)
        elif op & 0xFFC0 == 0x8800 and (pointers.get(op >> 3 & 7) or ("", 0))[0] == "port":
            yield at, target, pointers[op >> 3 & 7][1]
            pointers[target] = None


def _compare(tests, cell, limit):
    """Flags of a byte variable against a limit, or the open test itself."""
    for tested, number, equal in tests:
        if tested == cell and equal:
            return number == limit, number >= limit
        if tested == cell and number == limit:
            return False, None
    return cell, limit, "open"


def _paths(image, read, register, mask, consistent=False):
    """Return the instructions reached with one input bit high and low.

    Only values that follow from the sampled halfword steer a branch; every
    other branch is taken both ways.  A consistent path also keeps the level
    when the routine samples the pin again through the same pointer, and the
    outcome when it tests one byte variable twice.
    """
    reached = []
    pointer = struct.unpack_from("<H", image, read)[0] >> 3 & 7
    for level in (mask, 0):
        pending, seen, sites = [(read + 2, {**({pointer: "pin"} if consistent else {}), register: level}, None, frozenset())], set(), set()
        while pending:
            at, known, flags, tests = pending.pop()
            state = (at, frozenset(known.items()), flags, tests)
            if state in seen:
                continue
            seen.add(state)
            if len(seen) > 4096 or not 0 <= at <= len(image) - 4:
                return None
            sites.add(at)
            op, low = struct.unpack_from("<2H", image, at)
            known, rd, rs, following = dict(known), op & 7, op >> 3 & 7, at + 2
            source = known.get(rs)
            if op & 0xF800 == 0x2000:  # MOV rd,#imm
                known[op >> 8 & 7], flags = op & 0xFF, (op & 0xFF == 0, None)
            elif op & 0xF800 == 0x2800:  # CMP rn,#imm
                value = known.get(op >> 8 & 7)
                flags = ((value == op & 0xFF, value >= op & 0xFF) if type(value) is int
                         else _compare(tests, value[1], op & 0xFF) if type(value) is tuple else None)
            elif op & 0xF000 == 0x0000 and type(source) is int and op >> 6 & 0x1F:  # LSL/LSR rd,rs,#n
                value, shift = source, op >> 6 & 0x1F
                carry = value >> (shift - 1) & 1 if op & 0x0800 else value >> (32 - shift) & 1
                known[rd] = value >> shift if op & 0x0800 else value << shift & 0xFFFFFFFF
                flags = (known[rd] == 0, bool(carry))
            elif op & 0xFFC0 == 0x4000 and type(known.get(rd)) is int and type(source) is int:  # AND rd,rs
                known[rd] &= source
                flags = (known[rd] == 0, None)
            elif consistent and op & 0xF800 == 0x4800 and thumb_literal_value(image, at, op >> 8 & 7) is not None:
                known[op >> 8 & 7] = thumb_literal_value(image, at, op >> 8 & 7)
            elif consistent and op & 0xF000 == 0x3000 and type(known.get(op >> 8 & 7)) is int and known[op >> 8 & 7] >= _POINTER:
                # ADD/SUB rd,#imm on a pointer; counters stay unknown so that loops end.
                known[op >> 8 & 7] += -(op & 0xFF) if op & 0x0800 else op & 0xFF
                flags = None
            elif consistent and op & 0xFE00 == 0x1800 and type(source) is int and type(known.get(op >> 6 & 7)) is int:  # ADD rd,rs,rn
                known[rd], flags = source + known[op >> 6 & 7] & 0xFFFFFFFF, None
            elif op & 0xFFC0 == 0x8800 and source == "pin":  # LDRH rd,[pin]
                known[rd] = level
            elif consistent and op & 0xF800 == 0x7800 and type(source) is int:  # LDRB rd,[rs,#n]
                known[rd] = ("byte", source + (op >> 6 & 0x1F))
            elif consistent and op & 0xF800 == 0x7000 and type(source) is int:  # STRB rd,[rs,#n]
                tests = frozenset(test for test in tests if test[0] != source + (op >> 6 & 0x1F))
            elif op & 0xF800 == 0xF000 and low & 0xF800 == 0xF800:  # BL
                known, flags, following, tests = {r: v for r, v in known.items() if r > 3}, None, at + 4, frozenset()
            elif op & 0xF800 == 0xE000:
                following = at + 4 + ((op & 0x7FF ^ 0x400) - 0x400) * 2
            elif op & 0xF000 == 0xD000 and op >> 8 & 15 < 14:
                taken = at + 4 + ((op & 0xFF ^ 0x80) - 0x80) * 2
                if flags is not None and len(flags) == 3 and op >> 8 & 15 < 2:
                    equal = op >> 8 & 1 == 0
                    pending.append((taken, known, (equal, None), tests | {(*flags[:2], equal)}))
                    flags, tests = (not equal, None), tests | {(*flags[:2], not equal)}
                    pending.append((following, known, flags, tests))
                    continue
                value = flags[op >> 9 & 1] if flags is not None and len(flags) == 2 and op >> 8 & 15 < 4 else None
                if value is None:
                    pending.append((taken, known, flags, tests))
                elif value == (op >> 8 & 1 == 0):
                    following = taken
            elif op & 0xFF87 == 0x4700 or op & 0xFF00 == 0xBD00:  # BX, POP {pc}
                continue
            elif op & 0xF800 in (0x6000, 0x7000, 0x8000, 0x9000) or op & 0xFE00 == 0xB400:
                # Stores keep registers and flags, but may change any variable outside the stack.
                tests = tests if op & 0xF000 in (0x9000, 0xB000) else frozenset()
            else:
                flags = flags if op & 0xF000 in (0x6000, 0x7000, 0x8000, 0x9000, 0xB000) or op & 0xF800 == 0x4800 else None
                written = op >> 8 & 7 if op & 0xF800 in (0x3000, 0x3800, 0x4800, 0x9800, 0xA000, 0xA800) else rd
                known.pop(written, None)
                if op & 0xF000 in (0x5000, 0xC000):
                    tests = frozenset()
                if op & 0xF000 == 0xC000 or op & 0xFE00 == 0xBC00:
                    known = {}
            pending.append((following, known, flags, tests))
        reached.append(sites)
    return reached


def _immediates(image, sites, opcode=0x2000):
    return {image[at] for at in sites if image[at + 1] << 8 & 0xF800 == opcode}


def _fold(image, entry, descriptor):
    """Only a high level may report 'opened'; a low level reports 'closed'."""
    for consistent in (False, True):
        found = set()
        for read, register, offset in _pin_reads(image, entry, entry + 0x30, descriptor):
            for bit in range(16):
                paths = _paths(image, read, register, 1 << bit, consistent)
                if paths is None:
                    return None
                high, low = (_immediates(image, path) & {_OPENED, _CLOSED} for path in paths)
                if _OPENED in high and low == {_CLOSED}:
                    found.add((offset, 1 << bit))
        if found:
            return found.pop() if len(found) == 1 else None
    return None


def find_latch_contacts(image: bytes, matrix: object, config: object) -> dict[str, object] | None:
    """Return the folder pin and the proof of the bit-4 end key, or None."""
    if (not isinstance(matrix, dict) or matrix.get("grammar") not in _GRAMMARS or matrix.get("sense_address") != 0x0300072C
            or matrix.get("no_key") != 15 or any(matrix.get(key) is not None for key in ("auxiliary_status", "released_contact", "switch_input"))
            or any(type(matrix.get(key)) is not int for key in ("descriptor", "presence_site", "copy_source", "copy_target", "copy_size"))):
        return None
    facts, descriptor, presence = facts_for(image), matrix["descriptor"], matrix["presence_site"]
    if not 0 <= presence <= len(image) - 4:
        return None
    scanner = _thumb_function_start(image, presence)
    folds, ends = set(), set()
    for at in range(scanner, presence, 2):
        target = facts.thumb_call_target(at)
        if target is not None and 0 <= target < len(image) - 0x40 and not target & 1:
            fold = _fold(image, target, descriptor)
            if fold is not None:
                folds.add(fold)
    for read, register, offset in _pin_reads(image, scanner, presence, descriptor):
        paths = _paths(image, read, register, 0x10) if offset == 0x34 and read != presence else None
        if paths is None:
            continue
        # A low level counts up towards the key event; a high one undoes that.
        high, low = paths
        pressed, released = low - high, high - low
        body = _immediates(image, high | low)
        if 1 in _immediates(image, pressed, 0x3000) and (1 in _immediates(image, released, 0x3800) or 0 in _immediates(image, released)) and {_END, _HOLD} <= body:
            ends.add(read)
    if len(folds) != 1 or len(ends) != 1:
        return None
    offset, mask = folds.pop()
    source = matrix["copy_source"] + descriptor + offset - matrix["copy_target"]
    if not 0 <= descriptor + offset - matrix["copy_target"] <= matrix["copy_size"] - 4 or not 0 <= source <= len(image) - 4:
        return None
    port = struct.unpack_from("<I", image, source)[0]
    if port not in (0x03000720, 0x03000724, 0x03000728) or any(
            port == row and mask & wires for row, wires in zip(matrix["row_ports"], matrix["row_masks"])):
        return None
    address, level = (port + 1, mask >> 8) if mask > 0xFF else (port, mask)
    return {"fold": {"address": address, "mask": level, "default": level}, "end_read_site": ends.pop()}
