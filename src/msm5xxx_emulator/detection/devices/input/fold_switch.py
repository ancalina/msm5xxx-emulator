"""Folder switch read beside a GPIO keypad: high posts 'opened', low 'closed'.

The routine samples one bit of a GPIO input port and later posts event 0x5F
or 0x60 through the keypad's own event sink.  Each input level is followed
through the code; only the low level must be unable to post 'opened'.
"""
from __future__ import annotations
import struct

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import facts_for

_OPENED, _CLOSED = 0x5F, 0x60


def _paths(image, read, register, mask):
    """Return the instructions reached with one input bit high and low.

    Only values that follow from the sampled halfword steer a branch; every
    other branch is taken both ways.
    """
    reached = []
    for level in (mask, 0):
        pending, seen, sites = [(read + 2, {register: level}, None)], set(), set()
        while pending:
            at, known, flags = pending.pop()
            state = (at, tuple(sorted(known.items())), flags)
            if state in seen:
                continue
            seen.add(state)
            if len(seen) > 4096 or not 0 <= at <= len(image) - 4:
                return None
            sites.add(at)
            op, low = struct.unpack_from("<2H", image, at)
            known, rd, rs, following = dict(known), op & 7, op >> 3 & 7, at + 2
            if op & 0xF800 == 0x2000:  # MOV rd,#imm
                known[op >> 8 & 7], flags = op & 0xFF, (op & 0xFF == 0, None)
            elif op & 0xFE00 == 0x1C00 and rs in known:  # ADDS rd,rs,#imm3 (also a register copy)
                known[rd] = known[rs] + (op >> 6 & 7) & 0xFFFFFFFF
                flags = (known[rd] == 0, None)
            elif op & 0xF800 == 0x2800:  # CMP rn,#imm
                value = known.get(op >> 8 & 7)
                flags = None if value is None else (value == op & 0xFF, value >= op & 0xFF)
            elif op & 0xF000 == 0x0000 and rs in known and op >> 6 & 0x1F:  # LSL/LSR rd,rs,#n
                value, shift = known[rs], op >> 6 & 0x1F
                carry = value >> (shift - 1) & 1 if op & 0x0800 else value >> (32 - shift) & 1
                known[rd] = value >> shift if op & 0x0800 else value << shift & 0xFFFFFFFF
                flags = (known[rd] == 0, bool(carry))
            elif op & 0xFFC0 == 0x4000 and rd in known and rs in known:  # AND rd,rs
                known[rd] &= known[rs]
                flags = (known[rd] == 0, None)
            elif op & 0xF800 == 0xF000 and low & 0xF800 == 0xF800:  # BL
                known, flags, following = {r: v for r, v in known.items() if r > 3}, None, at + 4
            elif op & 0xF800 == 0xE000:
                following = at + 4 + ((op & 0x7FF ^ 0x400) - 0x400) * 2
            elif op & 0xF000 == 0xD000 and op >> 8 & 15 < 14:
                taken = at + 4 + ((op & 0xFF ^ 0x80) - 0x80) * 2
                value = flags[op >> 9 & 1] if flags is not None and op >> 8 & 15 < 4 else None
                if value is None:
                    pending.append((taken, known, flags))
                elif value == (op >> 8 & 1 == 0):
                    following = taken
            elif op & 0xFF87 == 0x4700 or op & 0xFF00 == 0xBD00:  # BX, POP {pc}
                continue
            elif op & 0xF800 in (0x6000, 0x7000, 0x8000, 0x9000) or op & 0xFE00 == 0xB400:
                pass  # Stores keep registers and flags.
            else:
                flags = flags if op & 0xF000 in (0x6000, 0x7000, 0x8000, 0x9000, 0xB000) or op & 0xF800 == 0x4800 else None
                written = op >> 8 & 7 if op & 0xF800 in (0x3000, 0x3800, 0x4800, 0x9800, 0xA000, 0xA800) else rd
                known.pop(written, None)
                if op & 0xF000 == 0xC000 or op & 0xFE00 == 0xBC00:
                    known = {}
            pending.append((following, known, flags))
        reached.append(sites)
    return reached


def _immediates(image, sites, opcode=0x2000):
    return {image[at] for at in sites if image[at + 1] << 8 & 0xF800 == opcode}


def find_fold_switch(image: bytes, event_sink: int) -> BoardStatusInput | None:
    """Return the folder pin, open by default, when exactly one routine proves it."""
    facts = facts_for(image)
    callers = {_thumb_function_start(image, site) for site, target in facts.call_candidates() if target == event_sink}
    found = set()
    for entry in sorted(callers):
        if entry is None or not 0 <= entry <= len(image) - 0x20:
            continue
        for at in range(entry + 2, entry + 0x20, 2):
            op, read, shift = struct.unpack_from("<3H", image, at)
            port = facts.thumb_literal_value(at, op >> 8 & 7) if op & 0xF800 == 0x4800 else None
            # LDR p,=port; LDRB v,[p,#k]; LSRS v,v,#n (carry = bit n-1).
            if (port is None or not 0x03000600 <= port < 0x03000800 or read & 0xF800 != 0x7800 or read >> 3 & 7 != op >> 8 & 7
                    or shift & 0xF83F != 0x0800 | (read & 7) * 9 or not 1 <= shift >> 6 & 31 <= 8):
                continue
            mask = 1 << ((shift >> 6 & 31) - 1)
            paths = _paths(image, at + 2, read & 7, mask)
            if paths is None:
                return None
            high, low = (_immediates(image, path) & {_OPENED, _CLOSED} for path in paths)
            if _OPENED in high and low == {_CLOSED}:
                found.add(BoardStatusInput(port + (read >> 6 & 31), mask, mask, "fold", "keypad event sink", 1))
    return found.pop() if len(found) == 1 else None
