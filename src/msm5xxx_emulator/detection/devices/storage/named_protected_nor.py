"""Protected x16 NOR described by a named sector record with a split last sector.

The record owns the driver methods, the ID pair and the array bounds.  Every
fact comes from the record and from the commands its methods store.
"""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

SIGNATURE = 'arm-thumb-named-protected-nor-x16-v1'
# MOVS rN,#0x7b; STRH; MOVS rN,#0x20; STRH; MOVS rN,#0xd0: the erase grant.
_ERASE = re.compile(rb'\x7b[\x20-\x27].[\x80-\x87]\x20[\x20-\x27].[\x80-\x87]\xd0[\x20-\x27]', re.S)
# name, count, 78 sector sizes; then the bounds and the methods.
_FACTS, _ERASE_METHOD, _RECORD = 0x140, 0x160, 0x170
_INDEX = object()  # the sector number, or its complement


def _stores(image: bytes, entry: int, limit: int = 0x180) -> list[tuple[object, int]]:
    """Return (value, base register) of each halfword store in a straight listing."""
    values, stores, returned = {}, [], False
    for at in range(entry, min(entry + limit, len(image) - 1), 2):
        op = struct.unpack_from('<H', image, at)[0]
        low, middle = op & 7, op >> 3 & 7
        if op >> 11 == 4:  # MOVS rd,#imm
            values[op >> 8 & 7] = op & 0xFF
        elif op >> 11 == 0 and op >> 6 & 31 == 25 and values.get(middle) == 'index':
            values[low] = 'left'
        elif op >> 11 == 1:  # LSRS rd,rm,#imm
            values[low] = ('index' if op >> 6 & 31 == 16 else
                           _INDEX if op >> 6 & 31 == 25 and values.get(middle) == 'left' else None)
        elif op >> 6 == 0x10F and values.get(middle) == 'index':  # MVNS
            values[low] = 'inverted'
        elif op >> 6 == 0x100:  # ANDS
            pair = values.get(low), values.get(middle)
            values[low] = _INDEX if 'inverted' in pair and 0x7F in pair else None
        elif op >> 11 == 0x10:  # STRH rd,[rn]
            if not op >> 6 & 31:
                stores.append((values.get(low), middle))
        elif op >> 11 in (0, 2, 3, 13, 15, 17):  # any other result in rd
            values[low] = None
        elif op >> 11 in (6, 7, 9, 19):
            values[op >> 8 & 7] = None
        elif op == 0x4770 or op & 0xFF87 == 0x4700:
            # A literal pool or another branch of the same routine may follow.
            if returned:
                break
            returned = True
    return stores


def _base_of(stores, *commands):
    """Return the base register of one consecutive command sequence, or None."""
    for at in range(len(stores) - len(commands) + 1):
        part = stores[at:at + len(commands)]
        if all(value is command if command is _INDEX else value == command
               for (value, _), command in zip(part, commands)) and len({base for _, base in part}) == 1:
            return part[0][1]
    return None


def _protocol(image: bytes, program: int, erase: int, poll: int, suspend: int, resume: int) -> bool:
    grant = (0x60, _INDEX, 0xAC, _INDEX, 0x7B)
    written = _stores(image, program)
    page = _base_of(written, *grant, 0x41)
    words = [_base_of(written[at:at + 6], *grant, 0x40) for at in range(len(written))]
    ready = [_base_of(_stores(image, entry, 0x30), *commands) for entry, commands in
             ((poll, (0x70, 0x50, 0xFF)), (suspend, (0xB0, 0x50, 0xFF)), (resume, (0xD0,)))]
    # Word programs name their own address; their status goes to the page start.
    return (page is not None and _base_of(written, 0x70, 0x50, 0xFF) == page and
            any(base not in (None, page) for base in words) and
            _base_of(_stores(image, erase), *grant, 0x20, 0xD0) is not None and None not in ready)


def _probed(facts, record: int) -> bool:
    """The ID routine resets the array named by the record, then compares both ID halves."""
    image = facts.image
    for reference in facts.literal_references(record + _FACTS):
        at = reference.instruction.address
        code = image[at:at + 0x60]
        if len(code) < 0x60 or code[1] & 0xF8 != 0x48:
            continue
        register = code[1] & 7
        ops = struct.unpack('<48H', code)
        base = any(op >> 11 == 13 and op >> 6 & 31 == 4 and op >> 3 & 7 == register for op in ops[:8])
        halves = {op >> 6 & 31 for op in ops if op >> 11 == 0x11}
        reset = any(value == 0xFF for value, _ in _stores(image, at, 0x20))
        if base and reset and {2, 3} <= halves:
            return True
    return False


def _record(facts, at: int) -> dict | None:
    image = facts.image
    if at < 0 or at & 3 or at + _RECORD > len(image):
        return None
    name, count = struct.unpack_from('<2I', image, at)
    if not 1 < count <= 79 or not 0 < name < len(image):
        return None
    sectors = struct.unpack_from(f'<{count}I', image, at + 8)
    id0, id1 = struct.unpack_from('<2H', image, at + _FACTS + 4)
    begin, length = (2 * word for word in struct.unpack_from('<2I', image, at + _FACTS + 0x10))
    methods = struct.unpack_from('<6I', image, at + _FACTS + 0x18)
    large, tail = sectors[0], sectors[-1]
    regular = count - large // tail if tail else 0
    if (large & (large - 1) or not 0x1000 <= tail < large or tail & (tail - 1) or regular < 1 or
            sectors != (large,) * regular + (tail,) * (large // tail) or sum(sectors) != length or
            begin % large or not 0 < begin < begin + length <= len(image) or
            not id0 or not id1 or
            any(not method & 1 or not 0 < method < begin for method in methods) or at + _RECORD > begin):
        return None
    program, erase, poll, suspend, resume = (method - 1 for method in methods[1:])
    if not _protocol(image, program, erase, poll, suspend, resume) or not _probed(facts, at):
        return None
    return dict(signature=SIGNATURE, address=begin, size=length, sector=large, tail=tail,
                identity=id0 | id1 << 16, sector_sizes=sectors,
                code_intervals=[[program, program + 0x180], [erase, erase + 0x70], [poll, poll + 0x30],
                                [suspend, suspend + 0x30], [resume, resume + 0x1A]],
                data_intervals=[[at, at + _RECORD]])


def find_named_protected_nor(image: bytes) -> dict | None:
    """Return the only probed record whose methods drive a protected x16 array."""
    facts = facts_for(image)
    found = {}
    for match in _ERASE.finditer(image):
        for back in range(match.start() & ~1, max(-1, match.start() - 0x80), -2):
            if image[back + 1] != 0xB5:  # PUSH {...,lr}
                continue
            for pointer in facts.string_candidates(struct.pack('<I', back | 1)):
                profile = _record(facts, pointer - _ERASE_METHOD)
                if profile is not None:
                    found[pointer] = profile
            break
    return next(iter(found.values())) if len(found) == 1 else None
