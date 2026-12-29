"""Sharp x16 NOR chips that a boot driver splits into partitions.

The driver runs from the first partition of the first chip. It writes the
partition configuration (60h/04h, value on the address pins) through the
second partition of every chip, then locks down and unlocks each block of the
data chips. Smaller parameter blocks sit where that loop changes its step.
"""
import re
import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.signatures import find_all

_PARTITION = 0x200000
_CONFIGURATION = 0x700  # every partition works on its own
_BLOCK = 0x10000
_LIMIT = 0x03000000


def _scan(image, entry):
    """Follow constants in address order up to the return: stores, reads, compares, calls."""
    facts = facts_for(image)
    registers, events = {}, []
    at = entry
    while at + 4 <= min(len(image), entry + 0x140):
        op = struct.unpack_from("<H", image, at)[0]
        rd, rs = op & 7, op >> 3 & 7
        if op >> 11 == 0b00100:  # movs
            registers[op >> 8 & 7] = op & 0xFF
        elif op >> 11 == 0b00101:  # cmp rN, #imm
            pass
        elif op >> 11 == 0b01001:
            registers[op >> 8 & 7] = facts.thumb_literal_value(at, op >> 8 & 7)
        elif op >> 11 == 0:  # lsls
            value = registers.get(rs)
            registers[rd] = None if value is None else value << (op >> 6 & 31) & 0xFFFFFFFF
        elif op & 0xFE00 == 0x1C00 and not op >> 6 & 7:  # adds rd, rs, #0
            registers[rd] = registers.get(rs)
        elif op >> 12 == 0b1000 or op >> 12 == 0b0110 and not op & 0x1000:  # halfword or word access
            offset = (op >> 6 & 31) * (2 if op >> 12 == 0b1000 else 4)
            address = registers.get(rs)
            address = None if address is None else address + offset
            if op & 0x0800:
                events.append(("read", address, None))
                registers[rd] = None
            else:
                events.append(("write", address, registers.get(rd)))
        elif op & 0xFFC0 == 0x4280:
            events.append(("compare", None, registers.get(rs)))
        elif op >> 11 == 0b11110:
            target = facts.thumb_call_target(at)
            if target is None:
                return None
            events.append(("call", at, target))
            registers = {key: value for key, value in registers.items() if key > 3}
            at += 2
        elif op == 0x4770 or op & 0xFF00 == 0xBD00 or op & 0xFF87 == 0x4700:  # bx, pop {.., pc}
            return events
        elif op >> 12 in (0b1101, 0b1011) or op >> 11 == 0b11100:  # branches, push and pop
            pass
        else:
            registers[rd] = None
        at += 2
    return None


def _writes(events):
    return [event[1:] for event in events if event[0] == "write"]


def _configured_chips(image, entry):
    """Chip bases of the partition setup routine at entry."""
    events = _scan(image, entry)
    if events is None or any(kind == "call" for kind, _, _ in events):
        return ()
    writes = _writes(events)
    chips = []
    for at in range(0, len(writes), 6):
        partition = writes[at + 2][0] if at + 6 <= len(writes) else None
        port = None if partition is None else partition + _CONFIGURATION * 2
        if (partition is None or partition < _PARTITION or partition % (_PARTITION * 4) != _PARTITION
                or writes[at:at + 6] != [(port, 0x60), (port, 0x04), (partition, 0x70), (partition, 0x90),
                                         (partition, 0x50), (partition, 0xFF)]
                or ("read", partition + 12, None) not in events):
            return ()
        chips.append(partition - _PARTITION)
    if (len(chips) < 2 or chips[0] or chips != sorted(set(chips)) or chips[-1] + _PARTITION * 4 > _LIMIT
            or sum(kind == "compare" and value == _CONFIGURATION for kind, _, value in events) != len(chips)):
        return ()
    return tuple(chips)


def _unlocked_chips(image, entry, chips):
    """{chip: parameter block position} of the lock-down and unlock loops at entry."""
    events = _scan(image, entry)
    if events is None:
        return {}
    writes = _writes(events)
    bases = [address for (address, value), (_, second), (_, third) in zip(writes, writes[1:], writes[2:])
             if (value, second, third) == (0x60, 0x2F, 0x70)]
    unlocks = 0
    for kind, _, target in events:
        body = _scan(image, target) if kind == "call" else None
        unlocks += body is not None and [value for _, value in _writes(body)] == [0x60, 0xD0, 0x70, 0x50]
    if not bases or unlocks != len(bases) or bases != sorted(set(bases)) or not set(bases) <= set(chips):
        return {}
    limits = {value for kind, _, value in events if kind == "compare"}
    size = _PARTITION * 4
    if any(base + size not in limits for base in bases):
        return {}
    # The 8 KiB blocks lie at the end of the chip that has a different step.
    return {base: "b" if base + _BLOCK in limits else "t" if base + size - _BLOCK in limits else "u"
            for base in bases}


def _identity(image):
    """JEDEC identity of the first descriptor whose sectors fill the chip behind its first partition."""
    size = _PARTITION * 3
    record = struct.pack("<4I", 0, 1, _PARTITION // 2, size // 2)
    count = size // _BLOCK
    sectors = struct.pack("<I", count) + struct.pack("<I", _BLOCK) * count
    for at in find_all(image, record):
        if at & 3 or at < len(sectors) + 4 or at + 36 > len(image) or image[at - 4 - len(sectors):at - 4] != sectors:
            continue
        identity, *callbacks = struct.unpack_from("<I16x5I", image, at - 4)
        if identity & 0xFFFF == 0xB0 and identity >> 16 and all(pointer & 1 and pointer < len(image)
                                                                for pointer in callbacks):
            return identity
    return None


def find_partitioned_nor(image):
    """Return the chips as (base, size, end of code, id0, id1, parameter blocks), or None."""
    facts = facts_for(image)
    found = set()
    for literal in find_all(image, struct.pack("<I", _PARTITION + _CONFIGURATION * 2)):
        if literal & 3:
            continue
        for reference in facts.literal_references(_PARTITION + _CONFIGURATION * 2):
            entry = _thumb_function_start(image, reference.instruction.address)
            chips = _configured_chips(image, entry) if entry is not None else ()
            if chips:
                found.add((entry, chips))
        break
    if len(found) != 1:
        return None
    setup, chips = found.pop()
    # The caller unlocks the data chips right after the partition setup.
    callers = [at for at in _callers(image, setup)]
    unlock = facts.thumb_call_target(callers[0] + 4) if len(callers) == 1 else None
    data = _unlocked_chips(image, unlock, chips) if unlock is not None else {}
    identity = _identity(image)
    if not data or 0 in data or identity is None:
        return None
    return tuple((base, _PARTITION * 4, 0 if base else _PARTITION, identity & 0xFFFF, identity >> 16,
                  data.get(base, "u")) for base in chips)


def _callers(image, target):
    """Thumb BL instructions within reach of the target that call it."""
    facts = facts_for(image)
    start = max(0, target - 0x20000)
    for match in re.finditer(rb"(?s)(?=.[\xf0-\xf7].[\xf8-\xff])", image[start:target + 0x20000]):
        at = start + match.start()
        if not at & 1 and facts.thumb_call_target(at) == target:
            yield at
