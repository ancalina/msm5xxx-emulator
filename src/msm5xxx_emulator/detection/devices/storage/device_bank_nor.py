"""AMD x16 file-system chips whose drivers read their chip address from a RAM table.

The device layer fills the table with one chip address per device. Each device
has a descriptor with its sectors, JEDEC identity, partition and callbacks, and
the erase and program callbacks add the partition to the table entry.
"""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.signatures import find_all

_RAM = range(0x01000000, 0x02000000)
_ERASE, _PROGRAM = [0xAA, 0x55, 0x80, 0xAA, 0x55, 0x30], [0xAA, 0x55, 0x20, 0xA0]


def _driver(image, facts, pointer):
    """Return the immediates that a callback stores as halfwords, and its RAM literals."""
    region = facts.function(CodeAddress(pointer & ~1, "thumb"), budget=512)
    registers, stored = {}, []
    for pc in sorted(region.instructions, key=lambda pc: pc.address):
        opcode = struct.unpack_from("<H", image, pc.address)[0]
        if opcode >> 11 == 0b00100:  # movs rN, #imm
            registers[opcode >> 8 & 7] = opcode & 0xFF
        elif opcode >> 11 == 0b10000 and registers.get(opcode & 7) is not None:  # strh
            stored.append(registers[opcode & 7])
    return stored, {literal.value for literal in region.literals if literal.value in _RAM}


def _descriptors(image, facts):
    """Yield (identity, offset, size, shared RAM globals) of every descriptor with bypass callbacks."""
    for at in find_all(image, struct.pack("<I", 1)):  # one bank, after the extended identity
        if at & 3 or at < 8 or at + 40 > len(image):
            continue
        identity, _, _, words, size, *callbacks = struct.unpack_from("<12I", image, at - 8)
        if (not identity & 0xFFFF or not identity >> 16 or identity & 0xFFFF > 0xFF or not size or words * 2 & 0xFFFF
                or any(not pointer & 1 or pointer >= len(image) for pointer in callbacks)):
            continue
        program, erase = (_driver(image, facts, pointer) for pointer in callbacks[2:4])
        if erase[0] == _ERASE and program[0][:4] == _PROGRAM:
            yield identity, words * 2, size * 2, program[1] & erase[1]


def _chip_addresses(image, facts, globals_):
    """Return {table entry: chip address} from the device layer's constant stores."""
    entries = {}
    for literal in {value - step for value in globals_ for step in (0, 4, 8)}:
        for reference in facts.literal_references(literal):
            entry = _thumb_function_start(image, reference.instruction.address)
            if entry is None:
                continue
            setup = facts.function(CodeAddress(entry, "thumb"), budget=256)
            for use in setup.accesses if setup.complete else ():
                if (use.operation == "write" and use.width == 4 and use.address in globals_
                        and type(use.value) is int and use.value >= 0x10000):
                    entries.setdefault(use.address, set()).add(use.value)
    return {entry: values.pop() for entry, values in entries.items() if len(values) == 1}


def find_device_bank_nor(image):
    """Return the chips as (base, size, end of code, id0, id1), or None unless the drivers agree."""
    facts = facts_for(image)
    descriptors = list(_descriptors(image, facts)) if len(image) >= 44 else []
    addresses = _chip_addresses(image, facts, set().union(*(row[3] for row in descriptors), ()))
    chips = {}
    for identity, offset, size, globals_ in descriptors:
        bases = {addresses[entry] for entry in globals_ & addresses.keys()}
        if len(bases) == 1:
            chips.setdefault(bases.pop(), {}).setdefault(identity, []).append((offset, offset + size))
    found = []
    for base, identities in sorted(chips.items()):
        # The driver probes several parts; the fitted one ends where the dumped flash ends.
        fitted = [(identity, sorted(parts)) for identity, parts in identities.items()
                  if len(identities) == 1 or base + parts[0][1] == len(image)]
        if len(fitted) != 1:
            return None
        identity, parts = fitted[0]
        size = parts[-1][1]
        if (size & (size - 1) or not 0x100000 <= size <= 0x01000000 or base % size
                or any(before[1] != after[0] for before, after in zip(parts, parts[1:]))):
            return None
        # Only a chip inside the dump can hold code before its first partition.
        found.append((base, size, parts[0][0] if base < len(image) else 0, identity & 0xFFFF, identity >> 16))
    return tuple(found) if len(found) > 1 else None
