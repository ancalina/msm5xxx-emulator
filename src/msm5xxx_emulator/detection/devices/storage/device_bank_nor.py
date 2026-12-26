"""Unlock-bypass x16 file-system chips whose drivers read their chip address from a RAM table.

The device layer fills the table with one chip address per device. Each device
has a descriptor with its sectors, JEDEC identity, partition and callbacks, and
the erase and program callbacks add the partition to the table entry.
"""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.signatures import find_all
from msm5xxx_emulator.detection.startup_word_copy import split_word_copy_rows, thumb_word_copy_rows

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
    descriptors = list(_descriptors(image, facts))
    addresses = _chip_addresses(image, facts, set().union(*(row[3] for row in descriptors), ()))
    chips = {}
    for identity, offset, size, globals_ in descriptors:
        bases = {addresses[entry] for entry in globals_ & addresses.keys()}
        if len(bases) == 1:
            chips.setdefault(bases.pop(), {}).setdefault(identity, []).append((offset, offset + size))
    # Each chip must fit between proven address stores without covering
    # another chip or the RAM table used by the callbacks.
    if not 2 <= len(chips) <= 3:
        return None
    found = []
    for base, identities in sorted(chips.items()):
        limit = min((address for address in (*addresses, *chips) if address > base), default=0x03000000)
        # A linked reset copy must read its entire source from boot ROM.
        # A smaller part whose partition would cover that code cannot fit.
        code_end = max((source + length for _, source, _, length in thumb_word_copy_rows(image)
                        if base <= source < limit), default=base) if not found else base
        candidates = []
        for identity, parts in identities.items():
            parts.sort()
            size = parts[-1][1]
            if (size & (size - 1) or not 0x100000 <= size <= 0x01000000 or base % size
                    or base + size > min(limit, 0x03000000) or base in addresses
                    or any(before[1] != after[0] for before, after in zip(parts, parts[1:]))):
                continue
            if base + parts[0][0] < code_end:
                continue
            # shortcut: only the first array has a ROM prefix, extend when
            # linked startup code executes from multiple separate arrays.
            data = 0 if found else parts[0][0]
            candidates.append((base, size, data, identity & 0xFFFF, identity >> 16))
        if len(candidates) != 1:
            return None
        found.append(candidates[0])
    return tuple(found)


def _partition_owner(image, facts, probe, bank_cell):
    """Trace the probe wrapper back to its caller's base store and result cell."""
    owners = set()
    # Clear the selected device, call the wrapper, store its result.
    for at in find_all(image, struct.pack('<3H', 0x2500, 0x6020, 0x603D)):
        if at & 1 or at < 10 or at + 12 > len(image):
            continue
        if facts.thumb_literal_value(at - 4, 4) != bank_cell:
            continue
        record_cell = facts.thumb_literal_value(at - 2, 7)
        wrapper = facts.thumb_call_target(at + 6)
        if (record_cell not in _RAM or record_cell == bank_cell or record_cell & 3
                or struct.unpack_from('<H', image, at + 10)[0] != 0x6038
                or wrapper is None or not 0 <= wrapper <= len(image) - 10
                or struct.unpack_from('<H', image, wrapper)[0] != 0xB500
                or facts.thumb_call_target(wrapper + 2) != probe
                or struct.unpack_from('<2H', image, wrapper + 6) != (0xBC08, 0x4718)):
            continue
        entry = _thumb_function_start(image, at - 4)
        setup = facts.function(CodeAddress(entry, 'thumb'), budget=256)
        if setup.complete:
            for use in setup.accesses:
                if (use.instruction.address == at + 2 and use.operation == 'write'
                        and use.address == bank_cell and use.width == 4
                        and type(use.value) is int and use.value > 0):
                    owners.add((use.value, record_cell))
    return owners.pop() if len(owners) == 1 else None


def _partition_commands(facts, probe, bank_cell, byte_offset):
    """Check the ordered x16 bus cycles relative to the driver's chip pointer."""
    from msm5xxx_emulator.detection.values import SymbolicValue

    function = facts.function(CodeAddress(probe), budget=128, symbolic_registers={})
    if not function.complete or function.calls:
        return False
    cycles = []
    for use in function.symbolic_accesses:
        if use.width != 2:
            continue
        address, offset = use.address, 0
        while address.kind == 'op' and address.value == 'add' and address.operands[0].kind == 'const':
            offset += address.operands[0].value
            address = address.operands[1]
        if address.kind == 'load' and address.width == 4 and address.operands == (SymbolicValue.const(bank_cell),):
            cycles.append((offset - byte_offset, use.operation, use.value if use.operation == 'write' else None))
    return cycles == [
        (0xAAA, 'write', SymbolicValue.const(0xAA)),
        (0x554, 'write', SymbolicValue.const(0x55)),
        (0xAAA, 'write', SymbolicValue.const(0x90)),
        (0, 'read', None), (2, 'read', None), (0, 'write', SymbolicValue.const(0xF0))]


def find_partition_autoselect(image, flash_size):
    """AMD autoselect at a word offset from the chip address stored by the driver."""
    from msm5xxx_emulator.detection.storage_facts import (
        parse_u32_array, parse_x16_descriptor, uniform_sector_size)

    # The driver loads a word offset from its descriptor and doubles it
    # before adding the chip address. Resolve the command stores separately.
    prefix = struct.pack('<5H', 0x6940, 0x6809, 0x0040, 0x1840, 0x22AA)
    matches = [at - 4 for at in find_all(image, prefix) if at >= 4 and not at & 1]
    if len(matches) != 1:
        return None
    probe = matches[0]
    facts = facts_for(image)
    if probe + 92 > len(image) or not facts.view.covers(probe, 92):
        return None
    # Each candidate is compared to both saved halfwords. A mismatch
    # advances by one pointer, and a null pointer terminates the list.
    lookup = struct.unpack_from('<20H', image, probe + 52)
    if (lookup[:4] != (0xE00C, 0xAB00, 0x31FF, 0x3101)
            or lookup[4:8] != (0x881A, 0x890B, 0x429A, 0xD104)
            or lookup[8:13] != (0xAB00, 0x885A, 0x8949, 0x428A, 0xD003)
            or lookup[13:] != (0x3004, 0x6801, 0x2900, 0xD1EF, 0x6800, 0xB001, 0x4770)):
        return None
    partition = facts.thumb_literal_value(probe, 0)
    bank_cell = facts.thumb_literal_value(probe + 2, 1)
    table = facts.thumb_literal_value(probe + 50, 0)
    if (partition is None or partition < 0x100 or partition & 3 or bank_cell not in _RAM
            or bank_cell & 3 or table not in _RAM or table & 3):
        return None
    owner = _partition_owner(image, facts, probe, bank_cell)
    if owner is None:
        return None
    chip, record_cell = owner
    # The probe compares record+0x100+8 and +10. Its offset literal must
    # address that same record, and the copied list must terminate after it.
    record = partition - 0x100
    sources = [source + table - target for _, source, target, length in split_word_copy_rows(image)
               if target <= table and table + 8 <= target + length]
    if (len(sources) != 1 or not facts.view.covers(sources[0], 8)
            or not facts.view.covers(record, 0x128)
            or struct.unpack_from('<II', image, sources[0]) != (record, 0)):
        return None
    descriptor = parse_x16_descriptor(image, partition + 8, callback_count=3)
    if descriptor is None or descriptor.reserved or descriptor.mode != 1:
        return None
    count = struct.unpack_from('<I', image, record + 4)[0]
    sectors = parse_u32_array(image, record + 8, count, max_count=64)
    sector = uniform_sector_size(sectors or (), minimum=0x1000)
    size = 2 * descriptor.usable_words
    base = chip + 2 * descriptor.base_words
    if (not sector or sum(sectors) != size or chip % sector or base % sector or base + size > flash_size
            or max(partition + 40, sources[0] + 8, probe + 92) > base
            or any(value in (0, 0xFFFF) for value in (descriptor.manufacturer, descriptor.device))
            or any(not ptr & 1 or ptr >= min(base, len(image)) for ptr in descriptor.callbacks)):
        return None
    if not _partition_commands(facts, probe, bank_cell, base - chip):
        return None
    _, program, erase = descriptor.callbacks
    writes, program_cells = _driver(image, facts, program)
    erases, erase_cells = _driver(image, facts, erase)
    if (not {bank_cell, record_cell} <= program_cells & erase_cells or erases != _ERASE
            or not any(writes[i:i + 3] == [0xAA, 0x55, 0xA0] for i in range(len(writes) - 2))):
        return None
    return dict(signature="driver-record-autoselect-x16-v1", base=base, size=size,
                sector_size=sector, id0=descriptor.manufacturer, id1=descriptor.device,
                probe=probe, record=record)
