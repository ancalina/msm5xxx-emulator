"""Copied cold-boot x16 AMD formatter, found through instruction and data links.

The erase loops supply the bank geometry. The copied query and marker records
bind the compatible identity; extended physical ID bytes remain unverified."""
# shortcut: three-run erase loops and a pre-payload initializer; extend after
# another compiler ABI is proved through its code and copy records.
from __future__ import annotations
import struct
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for, source_prefix
from msm5xxx_emulator.detection.signatures import find_all
from msm5xxx_emulator.detection.fact_patterns import mov, cmp_imm, lsl, halfword, match
from msm5xxx_emulator.detection.storage_facts import parse_sector_table, sector_regions
from msm5xxx_emulator.detection.devices.storage.descriptor_bank import _mov_shift
from msm5xxx_emulator.detection.devices.storage.rules import PRIMARY_FSD_AMD_X16_ID_ROUTINE
from msm5xxx_emulator.detection.fact_patterns import INHIBITED_BYTE_PULSE as _SERVICE_SPEC
from msm5xxx_emulator.detection.startup_reset_copy import _linked_thumb_word_copy
from msm5xxx_emulator.detection.startup_entry import _manual_wrapper

def _conditional_branch(code, off, target):
    return 0xd000 | code << 8 | (target - off - 4) // 2 & 0xff

def _branch(off, target):
    return 0xe000 | (target - off - 4) // 2 & 0x7ff
_FORMAT_FIXED = {
    0: 0xb5b0,
    0xa: 0x878,
    0x10: cmp_imm(0, 0),
    0x12: _conditional_branch(0, 0x12, 0x40),
    0x16: 0x193f,
    0x18: 0x429f,
    0x1a: _conditional_branch(3, 0x1a, 0xa),
    0x1c: 0x1c1f,
    0x22: 0x878,
    0x28: cmp_imm(0, 0),
    0x2a: _conditional_branch(0, 0x2a, 0x40),
    0x2e: 0x197f,
    0x30: 0x429f,
    0x32: _conditional_branch(3, 0x32, 0x22),
    0x34: 0x1c1f,
    0x36: 0x878,
    0x3c: cmp_imm(0, 0),
    0x3e: _conditional_branch(1, 0x3e, 0x48),
    0x40: 0x1c38,
    0x42: 0xbcb0,
    0x44: 0xbc08,
    0x46: 0x4718,
    0x48: 0x193f,
    0x4e: 0x429f,
    0x50: _conditional_branch(3, 0x50, 0x36),
    0x52: mov(0, 0),
    0x54: _branch(0x54, 0x42),
}
_FORMAT_SPEC = BodySpec.thumb(0x56, _FORMAT_FIXED, {0x14: 3, 0x2c: 3}, (0xc, 0x24, 0x38))
_ERASE_FIXED = {
    0: 0xb5fc,
    2: mov(4, 3),
    4: lsl(7, 0, 1),
    6: mov(1, 0x1f),
    8: lsl(1, 1, 0x17),
    0xc: 0x4039,
    0xe: 0x6001,
    0x18: 0x6809,
    0x1a: mov(2, 0xaa),
    0x1c: 0x4331,
    0x1e: halfword(False, 2, 1),
    0x24: 0x6811,
    0x26: mov(3, 0x55),
    0x28: 0x4329,
    0x2a: halfword(False, 3, 1),
    0x2c: 0x6812,
    0x2e: mov(1, 0x80),
    0x30: 0x4332,
    0x32: halfword(False, 1, 2),
    0x36: mov(2, 0xaa),
    0x38: 0x6809,
    0x3a: 0x4331,
    0x3c: halfword(False, 2, 1),
    0x40: 0x6809,
    0x42: 0x4329,
    0x44: halfword(False, 3, 1),
    0x46: mov(1, 0x30),
    0x48: halfword(False, 1, 7),
}
_ERASE_SPEC = BodySpec.thumb(0x4a, _ERASE_FIXED, {
    0xa: 0,
    0x14: 1,
    0x16: 6,
    0x20: 2,
    0x22: 5,
    0x34: 1,
    0x3e: 1,
}, (0x10,))
_READ_SPEC = BodySpec.thumb(0x1c, {
    0: 0xb580,
    2: 0x1c07,
    8: lsl(1, 7, 1),
    0xa: halfword(True, 7, 1),
    0xc: cmp_imm(0, 0),
    0xe: _conditional_branch(1, 0xe, 0x14),
    0x14: 0x1c38,
    0x16: 0xbc80,
    0x18: 0xbc08,
    0x1a: 0x4718,
}, (), (4, 0x10))
_CTOR_FIXED = {
    0: 0xb5b0,
    8: 0x1940,
    0xc: 0x68c0,
    0xe: 0x6809,
    0x10: lsl(0, 0, 1),
    0x12: 0x1847,
    0x18: lsl(4, 0, 0x10),
    0x1a: 0xc24,
    0x1c: 0x1c38,
    0x24: 0x1c07,
    0x26: cmp_imm(4, 0),
    0x32: 0x1949,
    0x34: 0x880a,
    0x36: 0x8849,
    0x38: lsl(1, 1, 0x10),
    0x3a: 0x4311,
    0x3c: 0x42b9,
    0x40: 0x3004,
    0x42: 0x6801,
    0x44: cmp_imm(1, 0),
    0x48: 0x6800,
    0x4a: 0xbcb0,
    0x4c: 0xbc08,
    0x4e: 0x4718,
}
_CTOR_SPEC = BodySpec.thumb(0x50, _CTOR_FIXED, {
    4: 0,
    0xa: 1,
    0x1e: 1,
    0x2e: 0,
}, (0x14, 0x20, 0x2a))

def _formatters(image, facts, ram_base, ram_end):
    for body in _FORMAT_SPEC.find(facts):
        at = body.entry
        if at + 0xe8 > len(image):
            continue
        base = _mov_shift(image, at + 2, at + 4, 7)
        small = _mov_shift(image, at + 6, at + 8, 4)
        large = _mov_shift(image, at + 0x1e, at + 0x20, 5)
        end = _mov_shift(image, at + 0x4a, at + 0x4c, 3)
        if any((v is None or v <= 0 for v in (base, small, large, end))):
            continue
        first, second = (body.values[0x14], body.values[0x2c])
        if (
            not base < first <= second < end <= 1 << 0x20
            or small < 0x1000
            or large < small
            or max(base, ram_base) < min(end, ram_end)
        ):
            continue
        pieces = ((first - base, small), (second - first, large), (end - second, small))
        if any((length <= 0 or length % sector for length, sector in pieces)):
            continue
        regions = tuple(((length // sector, sector) for length, sector in pieces))
        if sum((count for count, _ in regions)) > 0x200:
            continue
        erasers = set(body.targets.values())
        if len(erasers) != 1:
            continue
        erase = next(iter(erasers))
        eb = _ERASE_SPEC.match(facts, erase)
        if (
            eb is None
            or eb.values[0x16] != 0xaaa
            or eb.values[0x22] != 0x554
        ):
            continue
        state = eb.values[0xa]
        if not ram_base <= state <= ram_end - 4 or any((eb.values[o] != state for o in (0x14, 0x20, 0x34, 0x3e))):
            continue
        if not match(image, ((at + 0xd2, cmp_imm(0, 0)), (at + 0xd6, mov(0, 1)), (at + 0xe6, _branch(0xe6, 0xe6)))):
            continue
        yield (at, erase, base, end - base, regions)

def _boot_copies(image, facts, formatter, ram_base, ram_end):
    """Prove the pulsed initializer and its bounded interworking call."""
    pulse = struct.pack('<5H', 0xb480, mov(0, 1), 0x7008, mov(2, 0), 0x700a)
    for marker in find_all(image, pulse):
        entry = marker - 2
        if (
            entry < 0
            or entry & 1
            or entry + 0x44 > len(image)
        ):
            continue
        source_field = facts.thumb_literal_value(entry + 0x16, 3)
        target_field = facts.thumb_literal_value(entry + 0xc, 0)
        size_field = facts.thumb_literal_value(entry + 0xe, 7)
        zero_field = facts.thumb_literal_value(entry + 0x2c, 0)
        zero_size_field = facts.thumb_literal_value(entry + 0x2e, 3)
        if (
            source_field is None
            or source_field & 3
            or not 0 <= source_field <= len(image) - 0x14
            or (target_field, size_field, zero_field, zero_size_field) != (source_field + 4, source_field + 8, source_field + 0xc, source_field + 0x10)
        ):
            continue
        source, target, size, zero, zero_size = struct.unpack_from('<5I', image, source_field)
        if (
            size <= 0
            or entry >= source
            or source_field + 0x14 > source
            or zero != target + size
            or zero_size
            or not source <= formatter <= source + size - 0xe8
            or not 0 <= source <= len(image) - size
            or not ram_base <= target <= ram_end - size
        ):
            continue
        matches = _linked_thumb_word_copy(facts, image, CodeAddress(entry), nor_end=len(image), ram_base=ram_base, ram_end=ram_end)
        if not any(((s, t, n) == (source, target, size) for s, t, n, _ in matches)):
            continue
        wrappers = []
        boot = facts_for(source_prefix(image, source))
        for literal in boot.literal_references(entry | 1):
            start = literal.instruction
            if start.isa != 'arm':
                continue
            transfer = CodeAddress(start.address + 0x10, 'arm')
            f = facts.function(start, budget=0x10, _stop_before=frozenset({CodeAddress(entry)}))
            proof = _manual_wrapper(facts, f, transfer, CodeAddress(entry))
            if proof is None:
                continue
            returns = proof[3]
            if set(returns) == {CodeAddress(transfer.address + 4), CodeAddress(transfer.address + 8, 'arm')} and facts.view.read(transfer.address + 4, 2) == struct.pack('<H', 0x4778):
                wrappers.append(start.address)
        if len(wrappers) != 1:
            continue
        register = facts.thumb_literal_value(entry, 1)
        if register is not None:
            yield (source, target, size, register)

def _part_records(image, facts, regions, size, ram_base, ram_end):
    """Bind a constructor query to its initialized RAM table and ROM source."""
    readers = set(find_all(image, PRIMARY_FSD_AMD_X16_ID_ROUTINE))
    if not readers:
        return
    for body in _CTOR_SPEC.find(facts):
        at = body.entry
        part, head = (body.values[4], body.values[0x2e])
        if (
            part & 3
            or head & 3
            or not ram_base <= body.values[0xa] <= ram_end - 4
        ):
            continue
        table = parse_sector_table(lambda a, n: image[a:a + n] if 0 <= a <= len(image) - n else None, part)
        if table is None or sum(table.sectors) != size:
            continue
        geometry, _ = sector_regions(table.sectors, minimum=0x1000)
        if geometry != regions:
            continue
        delta = _mov_shift(image, at + 2, at + 6, 5)
        if delta != 8 + 4 * table.count:
            continue
        if not 0 <= part + delta <= len(image) - 0x14:
            continue
        ident, reserved, mode, start, extent = struct.unpack_from('<5I', image, part + delta)
        manufacturer, device = (ident & 0xffff, ident >> 0x10)
        if (
            reserved
            or mode != 1
            or start
            or extent != size
            or manufacturer in (0, 0xffff)
            or device in (0, 0xffff)
        ):
            continue
        heads = []
        if ram_base <= head < ram_end:
            for row in facts.scatter_candidates():
                if (
                    row.zero_target != row.target + row.size
                    or row.zero_size is None
                    or row.zero_size <= 0
                    or not ram_base <= row.target < row.zero_target <= ram_end - row.zero_size
                    or (row.source | row.target | row.size | row.zero_target | row.zero_size) & 3
                    or not row.target <= head <= row.target + row.size - 4
                ):
                    continue
                heads.append((row.source + head - row.target, row.source + row.size))
        elif 0 <= head <= len(image) - 4:
            heads.append((head, len(image)))
        if len(set(heads)) != 1:
            continue
        source_head, source_end = heads[0]
        if source_head & 3:
            continue
        entries = []
        cursor = source_head
        while len(entries) < 0x20 and cursor <= len(image) - 4:
            pointer = struct.unpack_from('<I', image, cursor)[0]
            cursor += 4
            if pointer == 0:
                break
            if pointer & 3 or pointer > len(image) - 8:
                break
            entries.append(pointer)
        else:
            continue
        if (
            pointer
            or cursor not in readers
            or cursor + len(PRIMARY_FSD_AMD_X16_ID_ROUTINE) > source_end
            or entries.count(part) != 1
            or body.values[0x1e] != head + cursor - source_head | 1
        ):
            continue
        yield (part, manufacturer, device)

def _copied_thunk(image, entry):
    if (
        entry is None
        or entry & 3
        or not 0 <= entry <= len(image) - 0xc
    ):
        return None
    if struct.unpack_from('<2H', image, entry) != (0x4778, 0x46c0):
        return None
    word, bx = struct.unpack_from('<2I', image, entry + 4)
    if word & 0xfffff000 != 0xe59fc000 or bx != 0xe12fff1c:
        return None
    pool = entry + 0xc + (word & 0xfff)
    return struct.unpack_from('<I', image, pool)[0] if 0 <= pool <= len(image) - 4 else None

def _marker_records(image, facts, formatter, erase, source, target, size, ram_base, ram_end):
    """Link the marker comparisons, copied halfword reader and formatter call."""
    expected = target + formatter - source | 1
    anchor = struct.pack('<2H', 0x6a00, 0x840)
    for read in find_all(image, anchor):
        entry = read - 4
        if (
            entry < 0
            or entry & 1
            or entry + 0x8a > len(image)
            or struct.unpack_from('<H', image, entry)[0] != 0xb5f8
        ):
            continue
        pointer = facts.thumb_literal_value(entry + 2, 0)
        if pointer is None or not target <= pointer <= target + size - 0x24:
            continue
        at = source + pointer - target
        values = struct.unpack_from('<9I', image, at)
        if any((v & 1 or max(v, ram_base) < min(v + 2, ram_end) for v in values)) or any((a >= b for a, b in zip(values, values[1:]))):
            continue
        before = facts.thumb_literal_value(entry + 0xc, 3)
        after = _mov_shift(image, entry + 0x1e, entry + 0x20, 3)
        if (
            before is None
            or after is None
            or not 0 <= before <= 0xffff
            or not 0 <= after <= 0xffff
            or before == after
            or facts.thumb_literal_value(entry + 0x14, 0) != pointer
            or not match(image, ((entry + 0xe, 0x4298), (entry + 0x10, _conditional_branch(1, 0x10, 0x14)), (entry + 0x16, 0x6a00), (entry + 0x18, 0x840), (entry + 0x22, 0x4298), (entry + 0x24, _conditional_branch(1, 0x24, 0x28))))
            or _copied_thunk(image, facts.thumb_call_target(entry + 0x86)) != expected
        ):
            continue
        read_call = facts.thumb_call_target(entry + 8)
        reader = _copied_thunk(image, read_call)
        if (
            reader is None
            or not reader & 1
            or read_call != facts.thumb_call_target(entry + 0x1a)
            or not target <= reader & ~1 <= target + size - _READ_SPEC.size
        ):
            continue
        read_body = _READ_SPEC.match(facts, source + (reader & ~1) - target)
        erase_body = _ERASE_SPEC.match(facts, erase)
        if (
            read_body is None
            or erase_body is None
            or read_body.targets[4] != erase_body.targets[0x10]
            or any((not source <= callee <= source + size - 2 for callee in read_body.targets.values()))
        ):
            continue
        yield (values[8], (before, after))

def _watchdog_services(image, facts, register, ram_base, ram_end):
    for body in _SERVICE_SPEC.find(facts):
        entry = body.entry
        if entry + 0x44 > len(image):
            continue
        if (
            register == 0x3001080
            and body.values[8] == register
            and ram_base <= body.values[0] < ram_end
            and match(image, ((entry + 0x40, mov(2, 1)), (entry + 0x42, lsl(2, 2, 0xb))))
        ):
            yield entry

def find_boot_format_nor(image: bytes, ram_base: int, ram_size: int) -> dict | None:
    """Return one source-closed formatter without supplying its success marker."""
    if (
        not isinstance(image, (bytes, bytearray))
        or type(ram_base) is not int
        or type(ram_size) is not int
        or ram_base < 0
        or ram_size <= 0
        or ram_base + ram_size > 1 << 0x20
    ):
        return None
    facts = facts_for(image)
    ram_end = ram_base + ram_size
    found = []
    for formatter, erase, base, size, regions in _formatters(image, facts, ram_base, ram_end):
        for part, id0, id1 in _part_records(image, facts, regions, size, ram_base, ram_end):
            for source, target, length, register in _boot_copies(image, facts, formatter, ram_base, ram_end):
                if not source <= erase <= source + length - _ERASE_SPEC.size:
                    continue
                for marker, marker_values in _marker_records(image, facts, formatter, erase, source, target, length, ram_base, ram_end):
                    for watchdog in _watchdog_services(image, facts, register, ram_base, ram_end):
                        found.append({
                            'signature': 'copied-boot-format-amd-x16-v1',
                            'base': base,
                            'size': size,
                            'id0': id0,
                            'id1': id1,
                            'part_descriptor': part,
                            'erase_regions': regions,
                            'overlay_source': source,
                            'overlay_target': target,
                            'overlay_size': length,
                            'formatter': target + formatter - source,
                            'erase': target + erase - source,
                            'marker_address': marker,
                            'marker_values': marker_values,
                            'watchdog_register': register,
                            'watchdog_mask': 1,
                            'watchdog_service': watchdog,
                            'watchdog_reset_wait': target + formatter + 0xe6 - source,
                        })
                        if len(found) > 1:
                            return None
    return found[0] if found else None
