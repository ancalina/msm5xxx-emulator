"""Bounded lexical discovery of statically resolved peripheral accesses."""
from dataclasses import dataclass, replace
import re
import struct

from capstone import arm as a

from .facts import CodeAddress, facts_for
from .value_query import register_value

_RANGES = ((0x03000000, 0x03002000), (0x04800000, 0x04800100))
_PRIORITY_BASES = (
    0x03000620, 0x03000660, 0x03000780, 0x030007a0, 0x030007ac,
    0x03000a00, 0x03000a80, 0x03000b0c, 0x03000c40, 0x03000c80,
    0x03000cb0, 0x03000f0c, 0x03000fb0, 0x04800020,
)
_THUMB = re.compile(rb'[\x48-\x4f]')
_THUMB_ADR = re.compile(rb'[\xa0-\xa7]')
_ARM_LITERAL = re.compile(rb'[\x1f\x9f][\x05\x15\x25\x35\x45\x55\x65\x75\x85\x95\xa5\xb5\xc5\xd5\xe5]')
_ARM_ADR = re.compile(rb'[\x4f\x8f]\xe2')
_THUMB_MOV = re.compile(rb'\x03[\x20-\x27]')
_PAUSE_SUFFIX = re.compile(b'\x80\x04')
_BELOW_PAUSE_SUFFIX = re.compile(b'\x7f\x04')
_MAX_POOL_MATCHES = 8192
_MAX_OPCODE_PROBES = 32768
_MAX_ANALYSIS_ROOTS = 192
_MAX_PRIORITY_PER_BUCKET = 6
_MAX_PRIORITY_ROOTS = 112


@dataclass(frozen=True, slots=True)
class RegisterAccess:
    pc: int
    isa: str
    address: int
    width: int
    operation: str
    value: int | None = None
    tested_mask: int = 0


@dataclass(frozen=True, slots=True)
class RegisterAccessReport:
    accesses: tuple[RegisterAccess, ...]
    candidate_roots: int
    scanned_roots: int
    incomplete_roots: int
    truncated: bool


def _in_range(address, width=1):
    return any(lo <= address and address + width <= hi for lo, hi in _RANGES)


def _overlaps_range(address, width):
    return any(address < hi and lo < address + width for lo, hi in _RANGES)


def _near_range(value):
    return (0x02fff000 <= value < 0x03003000 or
            0x047ff000 <= value < 0x04801100)


def _priority_bucket(value):
    for base in _PRIORITY_BASES:
        if base - 0x40 <= value <= base + 0x40:
            return base
    return None


def _irq_vector_root(image):
    """Return an in-image ARM code root reached from the IRQ vector at 0x18."""
    def branch_target(pc):
        if pc < 0 or pc & 3 or pc + 4 > len(image):
            return None
        word = struct.unpack_from('<I', image, pc)[0]
        if word & 0x0f000000 == 0x0a000000:
            disp = word & 0xffffff
            if disp & 0x800000:
                disp -= 0x1000000
            return (pc + 8 + disp * 4) & 0xffffffff
        if word & 0x0f7f0000 == 0x051f0000 and (word >> 12 & 15) == 15:
            off = word & 0xfff
            pool = pc + 8 + (off if word & 0x800000 else -off)
            if 0 <= pool <= len(image) - 4 and not _overlaps_range(pool, 4):
                return struct.unpack_from('<I', image, pool)[0]
        return None

    target = branch_target(0x18)
    if target is None or target >= len(image):
        return None
    hop = branch_target(target)
    if hop is not None and hop < len(image):
        target = hop
    if target & 1:
        return CodeAddress(target & ~1, 'thumb') if (target & ~1) < len(image) else None
    return CodeAddress(target, 'arm') if target + 4 <= len(image) else None


def _seeds(image):
    # shortcut: discover literal bases and common ARM/Thumb immediate bases;
    # upgrade discovery for other constructions when a bounded index exists.
    # shortcut: cap pool matches and opcode probes on dense images;
    # upgrade to a compact native index to inspect all dense images.
    windows = []
    scan_end = len(image)
    truncated = False
    for suffix in (b'\xff\x02', b'\x00\x03', b'\x7f\x04', b'\x80\x04'):
        def positions():
            pattern = (_PAUSE_SUFFIX if suffix == b'\x80\x04' else
                       _BELOW_PAUSE_SUFFIX if suffix == b'\x7f\x04' else None)
            if pattern is not None:
                yield from (match.start() for match in pattern.finditer(image))
                return
            pos = 0
            while (pos := image.find(suffix, pos, scan_end)) >= 0:
                yield pos
                pos += 1

        for count, pos in enumerate(positions()):
            if count >= _MAX_POOL_MATCHES:
                truncated = True
                break
            pool = pos - 2
            if pool < 0 or pool & 3 or pool + 4 > len(image):
                continue
            if not _near_range(struct.unpack_from('<I', image, pool)[0]):
                continue
            windows.append((max(0, pool - 4104), min(scan_end, pool + 4104)))
    windows.sort()
    merged = []
    for start, end in windows:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    result = set()
    priority = {}
    adjacent = {}
    irq_root = _irq_vector_root(image)
    if irq_root is not None:
        result.add(irq_root)
        priority.setdefault('irq_vec', set()).add(irq_root)
    thumb_probes = arm_probes = thumb_adr_probes = arm_adr_probes = 0
    for start, end in merged:
        for match in _THUMB.finditer(image, start, end):
            thumb_probes += 1
            if thumb_probes > _MAX_OPCODE_PROBES or len(result) >= 8192:
                truncated = True
                break
            pc = match.start() - 1
            if pc < 0 or pc & 1 or pc + 2 > len(image):
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            pool = ((pc + 4) & ~3) + (op & 255) * 4
            if (pool + 4 <= len(image) and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                pointer = struct.unpack_from('<I', image, pool)[0]
                seed = CodeAddress(pc, 'thumb')
                result.add(seed)
                bucket = _priority_bucket(pointer)
                if bucket is not None:
                    priority.setdefault(bucket, set()).add(seed)
                if pc + 4 <= len(image):
                    use = struct.unpack_from('<H', image, pc + 2)[0]
                    opcode = use & 0xf800
                    width = {0x6000: 4, 0x6800: 4, 0x7000: 1, 0x7800: 1,
                             0x8000: 2, 0x8800: 2}.get(opcode)
                    if width and (use >> 3 & 7) == (op >> 8 & 7):
                        address = pointer + (use >> 6 & 31) * width
                        if _in_range(address, width):
                            operation = 'read' if opcode in (0x6800, 0x7800, 0x8800) else 'write'
                            access = RegisterAccess(pc + 2, 'thumb', address, width, operation)
                            adjacent[(access.pc, access.isa, address, width, operation)] = access
        for match in _ARM_LITERAL.finditer(image, start, end):
            arm_probes += 1
            if arm_probes > _MAX_OPCODE_PROBES or len(result) >= 8192:
                truncated = True
                break
            pc = match.start() - 2
            if pc < 0 or pc & 3 or pc + 4 > len(image):
                continue
            op = struct.unpack_from('<I', image, pc)[0]
            if op & 0x0f7f0000 != 0x051f0000:
                continue
            pool = pc + 8 + ((op & 0xfff) if op & 0x800000 else -(op & 0xfff))
            if (0 <= pool <= len(image) - 4 and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                pointer = struct.unpack_from('<I', image, pool)[0]
                seed = CodeAddress(pc, 'arm')
                result.add(seed)
                bucket = _priority_bucket(pointer)
                if bucket is not None:
                    priority.setdefault(bucket, set()).add(seed)
                if pc + 8 <= len(image):
                    use = struct.unpack_from('<I', image, pc + 4)[0]
                    condition, use_condition = op >> 28, use >> 28
                    if (condition != 15 and use_condition != 15 and (op >> 12 & 15) != 15
                            and (condition == 14 or condition == use_condition)
                            and use & 0x0c000000 == 0x04000000 and not use & ((1 << 25) | (1 << 21))
                            and use & (1 << 24) and (use >> 16 & 15) == (op >> 12 & 15)
                            and (use >> 12 & 15) != 15):
                        width = 1 if use & (1 << 22) else 4
                        displacement = use & 0xfff
                        address = pointer + (displacement if use & (1 << 23) else -displacement)
                        if _in_range(address, width):
                            operation = 'read' if use & (1 << 20) else 'write'
                            access = RegisterAccess(pc + 4, 'arm', address, width, operation)
                            adjacent[(access.pc, access.isa, address, width, operation)] = access
        for match in _THUMB_ADR.finditer(image, start, end):
            thumb_adr_probes += 1
            if thumb_adr_probes > _MAX_OPCODE_PROBES or len(result) >= 8192:
                truncated = True
                break
            pc = match.start() - 1
            if pc < 0 or pc & 1:
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            pool = ((pc + 4) & ~3) + (op & 255) * 4
            if (pool + 4 <= len(image) and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                pointer = struct.unpack_from('<I', image, pool)[0]
                seed = CodeAddress(pc, 'thumb')
                result.add(seed)
                bucket = _priority_bucket(pointer)
                if bucket is not None:
                    priority.setdefault(bucket, set()).add(seed)
        for match in _ARM_ADR.finditer(image, start, end):
            arm_adr_probes += 1
            if arm_adr_probes > _MAX_OPCODE_PROBES or len(result) >= 8192:
                truncated = True
                break
            pc = match.start() - 2
            if pc < 0 or pc & 3:
                continue
            op = struct.unpack_from('<I', image, pc)[0]
            rotation = (op >> 8 & 15) * 2
            imm = op & 255
            displacement = ((imm >> rotation) | (imm << (32 - rotation))) & 0xffffffff if rotation else imm
            pool = pc + 8 + (displacement if op & 0x00800000 else -displacement)
            if (0 <= pool <= len(image) - 4 and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                pointer = struct.unpack_from('<I', image, pool)[0]
                seed = CodeAddress(pc, 'arm')
                result.add(seed)
                bucket = _priority_bucket(pointer)
                if bucket is not None:
                    priority.setdefault(bucket, set()).add(seed)
    pos = count = 0
    while (pos := image.find(b'\xa0\xe3', pos, scan_end)) >= 0:
        if count >= _MAX_OPCODE_PROBES or len(result) >= 8192:
            truncated = True
            break
        count += 1
        pc = pos - 2
        pos += 2
        if pc < 0 or pc & 3 or pc + 4 > len(image):
            continue
        op = struct.unpack_from('<I', image, pc)[0]
        if op & 0x0fff0000 != 0x03a00000:
            continue
        rotation = (op >> 8 & 15) * 2
        imm = op & 255
        value = ((imm >> rotation) | (imm << (32 - rotation))) & 0xffffffff if rotation else imm
        if _near_range(value):
            result.add(CodeAddress(pc, 'arm'))
    for count, match in enumerate(_THUMB_MOV.finditer(image, 0, scan_end)):
        if count >= _MAX_OPCODE_PROBES or len(result) >= 8192:
            truncated = True
            break
        pc = match.start()
        if pc & 1 or pc + 4 > len(image):
            continue
        mov, shift = struct.unpack_from('<HH', image, pc)
        register = mov >> 8 & 7
        if shift & 0xffc0 == 0x0600 and shift >> 3 & 7 == register:
            result.add(CodeAddress(pc, 'thumb'))
    return tuple(sorted(result, key=lambda pc: (pc.address, pc.isa))), priority, tuple(adjacent.values()), truncated


def _load_sites(value):
    # shortcut: follow direct loads and AND masks; upgrade lineage for shifts
    # and bitfield operations when those tested masks are required.
    if value.kind == 'load':
        return ((value.site, (1 << (value.width * 8)) - 1),)
    if value.kind == 'op' and value.value == 'and' and len(value.operands) == 2:
        left, right = value.operands
        if right.kind == 'const':
            return tuple((site, mask & right.value) for site, mask in _load_sites(left))
        if left.kind == 'const':
            return tuple((site, mask & left.value) for site, mask in _load_sites(right))
    return ()


def _tests(facts, function):
    masks = {}
    for pc in function.instructions:
        ins = facts.decode(pc)
        if ins is None or ins.id not in (a.ARM_INS_TST, a.ARM_INS_AND, a.ARM_INS_CMP):
            continue
        ops = ins.operands[-2:]
        if len(ops) != 2 or any(op.shift.type for op in ops):
            continue
        values = [register_value(facts, function, pc, op.reg, _indexed_loads=True, _volatile_ranges=_RANGES) if op.type == a.ARM_OP_REG else
                  None for op in ops]
        if ins.id == a.ARM_INS_CMP and values[0] is not None and values[0] == values[1]:
            continue
        constants = [op.imm & 0xffffffff if op.type == a.ARM_OP_IMM else
                     value.value if value is not None and value.kind == 'const' else None
                     for op, value in zip(ops, values)]
        for index, value in enumerate(values):
            if value is None:
                continue
            other = constants[1 - index]
            if other is None and values[1 - index] == value:
                other = 0xffffffff
            if ins.id != a.ARM_INS_CMP and other is None:
                continue
            for site, mask in _load_sites(value):
                if ins.id != a.ARM_INS_CMP:
                    mask &= other
                masks[site] = masks.get(site, 0) | mask
    return masks


def register_access(image: bytes) -> tuple[RegisterAccess, ...]:
    """Return bounded lexical evidence; it does not establish reachability."""
    return register_access_report(image).accesses


def register_access_report(image: bytes) -> RegisterAccessReport:
    """Return accesses and whether the instruction-root budget was reached."""
    if type(image) is not bytes:
        raise TypeError('image must be bytes')
    facts = facts_for(image)
    return facts.memo('register-access', (), lambda: _scan(facts))


def _select_roots(ordered, priority):
    if len(ordered) <= _MAX_ANALYSIS_ROOTS:
        return ordered
    picked = []
    seen = set()
    for bucket in sorted(priority, key=lambda item: (0 if item == 'irq_vec' else 1, item)):
        items = sorted(priority[bucket], key=lambda pc: (pc.address, pc.isa))
        limit = min(len(items), _MAX_PRIORITY_PER_BUCKET)
        for index in range(limit):
            seed = items[index * len(items) // limit]
            if seed not in seen and len(picked) < _MAX_PRIORITY_ROOTS:
                seen.add(seed)
                picked.append(seed)
    rest = [seed for seed in ordered if seed not in seen]
    remaining = _MAX_ANALYSIS_ROOTS - len(picked)
    if len(rest) <= remaining:
        picked.extend(rest)
    elif remaining > 0:
        picked.extend(rest[index * len(rest) // remaining] for index in range(remaining))
    return sorted(picked, key=lambda pc: (pc.address, pc.isa))


def _scan(facts):
    result = {}
    # shortcut: only scalar loads/stores are recorded; upgrade the shared
    # value engine to cover multiple-register transfers.
    # shortcut: at most 192 roots (prioritizing chip-block literal windows and
    # IRQ vector entry), 40 lookbehind instructions and a 32-step fallback;
    # upgrade to a compact whole-image dataflow index for other paths.
    adjacent = tuple(candidate for candidate in facts.literal_access_candidates(_RANGES, limit=0x10000)
                     if not _overlaps_range(candidate.literal, 4))
    candidates, priority, direct, discovery_truncated = _seeds(facts.image)
    seeds = set(candidates)
    seeds.update(candidate.load for candidate in adjacent)
    direct += tuple(RegisterAccess(candidate.use.address, candidate.use.isa, candidate.address,
                                   candidate.width, candidate.operation) for candidate in adjacent)
    ordered = sorted(seeds, key=lambda pc: (pc.address, pc.isa))
    selected = _select_roots(ordered, priority)
    irq_roots = priority.get('irq_vec', frozenset())
    incomplete_roots = 0
    for seed in selected:
        if seed in irq_roots:
            function = facts.function(seed, budget=40, symbolic_registers={}, follow_back_edges=False, _volatile_ranges=_RANGES)
        else:
            lookbehind = 8 if seed.isa == 'thumb' else 16
            start = CodeAddress(max(0, seed.address - lookbehind), seed.isa)
            function = facts.function(start, budget=40, symbolic_registers={}, follow_back_edges=False, _volatile_ranges=_RANGES)
            if seed not in function.instructions:
                function = facts.function(seed, budget=32, symbolic_registers={}, follow_back_edges=False, _volatile_ranges=_RANGES)
        incomplete_roots += not function.complete
        masks = _tests(facts, function)
        for access in function.symbolic_accesses:
            if access.address.kind != 'const' or not _in_range(access.address.value, access.width):
                continue
            value = (access.value.value & ((1 << (8 * access.width)) - 1)
                     if access.operation == 'write' and access.value.kind == 'const' else None)
            item = RegisterAccess(access.instruction.address, access.instruction.isa, access.address.value,
                                  access.width, access.operation, value, masks.get(access.instruction, 0))
            key = (item.pc, item.isa, item.address, item.width, item.operation)
            old = result.get(key)
            if old is not None:
                item = replace(item, tested_mask=item.tested_mask | old.tested_mask,
                               value=item.value if item.value == old.value else None)
            result[key] = item
    for item in direct:
        key = (item.pc, item.isa, item.address, item.width, item.operation)
        result.setdefault(key, item)
    accesses = tuple(sorted(result.values(), key=lambda item: (item.pc, item.isa, item.address)))
    return RegisterAccessReport(accesses, len(ordered), len(selected), incomplete_roots,
                                discovery_truncated or len(ordered) > len(selected) or bool(incomplete_roots))
