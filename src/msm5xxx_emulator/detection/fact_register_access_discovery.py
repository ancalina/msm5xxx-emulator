"""Static roots for chip-window register-access scanning."""
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
import re
import struct

from .facts import CodeAddress

_RANGES = ((0x03000000, 0x03002000), (0x04800000, 0x04800100))
_PRIORITY_BASES = (
    0x03000620, 0x03000660, 0x03000780, 0x030007a0, 0x030007ac,
    0x03000a00, 0x03000a80, 0x03000b0c, 0x03000c40, 0x03000c80,
    0x03000cb0, 0x03000f0c, 0x03000fb0, 0x04800020,
)
_THUMB = re.compile(rb'[\x48-\x4f]')
_THUMB_BL = re.compile(rb'[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]', re.S)
_THUMB_INDIRECT = re.compile(rb'[\x00-\xff]\x47')
_THUMB_ADR = re.compile(rb'[\xa0-\xa7]')
_THUMB_PUSH = re.compile(rb'[\xb4\xb5]')
_ARM_LITERAL = re.compile(rb'[\x1f\x9f][\x05\x15\x25\x35\x45\x55\x65\x75\x85\x95\xa5\xb5\xc5\xd5\xe5]')
_ARM_ADR = re.compile(rb'[\x4f\x8f]\xe2')
_PAUSE_SUFFIX = re.compile(b'\x80\x04')
_BELOW_PAUSE_SUFFIX = re.compile(b'\x7f\x04')
_MAX_POOL_MATCHES = 8192
_MAX_OPCODE_PROBES = 32768
_MAX_ANALYSIS_ROOTS = 8192
_VECTOR_ROOT_BUDGET = 2048
# shortcut: search Thumb call transfers within 0x1000 bytes; widen when references are farther.
_CALL_REFERENCE_RADIUS = 0x1000
# shortcut: associate indirect transfers within 0x400 bytes; widen when dispatchers are farther.
_INDIRECT_REFERENCE_RADIUS = 0x400


@dataclass(frozen=True, slots=True)
class RegisterAccess:
    pc: int
    isa: str
    address: int
    width: int
    operation: str
    value: int | None = None
    tested_mask: int = 0


def _in_range(address, width=1):
    return any(lo <= address and address + width <= hi for lo, hi in _RANGES)


def _overlaps_range(address, width):
    return any(address < hi and lo < address + width for lo, hi in _RANGES)


def _near_range(value):
    return (0x02fff000 <= value < 0x03003000 or
            0x047ff000 <= value < 0x04801100)


# Filter MOVS immediates in the regex, keeping overlapping shift candidates.
_MOV_IMMEDIATES = bytes(imm for imm in range(256)
                        if any(_near_range(imm << shift) for shift in range(32)))
_THUMB_MOV = re.compile(rb'[' + re.escape(_MOV_IMMEDIATES) +
                        rb'](?=[\x20-\x27][\x00-\xff][\x00-\x07])')


def _priority_bucket(value):
    for base in _PRIORITY_BASES:
        if base - 0x40 <= value <= base + 0x40:
            return base
    return None


def _merged_windows(windows):
    merged = []
    for start, end in sorted(windows):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def _code_evidenced_roots(image, roots):
    """Return roots anchored by prologues or nearby direct and indirect calls."""
    thumb_roots = {root.address: root for root in roots if root.isa == 'thumb'}
    evidenced = {root for root in roots if root.isa == 'arm'}
    unanchored = []
    for address, root in thumb_roots.items():
        # A Thumb PUSH has an odd high-byte position in aligned code.
        if any(match.start() & 1 for match in _THUMB_PUSH.finditer(
                image, max(0, address - 0x400 + 3), address + 0x20)):
            evidenced.add(root)
        else:
            unanchored.append(address)
    unanchored.sort()
    merged = _merged_windows((max(0, address - _CALL_REFERENCE_RADIUS),
                              min(len(image), address + _CALL_REFERENCE_RADIUS))
                             for address in unanchored)
    for start, end in merged:
        for match in _THUMB_BL.finditer(image, start, end):
            pc = match.start()
            if pc & 1 or pc + 4 > end:
                continue
            high, low = struct.unpack_from('<2H', image, pc)
            if high & 0xf800 != 0xf000 or low & 0xf800 != 0xf800:
                continue
            displacement = ((high & 0x7ff) << 12) | ((low & 0x7ff) << 1)
            if displacement & (1 << 22):
                displacement -= 1 << 23
            root = thumb_roots.get(pc + 4 + displacement)
            if root is not None:
                evidenced.add(root)
        for match in _THUMB_INDIRECT.finditer(image, start, end):
            pc = match.start()
            if pc & 1 or pc + 2 > end:
                continue
            instruction = struct.unpack_from('<H', image, pc)[0]
            if instruction & 0xff07 not in (0x4700, 0x4780):
                continue
            # A nearby register-indirect transfer can reach a literal-rooted
            # leaf even when its function pointer is stored in a dispatch table.
            lower = bisect_left(unanchored, pc - _INDIRECT_REFERENCE_RADIUS)
            upper = bisect_right(unanchored, pc + _INDIRECT_REFERENCE_RADIUS)
            evidenced.update(thumb_roots[address] for address in unanchored[lower:upper])
    return evidenced


def _vector_root(image, vector):
    """Return an in-image ARM or Thumb root reached from one ARM vector."""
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

    target = branch_target(vector)
    if target is None or target >= len(image):
        return None
    hop = branch_target(target)
    if hop is not None and hop < len(image):
        target = hop
    if target & 1:
        return CodeAddress(target & ~1, 'thumb') if (target & ~1) < len(image) else None
    return CodeAddress(target, 'arm') if target + 4 <= len(image) else None


def _reset_vector_root(image):
    return _vector_root(image, 0)


def _irq_vector_root(image):
    return _vector_root(image, 0x18)


def _seeds(image, *, launch=False):
    # shortcut: probe only Thumb MOVS/LSL pairs; add other immediate forms when
    # code evidence shows they are needed.
    # shortcut: cap disjoint pool runs and opcode probes on dense images;
    # use a streaming opcode index if sparse runs exhaust the budget.
    runs = []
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

        first = len(runs)
        matches = 0
        for pos in positions():
            pool = pos - 2
            if pool < 0 or pool & 3 or pool + 4 > len(image):
                continue
            if not _near_range(struct.unpack_from('<I', image, pool)[0]):
                continue
            if (matches if launch else len(runs) - first) >= _MAX_POOL_MATCHES:
                truncated = True
                break
            matches += 1
            # Pools arrive in order within a suffix. Fold a run only when
            # even the narrower Thumb search intervals touch or overlap.
            if len(runs) > first and pool - runs[-1][1] <= 1024:
                runs[-1] = (runs[-1][0], pool)
            else:
                runs.append((pool, pool))
    merged = _merged_windows((max(0, start - 4104), min(scan_end, end + 4104))
                             for start, end in runs)
    merged_thumb = _merged_windows((max(0, start - 1024), end) for start, end in runs)
    result = set()
    priority = {}
    adjacent = {}
    for name, root in (('reset_vec', _reset_vector_root(image)),
                       ('irq_vec', _irq_vector_root(image))):
        if root is not None:
            result.add(root)
            priority.setdefault(name, set()).add(root)
    # Vector slots are not independent literal roots. Keep explicit vector
    # targets even when a short branch lands inside the table.
    code_start = 0x20 if result and all(root.address >= 0x20 for root in result) else 0
    thumb_probes = arm_probes = thumb_adr_probes = arm_adr_probes = 0
    for start, end in merged:
        for match in _ARM_LITERAL.finditer(image, start, end):
            pc = match.start() - 2
            if pc < code_start or pc & 3 or pc + 4 > len(image):
                continue
            op = struct.unpack_from('<I', image, pc)[0]
            if op & 0x0f7f0000 != 0x051f0000:
                continue
            pool = pc + 8 + ((op & 0xfff) if op & 0x800000 else -(op & 0xfff))
            if (0 <= pool <= len(image) - 4 and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                if arm_probes >= _MAX_OPCODE_PROBES or len(result) >= 8192:
                    truncated = True
                    break
                arm_probes += 1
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
        for match in _ARM_ADR.finditer(image, start, end):
            pc = match.start() - 2
            if pc < code_start or pc & 3:
                continue
            op = struct.unpack_from('<I', image, pc)[0]
            rotation = (op >> 8 & 15) * 2
            imm = op & 255
            displacement = ((imm >> rotation) | (imm << (32 - rotation))) & 0xffffffff if rotation else imm
            pool = pc + 8 + (displacement if op & 0x00800000 else -displacement)
            if (0 <= pool <= len(image) - 4 and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                if arm_adr_probes >= _MAX_OPCODE_PROBES or len(result) >= 8192:
                    truncated = True
                    break
                arm_adr_probes += 1
                pointer = struct.unpack_from('<I', image, pool)[0]
                seed = CodeAddress(pc, 'arm')
                result.add(seed)
                bucket = _priority_bucket(pointer)
                if bucket is not None:
                    priority.setdefault(bucket, set()).add(seed)
    for start, end in merged_thumb:
        for match in _THUMB.finditer(image, start, end):
            pc = match.start() - 1
            if pc < code_start or pc & 1 or pc + 2 > len(image):
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            pool = ((pc + 4) & ~3) + (op & 255) * 4
            if (pool + 4 <= len(image) and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                if thumb_probes >= _MAX_OPCODE_PROBES or len(result) >= 8192:
                    truncated = True
                    break
                thumb_probes += 1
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
        for match in _THUMB_ADR.finditer(image, start, end):
            pc = match.start() - 1
            if pc < code_start or pc & 1:
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            pool = ((pc + 4) & ~3) + (op & 255) * 4
            if (pool + 4 <= len(image) and _near_range(struct.unpack_from('<I', image, pool)[0])
                    and not _overlaps_range(pool, 4)):
                if thumb_adr_probes >= _MAX_OPCODE_PROBES or len(result) >= 8192:
                    truncated = True
                    break
                thumb_adr_probes += 1
                pointer = struct.unpack_from('<I', image, pool)[0]
                seed = CodeAddress(pc, 'thumb')
                result.add(seed)
                bucket = _priority_bucket(pointer)
                if bucket is not None:
                    priority.setdefault(bucket, set()).add(seed)
    pos = arm_mov_probes = 0
    while (pos := image.find(b'\xa0\xe3', pos, scan_end)) >= 0:
        pc = pos - 2
        pos += 2
        if pc < code_start or pc & 3 or pc + 4 > len(image):
            continue
        op = struct.unpack_from('<I', image, pc)[0]
        if op & 0x0fff0000 != 0x03a00000:
            continue
        rotation = (op >> 8 & 15) * 2
        imm = op & 255
        value = ((imm >> rotation) | (imm << (32 - rotation))) & 0xffffffff if rotation else imm
        if _near_range(value):
            if arm_mov_probes >= _MAX_OPCODE_PROBES or len(result) >= 8192:
                truncated = True
                break
            arm_mov_probes += 1
            result.add(CodeAddress(pc, 'arm'))
    thumb_mov_probes = 0
    for start, end in merged:
        for match in _THUMB_MOV.finditer(image, start, end):
            pc = match.start()
            if pc < code_start or pc & 1 or pc + 4 > end:
                continue
            mov, shift = struct.unpack_from('<HH', image, pc)
            register = mov >> 8 & 7
            amount = shift >> 6 & 31
            if (shift & 0xf800 == 0 and shift >> 3 & 7 == register and
                    shift & 7 == register and _near_range((mov & 255) << amount)):
                if thumb_mov_probes >= _MAX_OPCODE_PROBES or len(result) >= 8192:
                    truncated = True
                    break
                thumb_mov_probes += 1
                result.add(CodeAddress(pc, 'thumb'))
        if truncated:
            break
    priority['code_root'] = _code_evidenced_roots(image, result)
    return tuple(sorted(result, key=lambda pc: (pc.address, pc.isa))), priority, tuple(adjacent.values()), truncated
