"""Offline instruction and input-path evidence for keypad grids."""
from dataclasses import replace

from .key_table_grids import GridCandidate


def _arm_function_start(image, position):
    import struct

    if len(image) < 4 or position < 0:
        return None
    start = min(position & ~3, (len(image) - 4) & ~3)
    # shortcut: search at most 1 KiB backward; widen for a proved larger function.
    for at in range(start, max(-1, position - 0x400), -4):
        if struct.unpack_from('<I', image, at)[0] & 0x0fff4000 == 0x092d4000:
            return at
    return None


def indexed_table_references(image, entry, isa='thumb', _seen=None, runtime_base=0):
    """Find linear indexed-load expressions in one ARM or Thumb function.

    These observations do not establish an input path or bounded geometry.
    The caller must prove those properties before classifying a reference.
    """
    from capstone import arm as a, CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET
    from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

    if (not isinstance(image, bytes) or type(entry) is not int or entry < 0
            or isa not in ('arm', 'thumb') or entry % (4 if isa == 'arm' else 2)
            or type(runtime_base) is not int or not 0 <= runtime_base < 2**32
            or runtime_base + len(image) > 2**32
            or (_seen is not None and not isinstance(_seen, set))):
        return ()
    if _seen is None:
        _seen = set()
    # shortcut: follow at most 256 jump-table targets; raise for a proved larger scanner.
    if (isa, entry) in _seen or len(_seen) >= 256:
        return ()
    _seen.add((isa, entry))
    facts = facts_for(image)
    # Use the full shared function-analysis budget for long scanner CFGs.
    function = facts.function(CodeAddress(entry, isa), budget=8192)
    # These are lexical observations, including those in incomplete graphs;
    # callers must prove reachability and register flow before using them.

    def variable(key, sources=frozenset()):
        return (0, {key: 1}, False, {key: sources})

    def add(left, right, sign=1):
        if left is None or right is None:
            return None
        if left[2] and right[2]:
            return None
        terms = left[1].copy()
        for key, coefficient in right[1].items():
            terms[key] = terms.get(key, 0) + sign * coefficient
        terms = {key: value for key, value in terms.items() if value}
        sources = {key: left[3].get(key, frozenset()) | right[3].get(key, frozenset()) for key in terms}
        return ((left[0] + sign * right[0]) & 0xffffffff,
                terms, left[2] or right[2], sources)

    def scale(value, factor):
        if value is None:
            return None
        return ((value[0] * factor) & 0xffffffff,
                {key: coefficient * factor for key, coefficient in value[1].items() if coefficient * factor},
                value[2] and factor != 0, value[3] if factor else {})

    def constant(value, literal=False):
        return (value & 0xffffffff, {}, literal, {})

    registers = {}
    refs = set()
    previous_end = None
    previous_site = None
    edges = set(function.control_edges)
    loop_writes = {}
    for source, target in function.back_edges:
        written = loop_writes.setdefault(target, set())
        for loop_site in function.instructions:
            if loop_site.isa != isa or not target <= loop_site.address <= source:
                continue
            loop_ins = facts.decode(loop_site)
            if loop_ins is None:
                continue
            try:
                written.update(loop_ins.regs_access()[1])
            except Exception:
                written.update(range(a.ARM_REG_R0, a.ARM_REG_R12 + 1))
    for site in sorted(function.instructions, key=lambda item: item.address):
        if site.isa != isa:
            continue
        ins = facts.decode(site)
        if ins is None:
            registers.clear()
            previous_end = None
            continue
        if site.address != previous_end or (previous_site, site) not in edges:
            registers.clear()
        if isa == 'arm':
            registers[a.ARM_REG_PC] = constant(runtime_base + site.address + 8, True)
        for reg in loop_writes.get(site.address, ()):
            registers.pop(reg, None)
        previous_end = site.address + ins.size
        previous_site = site
        operands = ins.operands
        if ins.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID) and ins.id != a.ARM_INS_B:
            try:
                _, written = ins.regs_access()
            except Exception:
                registers.clear()
            else:
                for reg in written:
                    registers.pop(reg, None)
            continue

        def value(op):
            if op.subtracted:
                return None
            if op.type == a.ARM_OP_IMM:
                result = constant(op.imm)
            elif op.type == a.ARM_OP_REG:
                result = registers.get(op.reg, variable(('reg', op.reg)))
            else:
                return None
            if op.shift.type:
                if op.shift.type != a.ARM_SFT_LSL or not 0 <= op.shift.value < 32:
                    return None
                result = scale(result, 1 << op.shift.value)
            return result

        literal = facts.literal(site)
        if literal is not None:
            registers[literal.register] = constant(literal.value, True)
            continue
        if ins.id in (a.ARM_INS_LDRB, a.ARM_INS_LDRH, a.ARM_INS_LDRSB,
                      a.ARM_INS_LDRSH, a.ARM_INS_LDR) and len(operands) == 2 and operands[1].type == a.ARM_OP_MEM:
            memory = operands[1].mem
            address = add(registers.get(memory.base, variable(('reg', memory.base))), constant(memory.disp))
            if memory.index:
                index = registers.get(memory.index, variable(('reg', memory.index)))
                if operands[1].shift.type:
                    if operands[1].shift.type != a.ARM_SFT_LSL or not 0 <= operands[1].shift.value < 32:
                        index = None
                    else:
                        index = scale(index, 1 << operands[1].shift.value)
                address = add(address, index, -1 if operands[1].subtracted else 1)
            width = 1 if ins.id in (a.ARM_INS_LDRB, a.ARM_INS_LDRSB) else 2 if ins.id in (a.ARM_INS_LDRH, a.ARM_INS_LDRSH) else 4
            if (width in (1, 2) and address is not None
                    and address[2] and len(address[1]) >= 2 and width in address[1].values()
                    and any(abs(n) >= 4 * width and n % width == 0 for n in address[1].values())):
                sources = frozenset().union(*address[3].values())
                refs.add((site.address, address[0], width, tuple(sorted(address[1].values())),
                          tuple(sorted(sources))))
            sources = frozenset().union(*address[3].values()) if address is not None else frozenset()
            registers[operands[0].reg] = variable(('load', site.address),
                                                  sources | {site.address})
            continue
        result = None
        dest = operands[0].reg if operands and operands[0].type == a.ARM_OP_REG else None
        if ins.id == a.ARM_INS_MOV and len(operands) == 2:
            result = (constant(operands[1].imm, True) if operands[1].type == a.ARM_OP_IMM
                      else value(operands[1]))
        elif ins.id == a.ARM_INS_ADR and len(operands) == 2 and operands[1].type == a.ARM_OP_IMM:
            pc = site.address + 8 if isa == 'arm' else (site.address + 4) & ~3
            result = constant(runtime_base + pc + operands[1].imm, True)
        elif ins.id == a.ARM_INS_MOVW and len(operands) == 2 and operands[1].type == a.ARM_OP_IMM:
            result = constant(operands[1].imm, True)
        elif ins.id == a.ARM_INS_MOVT and len(operands) == 2 and operands[1].type == a.ARM_OP_IMM:
            low = registers.get(dest)
            if low is not None and not low[1]:
                result = constant((low[0] & 0xffff) | (operands[1].imm << 16), True)
        elif ins.id == a.ARM_INS_LSR and len(operands) == 3:
            original, shift = value(operands[1]), value(operands[2])
            if original is not None and shift is not None and not shift[1] and 0 <= shift[0] < 32:
                sources = frozenset().union(*original[3].values())
                result = variable(('shift', site.address), sources)
        elif ins.id in (a.ARM_INS_ADD, a.ARM_INS_SUB, a.ARM_INS_MUL, a.ARM_INS_LSL) and len(operands) in (2, 3):
            left, right = (value(operands[0]), value(operands[1])) if len(operands) == 2 else (value(operands[1]), value(operands[2]))
            if ins.id in (a.ARM_INS_ADD, a.ARM_INS_SUB):
                result = add(left, right, -1 if ins.id == a.ARM_INS_SUB else 1)
            elif left is not None and right is not None:
                if ins.id == a.ARM_INS_LSL and not right[1] and right[0] < 32:
                    result = scale(left, 1 << right[0])
                elif ins.id == a.ARM_INS_MUL and not left[1]:
                    result = scale(right, left[0])
                elif ins.id == a.ARM_INS_MUL and not right[1]:
                    result = scale(left, right[0])
        if result is not None and dest is not None:
            registers[dest] = result
        else:
            try:
                _, written = ins.regs_access()
            except Exception:
                registers.clear()
            else:
                for reg in written:
                    registers.pop(reg, None)
        if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_RET)
                or (ins.group(CS_GRP_JUMP) and (ins.id != a.ARM_INS_B
                    or ins.cc in (a.ARM_CC_AL, a.ARM_CC_INVALID)))):
            registers.clear()
    for unresolved in function.unresolved if isa == 'thumb' else ():
        if unresolved.isa != 'thumb':
            continue
        pc = unresolved.address
        if pc < 12:
            continue
        instructions = [facts.decode(CodeAddress(pc - n, 'thumb')) for n in (12, 10, 8, 6, 4, 2, 0)]
        if any(ins is None for ins in instructions):
            continue
        before, cmp_or_branch, branch_or_skip, adr, load, shift, jump = instructions
        if (adr.id != a.ARM_INS_ADR or len(adr.operands) != 2
                or adr.operands[0].type != a.ARM_OP_REG or adr.operands[1].type != a.ARM_OP_IMM
                or load.id != a.ARM_INS_LDRB or len(load.operands) != 2
                or load.operands[0].type != a.ARM_OP_REG or load.operands[1].type != a.ARM_OP_MEM
                or load.operands[1].mem.base != adr.operands[0].reg
                or load.operands[0].reg != adr.operands[0].reg or load.operands[1].mem.disp
                or shift.id != a.ARM_INS_LSL or len(shift.operands) != 3
                or shift.operands[0].reg != load.operands[0].reg
                or shift.operands[1].reg != load.operands[0].reg
                or shift.operands[2].type != a.ARM_OP_IMM or shift.operands[2].imm != 1
                or jump.id != a.ARM_INS_ADD or len(jump.operands) != 2
                or jump.operands[0].reg != a.ARM_REG_PC or jump.operands[1].reg != load.operands[0].reg):
            continue
        if (cmp_or_branch.id == a.ARM_INS_CMP and branch_or_skip.id == a.ARM_INS_B
                and branch_or_skip.cc == a.ARM_CC_HS and branch_or_skip.operands[0].imm > pc):
            compare = cmp_or_branch
        elif (before.id == a.ARM_INS_CMP and cmp_or_branch.id == a.ARM_INS_B
              and cmp_or_branch.cc == a.ARM_CC_LO and cmp_or_branch.operands[0].imm == adr.address
              and branch_or_skip.id == a.ARM_INS_B and branch_or_skip.cc == a.ARM_CC_AL
              and branch_or_skip.operands[0].imm > pc):
            compare = before
        else:
            continue
        if (len(compare.operands) != 2 or compare.operands[0].type != a.ARM_OP_REG
                or compare.operands[0].reg != load.operands[1].mem.index
                or compare.operands[1].type != a.ARM_OP_IMM
                or not 1 <= compare.operands[1].imm <= 32):
            continue
        table = ((adr.address + 4) & ~3) + adr.operands[1].imm
        count = compare.operands[1].imm
        if table < 0 or table + count > len(image):
            continue
        targets = {pc + 4 + image[table + index] * 2 for index in range(count)}
        if any(target < 0 or target + 2 > len(image) for target in targets):
            continue
        for target in targets:
            refs.update(indexed_table_references(image, target, isa, _seen, runtime_base))
    return tuple(sorted(refs))


def scanner_grid_candidates(image, scanner, config=None):
    """Combine a selected scanner's geometry with indexed-load observations.

    Scanner geometry and the relation of the load to the input path must be
    independently established by the caller. Results are observations, not
    runtime admission or proof of event delivery.
    """
    from msm5xxx_emulator.detection.arm import _thumb_function_start
    from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

    if not isinstance(image, bytes) or not isinstance(scanner, dict):
        return ()
    rows, columns, sense = (scanner.get(key) for key in ('rows', 'columns', 'sense_site'))
    if (type(rows) is not int or type(columns) is not int or type(sense) is not int
            or rows < 4 or columns < 3 or rows * columns > len(image)
            or sense < 0 or sense & 1):
        return ()
    base = getattr(config, 'load_address', 0) if config is not None else 0
    if type(base) is not int or not 0 <= base < 2**32:
        return ()
    from .generic_table import traced_grid

    def with_geometry_source(grid):
        inner = rows if grid.column_major else columns
        return replace(grid, geometry_source='index' if grid.stride == inner * grid.width else 'scanner')

    found = set()
    for offset in {sense, sense - base}:
        if not 0 <= offset <= len(image) - 2 or offset & 1:
            continue
        entry = _thumb_function_start(image, offset)
        grids = indexed_grid_candidates(image, entry, ((rows, columns),), config)
        traced = {(site, grid.address): grid for site, grid in grids
                  if traced_grid(image, scanner, entry, offset, site, grid)}
        for site, grid in grids:
            resolved = traced.get((site, grid.address))
            if resolved is None:
                found.add((site, with_geometry_source(grid)))
            elif grid == resolved:
                found.add((site, replace(grid, geometry_source='flow')))
        if not offset & 3 and (arm_entry := _arm_function_start(image, offset)) is not None:
            function = facts_for(image).function(CodeAddress(arm_entry, 'arm'), budget=8192)
            if CodeAddress(offset, 'arm') in function.instructions:
                found.update((site, with_geometry_source(grid)) for site, grid in
                             indexed_grid_candidates(image, arm_entry, ((rows, columns),), config, 'arm'))
    return tuple(sorted(found, key=lambda item: (item[0], item[1].address, item[1].column_major, item[1].isa)))


def indexed_grid_candidates(image, entry, dimensions, config=None, isa='thumb'):
    """Match indexed-load observations to supplied grid dimensions."""
    from msm5xxx_emulator.detection.facts import facts_for

    if (not isinstance(image, bytes) or type(entry) is not int or entry < 0
            or isa not in ('arm', 'thumb') or entry % (4 if isa == 'arm' else 2)
            or not isinstance(dimensions, (list, tuple))
            or any(not isinstance(pair, (list, tuple)) or len(pair) != 2
                   or any(type(value) is not int for value in pair)
                   or pair[0] < 4 or pair[1] < 3 or pair[0] * pair[1] > len(image) for pair in dimensions)):
        return ()
    found = set()
    base = getattr(config, 'load_address', 0) if config is not None else 0
    if type(base) is not int or not 0 <= base < 2**32:
        return ()
    flash_size = getattr(config, 'flash_size', len(image)) if config is not None else len(image)
    if type(flash_size) is not int or flash_size <= 0 or base + flash_size > 2**32:
        return ()
    limit = min(len(image), flash_size)
    view = facts_for(image).view
    for site, runtime_address, width, coefficients, _sources in indexed_table_references(
            image, entry, isa, runtime_base=base):
        if len(coefficients) != 2 or coefficients[0] != width:
            continue
        stride = coefficients[1]
        for rows, columns in dimensions:
            for column_major in (True, False):
                outer, inner = ((columns, rows) if column_major else (rows, columns))
                if stride < inner * width:
                    continue
                if coefficients != tuple(sorted((width, stride))):
                    continue
                size = (outer - 1) * stride + inner * width
                address = runtime_address - base
                if not 0 <= address <= limit - size:
                    if config is None:
                        continue
                    from .startup_copy import reset_linked_input_copy
                    copy = reset_linked_input_copy(
                        image, ((runtime_address, size),), ram_base=getattr(config, 'ram_base', None),
                        ram_size=getattr(config, 'ram_size', None), flash_size=getattr(config, 'flash_size', None))
                    address = copy.source_address(runtime_address, size) if copy is not None else None
                if type(address) is not int or not 0 <= address <= limit - size:
                    continue
                raw = tuple(view.read(address + o * stride + i * width, width,
                                      phase='reset', bank='primary')
                            for o in range(outer) for i in range(inner))
                if any(value is None for value in raw):
                    continue
                values = tuple(int.from_bytes(value, 'little') for value in raw)
                distinct = set(values)
                ascii_digits = set(range(ord('0'), ord('9') + 1)) <= distinct
                # A consecutive halfword alphabet is only a data pattern, not a
                # key-name mapping; scanner/consumer evidence must establish names.
                consecutive = width == 2 and any(set(range(n, n + 10)) <= distinct for n in distinct)
                if not ascii_digits and not consecutive:
                    continue
                codes = (values if column_major else
                         tuple(values[r * columns + c] for c in range(columns) for r in range(rows)))
                found.add((site, GridCandidate(address, rows, columns, width, stride, column_major, codes,
                                               runtime_address, 'grid', isa,
                                               'dmss-ascii' if ascii_digits else 'consecutive-halfword-unverified')))
    return tuple(sorted(found, key=lambda item: (item[0], item[1].address, item[1].column_major)))


def discover_scanner_entries(image, isa='thumb', runtime_base=0):
    """Find ARM or Thumb functions with literals near digit data or GPIO inputs.

    These lexical leads are neither code references nor input-path evidence.
    """
    import bisect
    import re
    import struct
    from msm5xxx_emulator.detection.arm import _thumb_function_start

    if (not isinstance(image, bytes) or isa not in ('arm', 'thumb')
            or type(runtime_base) is not int or not 0 <= runtime_base < 2**32
            or runtime_base + len(image) > 2**32):
        return ()
    digits = tuple(bytes((code,)) for code in range(ord('0'), ord('9') + 1))
    regions = []
    at = image.find(digits[0])
    while at >= 0:
        lo, hi = max(0, at - 256), min(len(image), at + 257)
        if all(image.find(digit, lo, hi) >= 0 for digit in digits[1:]):
            if regions and lo <= regions[-1][1]:
                regions[-1] = (regions[-1][0], max(hi, regions[-1][1]))
            else:
                regions.append((lo, hi))
        at = image.find(digits[0], at + 1)
    starts = [lo for lo, _ in regions]
    alignment = 2 if isa == 'thumb' else 4
    entry_count = (len(image) + alignment - 1) // alignment
    entry_bits = bytearray((entry_count + 7) // 8)
    halfword_regions = bytearray((len(image) + 255) // 256)
    from capstone import arm as a
    from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

    def seeds():
        pattern = (rb'[\x48-\x4f]' if isa == 'thumb' else
                   rb'[\x1f\x9f][\x05\x15\x25\x35\x45\x55\x65\x75\x85\x95\xa5\xb5\xc5\xd5\xe5]')
        for match in re.finditer(pattern, image):
            pc = match.start() - (1 if isa == 'thumb' else 2)
            if pc < 0 or pc % (2 if isa == 'thumb' else 4):
                continue
            if isa == 'thumb':
                instruction = struct.unpack_from('<H', image, pc)[0]
                pool = ((pc + 4) & ~3) + (instruction & 255) * 4
            else:
                instruction = struct.unpack_from('<I', image, pc)[0]
                if instruction & 0x0f7f0000 != 0x051f0000:
                    continue
                displacement = instruction & 0xfff
                pool = pc + 8 + (displacement if instruction & (1 << 23) else -displacement)
            if 0 <= pool <= len(image) - 4:
                yield pc, struct.unpack_from('<I', image, pool)[0]
        if isa == 'thumb':
            for match in re.finditer(rb'[\xa0-\xa7]', image):
                pc = match.start() - 1
                if pc >= 0 and not pc & 1:
                    word = struct.unpack_from('<H', image, pc)[0]
                    yield pc, runtime_base + ((pc + 4) & ~3) + (word & 255) * 4
            pairs = re.finditer(rb'[\xf2\xf6]', image)
        else:
            pairs = re.finditer(rb'[\x03\x13\x23\x33\x43\x53\x63\x73\x83\x93\xa3\xb3\xc3\xd3\xe3]', image)
        # shortcut: inspect at most 64 bytes after MOVW; widen for a proved longer pair.
        facts = facts_for(image)
        for match in pairs:
            pc = match.start() - (1 if isa == 'thumb' else 3)
            alignment = 2 if isa == 'thumb' else 4
            if pc < 0 or pc % alignment or pc + 8 > len(image):
                continue
            word = struct.unpack_from('<H' if isa == 'thumb' else '<I', image, pc)[0]
            if (word & 0xfbf0 != 0xf240 if isa == 'thumb' else word & 0x0ff00000 != 0x03000000):
                continue
            low = facts.decode(CodeAddress(pc, isa), cache=False)
            if (low is None or low.id not in (a.ARM_INS_MOV, a.ARM_INS_MOVW)
                    or low.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID) or len(low.operands) != 2
                    or low.operands[0].type != a.ARM_OP_REG or low.operands[1].type != a.ARM_OP_IMM):
                continue
            cursor = pc + 4
            while cursor < min(len(image), pc + 68):
                high = facts.decode(CodeAddress(cursor, isa), cache=False)
                if high is None:
                    break
                if (high.id == a.ARM_INS_MOVT and high.cc in (a.ARM_CC_AL, a.ARM_CC_INVALID)
                        and len(high.operands) == 2 and high.operands[0].type == a.ARM_OP_REG
                        and high.operands[0].reg == low.operands[0].reg
                        and high.operands[1].type == a.ARM_OP_IMM):
                    yield pc, (low.operands[1].imm & 0xffff) | ((high.operands[1].imm & 0xffff) << 16)
                    break
                if high.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX, a.ARM_INS_BX):
                    break
                try:
                    _, written = high.regs_access()
                except Exception:
                    break
                if low.operands[0].reg in written or a.ARM_REG_PC in written:
                    break
                cursor += high.size
        if isa == 'arm':
            for match in re.finditer(rb'[\x8f\x4f][\x02\x12\x22\x32\x42\x52\x62\x72\x82\x92\xa2\xb2\xc2\xd2\xe2]', image):
                pc = match.start() - 2
                if pc < 0 or pc & 3 or pc + 4 > len(image):
                    continue
                ins = facts.decode(CodeAddress(pc, isa), cache=False)
                if (ins is None or ins.id not in (a.ARM_INS_ADD, a.ARM_INS_SUB)
                        or ins.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID) or len(ins.operands) != 3
                        or ins.operands[1].type != a.ARM_OP_REG or ins.operands[1].reg != a.ARM_REG_PC
                        or ins.operands[2].type != a.ARM_OP_IMM):
                    continue
                offset = ins.operands[2].imm * (1 if ins.id == a.ARM_INS_ADD else -1)
                yield pc, (runtime_base + pc + 8 + offset) & 0xffffffff

    for pc, address in seeds():
        image_address = address - runtime_base
        index = bisect.bisect_right(starts, image_address) - 1
        ascii_near = index >= 0 and image_address < regions[index][1]
        gpio_near = address in (0x03000690, 0x03000694, 0x0300066c, 0x03000728, 0x0300072c)
        if not ascii_near and not gpio_near and not 0 <= image_address < len(image):
            continue
        # shortcut: require a nearby register-indexed byte/halfword
        # load; widen when a proved scanner uses another load sequence.
        if isa == 'thumb':
            nearby = any(struct.unpack_from('<H', image, q)[0] & 0xfe00 in (0x5a00, 0x5c00)
                         for q in range(max(0, pc - 32), min(len(image) - 1, pc + 66), 2))
        else:
            words = (struct.unpack_from('<I', image, q)[0]
                     for q in range(max(0, pc - 32), min(len(image) - 3, pc + 68), 4))
            nearby = any(word & 0x0e500000 == 0x06500000 or
                         word & 0x0e1000f0 == 0x001000b0 for word in words)
        if not nearby:
            continue
        if not ascii_near and not gpio_near and 0 <= image_address < len(image):
            block = image_address // 256
            state = halfword_regions[block]
            if state == 0:
                lo, hi = max(0, block * 256 - 256), min(len(image), block * 256 + 512)
                values = {image[q] | image[q + 1] << 8 for q in range(lo, hi - 1)}
                state = 2 if any(all(n + d in values for d in range(1, 10)) for n in values) else 1
                halfword_regions[block] = state
            halfword_near = state == 2
        else:
            halfword_near = False
        if ascii_near or gpio_near or halfword_near:
            if isa == 'thumb':
                entry = _thumb_function_start(image, pc)
            else:
                entry = _arm_function_start(image, pc)
                if entry is None:
                    entry = pc
            if not 0 <= entry < len(image) or entry % alignment:
                continue
            slot = entry // alignment
            entry_bits[slot >> 3] |= 1 << (slot & 7)
    for byte_index, bits in enumerate(entry_bits):
        while bits:
            bit = (bits & -bits).bit_length() - 1
            yield (byte_index * 8 + bit) * alignment
            bits &= bits - 1


def references_input_path(image, entry, load_site, targets, isa='thumb'):
    """Find a direct call from the indexed-load function to an input consumer.

    Consumer entries must already be identified from firmware code; the
    function does not infer their role from names, files, or table contents.
    """
    from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

    if (not isinstance(image, bytes) or isa not in ('arm', 'thumb')
            or type(entry) is not int or entry < 0 or entry % (4 if isa == 'arm' else 2)
            or type(load_site) is not int or load_site < 0 or load_site % (4 if isa == 'arm' else 2)
            or not isinstance(targets, (tuple, list, set, frozenset))
            or any(type(target) is not int or target < 0 or target & 1 for target in targets)):
        return ()
    facts = facts_for(image)
    function = facts.function(CodeAddress(entry, isa), budget=8192)
    if CodeAddress(load_site, isa) not in function.instructions:
        return ()
    return tuple(sorted((site.address, target.address) for site, target in function.calls
                        if target.isa == 'thumb' and target.address in targets))


def gpio_scan_evidence(image, entry, load_site, sources, isa='thumb'):
    """Link an indexed grid to a direct GPIO sense and row-drive loop."""
    from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
    from .byte_rows import _PORTS

    if (not isinstance(image, bytes) or isa not in ('arm', 'thumb')
            or type(entry) is not int or entry < 0 or entry % (4 if isa == 'arm' else 2)
            or type(load_site) is not int or load_site < 0 or load_site % (4 if isa == 'arm' else 2)
            or not isinstance(sources, (tuple, list, set, frozenset))
            or any(type(site) is not int or site < 0 for site in sources)):
        return ()
    facts = facts_for(image)
    function = facts.function(CodeAddress(entry, isa), budget=8192)
    if CodeAddress(load_site, isa) not in function.instructions:
        return ()
    # These are the input registers and row ports already used by the input
    # detectors; firmware accesses and the loop still establish the linkage.
    senses = {0x03000694, 0x0300066c, 0x0300072c}
    reads = [item for item in function.accesses if item.operation == 'read'
             and item.address in senses and item.instruction.address in sources]
    writes = [item for item in function.accesses if item.operation == 'write' and item.address in _PORTS]
    evidence = set()
    for end, start in function.back_edges:
        for read in reads:
            for write in writes:
                if all(start <= site <= end for site in (read.instruction.address, write.instruction.address, load_site)):
                    evidence.add((read.instruction.address, write.instruction.address, start, end))
    return tuple(sorted(evidence))




def input_path_evidence(image, entry, references, targets, isa='thumb'):
    """Collect all independently closed input paths for each indexed load."""
    found = {}
    for site, address, _width, _coefficients, sources in references:
        evidence = found.setdefault((site, address), set())
        evidence.update(('gpio',) + item for item in gpio_scan_evidence(image, entry, site, sources, isa))
        evidence.update(('consumer',) + item for item in references_input_path(image, entry, site, targets, isa))
    return {key: tuple(sorted(value)) for key, value in found.items()}
