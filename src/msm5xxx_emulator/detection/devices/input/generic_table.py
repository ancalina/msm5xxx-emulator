"""Source-closed indexed keypad scans and event queue argument flow."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .five_column_flow import preserves_register
from .mapped_seven_rows_flow import _callee_preserves_register, _row_loop
from .row_execution import _irq
from .startup_copy import reset_linked_input_copy


@dataclass(frozen=True)
class KeyTable:
    address: int
    rows: int
    columns: int
    width: int
    codes: tuple[int, ...]
    senses: tuple[int, ...]
    load_site: int
    queue_call: int
    queue_entry: int


def _reg(ins, index):
    return (ins.operands[index].reg if ins is not None and len(ins.operands) > index
            and ins.operands[index].type == a.ARM_OP_REG else None)


def _imm(ins, index):
    return (ins.operands[index].imm if ins is not None and len(ins.operands) > index
            and ins.operands[index].type == a.ARM_OP_IMM else None)


def _mem(ins, index):
    return (ins.operands[index].mem if ins is not None and len(ins.operands) > index
            and ins.operands[index].type == a.ARM_OP_MEM else None)


def _decode(facts, pc):
    return facts.decode(CodeAddress(pc, 'thumb')) if pc >= 0 and not pc & 1 else None


def _shift(ins, kind, register, amount):
    return (ins is not None and ins.id == kind and _reg(ins, 0) == register
            and _reg(ins, 1) == register and _imm(ins, 2) == amount)


def _add_one(ins, result, source):
    return (ins is not None and ins.id == a.ARM_INS_ADD and _reg(ins, 0) == result
            and ((_reg(ins, 1) == source and _imm(ins, 2) == 1)
                 or (result == source and _imm(ins, 1) == 1)))


def _argument_reaches_store(image, function, entry, store, register=a.ARM_REG_R0, *, call=False):
    """Follow the event argument to this particular store, including calls."""
    facts = facts_for(image)
    pending = deque([(entry, frozenset((register,)))])
    seen = set()
    edges = defaultdict(set)
    for source, target in function.control_edges:
        if source.isa == target.isa == 'thumb':
            edges[source.address].add(target.address)
    # Bound alias states independently of the number of branches.
    while pending and len(seen) < 8 * len(function.instructions):
        pc, origins = pending.popleft()
        state = (pc, origins)
        if state in seen or CodeAddress(pc, 'thumb') not in function.instructions:
            continue
        seen.add(state)
        ins = _decode(facts, pc)
        if ins is None:
            continue
        if pc == store:
            if (a.ARM_REG_R0 if call else _reg(ins, 0)) in origins:
                return True
            continue
        new = set(origins)
        if ins.id in (a.ARM_INS_MOV, a.ARM_INS_ADD) and _reg(ins, 0) is not None:
            dest, source = _reg(ins, 0), _reg(ins, 1)
            carries = source in origins and (ins.id == a.ARM_INS_MOV or _imm(ins, 2) == 0)
            new.discard(dest)
            if carries:
                new.add(dest)
        else:
            try:
                _, written = ins.regs_access()
            except Exception:
                continue
            new.difference_update(written)
        if ins.id == a.ARM_INS_BLX:
            continue
        if ins.id == a.ARM_INS_BL:
            target = facts.thumb_call_target(pc)
            if target is None:
                continue
            for register in tuple(new):
                if register in (a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2, a.ARM_REG_R3):
                    new.discard(register)
                elif not (_irq(image, target) or _callee_preserves_register(image, target, register)
                          or preserves_register(image, target, register)):
                    new.discard(register)
        if new:
            pending.extend((next_pc, frozenset(new)) for next_pc in
                           edges[pc] if next_pc >= entry or not call)
    return False


def _ring_queue(image, entry, config, width=None):
    """Recognize a bounded-index byte or halfword ring whose payload is the argument."""
    if type(entry) is not int or entry < 0 or entry & 1 or entry + 2 > len(image):
        return False
    facts = facts_for(image)
    # shortcut: cap the queue CFG at 512 instructions; widen for a proved larger queue.
    function = facts.function(CodeAddress(entry, 'thumb'), budget=512)
    if not function.complete or function.unresolved or function.truncated:
        return False
    sites = sorted(site.address for site in function.instructions if site.isa == 'thumb')
    for start in sites:
        first = _decode(facts, start)
        memory = _mem(first, 1)
        if memory is None or first.id not in (a.ARM_INS_LDRB, a.ARM_INS_LDRSB):
            continue
        base, write = memory.base, _reg(first, 0)
        signed = first.id == a.ARM_INS_LDRSB
        unit = 2 if signed else 1
        if width is not None and width != unit:
            continue
        # Byte queues read both indices before computing the next slot.
        # Halfword queues compute it between the two signed byte loads.
        for gap in ((8,) if signed else (0, 2)):
            read_pc = start + 2 + gap
            read = _decode(facts, read_pc)
            read_mem = _mem(read, 1)
            if (read_mem is None or read.id != first.id or read_mem.base != base
                    or read_mem.disp or read_mem.index != memory.index):
                continue
            if signed:
                one, zero = _decode(facts, start - 2), _decode(facts, read_pc - 2)
                if (not memory.index or memory.disp or one is None or zero is None
                        or one.id != a.ARM_INS_MOV or zero.id != a.ARM_INS_MOV
                        or _reg(one, 0) != memory.index or _imm(one, 1) != 1
                        or _reg(zero, 0) != memory.index or _imm(zero, 1) != 0
                        or memory.index in (base, write)
                        or not function.dominates(CodeAddress(start - 2), CodeAddress(start))
                        or not _shift(_decode(facts, read_pc + 6), a.ARM_INS_LSL, write, 1)):
                    continue
            elif memory.index or memory.disp != 1:
                continue
            elif gap:
                middle = _decode(facts, start + 2)
                if middle is None or middle.id in (a.ARM_INS_B, a.ARM_INS_BL):
                    continue
                try:
                    if {base, write} & set(middle.regs_access()[1]):
                        continue
                except Exception:
                    continue
            add_pc = start + 2 if signed else read_pc + 2
            compare_pc = read_pc + 2 if signed else read_pc + 8
            store_pc = compare_pc + (8 if signed else 6)
            read_index = _reg(read, 0)
            add = _decode(facts, add_pc)
            next_index = _reg(add, 0)
            if None in (base, write, read_index, next_index) or len({base, write, read_index, next_index}) != 4:
                continue
            left, right = _decode(facts, add_pc + 2), _decode(facts, add_pc + 4)
            amount = _imm(left, 2)
            compare, branch = _decode(facts, compare_pc), _decode(facts, compare_pc + 2)
            addr, store = _decode(facts, store_pc - 2), _decode(facts, store_pc)
            store_mem = _mem(store, 1)
            if (not _add_one(add, next_index, write) or type(amount) is not int or not 1 <= amount < 32
                    or (signed and (amount < 25 or memory.index == next_index))
                    or not _shift(left, a.ARM_INS_LSL, next_index, amount)
                    or not _shift(right, a.ARM_INS_LSR, next_index, amount)
                    or compare is None or compare.id != a.ARM_INS_CMP
                    or {_reg(compare, 0), _reg(compare, 1)} != {next_index, read_index}
                    or branch is None or branch.id != a.ARM_INS_B or branch.cc != a.ARM_CC_EQ
                    or _imm(branch, 0) is None or _imm(branch, 0) <= store_pc
                    or addr is None or addr.id != a.ARM_INS_ADD or _reg(addr, 0) != write
                    or {_reg(addr, 1), _reg(addr, 2)} != {write, base}
                    or store is None or store.id != (a.ARM_INS_STRH if signed else a.ARM_INS_STRB) or store_mem is None
                    or store_mem.base != write or store_mem.index or store_mem.disp < 2):
                continue
            if any(CodeAddress(pc, 'thumb') not in function.instructions
                   for pc in range(start, store_pc + 2, 2)):
                continue
            # Require the same producer index to be reloaded, incremented,
            # wrapped and stored back after the event store.
            updated = False
            for pc in range(store_pc + 2, min(store_pc + 34, len(image) - 10), 2):
                load, inc = _decode(facts, pc), _decode(facts, pc + 2)
                lmem = _mem(load, 1); index = _reg(load, 0)
                shift1, shift2, put = (_decode(facts, pc + n) for n in (4, 6, 8))
                pmem = _mem(put, 1)
                intervening = [_decode(facts, at) for at in range(store_pc + 2, pc, 2)]
                if any(item is None or item.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX, a.ARM_INS_BX)
                       for item in intervening):
                    break
                if (load is not None and load.id == a.ARM_INS_LDRB and lmem is not None
                        and lmem.base == base and not lmem.index and lmem.disp == 1
                        and _add_one(inc, index, index)
                        and _shift(shift1, a.ARM_INS_LSL, index, amount)
                        and _shift(shift2, a.ARM_INS_LSR, index, amount)
                        and put is not None and put.id == a.ARM_INS_STRB and _reg(put, 0) == index
                        and pmem is not None and pmem.base == base and not pmem.index and pmem.disp == 1
                        and _imm(branch, 0) > pc + 8
                        and CodeAddress(_imm(branch, 0), 'thumb') in function.instructions
                        and all(CodeAddress(at, 'thumb') in function.instructions for at in range(pc, pc + 10, 2))):
                    updated = True
                    break
            value = facts.register_value(function, CodeAddress(start, 'thumb'), base)
            address = value.value if value is not None and value.kind == 'const' else None
            ram_base, ram_size = getattr(config, 'ram_base', None), getattr(config, 'ram_size', None)
            if (updated and type(address) is int and type(ram_base) is int and type(ram_size) is int
                    and 0 <= ram_base < 2**32 and 0 < ram_size <= 2**32 - ram_base
                    and ram_base <= address
                    and address % unit == 0 and address + store_mem.disp + unit * (1 << (32 - amount)) <= ram_base + ram_size
                    and _argument_reaches_store(image, function, entry, store_pc)):
                return True
    return False


def _row_bound(image, function, entry, event_site, row, rows, sense_site):
    facts = facts_for(image)
    initialized = any(
        site.address < sense_site and (ins := facts.decode(site)) is not None
        and ins.id == a.ARM_INS_MOV and _reg(ins, 0) == row and _imm(ins, 1) == 0
        and function.dominates(site, CodeAddress(sense_site, 'thumb'))
        for site in function.instructions)
    if not initialized:
        return False
    for site in function.instructions:
        pc = site.address
        if site.isa != 'thumb' or pc <= event_site:
            continue
        ins, branch = _decode(facts, pc), _decode(facts, pc + 2)
        if (ins is None or ins.id != a.ARM_INS_CMP or _reg(ins, 0) != row
                or _imm(ins, 1) != rows or branch is None or branch.id != a.ARM_INS_B
                or CodeAddress(pc, 'thumb') not in function.instructions
                or CodeAddress(pc + 2, 'thumb') not in function.instructions
                or not any(CodeAddress(at, 'thumb') in function.instructions
                           and function.dominates(CodeAddress(at, 'thumb'), CodeAddress(pc, 'thumb'))
                           and _add_one(_decode(facts, at), row, row)
                           for at in range(max(event_site + 2, pc - 20), pc, 2))):
            continue
        target = _imm(branch, 0)
        if target is not None and entry <= target <= sense_site and branch.cc in (a.ARM_CC_LT, a.ARM_CC_LO):
            return True
        following = _decode(facts, pc + 4)
        if (branch.cc in (a.ARM_CC_GE, a.ARM_CC_HS) and following is not None
                and following.id == a.ARM_INS_B and following.cc == a.ARM_CC_AL
                and _imm(following, 0) is not None and entry <= _imm(following, 0) <= sense_site
                and CodeAddress(pc + 4, 'thumb') in function.instructions):
            return True
    return False


def _sense_source(image, function, site, scanner, config):
    """Resolve the actual MMIO read, including a reset-copied pointer."""
    facts = facts_for(image)
    ins = _decode(facts, site)
    memory = _mem(ins, 1)
    expected = scanner.get('sense_address', scanner.get('register'))
    if (memory is None or memory.index or type(expected) is not int
            or not 0x03000000 <= expected < 0x04000000):
        return False
    value = facts.register_value(function, CodeAddress(site, 'thumb'), memory.base)
    pointer = value.value if value is not None and value.kind == 'const' else None
    if (value is not None and value.kind == 'load' and value.width == 4
            and len(value.operands) == 1 and value.operands[0].kind == 'const'):
        slot = value.operands[0].value
        if (type(slot) is not int or any(access.operation == 'write'
                and max(slot, access.address) < min(slot + 4, access.address + access.width)
                for access in function.accesses)):
            return False
        copy = reset_linked_input_copy(image, ((slot, 4),),
            ram_base=getattr(config, 'ram_base', None), ram_size=getattr(config, 'ram_size', None),
            flash_size=getattr(config, 'flash_size', None))
        source = copy.source_address(slot, 4) if copy is not None else None
        if source is not None and 0 <= source <= len(image) - 4:
            raw = facts.view.read(source, 4, phase='reset', bank='primary')
            if raw is not None:
                pointer = int.from_bytes(raw, 'little')
    return type(pointer) is int and pointer + memory.disp == expected


def _column_stack(facts, entry, scanner, senses):
    """Reuse the selected scanner's proved stack-copy dependencies."""
    from .source_flow import _stack_memcpy

    dependencies = scanner.get('dependencies')
    if (scanner.get('entry') != entry or not isinstance(dependencies, (list, tuple))
            or len(senses) > 8):
        return ()
    # PUSH with space for two words, then either LDM/STM or a byte-copy leaf.
    if facts.image[entry:entry + 2] != b'\xfc\xb5':
        return ()
    if facts.image[entry + 4:entry + 6] != b'\x68\x46':
        return ()
    if facts.image[entry + 6:entry + 10] == b'\x0c\xc9\x0c\xc0':
        source = facts.thumb_literal_value(entry + 2, 1)
    else:
        source = facts.thumb_literal_value(entry + 6, 1)
        size = _decode(facts, entry + 2)
        if (size is None or size.id != a.ARM_INS_MOV or _reg(size, 0) != a.ARM_REG_R2
                or _imm(size, 1) != len(senses) or _stack_memcpy(facts, CodeAddress(entry + 8),
                {a.ARM_REG_SP: ('sp', -28), a.ARM_REG_R0: ('sp', -28),
                 a.ARM_REG_R1: source, a.ARM_REG_R2: len(senses)}) != (-28, len(senses))):
            return ()
    if (type(source) is int and (source, 8) in dependencies
            and facts.view.read(source, len(senses), phase='reset', bank='primary') == bytes(senses)):
        return ((0, source, len(senses)),)
    return ()


def traced_grid(image, scanner, entry, sense, site, grid):
    """Check every row and sampled column against the effective load address."""
    from .row_execution import _Bits, _row_outputs

    senses = scanner.get('single_key_column_sense', scanner.get('senses'))
    if (grid.width != 1 or grid.isa != 'thumb' or not sense < site
            or grid.runtime_address != grid.address
            or not isinstance(senses, (list, tuple)) or len(senses) != grid.columns
            or any(type(n) is not int or not 0 <= n <= 255 for n in senses)
            or len(set(senses)) != grid.columns):
        return False
    facts = facts_for(image)
    function = facts.function(CodeAddress(entry), budget=8192)
    read, event = _decode(facts, sense), _decode(facts, site)
    memory = _mem(event, 1)
    if (read is None or read.id not in (a.ARM_INS_LDRB, a.ARM_INS_LDRH)
            or event is None or event.id != a.ARM_INS_LDRB or memory is None
            or not memory.index):
        return False
    sample, row = _reg(read, 0), memory.index
    if sample == row:
        return False
    # A full event buffer or a separate contact may skip the numeric load.
    # Only allow this bypass at a scanner exit, never at the load itself.
    if (function.dominates(CodeAddress(sense), CodeAddress(site))
            and _row_bound(image, function, entry, site, row, grid.rows, sense)):
        footer = min((end for end, start in function.back_edges if start <= sense < site < end),
                     default=site)
        end = max((target.address for source, target in function.control_edges
                   if sense < source.address < footer and target.address > site), default=None)
    else:
        # Computed row switches can split the generic CFG. Recheck the
        # selected scanner's counter and backedge before entering its arm.
        loop = scanner.get('row_loop')
        if (grid.rows != 7 or type(loop) is not int or not entry <= loop < sense
                or scanner.get('row_counter_register') != row - a.ARM_REG_R0
                or scanner.get('event_load_site') != site or scanner.get('event_table') != grid.address):
            return False
        proof = _row_loop(image, loop, sense, row)
        if proof is None or proof[1] <= site:
            return False
        end = proof[4] + 2
    stack = _column_stack(facts, entry, scanner, senses)
    for column, raw in enumerate(senses):
        for index in range(grid.rows):
            outer, inner = (column, index) if grid.column_major else (index, column)
            expected = grid.address + outer * grid.stride + inner
            result = _row_outputs(image, sense + read.size, site,
                {sample: _Bits.constant(raw), row: _Bits.constant(index)}, 1 << 32, 0,
                capture_load=True, capture_end=end, stack_tables=stack)
            if result is None or result[0] != expected:
                return False
            if any(facts.view.read(at, size, phase='reset', bank='primary') != image[at:at + size]
                   for at, size in result[1]):
                return False
    return True


def _inline_tables(image, scanner, config):
    """Decode a literal lookup, scaled column and bounded row index.

    The scanner candidate supplies independently evidenced geometry and sense
    values. Ambiguous, incomplete, copied-to-RAM and unsupported forms reject.
    """
    if not isinstance(image, bytes) or not isinstance(scanner, dict) or config is None:
        return None
    rows, columns, sense_site = (scanner.get(k) for k in ('rows', 'columns', 'sense_site'))
    senses = scanner.get('single_key_column_sense', scanner.get('senses'))
    base, flash_size = getattr(config, 'load_address', None), getattr(config, 'flash_size', None)
    if (type(rows) is not int or type(columns) is not int or rows < 1
            or columns < 1 or rows * columns > len(image) or type(sense_site) is not int or sense_site & 1
            or not isinstance(senses, (tuple, list)) or len(senses) != columns
            or any(type(value) is not int or not 0 <= value <= 255 for value in senses)
            or type(base) is not int or type(flash_size) is not int or flash_size <= 0
            or not 0 <= base < 2**32 or base + flash_size > 2**32
            or not 0 <= sense_site < 2**32):
        return None
    facts = facts_for(image)
    limit = min(len(image), flash_size)
    sites = [pc for pc in {sense_site, sense_site - base}
             if 0 <= pc <= limit - 2 and not pc & 1
             and facts.view.covers(pc, 2, phase='reset', bank='primary')
             and (ins := _decode(facts, pc)) is not None
             and ins.id in (a.ARM_INS_LDR, a.ARM_INS_LDRB, a.ARM_INS_LDRH)]
    if len(sites) != 1:
        return None
    sense_site = sites[0]
    entry = _thumb_function_start(image, sense_site)
    if entry is None:
        return None
    function = facts.function(CodeAddress(entry, 'thumb'), budget=8192)
    if not function.complete or function.unresolved or function.truncated:
        return None
    for literal_pc in range(max(0, sense_site), min(len(image) - 18, sense_site + 18), 2):
        literal = facts.literal(CodeAddress(literal_pc, 'thumb'))
        read = _decode(facts, literal_pc - 10)
        left, right = _decode(facts, literal_pc - 8), _decode(facts, literal_pc - 6)
        compare, branch = _decode(facts, literal_pc - 4), _decode(facts, literal_pc - 2)
        if literal is None or read is None or read.id not in (a.ARM_INS_LDRB, a.ARM_INS_LDRH):
            continue
        sample = _reg(read, 0); amount = _imm(left, 2)
        if (literal_pc - 10 not in (sense_site, sense_site + 2) or type(amount) is not int
                or not 24 <= amount < 32 or not _shift(left, a.ARM_INS_LSL, sample, amount)
                or not _shift(right, a.ARM_INS_LSR, sample, amount)
                or not _sense_source(image, function, literal_pc - 10, scanner, config)):
            continue
        mask = (1 << (32 - amount)) - 1
        if (compare is None or compare.id != a.ARM_INS_CMP or _reg(compare, 0) != sample
                or _imm(compare, 1) != mask or branch is None or branch.id != a.ARM_INS_B
                or branch.cc != a.ARM_CC_EQ):
            continue
        stride, lookup, subtract, multiply, add = (_decode(facts, literal_pc + n) for n in (2, 4, 6, 8, 10))
        decmem = _mem(lookup, 1); dec = _reg(lookup, 0); literal_reg = literal.register
        if (stride is None or stride.id != a.ARM_INS_MOV or _imm(stride, 1) is None
                or lookup is None or lookup.id not in (a.ARM_INS_LDRB, a.ARM_INS_LDRSB)
                or decmem is None or decmem.base != literal_reg or decmem.index != sample or decmem.disp
                or subtract is None or subtract.id != a.ARM_INS_SUB or _reg(subtract, 0) != literal_reg
                or _imm(subtract, 1) is None or multiply is None or multiply.id != a.ARM_INS_MUL
                or _reg(multiply, 0) != dec or {_reg(multiply, 1), _reg(multiply, 2)} != {dec, _reg(stride, 0)}
                or add is None or add.id != a.ARM_INS_ADD or _reg(add, 0) != dec
                or {_reg(add, 1), _reg(add, 2)} != {dec, literal_reg}):
            continue
        event_pc = literal_pc + 12
        event = _decode(facts, event_pc)
        width = 1
        row = None
        if event is not None and event.id == a.ARM_INS_LSL and _imm(event, 2) == 1:
            row = _reg(event, 1); shifted = _reg(event, 0)
            event_pc += 2; event = _decode(facts, event_pc); width = 2
        else:
            shifted = None
        memory = _mem(event, 1)
        if (event is None or event.id != (a.ARM_INS_LDRH if width == 2 else a.ARM_INS_LDRB)
                or memory is None or memory.base != dec or not memory.index or memory.disp
                or (width == 2 and memory.index != shifted)):
            continue
        if row is None:
            row = memory.index
        if row in (sample, dec, literal_reg, _reg(stride, 0)):
            continue
        table_size = rows * columns * width
        if (_imm(stride, 1) != rows * width or _imm(subtract, 1) != table_size
                or _imm(branch, 0) is None or _imm(branch, 0) <= event_pc
                or any(CodeAddress(pc, 'thumb') not in function.instructions
                       for pc in range(literal_pc - 10, event_pc + 2, 2))
                or not _row_bound(image, function, entry, event_pc, row, rows, sense_site)):
            continue
        decoder = literal.value - base
        table = decoder - table_size
        if (not 0 <= table <= min(len(image), flash_size) - table_size
                or not 0 <= decoder <= min(len(image), flash_size) - (mask + 1)):
            continue
        raw_senses = tuple(value & mask for value in senses)
        if len(set(raw_senses)) != columns or mask in raw_senses:
            continue
        decode_bytes = facts.view.read(decoder, mask + 1, phase='reset', bank='primary')
        payload = facts.view.read(table, table_size, phase='reset', bank='primary')
        if decode_bytes is None or payload is None:
            continue
        indices = tuple(decode_bytes[value] for value in raw_senses)
        if sorted(indices) != list(range(columns)):
            continue
        codes = tuple(int.from_bytes(payload[(index * rows + row_index) * width:
                                                (index * rows + row_index + 1) * width], 'little')
                      for index in indices for row_index in range(rows))
        yield entry, event_pc, base + table, width, codes


def extract_key_table(image, scanner, config, *, candidates=None):
    """Require one closed indexed scan and event delivery to a bounded queue."""
    if not isinstance(image, bytes) or not isinstance(scanner, dict) or config is None:
        return None
    from .key_table_index import scanner_grid_candidates

    if candidates is None:
        candidates = scanner_grid_candidates(image, scanner, config)
    tables = set(_inline_tables(image, scanner, config))
    facts = facts_for(image)
    sense = scanner.get('sense_site')
    for site, grid in candidates:
        if grid.geometry_source != 'flow':
            continue
        entry = _thumb_function_start(image, sense)
        function = facts.function(CodeAddress(entry), budget=8192)
        if (function.complete and not function.truncated and not function.unresolved
                and _sense_source(image, function, sense, scanner, config)):
            tables.add((entry, site, grid.runtime_address, grid.width, grid.codes))
    if len(tables) != 1:
        return None
    entry, event_pc, address, width, codes = tables.pop()
    function = facts.function(CodeAddress(entry), budget=8192)
    event = _decode(facts, event_pc)
    for call, queue in sorted(function.calls, key=lambda pair: pair[0].address):
        if (queue.isa == 'thumb' and call.address > event_pc
                and _argument_reaches_store(image, function, event_pc + event.size, call.address,
                                            _reg(event, 0), call=True)
                and _ring_queue(image, queue.address, config, width)):
            senses = scanner.get('single_key_column_sense', scanner.get('senses'))
            return KeyTable(address, scanner['rows'], scanner['columns'], width, codes,
                            tuple(senses), event_pc, call.address, queue.address)
    return None
