"""Bounded lexical discovery of statically resolved peripheral accesses."""
from bisect import bisect_right
from dataclasses import dataclass, replace

from capstone import arm as a

from .facts import CodeAddress, SymbolicValue, facts_for
from .register_access_roots import (complete_probe_accesses, direct_needs_cfg,
                                    root_analysis_mode,
                                    standalone_probe_read_masks)
from .value_query import register_value

from .fact_register_access_discovery import (
    RegisterAccess, _MAX_ANALYSIS_ROOTS, _RANGES, _SYMBOLIC_ROOT_BUDGET, _THUMB_MOV,
    _VECTOR_ROOT_BUDGET, _LITERAL_ROOT_BUDGET, _in_range, _irq_vector_root,
    _near_range, _reset_vector_root, _seeds,
)

@dataclass(frozen=True, slots=True)
class RegisterAccessReport:
    """Accesses, root counts, and whether an analysis budget was exhausted."""

    accesses: tuple[RegisterAccess, ...]
    candidate_roots: int
    scanned_roots: int
    incomplete_roots: int
    truncated: bool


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
    picked = []
    seen = set()
    for bucket in sorted(priority, key=lambda item: (
            0 if item == 'reset_vec' else 1 if item == 'irq_vec' else 2,
            0 if isinstance(item, int) else 1,
            item if isinstance(item, int) else str(item))):
        for seed in sorted(priority[bucket], key=lambda pc: (pc.address, pc.isa)):
            if seed not in seen:
                seen.add(seed)
                picked.append(seed)
    picked.extend(seed for seed in ordered if seed not in seen)
    return tuple(picked[:_MAX_ANALYSIS_ROOTS])


def _scan(facts):
    result = {}
    # shortcut: concrete literal-root CFGs stop at 40 nodes; raise only if corpus
    # evidence shows missed accesses and the measured runtime/RSS budget holds.
    # shortcut: symbolic and vector roots stop at 128 nodes; raise only with
    # evidence of missed accesses and measured headroom.
    # shortcut: only scalar loads/stores are recorded; upgrade the shared
    # value engine to cover multiple-register transfers.
    # shortcut: literal roots use 8/16-byte lookbehind; widen only if corpus
    # evidence shows setup before that context is required.
    candidates, priority, direct, discovery_truncated = _seeds(facts.image)
    seeds = set(candidates)
    ordered = sorted(seeds, key=lambda pc: (pc.address, pc.isa))
    selected = _select_roots(ordered, priority)
    vector_roots = set(priority.get('reset_vec', ())) | set(priority.get('irq_vec', ()))
    code_roots = set(priority.get('code_root', ()))
    vector_table_present = bool(vector_roots)
    direct_roots = {}
    for access in direct:
        distance = 4 if access.isa == 'arm' else 2
        direct_roots.setdefault(CodeAddress(access.pc - distance, access.isa), []).append(access)
    # shortcut: only vector-table slots and decoded literal words are excluded;
    # upgrade to executable-span recovery if corpus evidence finds other decoys.
    covered = set()
    excluded = []
    excluded_starts = []
    vector_literal_pools = set()
    incomplete_roots = 0
    budget_truncated_roots = 0
    scanned_roots = 0
    decoded_instructions = set()
    decoded_addresses = set()
    valid_direct = set()
    analysis_cache = {}
    page_contexts = {}

    def add_excluded(start, end):
        if start >= end:
            return
        index = bisect_right(excluded_starts, start)
        if index and excluded[index - 1][1] >= start:
            index -= 1
            start = min(start, excluded[index][0])
            end = max(end, excluded[index][1])
            del excluded[index]
            del excluded_starts[index]
        while index < len(excluded) and excluded[index][0] <= end:
            start = min(start, excluded[index][0])
            end = max(end, excluded[index][1])
            del excluded[index]
            del excluded_starts[index]
        excluded.insert(index, (start, end))
        excluded_starts.insert(index, start)

    def is_excluded(address):
        index = bisect_right(excluded_starts, address) - 1
        return index >= 0 and address < excluded[index][1]

    def add_access(item):
        key = (item.pc, item.isa, item.address, item.width, item.operation)
        old = result.get(key)
        if old is not None:
            item = replace(item, tested_mask=item.tested_mask | old.tested_mask,
                           value=item.value if item.value == old.value else None)
        result[key] = item

    def add_probe_accesses(probed_accesses, tested_masks=None):
        records = []
        for instruction, address, width, operation, raw_value in probed_accesses:
            if not _in_range(address, width):
                continue
            value = (raw_value & ((1 << (8 * width)) - 1)
                     if isinstance(raw_value, int) else None)
            item = RegisterAccess(instruction.address, instruction.isa, address,
                                  width, operation, value,
                                  (tested_masks or {}).get(instruction, 0))
            add_access(item)
            records.append(item)
        return tuple(records)

    for seed in selected:
        in_vector_literal = any(pool <= seed.address < pool + 4
                                for pool in vector_literal_pools)
        excluded_seed = is_excluded(seed.address)
        if seed not in vector_roots and (
                vector_table_present and seed.address < 0x20 or
                excluded_seed and
                (in_vector_literal and seed not in decoded_instructions or
                 not in_vector_literal and seed not in decoded_instructions and
                 not direct_roots.get(seed))):
            continue
        for access in direct_roots.get(seed, ()):
            valid_direct.add((access.pc, access.isa, access.address,
                              access.width, access.operation))
        if seed in covered:
            continue
        if seed in vector_roots:
            lookbehind = 8 if seed.isa == 'thumb' else 16
            start = CodeAddress(max(0, seed.address - lookbehind), seed.isa,
                                seed.phase, seed.bank)
            function = facts.function(seed, budget=_VECTOR_ROOT_BUDGET, symbolic_registers={},
                                      follow_back_edges=False, _volatile_ranges=_RANGES,
                                      _concrete_indices=True, _cache_decode=False,
                                      _track_cbz=True)
        else:
            instruction = facts.decode(seed)
            if instruction is None:
                continue
            literal = facts.literal(seed, instruction=instruction)
            if literal is not None and not _near_range(literal.value):
                continue
            adjacent = direct_roots.get(seed, ())
            adjacent_needs_cfg = bool(adjacent) and direct_needs_cfg(
                facts, seed, adjacent, instruction=instruction)
            if adjacent and not adjacent_needs_cfg:
                sites = {
                    CodeAddress(access.pc, access.isa, seed.phase, seed.bank)
                    for access in adjacent
                    if facts.decode(CodeAddress(access.pc, access.isa, seed.phase, seed.bank)) is not None}
                decoded_instructions.update(sites)
                decoded_addresses.update(pc.address for pc in sites)
                continue
            page = seed.address & ~0xfff
            context_key = (seed.isa, page)
            context = page_contexts.get(context_key)
            if context is None:
                context_start = max(0, page - 0x1000)
                context_end = min(len(facts.image), page + 0x2000)
                context = (context_start, context_end,
                           facts.image[context_start:context_end])
                page_contexts[context_key] = context
            context_start, context_end, context_bytes = context
            signature = (seed.isa, seed.address - page, context_bytes)
            cached = analysis_cache.get(signature)
            if cached is not None and seed not in vector_roots:
                (source, records, instructions, pools, coverage,
                 incomplete, budget_truncated, scanned) = cached
                if not scanned:
                    continue
                delta = seed.address - source
                translated_instructions = tuple(
                    CodeAddress(pc.address + delta, pc.isa, seed.phase, seed.bank)
                    for pc in instructions)
                decoded_instructions.update(translated_instructions)
                decoded_addresses.update(pc.address for pc in translated_instructions)
                for pool in pools:
                    add_excluded(pool + delta, pool + delta + 4)
                covered.update(CodeAddress(pc.address + delta, pc.isa,
                                           seed.phase, seed.bank)
                               for pc in coverage)
                scanned_roots += 1
                incomplete_roots += incomplete
                budget_truncated_roots += budget_truncated
                for item in records:
                    add_access(RegisterAccess(item.pc + delta, item.isa,
                                              item.address, item.width,
                                              item.operation, item.value,
                                              item.tested_mask))
                continue
            lookbehind = 8 if seed.isa == 'thumb' else 16
            context_start_pc = CodeAddress(max(0, seed.address - lookbehind),
                                           seed.isa, seed.phase, seed.bank)
            start = context_start_pc if adjacent else seed
            probed_accesses = []
            probed_instructions = []
            initial_registers = {}
            state_complete = []
            probe_reason = []
            if adjacent:
                mode = root_analysis_mode(
                    facts, start, _near_range, access_out=probed_accesses,
                    instructions_out=probed_instructions, state_at=seed,
                    state_out=initial_registers,
                    state_complete_out=state_complete, reason_out=probe_reason)
            else:
                mode = root_analysis_mode(
                    facts, start, _near_range, access_out=probed_accesses,
                    instructions_out=probed_instructions, reason_out=probe_reason)
                if mode == 'symbolic' and probe_reason[:1] in (
                        ['unknown-index'], ['pointer-index']):
                    probed_accesses.clear()
                    probed_instructions.clear()
                    initial_registers.clear()
                    state_complete.clear()
                    probe_reason.clear()
                    start = context_start_pc
                    mode = root_analysis_mode(
                        facts, start, _near_range, access_out=probed_accesses,
                        instructions_out=probed_instructions, state_at=seed,
                        state_out=initial_registers,
                        state_complete_out=state_complete, reason_out=probe_reason)
            if mode is None and adjacent:
                if state_complete == [True]:
                    probed_accesses.clear()
                    probed_instructions.clear()
                    initial_registers.clear()
                    state_complete.clear()
                    probe_reason.clear()
                    mode = root_analysis_mode(facts, seed, _near_range,
                                              access_out=probed_accesses,
                                              instructions_out=probed_instructions,
                                              state_at=seed, state_out=initial_registers,
                                              state_complete_out=state_complete,
                                              reason_out=probe_reason)
                else:
                    mode = 'symbolic'
                    probe_reason[:] = ['preseed-control']
            if mode is None:
                branch_ids = (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX,
                              a.ARM_INS_BX, a.ARM_INS_CBZ, a.ARM_INS_CBNZ,
                              a.ARM_INS_POP)
                if (seed not in vector_roots and
                        all(context_start <= pc.address < context_end
                            for pc in probed_instructions) and
                        not any((decoded := facts.decode(pc)) is not None and
                                decoded.id in branch_ids
                                for pc in probed_instructions)):
                    analysis_cache[signature] = (seed.address, (), (), (), (),
                                                 0, 0, False)
                continue
            # shortcut: discard pre-seed branch decoys without a decoded MMIO
            # access; widen when corpus evidence finds a relevant later use.
            if (not adjacent and not probed_accesses and
                    probe_reason[:1] == ['preseed-control']):
                continue
            # shortcut: require prologue, nearby Thumb call transfer, or a
            # vector path for a no-access probe-limit root; widen if bounded-root
            # runs find MMIO accesses in unanchored roots.
            if (not probed_accesses and probe_reason[:1] == ['probe-limit'] and
                    seed not in vector_roots and seed not in direct_roots and
                    seed not in code_roots and seed not in decoded_instructions):
                continue
            needs_status_mask = any(item[1] == 0x03000fb0 and item[3] == 'read'
                                    for item in probed_accesses)
            probe_complete = probe_reason[:1] not in (
                ['probe-limit'], ['indirect-control'], ['preseed-control'],
                ['unknown-index'], ['pointer-index'], ['pointer-op'],
                ['undecodable-path'], ['call-or-indirect-branch'])
            probe_masks = standalone_probe_read_masks(
                facts, probed_accesses, seed, probed_instructions)
            probe_is_standalone = probe_masks is not None
            has_reads = any(item[3] == 'read' for item in probed_accesses)
            probe_requires_cfg = adjacent_needs_cfg
            if probed_accesses and complete_probe_accesses(probed_accesses) and not probe_requires_cfg:
                probe_records = tuple(
                    RegisterAccess(pc.address, pc.isa, address, width, operation)
                    for pc, address, width, operation, _ in probed_accesses)
                probe_requires_cfg = direct_needs_cfg(
                    facts, seed, probe_records, instruction=instruction)
            if probe_reason[:1] == ['probe-limit'] and complete_probe_accesses(probed_accesses):
                probe_complete = not probe_requires_cfg
            if probe_requires_cfg:
                probe_complete = False
            if (probe_complete and probed_accesses and not needs_status_mask and
                    (not has_reads or probe_is_standalone)):
                scanned_roots += 1
                decoded_instructions.update(probed_instructions)
                decoded_addresses.update(pc.address for pc in probed_instructions)
                records = add_probe_accesses(probed_accesses, probe_masks)
                if (seed not in vector_roots and
                        all(context_start <= pc.address < context_end
                            for pc in probed_instructions)):
                    analysis_cache[signature] = (
                        seed.address, records, tuple(probed_instructions), (), (),
                        0, 0, True)
                continue
            if (not probed_accesses and
                    probe_reason[:1] not in (['indirect-control'], ['probe-limit'])):
                continue
            if (probe_is_standalone or
                    not probe_requires_cfg and probe_complete and
                    mode in ('standalone', 'concrete') and
                    complete_probe_accesses(probed_accesses)):
                scanned_roots += 1
                covered.update(probed_instructions)
                decoded_instructions.update(probed_instructions)
                decoded_addresses.update(pc.address for pc in probed_instructions)
                add_probe_accesses(probed_accesses, probe_masks)
                continue
            symbolic_registers = ({} if mode == 'symbolic' and
                                  (not probe_reason or probe_reason[0] in {
                                      'unknown-index', 'pointer-index', 'pointer-op',
                                      'pointer-shift', 'unknown', 'preseed-control'
                                  }) else None)
            budget = _SYMBOLIC_ROOT_BUDGET if mode == 'symbolic' else _LITERAL_ROOT_BUDGET
            pre_seed_access = any(item[0].address < seed.address for item in probed_accesses)
            root_entry = (seed if seed in probed_instructions and state_complete == [True] and
                          not pre_seed_access else start)
            coverage_before = set(covered)
            function = facts.function(root_entry, budget=budget,
                                      initial_registers=initial_registers if root_entry == seed else None,
                                      symbolic_registers=symbolic_registers,
                                      follow_back_edges=False, _volatile_ranges=_RANGES,
                                      _concrete_indices=True,
                                      _track_cbz=True)
            if root_entry != seed and seed not in function.instructions:
                function = facts.function(seed, budget=budget,
                                          symbolic_registers=symbolic_registers,
                                              follow_back_edges=False, _volatile_ranges=_RANGES,
                                              _concrete_indices=True,
                                              _track_cbz=True)
        scanned_roots += 1
        decoded_instructions.update(function.instructions)
        decoded_addresses.update(pc.address for pc in function.instructions)
        excluded_pools = []
        for literal in function.literals:
            if literal.pool not in decoded_addresses and literal.pool + 2 not in decoded_addresses:
                add_excluded(literal.pool, literal.pool + 4)
                excluded_pools.append(literal.pool)
                if seed in vector_roots:
                    vector_literal_pools.add(literal.pool)
        relevant = [
            (access.instruction, access.address, access.width, access.operation, access.value)
            for access in function.accesses if _in_range(access.address, access.width)]
        relevant.extend(
            (access.instruction, access.address.value, access.width, access.operation, access.value)
            for access in function.symbolic_accesses
            if access.address.kind == 'const' and _in_range(access.address.value, access.width))
        incomplete = bool(function.truncated or function.unresolved)
        budget_truncated = bool(function.truncated)
        incomplete_roots += incomplete
        budget_truncated_roots += budget_truncated
        if function.complete:
            covered.update(function.instructions)
        else:
            for literal in function.literals:
                if not _near_range(literal.value):
                    continue
                for access in function.accesses:
                    if (access.instruction.address < literal.instruction.address or
                            not _in_range(access.address, access.width)):
                        continue
                    instruction = facts.decode(access.instruction)
                    memory = (next((operand.mem for operand in instruction.operands
                                    if operand.type == a.ARM_OP_MEM), None)
                              if instruction is not None else None)
                    if memory is None or memory.base != literal.register:
                        continue
                    path = function.linear_path(literal.instruction, access.instruction)
                    if path is None:
                        continue
                    clobbered = False
                    for pc in path[1:-1]:
                        current = facts.decode(pc)
                        if current is None or literal.register in current.regs_access()[1]:
                            clobbered = True
                            break
                    if not clobbered:
                        covered.add(literal.instruction)
                        break
        masks = _tests(facts, function) if any(item[3] == 'read' for item in relevant) else {}
        records = []
        for instruction, address, width, operation, raw_value in relevant:
            if isinstance(raw_value, SymbolicValue):
                raw_value = raw_value.value if raw_value.kind == 'const' else None
            value = (raw_value & ((1 << (8 * width)) - 1)
                     if operation == 'write' and isinstance(raw_value, int) else None)
            item = RegisterAccess(instruction.address, instruction.isa, address,
                                  width, operation, value, masks.get(instruction, 0))
            add_access(item)
            records.append(item)
        if seed not in vector_roots:
            unresolved_instructions = (function.unresolved
                                       if isinstance(function.unresolved, tuple) else ())
            instruction_context = (*function.instructions, *unresolved_instructions)
            local_instructions = all(context_start <= pc.address < context_end
                                     for pc in instruction_context)
            local_literals = all(context_start <= literal.pool and
                                 literal.pool + 4 <= context_end
                                 for literal in function.literals)
            if local_instructions and local_literals:
                analysis_cache[signature] = (
                    seed.address, tuple(records), tuple(function.instructions),
                    tuple(excluded_pools), tuple(covered - coverage_before),
                    incomplete, budget_truncated, True)
    for item in direct:
        if (item.pc, item.isa, item.address, item.width, item.operation) not in valid_direct:
            continue
        key = (item.pc, item.isa, item.address, item.width, item.operation)
        result.setdefault(key, item)
    accesses = tuple(sorted(result.values(), key=lambda item: (item.pc, item.isa, item.address)))
    return RegisterAccessReport(accesses, len(ordered), scanned_roots, incomplete_roots,
                                discovery_truncated or len(ordered) > _MAX_ANALYSIS_ROOTS or
                                bool(budget_truncated_roots))
