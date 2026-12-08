"""Row-counter loops and register flow for five-column scans."""
from __future__ import annotations

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .five_column_flow import no_thumb_it, preserves_register, unconditional
from .mapped_seven_rows_flow import _callee_preserves_register
from .row_execution import _word


def _path_exists(function, start, target, *, blocked=()):
    edges = {}
    for source, destination in function.control_edges:
        edges.setdefault(source.address, set()).add(destination.address)
    pending, seen = [start], set()
    blocked = set(blocked)
    while pending:
        pc = pending.pop()
        if pc == target:
            return True
        if pc in seen or pc in blocked:
            continue
        seen.add(pc)
        pending.extend(edges.get(pc, ()))
    return False


def _writes(facts, site, register):
    ins = facts.decode(site)
    if ins is None:
        return True
    try:
        _, written = ins.regs_access()
    except Exception:
        return True
    return register in written


def _counter_normalizer(image, facts, register, start, end):
    """Accept no-op or a source-visible byte zero-extension after increment."""
    sequence = []
    pc = start
    while pc < end:
        ins = facts.decode(CodeAddress(pc))
        if ins is None or ins.size != 2:
            return False
        operands = ins.operands
        if (not unconditional(ins) or ins.id not in (a.ARM_INS_LSL, a.ARM_INS_LSR)
                or len(operands) != 3
                or operands[0].type != a.ARM_OP_REG or operands[0].reg != register
                or operands[1].type != a.ARM_OP_REG or operands[1].reg != register
                or operands[2].type != a.ARM_OP_IMM or operands[2].imm != 24):
            return False
        sequence.append(ins.id)
        pc += ins.size
    return not sequence or sequence == [a.ARM_INS_LSL, a.ARM_INS_LSR]


def _no_intervening_write(image, function, facts, register, start, target,
                          *, require_path=True, callee_prover=None):
    """Paths reaching target preserve a definition, including proved callees."""
    edges = {}
    reverse = {}
    for source, destination in function.control_edges:
        edges.setdefault(source.address, set()).add(destination.address)
        reverse.setdefault(destination.address, set()).add(source.address)
    can_reach, pending = {target}, [target]
    while pending:
        pc = pending.pop()
        for predecessor in reverse.get(pc, ()):
            if predecessor not in can_reach:
                can_reach.add(predecessor)
                pending.append(predecessor)
    if start not in can_reach:
        return not require_path
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc == target:
            continue
        if pc in seen:
            continue
        seen.add(pc)
        if pc not in can_reach:
            continue
        ins = facts.decode(CodeAddress(pc))
        if ins is None or _writes(facts, CodeAddress(pc), register):
            return False
        if ins.id == a.ARM_INS_BLX:
            return False
        if ins.id == a.ARM_INS_BL:
            callee = facts.thumb_call_target(pc)
            prover = callee_prover or _callee_preserves_register
            if (callee is None or callee & 1 or callee >= len(image)
                    or not prover(image, callee, register)):
                return False
        successors = edges.get(pc, set())
        pending.extend(successor for successor in successors
                        if successor in can_reach)
    return True


def _loop_header(image, function, entry, sample, counter, count):
    """Find the source row-bound check at the loop entry, before its switch."""
    facts = facts_for(image)
    sites = {site.address: site for site in function.instructions}
    for pc in range(entry, min(entry + 12, sample), 2):
        if pc not in sites or pc + 2 not in sites:
            continue
        compare = facts.decode(sites[pc])
        branch_site = sites[pc + 2]
        branch = facts.decode(branch_site)
        if (compare is None or compare.id != a.ARM_INS_CMP or not unconditional(compare)
                or len(compare.operands) != 2
                or compare.operands[0].type != a.ARM_OP_REG
                or compare.operands[0].reg != counter
                or compare.operands[1].type != a.ARM_OP_IMM
                or compare.operands[1].imm not in (count - 2, count - 1, count)
                or branch is None or branch.id != a.ARM_INS_B
                or branch.cc not in (a.ARM_CC_GE, a.ARM_CC_HS)
                or not branch.operands or branch.operands[0].type != a.ARM_OP_IMM):
            continue
        target = branch.operands[0].imm
        if (entry <= target <= sample
                and _path_exists(function, target, sample)):
            return pc, branch_site.address
    return None


def _initializers(image, function, facts, counter, entry, value):
    """Find constant counter definitions that reach the loop entry unchanged."""
    found = []
    for site in function.instructions:
        if not function.dominates(site, CodeAddress(entry)):
            continue
        init = facts.decode(site)
        if (init is not None and init.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS)
                and unconditional(init)
                and len(init.operands) == 2
                and init.operands[0].type == a.ARM_OP_REG
                and init.operands[0].reg == counter
                and init.operands[1].type == a.ARM_OP_IMM
                and init.operands[1].imm == value
                and _no_intervening_write(image, function, facts, counter,
                    site.address + init.size, entry)):
            found.append(site)
    return found


def _descending_footer(image, function, sample_pc, entry):
    """Close a six-row loop that counts down and leaves after row zero.

    The byte-wide counter makes the final BPL always taken, so the zero test
    before the decrement is the only row bound.
    """
    facts = facts_for(image)
    sites = {site.address: site for site in function.instructions}
    if (not function.complete or function.unresolved or function.truncated
            or not no_thumb_it(facts, function)
            or entry not in sites or sample_pc not in sites
            or not function.dominates(CodeAddress(entry), CodeAddress(sample_pc))):
        return None
    matches = []
    for pc in range(sample_pc + 2, min(sample_pc + 0x180, len(image) - 12), 2):
        path = [sites.get(pc + offset) for offset in range(0, 12, 2)]
        if None in path:
            continue
        compare, leave, step, _, _, back = (facts.decode(site) for site in path)
        if any(ins is None for ins in (compare, leave, step, back)):
            continue
        if (compare.id != a.ARM_INS_CMP or not unconditional(compare)
                or len(compare.operands) != 2
                or compare.operands[0].type != a.ARM_OP_REG
                or compare.operands[1].type != a.ARM_OP_IMM
                or compare.operands[1].imm != 0):
            continue
        counter = compare.operands[0].reg
        if (not a.ARM_REG_R0 <= counter <= a.ARM_REG_R7
                or _word(image, pc + 4) != 0x3801 | (counter - a.ARM_REG_R0) << 8
                or not _counter_normalizer(image, facts, counter, pc + 6, pc + 10)
                or any(ins.id != a.ARM_INS_B or ins.cc != cc or not ins.operands
                       or ins.operands[0].type != a.ARM_OP_IMM
                       for ins, cc in ((leave, a.ARM_CC_EQ), (back, a.ARM_CC_PL)))
                or back.operands[0].imm != entry
                or leave.operands[0].imm <= pc + 10
                or (pc + 10, entry) not in function.back_edges):
            continue
        init_sites = _initializers(image, function, facts, counter, entry, 5)
        if (len(init_sites) == 1
                and _loop_header(image, function, entry, sample_pc, counter, 6) is not None
                and function.dominates(CodeAddress(sample_pc), path[0])
                and all(function.dominates(first, second)
                        for first, second in zip(path, path[1:]))
                and _no_intervening_write(image, function, facts, counter,
                    entry, pc, callee_prover=preserves_register)):
            matches.append((counter, 6, pc + 4, pc, pc + 2, pc + 10,
                            init_sites[0].address))
    return matches[0] if len(matches) == 1 else None


def _footer(image, function, sample_pc, entry):
    """Close a zero-based bounded loop's counter definition, update, and CFG edge."""
    facts = facts_for(image)
    sites = {site.address: site for site in function.instructions}
    if (not function.complete or function.unresolved or function.truncated
            or not no_thumb_it(facts, function)
            or entry not in sites or sample_pc not in sites
            or not function.dominates(CodeAddress(entry), CodeAddress(sample_pc))):
        return None
    matches = []
    for pc in range(sample_pc + 2, min(sample_pc + 0x180, len(image) - 10), 2):
        if pc not in sites:
            continue
        increment_site = sites[pc]
        inc = facts.decode(increment_site)
        if (inc is None or inc.id != a.ARM_INS_ADD or not unconditional(inc)
                or len(inc.operands) not in (2, 3)
                or inc.operands[0].type != a.ARM_OP_REG):
            continue
        counter = inc.operands[0].reg
        if (inc.operands[-1].type != a.ARM_OP_IMM or inc.operands[-1].imm != 1
                or len(inc.operands) == 3
                and (inc.operands[1].type != a.ARM_OP_REG
                     or inc.operands[1].reg != counter)):
            continue
        for cmp_pc in range(pc + inc.size, min(pc + 20, len(image) - 4), 2):
            if cmp_pc not in sites or cmp_pc + 2 not in sites:
                continue
            compare_site = sites[cmp_pc]
            branch_site = sites[cmp_pc + 2]
            compare = facts.decode(compare_site)
            branch = facts.decode(branch_site)
            if (compare is None or compare.id != a.ARM_INS_CMP or not unconditional(compare)
                    or len(compare.operands) != 2
                    or compare.operands[0].type != a.ARM_OP_REG
                    or compare.operands[0].reg != counter
                    or compare.operands[1].type != a.ARM_OP_IMM
                    or compare.operands[1].imm not in (5, 6)
                    or branch is None or branch.id != a.ARM_INS_B or not branch.operands
                    or branch.operands[0].type != a.ARM_OP_IMM):
                continue
            target = branch.operands[0].imm
            if branch.cc in (a.ARM_CC_LO, a.ARM_CC_LT):
                backedge, backedge_site = target, branch_site.address
                count = compare.operands[1].imm
            elif branch.cc in (a.ARM_CC_GE, a.ARM_CC_HS):
                backedge = backedge_site = None
                fallthrough = branch_site.address + branch.size
                op_site = sites.get(fallthrough)
                op = facts.decode(op_site) if op_site is not None else None
                if (op is not None and op.id == a.ARM_INS_B
                        and op.cc in (a.ARM_CC_AL, a.ARM_CC_INVALID)
                        and op.operands and op.operands[0].type == a.ARM_OP_IMM
                        and (branch_site, op_site) in function.control_edges):
                    backedge = op.operands[0].imm
                    backedge_site = op_site.address
                count = compare.operands[1].imm
            else:
                continue
            init_sites = _initializers(image, function, facts, counter, entry, 0)
            if (backedge == entry and backedge_site in sites
                    and (CodeAddress(backedge_site), CodeAddress(entry)) in function.control_edges
                    and (backedge_site, entry) in function.back_edges
                    and count in (5, 6) and len(init_sites) == 1
                    and _loop_header(image, function, entry, sample_pc,
                                     counter, count) is not None
                    and function.dominates(CodeAddress(entry), increment_site)
                    and function.dominates(CodeAddress(entry), CodeAddress(sample_pc))
                    and function.dominates(CodeAddress(sample_pc), increment_site)
                    and function.dominates(increment_site, compare_site)
                    and function.dominates(compare_site, branch_site)
                    and function.dominates(branch_site, sites[backedge_site])
                    and function.dominates(CodeAddress(sample_pc), sites[backedge_site])
                    and not _writes(facts, branch_site, counter)
                    and _counter_normalizer(image, facts, counter,
                        increment_site.address + inc.size, compare_site.address)):
                matches.append((counter, count, increment_site.address, cmp_pc,
                                branch_site.address, backedge_site, init_sites[0].address))
    return matches[0] if len(matches) == 1 else None
