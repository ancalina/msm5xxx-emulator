"""Forward register dependencies for the lexical chip-window scan."""
from functools import lru_cache
from heapq import heappop, heappush

from capstone import arm as a

from .facts import CodeAddress
from .register_access_roots import _ACCESS_WIDTHS

LOOKBEHIND = {'thumb': 8, 'arm': 16}
_GENERAL = frozenset(range(a.ARM_REG_R0, a.ARM_REG_R12 + 1)) | {a.ARM_REG_SP, a.ARM_REG_LR}
_CLOBBERED = frozenset((a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2, a.ARM_REG_R3,
                        a.ARM_REG_R12, a.ARM_REG_LR))
_TESTS = (a.ARM_INS_TST, a.ARM_INS_AND, a.ARM_INS_CMP)
# shortcut: bound malformed forward graphs; widen if real routines exhaust
# the shared value engine after dead suffixes have been removed.
_FLOW_LIMIT = 2048


def register_flow(facts, seeds, ranges, near_range):
    """Share suffix transfers across roots with the same live register set."""
    mapped_devices = any(lo < len(facts.image) for lo, _ in ranges)

    @lru_cache(maxsize=8192)
    def transfer(pc, live):
        ins = facts.decode(pc)
        if ins is None:
            return (), live, True
        reads, writes = ins.regs_access()
        conditional = ins.cc not in (a.ARM_CC_INVALID, a.ARM_CC_AL)
        successors = [pc.address + ins.size]
        indirect = False
        if ins.id in (a.ARM_INS_BL, a.ARM_INS_BLX):
            writes = _CLOBBERED
            reads = ()
        elif ins.id in (a.ARM_INS_B, a.ARM_INS_CBZ, a.ARM_INS_CBNZ):
            target = ins.operands[-1]
            if ins.id == a.ARM_INS_B and not conditional:
                successors.clear()
            if target.type == a.ARM_OP_IMM and target.imm > pc.address:
                successors.append(target.imm)
        elif a.ARM_REG_PC in writes or ins.id == a.ARM_INS_BX:
            # Leave computed targets and unresolved edges to the value engine.
            indirect = ins.id != a.ARM_INS_POP and not (
                ins.id == a.ARM_INS_BX and ins.operands[0].reg == a.ARM_REG_LR)
            if not conditional:
                successors.clear()
        memory = ins.id in _ACCESS_WIDTHS
        if memory:
            # A stored value does not determine the destination address.
            reads = [r for op in ins.operands if op.type == a.ARM_OP_MEM
                     for r in (op.mem.base, op.mem.index)]
        depends = not live.isdisjoint(reads)
        if depends or pc in seeds:
            live = live.union(_GENERAL.intersection(writes))
        elif not conditional:
            live = live.difference(writes)
        return successors, live, indirect or depends and (memory or ins.id in _TESTS)

    @lru_cache(maxsize=2048)
    def analyze(entry, initial):
        # All roots use the same lookbehind. Preserve that prefix until a
        # seed is reached, including branches that can bypass the first seed.
        prefix = entry.address + LOOKBEHIND[entry.isa]
        pending = [entry.address]
        live = {entry.address: frozenset(r for r, value in initial if near_range(value))}
        graph = {}
        needed = set()
        boundary = set()
        # Like the value engine, stop at back edges. Ascending order joins
        # every forward predecessor before transferring a register.
        while pending and len(graph) < _FLOW_LIMIT:
            address = heappop(pending)
            pc = CodeAddress(address, entry.isa, entry.phase, entry.bank)
            targets, state, use = transfer(pc, live[address])
            # A literal used by BX can name a device, even when the image
            # also has bytes at that address. Neither ISA can execute MMIO.
            if mapped_devices and pc in seeds:
                literal = facts.literal(pc)
                if literal and any(lo <= literal.value < hi for lo, hi in ranges):
                    for isa in ('arm', 'thumb'):
                        boundary.add(CodeAddress(literal.value & ~1, isa, pc.phase, pc.bank))
            graph[address] = targets
            if address <= prefix or use:
                needed.add(address)
            if not state and address >= prefix and not pending:
                continue
            for target in targets:
                if target not in live:
                    heappush(pending, target)
                    live[target] = state
                elif not state.issubset(live[target]):
                    live[target] = live[target] | state

        # Keep both arms of joins, but discard suffixes that cannot use a
        # chip pointer or test a loaded value. Independent literals have roots.
        stops = set()
        if not pending:
            for address, targets in reversed(graph.items()):
                if any(target in needed for target in targets):
                    needed.add(address)
                if address in needed:
                    stops.update(target for target in targets if target not in needed)
        boundary.update(CodeAddress(at, entry.isa, entry.phase, entry.bank) for at in stops)
        # All entry values are concrete. Resolve read lineage only for tests
        # on the resulting CFG, without building unrelated symbolic loads.
        return facts.function(entry, budget=_FLOW_LIMIT, initial_registers=dict(initial),
                              follow_back_edges=False, _volatile_ranges=ranges,
                              _concrete_indices=True, _track_cbz=True, _stop_before=frozenset(boundary))

    return analyze
