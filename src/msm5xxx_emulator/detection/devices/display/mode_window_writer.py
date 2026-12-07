"""Two panels behind one mode port, proved by their boot initializers."""
from __future__ import annotations

import re
from capstone import arm as a
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.values import SymbolicValue

# movs rB, #1; lsls rB, rB, #25; strh rV, [rB]
_BASE = re.compile(rb'\x01[\x20-\x27][\x40-\x7f]\x06[\x00-\x3f]\x80')
_WINDOW = (0x08, 0x09, 0x0a, 0x0b, 0x05, 0x01, 0x06, 0x07)
_MODE_PORT = 0x02000000


def _clear_count(facts, function, store):
    """Return the exclusive bound of the loop that starts at the pixel store."""
    for source, target in function.back_edges:
        if target != store.address:
            continue
        compare = facts.decode(CodeAddress(source - 2))
        if compare is None or compare.id != a.ARM_INS_CMP or compare.operands[1].type != a.ARM_OP_REG:
            continue
        bound = facts.register_value(function, CodeAddress(source - 2), compare.operands[1].reg)
        if isinstance(bound, SymbolicValue) and bound.kind == 'const':
            return bound.value
    return None


def _panel(facts, entry):
    """Return (data port, width, height, clear count, function) for an initializer."""
    function = facts.function(CodeAddress(entry), budget=256)
    if not function.complete or function.unresolved or function.truncated or function.calls:
        return None
    writes = [use for use in function.accesses if use.operation == 'write' and type(use.address) is int
              and _MODE_PORT <= use.address < _MODE_PORT + 0x10000]
    if (not writes or (writes[0].address, writes[0].value) != (_MODE_PORT, 0)
            or any(use.width != 2 or use.predicate != a.ARM_CC_AL or type(use.value) is not int
                   for use in writes)):
        return None
    ports = {use.address for use in writes} - {_MODE_PORT}
    if len(ports) != 1:
        return None
    registers, clear, mode = [], None, None
    for use in writes:
        if use.address == _MODE_PORT:
            mode = use.value
        elif mode == 0:
            registers.append(use.value)
        elif mode == 1 and clear is None and use.value == 0:
            clear = use.instruction
        else:
            return None
    indexes = tuple(value >> 8 for value in registers)
    starts = [at for at in range(len(indexes) - 7) if indexes[at:at + 8] == _WINDOW]
    if len(starts) != 1:
        return None
    x0, x1, y0, y1, _, _, x, y = (value & 255 for value in registers[starts[0]:starts[0] + 8])
    if x0 or y0 or x or y or not x1 or not y1:
        return None
    count = _clear_count(facts, function, clear) if clear is not None else None
    return ports.pop(), x1 + 1, y1 + 1, count, function


def find_mode_window(image: bytes):
    """Require a cleared main panel and a sibling panel on the same mode port."""
    if not isinstance(image, bytes) or _BASE.search(image, 0, 0x10000) is None:
        return None
    facts = facts_for(image)
    callers = {}
    for site, target in facts.call_candidates('thumb'):
        if target < 0x10000 and _BASE.search(image, target, target + 16):
            callers.setdefault(target, site)
    panels = [(panel, callers[entry]) for entry in sorted(callers)
              if (panel := _panel(facts, entry)) is not None]
    main = [item for item in panels if item[0][:1] == (_MODE_PORT + 2,)
            and item[0][3] == item[0][1] * item[0][2]]
    secondary = [item for item in panels if item[0][:1] == (_MODE_PORT + 4,)]
    if len(main) != 1 or len(secondary) != 1:
        return None
    evidence = []
    for (*_, function), caller in (main[0], secondary[0]):
        first = min(at.address for at in function.instructions)
        end = max(at.address + facts.decode(at).size for at in function.instructions)
        evidence.append({'span': [first, end - first], 'extra_spans': [
            *[[pool.pool, 4] for pool in function.literals], [caller, 4]]})
    return {'protocol': 'mode-window', 'width': main[0][0][1], 'height': main[0][0][2],
            'x_origin': 0, 'y_origin': 0, 'secondary': secondary[0][0][1:3], 'evidence': evidence}
