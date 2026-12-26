"""MA-5 interrupt callbacks that serve the chip and then signal the sound task."""
from __future__ import annotations

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue, facts_for
from .contracts import _check, _one, _span
from .variants import _record

_REGISTERS = (a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2)


def _function(image, entry):
    """Return the span record of a short function and its calls in address order."""
    facts = facts_for(image)
    region = facts.function(CodeAddress(entry), budget=64, stop_at_initial_return=True)
    if not region.complete or region.back_edges or any(target.isa != 'thumb' for _, target in region.calls):
        return None
    end = max(pc.address + facts.decode(pc).size for pc in region.instructions)
    parsed = _record(image, entry, end - entry)
    if parsed is None:
        return None
    calls = []
    for site, target in sorted(region.calls, key=lambda call: call[0].address):
        values = [facts.register_value(region, site, register) for register in _REGISTERS]
        calls.append((target.address, [value.value if value is not None and value.kind == 'const' else None
                                       for value in values]))
    return parsed[0], calls


def _is_chip_isr(calls, entries):
    """Read the timer and then the extended status, dispatch, and select the saved index again."""
    select, read, write = (entries[name] for name in ('select', 'dataread', 'write'))
    if [target for target, _ in calls if target != write][:4] != [select, read, select, read]:
        return None
    selects = [values[:2] for target, values in calls if target == select]
    others = [target for target, _ in calls if target not in (select, read, write)]
    if (len(selects) != 3 or selects[:2] != [[0, 1], [0x10, 2]] or selects[2][1] != 3
            or len(others) != 1 or calls[-1][0] != select):
        return None
    return others[0]


def _context(image, dispatcher):
    region = facts_for(image).function(CodeAddress(dispatcher), budget=256, stop_at_initial_return=True)
    holders = {access.address for access in region.accesses if access.operation == 'read'
               and access.width == 4 and 0x01000000 <= access.address < 0x02000000}
    _check(len(holders) == 1, 'chip-context-none-or-ambiguous')
    return holders.pop()


def task_signal_route(image, entries, registrar):
    """Link registrar(pin, 0, callback) -> callback -> chip ISR -> source dispatcher."""
    facts, found = facts_for(image), []
    for site, target in facts.call_candidates('thumb'):
        if target != registrar['entry']:
            continue
        push = image.rfind(b'\x00\xb5', max(site - 0x20, 0), site)
        if push < 4 or push & 1:
            continue
        # The compiler may load the first call's arguments before it saves LR.
        entry = push - 4 if image[push - 3:push:2] in (b'\x21\x20', b'\x20\x21') else push
        install = _function(image, entry)
        if install is None or len(install[1]) != 2:
            continue
        (sense, sensed), (register, registered) = install[1]
        pin, callback = registered[0], registered[2]
        if (register != registrar['entry'] or pin is None or not 0 <= pin < 48 or sensed[:2] != [pin, 0]
                or registered[1] != 0 or callback is None or not callback & 1 or not 0 < callback < len(image)):
            continue
        served = _function(image, callback - 1)
        if served is None:
            continue
        for target, _ in served[1]:
            isr = _function(image, target)
            wrapper = None if isr is None else _is_chip_isr(isr[1], entries)
            if wrapper is not None:
                found.append((install[0], served[0], isr[0], wrapper, pin, sense))
    _check(len(found) == 1, 'audio-install-none-or-ambiguous')
    install, callback, isr, wrapper, pin, sense = found[0]
    wrapper = _span(image, wrapper, 'chip_wrapper')
    return {'install': install, 'callback': callback, 'isr': isr, 'wrapper': wrapper, 'pin': pin,
            'sense': _span(image, sense, 'sense'), 'context': _context(image, wrapper['calls'][2])}
