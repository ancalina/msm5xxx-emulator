"""Source proof for the halfword copy wrapper used by flat upload parsers."""
from __future__ import annotations

from capstone import arm as a

from msm5xxx_emulator.detection.values import SymbolicValue
from .signal_copy import find_copy_units


def _reversed_halfword_copy(facts, wrapper_body):
    """Keep the flat ABI restriction and reuse the counted-transfer proof."""
    if len(wrapper_body.call_sites) != 1:
        return None
    call = wrapper_body.call_sites[0]
    registers = dict(call.registers)
    if (registers.get(a.ARM_REG_R0) != SymbolicValue.arg(1)
            or registers.get(a.ARM_REG_R1) != SymbolicValue.arg(0)
            or registers.get(a.ARM_REG_R2) != SymbolicValue.arg(2)
            or registers.get(a.ARM_REG_R3) != 0):
        return None
    providers = find_copy_units(facts, wrapper_body.entry)
    if set(providers) != {2}:
        return None
    chain = providers[2]
    if (len(chain) != 2 or chain[0].entry != wrapper_body.entry
            or chain[1].entry != call.target):
        return None
    return {'unit': 2, 'leaf': chain[1]}
