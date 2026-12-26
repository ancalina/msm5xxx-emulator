"""Match consecutive decoded instructions within one recorded function."""

from .facts import CodeAddress


def function_instruction_at(facts, body, address):
    pc = CodeAddress(address, body.entry.isa)
    return facts.decode(pc) if pc in body.instructions else None


def match_function_sequence(facts, body, address, pattern):
    """Require exact operands when specified, allowing variable branch targets."""
    matched = []
    for expected in pattern.split(';'):
        ins = function_instruction_at(facts, body, address)
        mnemonic, _, operands = expected.partition(' ')
        if not ins or ins.mnemonic != mnemonic or operands and ins.op_str != operands:
            return None
        matched.append(ins)
        address += ins.size
    return matched
