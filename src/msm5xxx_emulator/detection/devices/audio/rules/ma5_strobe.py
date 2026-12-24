"""MA5 packet producers with byte ports and RAM turnaround strobes."""
from __future__ import annotations

import struct
from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue, facts_for
from .accesses import _MMIO_MIN, _MMIO_MAX


def _dependencies(facts, region):
    return ({(pc.address, facts.decode(pc).size) for pc in region.instructions}
            | {(literal.pool, 4) for literal in region.literals})


def _accessor(image, entry):
    facts = facts_for(image)
    argument = SymbolicValue.arg(0)
    region = facts.function(CodeAddress(entry), budget=64, stop_at_initial_return=True,
        symbolic_registers={a.ARM_REG_R0: argument})
    if not region.complete or region.calls or region.back_edges or not region.instructions:
        return None
    allowed = {a.ARM_INS_LDR, a.ARM_INS_LDRB, a.ARM_INS_STR, a.ARM_INS_STRB,
        a.ARM_INS_MOV, a.ARM_INS_CMP, a.ARM_INS_B, a.ARM_INS_PUSH, a.ARM_INS_POP,
        a.ARM_INS_BX, a.ARM_INS_LSL}
    for pc in region.instructions:
        ins = facts.decode(pc)
        if ins is None or ins.size != 2 or ins.writeback or ins.id not in allowed:
            return None
    ports = [access for access in region.accesses if _MMIO_MIN <= access.address < _MMIO_MAX]
    if len(ports) != 1 or ports[0].width != 1:
        return None
    port = ports[0]
    exits = set(region.instructions) - {source for source, _ in region.control_edges}
    if not exits or any(not region.dominates(port.instruction, pc) for pc in exits):
        return None
    values = {access.instruction: access.value for access in region.symbolic_accesses}
    if port.operation == 'write':
        if values.get(port.instruction) != argument:
            return None
    else:
        for pc in exits:
            value = facts.register_value(region, pc, a.ARM_REG_R0)
            if (value is None or value.kind != 'load' or value.site != port.instruction
                    or value.width != 1 or value.signed):
                return None
    pools = {literal.pool for literal in region.literals}
    ram = [access for access in region.accesses if access is not port and access.address not in pools]
    if any(not 0x01000000 <= access.address <= 0x02000000 - access.width for access in ram):
        return None
    words = {access.address for access in ram if access.width == 4}
    bytes_ = {access.address for access in ram if access.width == 1}
    if len(words) != 1 or len(bytes_) != 1 or any(access.width not in (1, 4) for access in ram):
        return None
    direction, dummy = words.pop(), bytes_.pop()
    if direction & 3 or direction <= dummy < direction + 4:
        return None
    flags = [access for access in ram if access.address == direction]
    strobes = [access for access in ram if access.address == dummy]
    if len(flags) != 2 or {access.operation for access in flags} != {'read', 'write'} or not strobes:
        return None
    # Firmware still executes every strobe; their count does not establish physical timing.
    for access in ram:
        expected = 1 if access.address == dummy or port.operation == 'read' else 0
        if access.operation == 'write' and values.get(access.instruction) != SymbolicValue.const(expected):
            return None
        if access.address == dummy and access.operation != 'write':
            return None
    known = {access.instruction for access in region.accesses}
    memory_ops = {a.ARM_INS_LDR, a.ARM_INS_LDRB, a.ARM_INS_STR, a.ARM_INS_STRB}
    if any(facts.decode(pc).id in memory_ops and pc not in known for pc in region.instructions):
        return None
    dependencies = _dependencies(facts, region)
    return {'entry': entry, 'address': port.address, 'kind': port.operation,
        'site': port.instruction.address, 'direction': direction, 'dummy': dummy,
        'nor': dependencies, 'ram': {(direction, 4), (dummy, 1)},
        'end': max(at + size for at, size in dependencies)}


def _block_writer(image, entry, address, ram):
    facts = facts_for(image)
    region = facts.function(CodeAddress(entry), budget=64, stop_at_initial_return=True)
    if not region.complete or region.calls or not region.back_edges:
        return None
    ports = [access for access in region.accesses if _MMIO_MIN <= access.address < _MMIO_MAX]
    if len(ports) != 1:
        return None
    port = ports[0]
    if port.address != address or port.width != 1 or port.operation != 'write':
        return None
    pc = port.instruction.address
    if pc < 4:
        return None
    load, advance, store = struct.unpack_from('<3H', image, pc - 4)
    source = load >> 3 & 7
    if (load & 0xffc0 != 0x7800 or load & 7 != store & 7
            or advance != (0x3001 | source << 8) or store & 0xf800 != 0x7000
            or not any(target <= pc - 4 <= pc < branch for branch, target in region.back_edges)):
        return None
    pools = {literal.pool for literal in region.literals}
    if any(access is not port and access.address not in pools
            and (access.address, access.width) not in ram for access in region.accesses):
        return None
    return {'entry': entry, 'site': pc, 'nor': _dependencies(facts, region)}


def find_ma5_strobe_transport(image, check, reader):
    """Complete an already verified reset/packet producer with its port owners."""
    facts = facts_for(image)
    region = facts.function(CodeAddress(reader), budget=256, stop_at_initial_return=True)
    calls = [target.address for _, target in region.calls]
    if not region.complete or len(calls) != 13 or any(target.isa != 'thumb' for _, target in region.calls):
        return None
    select, empty, leave, write, wait, dataread = calls[0], calls[1], calls[2], calls[3], calls[8], calls[11]
    if (calls[3:8] != [write] * 5 or calls[9] != leave
            or calls[10] != select or calls[12] != select):
        return None
    selector = facts.function(CodeAddress(select), budget=64, stop_at_initial_return=True)
    targets = {target.address for _, target in selector.calls}
    if (not selector.complete or selector.back_edges or len(targets) != 1
            or any(target.isa != 'thumb' for _, target in selector.calls)):
        return None
    index = _accessor(image, targets.pop())
    if index is None or index['kind'] != 'write':
        return None
    waiter = facts.function(CodeAddress(wait), budget=64, stop_at_initial_return=True)
    statuses = []
    for target in {target for _, target in waiter.calls}:
        if target.isa != 'thumb':
            continue
        leaf = _accessor(image, target.address)
        if leaf is not None and leaf['kind'] == 'read' and leaf['address'] == index['address']:
            statuses.append(leaf)
    if len(statuses) != 1:
        return None
    status, writer, read = statuses[0], _accessor(image, write), _accessor(image, dataread)
    if writer is None or read is None or writer['kind'] != 'write' or read['kind'] != 'read':
        return None
    leaves = (index, status, writer, read)
    stride = writer['address'] - index['address']
    if (stride not in (4, 8, 128) or read['address'] != writer['address']
            or len({(leaf['direction'], leaf['dummy']) for leaf in leaves}) != 1):
        return None
    empty_region = facts.function(CodeAddress(empty), budget=64, stop_at_initial_return=True)
    if status['entry'] not in {target.address for _, target in empty_region.calls if target.isa == 'thumb'}:
        return None
    context = facts.thumb_literal_value(reader + 4, 0)
    if (context is None or context != facts.thumb_literal_value(select, 2)
            or context & 3 or not 0x01000000 <= context <= 0x01fffffc):
        return None
    # shortcut: require the adjacent block writer; follow registration links if a non-adjacent variant is needed.
    block = _block_writer(image, read['end'], writer['address'], writer['ram'])
    if block is None:
        return None
    entries = {'check': check, 'read': reader, 'select': select, 'empty': empty,
        'write': write, 'wait': wait, 'dataread': dataread, 'index': index['entry'],
        'status': status['entry'], 'block': block['entry'], 'leave': leave}
    nor = set().union(*(leaf['nor'] for leaf in leaves), block['nor'])
    for entry in (check, reader, select, empty, wait, leave):
        body = facts.function(CodeAddress(entry), budget=256, stop_at_initial_return=True)
        if not body.complete:
            return None
        nor.update(_dependencies(facts, body))
    return {'family': 'ma5', 'grammar': 'ma5-readback-v1', 'static_status': 'candidate',
        'reject_reason': None, 'protocol_status': 'temporary-evidence-gated',
        'base': index['address'], 'data_offset': stride,
        'sites': {'write_0': [index['site']], 'read_0': [status['site']],
            f'write_{stride}': [writer['site'], block['site']], f'read_{stride}': [read['site']]},
        'block_write_offsets': [block['site']], 'structural_evidence': {
            'transport_class': f'direction-strobe-{stride}-v1', 'entries': entries,
            'context_pointer': context, 'direction_state': index['direction'],
            'delay_dummy': index['dummy'], 'default_ranges': [[0xc0, 0xd0, 0x60], [0xd0, 0xe0, 0x3c]]},
        'ram_dependencies': sorted({(context, 4)} | index['ram']), 'nor_dependencies': sorted(nor)}
