"""EEPROM wire rules owned by the device domain."""
from __future__ import annotations
from ...facts import CodeAddress, FirmwareFacts, SymbolicValue, facts_for
from ...image_view import LoadOperation
from .gpio_facts import (_call_counts, _function_literal, _gpio_output_transitions, _gpio_port_uses, _linked_descriptor_matches, _linked_descriptor_values,
    _sampled_gpio_bit)
from capstone import arm

def _descriptor_runtime_context(context, descriptor, evidence):
    # The scatter target names writable RAM. A same-offset file byte belongs
    # to the supplied dump, and cannot establish that RAM's runtime contents.
    view = context.view.materialize((LoadOperation('invalidate', None, descriptor, 12, (evidence,)),), phase= 'eeprom-wire')
    return FirmwareFacts(context.image, context.base, view)

def _halfword_gpio_evidence(facts, ack, writer, reader, *, data_port: int, direction_port: int, ack_entry: int, descriptor: int, data_mask: int, clock_mask: int,
    sample_mask: int, reader_condition: int) -> bool:
    """Prove the descriptor's physical SDA/SCL ports and sampled input bit.

    The backend maps the pins and capacity; firmware code retains ownership of
    byte sequencing, ACK return values, and loop counts.
    """
    if not all(item.complete and not item.truncated for item in (ack, writer, reader)):
        return False
    ack_data_writes = _gpio_port_uses(facts, ack, address=data_port, operation='write', width=2, descriptor= descriptor, field=0)
    ack_data_reads = _gpio_port_uses(facts, ack, address=data_port, operation='read', width=2, descriptor= descriptor, field=4)
    ack_direction_writes = _gpio_port_uses(facts, ack, address=direction_port, operation='write', width=2, descriptor=descriptor, field=8)
    ack_data_raw = _gpio_output_transitions(facts, ack, ack_data_writes)
    ack_direction_raw = _gpio_output_transitions(facts, ack, ack_direction_writes)
    ack_data_transitions = tuple(item for item in ack_data_raw if item is not None and item[0] != 'same')
    ack_direction_transitions = tuple(item for item in ack_direction_raw if item is not None and item[0] != 'same')
    if (not ack_data_writes or len(ack_data_reads) != 1 or len(ack_direction_writes) != 2 or any(item is None for item in ack_data_raw + ack_direction_raw) or
        set(ack_data_transitions) != {('orrs', clock_mask), ('bics', clock_mask)} or set(ack_direction_transitions) != {('bics', data_mask), ('orrs', data_mask)} or not
        _sampled_gpio_bit(facts, ack, data_port, width=2, shift=sample_mask.bit_length() - 1, branch_condition=arm.ARM_CC_HS, descriptor=descriptor)):
        return False
    writer_data_writes = _gpio_port_uses(facts, writer, address=data_port, operation='write', width=2, descriptor=descriptor, field=0)
    writer_raw = _gpio_output_transitions(facts, writer, writer_data_writes)
    writer_transitions = tuple(item for item in writer_raw if item is not None and item[0] != 'same')
    if (len(writer_data_writes) < 4 or any(item is None for item in writer_raw) or {mask for _operation, mask in writer_transitions} != {data_mask, clock_mask}):
        return False
    reader_data_writes = _gpio_port_uses(facts, reader, address=data_port, operation='write', width=2, descriptor=descriptor, field=0)
    reader_data_reads = _gpio_port_uses(facts, reader, address=data_port, operation='read', width=1, descriptor =descriptor, field=4)
    reader_raw = _gpio_output_transitions(facts, reader, reader_data_writes)
    reader_transitions = tuple(item for item in reader_raw if item is not None and item[0] != 'same')
    if (len(reader_data_writes) < 1 or len(reader_data_reads) != 1 or any(item is None for item in reader_raw) or not reader_transitions or not
        _sampled_gpio_bit(facts, reader, data_port, width=1, shift=sample_mask.bit_length() - 1, branch_condition=reader_condition, descriptor=descriptor) or not {mask for _operation, mask
        in reader_transitions} <= {data_mask, clock_mask} or clock_mask not in {mask for _operation, mask in reader_transitions}):
        return False
    ack_calls = _call_counts(ack)
    writer_calls = _call_counts(writer)
    reader_calls = _call_counts(reader)
    lock_roles = {target for target, count in ack_calls.items() if count >= 4}
    if (len(lock_roles) != 2 or not all(writer_calls[target] >= 1 for target in lock_roles) or not all(reader_calls[target] >= 1 for target in lock_roles) or
        writer_calls[ack_entry] != 1 or not any((site.address == back_target and callee.address in lock_roles) for _source, back_target in writer.back_edges for
        site, callee in writer.calls) or not any((site.address == back_target and callee.address in lock_roles) for _source, back_target in reader.back_edges
        for site, callee in reader.calls)):
        return False
    return True

def _entry_function_tree(facts, entries):
    entries = tuple(entries)
    return facts.memo('eeprom-entry-function-tree', entries,
        lambda: _close_entry_function_tree(facts, entries))

def _close_entry_function_tree(facts, entries):
    """Close the direct callee graph rooted at the firmware's read/write entries."""
    roots = tuple(facts.function(entry, budget=2048, symbolic_registers={}) for entry in entries)
    if not all(function.complete and not function.truncated for function in roots):
        return None
    pending = [target for function in roots for _site, target in function.calls]
    functions, seen = list(roots), {function.entry for function in roots}
    while pending:
        entry = pending.pop()
        if entry in seen:
            continue
        seen.add(entry)
        if len(seen) > 512:
            return None
        function = facts.function(entry, budget=256, symbolic_registers={})
        functions.append(function)
        pending.extend(target for _site, target in function.calls)
    return tuple(functions)

def _single_bit_line_masks(facts, functions, address: int, width: int, *, descriptor: int | None = None, field: int = 0):
    """Find bits with closed set and clear transitions on one GPIO port."""
    operations = {}
    found = False
    for function in functions:
        if descriptor is None:
            writes = tuple(item for item in function.accesses if item.address == address and item.operation == 'write' and item.width == width)
        else:
            writes = _gpio_port_uses(facts, function, address=address, operation='write', width=width, descriptor=descriptor, field=field)
        if not writes:
            continue
        found = True
        if not function.complete or function.truncated or function.unresolved:
            continue
        transitions = _gpio_output_transitions(facts, function, writes)
        for transition in transitions:
            if transition is None:
                continue
            operation, mask = transition
            if operation in ('orrs', 'bics') and mask and not mask & (mask - 1):
                operations.setdefault(mask, set()).add(operation)
    return {mask for mask, seen in operations.items() if found and seen == {'orrs', 'bics'}}

def _direct_byte_gpio_profiles(facts, entries, capacity: int):
    """Find the wires inside one aligned 32-byte window, else inside any 32 bytes."""
    return (_windowed_byte_gpio_profiles(facts, entries, capacity, aligned=True) or
            _windowed_byte_gpio_profiles(facts, entries, capacity, aligned=False))

def _windowed_byte_gpio_profiles(facts, entries, capacity: int, *, aligned: bool):
    def together(address, other):
        return address & ~0x1F == other & ~0x1F if aligned else abs(address - other) < 0x20
    functions = _entry_function_tree(facts, entries)
    if functions is None:
        return set()
    functions = tuple(function for function in functions if function.complete and not function.truncated)
    reads_by_port = {(access.address, access.width) for function in functions for access in function.accesses if access.operation == 'read' and type(access.address) is int and
        0x03000000 <= access.address < 0x10000000 and access.width == 1}
    writes_by_port = {(access.address, access.width) for function in functions for access in function.accesses if access.operation == 'write' and type(access.address) is int and
        0x03000000 <= access.address < 0x10000000 and access.width == 1}
    profiles = set()
    data_ports = reads_by_port & writes_by_port
    candidate_ports = {port for port in writes_by_port if any(together(port[0], data[0]) for data in data_ports)}
    masks = {port: _single_bit_line_masks(facts, functions, *port) for port in candidate_ports}
    for data_port in data_ports:
        for data_mask in masks.get(data_port, ()):
            window_ports = {port for port in candidate_ports if together(port[0], data_port[0])}
            for direction_port in window_ports - {data_port}:
                if data_mask not in masks.get(direction_port, ()):
                    continue
                for clock_port in window_ports:
                    for clock_mask in masks.get(clock_port, ()) - {data_mask}:
                        ack_functions = (function for function in functions if (data_port in reads_by_port and direction_port in writes_by_port and
                            clock_port in writes_by_port and any(access.operation == 'read' and (access.address, access.width) == data_port for access in function.accesses) and
                            any(access.operation == 'write' and (access.address, access.width) == direction_port for access in function.accesses) and any(access.operation ==
                            'write' and (access.address, access.width) == clock_port for access in function.accesses)))
                        if not any(_byte_ack_sample(facts, function, data_port[0], direction_port[0], clock_port[0], data_mask, clock_mask) for function in ack_functions):
                            continue
                        base = min(data_port[0], direction_port[0], clock_port[0]) & (~0x1F if aligned else ~0)
                        if all(base <= address < base + 0x20 for address in (data_port[0], direction_port[0], clock_port[0])):
                            profiles.add((base, data_port[0] - base, data_mask, clock_port[0] - base, clock_mask, direction_port[0] - base, capacity))
    return profiles

def _descriptor_gpio_profiles(image: bytes, entries, *, linker, load: int, capacity: int):
    """Derive a linked descriptor and wire roles from the entry call graph."""
    from msm5xxx_emulator.detection.layout_facts import find_linker_layout
    context = facts_for(image)
    initial = _entry_function_tree(context, entries)
    if initial is None:
        return set()
    profiles = set()
    descriptor_users = {}
    for function in initial:
        for literal in function.literals:
            if type(literal.value) is int and literal.value & 3 == 0 and 0x01000000 <= literal.value < 0x02000000:
                descriptor_users.setdefault(literal.value, set()).add(function.entry)
    descriptors = {value for value, users in descriptor_users.items() if len(users) >= 3}
    for descriptor in descriptors:
        layout = linker
        if layout is None or not layout.data_target <= descriptor <= layout.data_target + layout.data_size - 12:
            layout = find_linker_layout(image, load, required_span=(descriptor, 12))
        if layout is None:
            continue
        values = _linked_descriptor_values(context, layout, descriptor)
        if values is None or values[0] != values[1] or any(not 0x03000000 <= address < 0x10000000 for address in values):
            continue
        data_port, _sample_port, direction_port = values
        runtime = _descriptor_runtime_context(context, descriptor, entries[0].address)
        functions = _entry_function_tree(runtime, entries)
        if functions is None:
            continue
        functions = tuple(function for function in functions if function.complete and not function.truncated)
        data_masks = _single_bit_line_masks(runtime, functions, data_port, 2, descriptor=descriptor, field=0)
        direction_masks = _single_bit_line_masks(runtime, functions, direction_port, 2, descriptor=descriptor, field=8)
        sample_masks = set()
        for function in functions:
            if not _gpio_port_uses(runtime, function, address=data_port, operation='read', width=2, descriptor=descriptor, field=4):
                continue
            for shift in range(16):
                if _sampled_gpio_bit(runtime, function, data_port, width=2, shift=shift, branch_condition=arm.ARM_CC_HS, descriptor=descriptor):
                    sample_masks.add(1 << shift)
        for data_mask in data_masks & direction_masks:
            for clock_mask in data_masks - {data_mask}:
                for sample_mask in sample_masks:
                    if sample_mask not in {data_mask, clock_mask}:
                        continue
                    ack_candidates = tuple(function for function in functions if _halfword_role_candidate(runtime, function, data_port, direction_port, descriptor,
                        data_mask, clock_mask, sample_mask, 'ack'))
                    writer_candidates = tuple(function for function in functions if _halfword_role_candidate(runtime, function, data_port, direction_port, descriptor,
                        data_mask, clock_mask, sample_mask, 'writer'))
                    for reader_condition in (arm.ARM_CC_HS, arm.ARM_CC_LO):
                        reader_candidates = tuple(function for function in functions if _halfword_role_candidate(runtime, function, data_port, direction_port, descriptor,
                            data_mask, clock_mask, sample_mask, 'reader', reader_condition=reader_condition))
                        for ack in ack_candidates:
                            for writer in writer_candidates:
                                for reader in reader_candidates:
                                    if not _halfword_gpio_evidence(runtime, ack, writer, reader, data_port=data_port, direction_port=direction_port,
                                        ack_entry=ack.entry.address, descriptor=descriptor, data_mask=data_mask, clock_mask=clock_mask, sample_mask=sample_mask,
                                        reader_condition=reader_condition):
                                        continue
                                    base = min(data_port, direction_port, _sample_port) & ~0x1F
                                    if all(base <= address < base + 0x20 for address in (data_port, _sample_port, direction_port)):
                                        # shortcut: descriptor drivers sample a separate bit; upgrade after the oracle permits a profile change.
                                        profiles.add((base, data_port - base, data_mask, data_port - base, clock_mask, direction_port - base, capacity))
    return profiles

def _halfword_role_candidate(facts, function, data_port, direction_port, descriptor, data_mask, clock_mask, sample_mask, role, *, reader_condition=arm.ARM_CC_LO):
    if not function.complete or function.truncated:
        return False
    data_writes = _gpio_port_uses(facts, function, address=data_port, operation='write', width=2, descriptor=descriptor, field=0)
    data_reads = _gpio_port_uses(facts, function, address=data_port, operation='read', width=2, descriptor=descriptor, field=4)
    direction_writes = _gpio_port_uses(facts, function, address=direction_port, operation='write', width=2, descriptor=descriptor, field=8)
    if role == 'ack':
        return bool(data_writes and len(data_reads) == 1 and len(direction_writes) == 2 and _sampled_gpio_bit(facts, function, data_port, width=2,
            shift=sample_mask.bit_length() - 1, branch_condition=arm.ARM_CC_HS, descriptor=descriptor))
    transitions = _gpio_output_transitions(facts, function, data_writes)
    if any(item is None for item in transitions):
        return False
    masks = {mask for operation, mask in transitions if operation in ('orrs', 'bics')}
    if role == 'writer':
        return len(data_writes) >= 4 and masks == {data_mask, clock_mask}
    reader_reads = _gpio_port_uses(facts, function, address=data_port, operation='read', width=1, descriptor=descriptor, field=4)
    return bool(data_writes and len(reader_reads) == 1 and _sampled_gpio_bit(facts, function, data_port, width=1, shift=sample_mask.bit_length() - 1,
        branch_condition=reader_condition, descriptor=descriptor) and clock_mask in masks and masks <= {data_mask, clock_mask})

def _call_context_tree(facts, call, active=(), budget=64):
    """Close one direct callee tree and preserve its concrete call arguments."""
    if budget <= 0 or call.target in active:
        return None
    arguments = {}
    for register, value in call.registers:
        if not (arm.ARM_REG_R0 <= register <= arm.ARM_REG_R12 or register == arm.ARM_REG_SP or register == arm.ARM_REG_LR):
            continue
        if isinstance(value, SymbolicValue):
            value = value.value if value.kind == 'const' else None
        if type(value) is int:
            arguments[register] = value
    arguments[arm.ARM_REG_LR] = (call.site.address + 4 | (1 if call.site.isa == 'thumb' else 0))
    function = facts.function(call.target, budget=256, initial_registers=arguments, symbolic_registers={}, stop_at_initial_return=True)
    if not _closed_gpio_function(facts, function):
        return None
    result = [function]
    for nested in function.call_sites:
        child = _call_context_tree(facts, nested, (*active, call.target), budget - 1)
        if child is None:
            return None
        result.extend(child)
        if len(result) > 64:
            return None
    return tuple(result)

def _call_effect_contexts(facts, function):
    contexts = []
    for call in function.call_sites:
        tree = _call_context_tree(facts, call)
        if tree is None:
            return None
        contexts.extend(tree)
        if len(contexts) > 64:
            return None
    return tuple(contexts)

def _closed_gpio_function(facts, function) -> bool:
    if not function.complete or function.truncated:
        return False
    unmodelled = facts.unmodelled_memory(function)
    frame = facts.stack_frame(function)
    stack_sites = ({access.site for access in frame.accesses} if frame is not None and frame.complete else set())
    if (unmodelled is None or set(unmodelled) - stack_sites or unmodelled and (frame is None or not frame.balanced)):
        return False
    concrete_writes = {(access.instruction, access.address, access.width) for access in function.accesses if access.operation == 'write'}
    for access in function.symbolic_accesses:
        if access.operation != 'write' or access.instruction in stack_sites:
            continue
        if access.address.kind != 'const':
            return False
        if (access.instruction, access.address.value, access.width) not in concrete_writes:
            return False
    return True

def _byte_line_transition(contexts, address: int, mask: int) -> bool:
    operations = set()
    for facts, function in contexts:
        accesses = tuple(access for access in function.accesses if access.operation == 'write' and access.address == address and access.width == 1)
        transitions = _gpio_output_transitions(facts, function, accesses)
        if any(item is None for item in transitions):
            return False
        operations.update(operation for operation, value in transitions if operation != 'same' and value == mask)
    return operations >= {'orrs', 'bics'}

def _byte_ack_sample(facts, function, data_address: int, direction_address: int, clock_address: int, data_mask: int, clock_mask: int) -> bool:
    """Tie an ACK decision to SDA sampled during a released, clocked phase."""
    if not data_mask or data_mask & (data_mask - 1):
        return False
    direction_writes = tuple(access for access in function.accesses if access.operation == 'write' and access.address == direction_address and access.width == 1)
    clock_writes = tuple(access for access in function.accesses if access.operation == 'write' and access.address == clock_address and access.width == 1)
    direction_transitions = _gpio_output_transitions(facts, function, direction_writes)
    clock_transitions = _gpio_output_transitions(facts, function, clock_writes)
    direction_events = tuple((access.instruction, transition) for access, transition in zip(direction_writes, direction_transitions) if transition in (('orrs',
        data_mask), ('bics', data_mask)))
    clock_events = tuple((access.instruction, transition) for access, transition in zip(clock_writes, clock_transitions) if transition in (('orrs', clock_mask),
        ('bics', clock_mask)))
    if (not any(item[1] == ('bics', data_mask) for item in direction_events) or not any(item[1] == ('orrs', clock_mask) for item in clock_events) or not any(item[1]
        == ('bics', clock_mask) for item in clock_events)):
        return False
    for access in function.accesses:
        if (access.operation != 'read' or access.address != data_address or access.width != 1):
            continue
        for branch in function.instructions:
            predicate = facts.branch_predicate(function, branch)
            if predicate is None or len(predicate.read_sources) != 1:
                continue
            source, = predicate.read_sources
            if (source.site != access.instruction or source.width != 1 or source.signed or source.address.kind != 'const' or source.address.value !=
                data_address):
                continue
            by_bit = {}
            independent = True
            for value in range(0x100):
                outcome = predicate.evaluate({source.site: value})
                if outcome is None:
                    independent = False
                    break
                bit = bool(value & data_mask)
                if bit in by_bit and by_bit[bit] != outcome:
                    independent = False
                    break
                by_bit[bit] = outcome
            if (not independent or len(by_bit) != 2 or by_bit[False] == by_bit[True]):
                continue
            events = (*[site for site, _ in direction_events], *[site for site, _ in clock_events], access.instruction, predicate.branch)
            sequence = facts.ordered_events(function, events)
            if sequence is None:
                continue
            sample_index = sequence.index(access.instruction)
            branch_index = sequence.index(predicate.branch)
            before_sample = sequence[:sample_index]
            after_branch = sequence[branch_index + 1:]
            last_direction = next((site for site in reversed(before_sample) if any(site == event for event, _ in direction_events)), None)
            last_clock = next((site for site in reversed(before_sample) if any(site == event for event, _ in clock_events)), None)
            direction_kind = next((kind for site, kind in direction_events if site == last_direction), None)
            clock_kind = next((kind for site, kind in clock_events if site == last_clock), None)
            if (direction_kind == ('bics', data_mask) and clock_kind == ('orrs', clock_mask) and any(any(site == event and kind == ('bics', clock_mask) for
                event, kind in clock_events) for site in after_branch)):
                return True
    return False

def _byte_gpio_protocol(facts, writer_entry: int, reader_entry: int, ack_entry: int, profile: tuple[int, ...]) -> bool:
    """Prove the backend's byte SDA, SCL and output-direction bindings."""
    base, data_offset, data_mask, clock_offset, clock_mask, direction_offset = profile[:6]
    entries = tuple(facts.function(CodeAddress(entry, 'thumb'), budget=512, symbolic_registers={}) for entry in (writer_entry, reader_entry))
    if not all(_closed_gpio_function(facts, function) for function in entries):
        return False
    writer, reader = entries
    writer_children = _call_effect_contexts(facts, writer)
    reader_children = _call_effect_contexts(facts, reader)
    if writer_children is None or reader_children is None:
        return False
    writer_group = ((facts, writer), *((facts, function) for function in writer_children))
    reader_group = ((facts, reader), *((facts, function) for function in reader_children))
    calls_ack = lambda function: any(target.address == ack_entry for _site, target in function.calls)
    ack_sites = tuple(call for function in (writer, reader) for call in function.call_sites if call.target.address == ack_entry)
    # The reader may sample SDA inline. The writer's ACK helper still has to prove that sample.
    if not calls_ack(writer) or not ack_sites:
        return False
    ack_contexts = []
    for call in ack_sites:
        tree = _call_context_tree(facts, call)
        if tree is None:
            return False
        ack_contexts.extend((facts, function) for function in tree)
        if len(ack_contexts) > 64:
            return False
    contexts = (*writer_group, *reader_group, *ack_contexts)
    if (not _byte_line_transition(contexts, base + data_offset, data_mask) or not _byte_line_transition(contexts, base + clock_offset, clock_mask) or not
        _byte_line_transition(contexts, base + direction_offset, data_mask)):
        return False
    return any(_byte_ack_sample(facts, function, base + data_offset, base + direction_offset, base + clock_offset, data_mask, clock_mask) for facts, function in
        ack_contexts)
