"""Byte-wide GPIO row scans with source-derived physical contacts."""
from __future__ import annotations

import re

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start, _thumb_successors
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .row_execution import _Bits, _clear_outputs, _region_values, _row_outputs, _word
from .sparse_rows import _electrical_loop, _scan_loop
from .flip_contacts import end_key_contact
from .source_flow import closed_input_region
from .startup_copy import reset_linked_input_copy

GRAMMAR = "byte-row-six-keypad-v1"
PHASE_GRAMMAR = "byte-row-seven-keypad-v1"
# Host key bit to event, from menu, list and volume behavior of this driver:
# menu, up, left, OK, right, volume down, down, volume up.
_PHASE_NAVIGATION = {0: 0x09, 1: 0x14, 4: 0x12, 5: 0x16, 6: 0x11, 8: 0x0f, 9: 0x13, 10: 0x10}
_PORTS = (0x03000660, 0x03000664, 0x03000668, 0x0300066c,
          0x03000720, 0x03000724, 0x03000728)


def _entry_values(image, entry, loop):
    values = _region_values(image, entry, loop)
    if values is not None:
        return values
    stops = {loop}
    for pc in range(entry, loop, 2):
        word = _word(image, pc)
        if word & 0xf800 == 0xe000 or word & 0xf000 == 0xd000:
            stops.update(target for target in _thumb_successors(image, pc, len(image))
                         if not entry <= target < loop)
    region = closed_input_region(image, entry, tuple(sorted(stops)))
    if region is None:
        return None
    facts = facts_for(image)
    values = {}
    for number in range(8):
        register = a.ARM_REG_R0 + number
        value = facts.register_value(region, CodeAddress(loop), register)
        if value is not None and value.kind == "const":
            values[register] = _Bits.constant(value.value)
    return values


def _ram_literals(image, start, end, config):
    facts = facts_for(image)
    values = set()
    for pc in range(start, end, 2):
        literal = facts.literal(CodeAddress(pc))
        if literal is not None and config.ram_base <= literal.value < config.ram_base + config.ram_size:
            values.add(literal.value)
    return values


def _copied_rows(image, loop, sense, row, config):
    """An indexed RAM row map needs its complete reset-owned six-byte span."""
    facts = facts_for(image)
    tables = set()
    for pc in range(loop + 2, sense, 2):
        ins = facts.decode(CodeAddress(pc))
        if (ins is None or ins.id != a.ARM_INS_LDRB or len(ins.operands) != 2
                or ins.operands[1].type != a.ARM_OP_MEM
                or ins.operands[1].mem.index != a.ARM_REG_R0 + row
                or ins.operands[1].mem.disp):
            continue
        register = ins.operands[1].mem.base
        literal = facts.literal(CodeAddress(pc - 2))
        prior = facts.decode(CodeAddress(pc - 2))
        if (literal is not None and prior is not None
                and prior.operands[0].type == a.ARM_OP_REG
                and prior.operands[0].reg == register
                and config.ram_base <= literal.value <= config.ram_base + config.ram_size - 6):
            tables.add(literal.value)
    if not tables:
        return None, None
    if len(tables) != 1:
        return False, None
    table = tables.pop()
    copy = reset_linked_input_copy(image, ((table, 6),),
        ram_base=config.ram_base, ram_size=config.ram_size,
        flash_size=config.flash_size)
    return (table, copy) if copy is not None else (False, None)


def _row_wires(outputs, *, width=8, descending=True):
    """Only pins that alternate between known high and low are row wires."""
    ports = sorted(set().union(*(output.keys() for output in outputs)), reverse=descending)
    masks = []
    for port in ports:
        zeros = ones = 0
        for output in outputs:
            if port not in output:
                return None
            zeros |= output[port].zero
            ones |= output[port].one
        masks.append(zeros & ones & ((1 << width) - 1))
    selected = [(port, mask) for port, mask in zip(ports, masks) if mask]
    if not 1 <= len(selected) <= 3:
        return None
    pins = [(port, 1 << bit) for port, mask in selected
            for bit in range(width) if mask & 1 << bit]
    if len(outputs) not in (6, 7) or len(pins) != len(outputs):
        return None
    order = []
    for output in outputs:
        if any((output[port].zero | output[port].one) & mask != mask
               for port, mask in selected):
            return None
        low = [index for index, (port, bit) in enumerate(pins)
               if output[port].zero & bit]
        if len(low) != 1:
            return None
        order.append(low[0])
    if sorted(order) != list(range(len(outputs))):
        return None
    return selected, order


def direct_row_wiring(image, entry, loop, sense, row):
    """Recover physical pins from a direct scanner's already-proven row loop."""
    initial = _entry_values(image, entry, loop) or {}
    facts = facts_for(image)
    shadows = {literal.value for pc in range(loop, sense, 2)
               if (literal := facts.literal(CodeAddress(pc))) is not None
               and 0x01000000 <= literal.value < 0x03000000}
    outputs, dependencies = [], set()
    for index in range(6):
        registers = dict(initial)
        registers[a.ARM_REG_R0 + row] = _Bits.constant(index)
        result = _row_outputs(image, loop, sense, registers, -0x10000, 0,
            byte_memory=tuple((address, 1) for address in sorted(shadows)),
            byte_ports=_PORTS, preserved_registers={a.ARM_REG_R0 + row: index})
        if result is None:
            return None
        outputs.append(result[0])
        dependencies.update(result[1])
    wiring = _row_wires(outputs)
    if wiring is None:
        return None
    ports, order = wiring
    result = {"row_ports": [port for port, _ in ports],
            "row_masks": [mask for _, mask in ports],
            "row_wire_order": order, "row_active_level": 0,
            "byte_shadows": sorted(shadows),
            "row_wiring_dependencies": sorted(dependencies)}
    presence = _presence(image, entry, loop, 0x03000694, ports,
                         tuple((address, 1) for address in sorted(shadows)))
    if presence is not None:
        result['presence_site'] = presence[0]
        result['row_wiring_dependencies'] = sorted(dependencies | set(presence[1]))
    return result


def _presence(image, entry, loop, address, masks, byte_memory):
    facts = facts_for(image)
    candidates = []
    advanced_reads = None
    for pc in range(entry + 2, loop - 8, 2):
        ins = facts.decode(CodeAddress(pc))
        if (ins is None or ins.id != a.ARM_INS_LDRB or len(ins.operands) != 2
                or ins.operands[0].type != a.ARM_OP_REG
                or ins.operands[1].type != a.ARM_OP_MEM
                or ins.operands[1].mem.index or ins.operands[1].mem.disp != 4):
            continue
        destination = ins.operands[0].reg - a.ARM_REG_R0
        base = ins.operands[1].mem.base - a.ARM_REG_R0
        if not 0 <= destination <= 7 or not 0 <= base <= 7:
            continue
        literal = facts.thumb_literal_value(pc - 2, base)
        temporary = _word(image, pc + 2) & 7
        masked = tuple(_word(image, pc + offset) for offset in (2, 4, 6)) == (
            0x0700 | destination << 3 | temporary,
            0x0f00 | temporary << 3 | temporary, 0x280f | temporary << 8)
        if literal != address - 4 or not masked:
            if advanced_reads is None:
                from .direct_sense_rows import _direct_reads
                function = facts.function(CodeAddress(entry), budget=2048)
                advanced_reads = (_direct_reads(facts, function, address)
                                  if function.complete and not function.unresolved else ())
            if pc not in advanced_reads:
                continue
        proof = _clear_outputs(image, facts.thumb_call_target(pc - 6), masks,
            byte_memory=byte_memory, byte_ports=_PORTS)
        if proof is None:
            # One-bank scanners clear and commit their shadow inline.
            for start in range(max(entry, pc - 80), pc - 2, 2):
                if facts.thumb_call_target(start) is None:
                    continue
                initial = _entry_values(image, entry, start)
                if initial is None:
                    continue
                result = _row_outputs(image, start, pc, initial, -0x10000, 0,
                    byte_memory=byte_memory, byte_ports=_PORTS)
                if result is not None and all(port in result[0] and result[0][port].zero & mask == mask
                                              for port, mask in masks):
                    proof = result[1]
                    break
        if proof is not None:
            candidates.append((pc, proof))
    return candidates[0] if len(candidates) == 1 else None


def _status_inputs(image, profile, config):
    """Two GPIO contacts feed the matrix candidate filter without its table."""
    from .matrix.sideband import DIRECT_MATRIX_TAIL
    if (profile.get('grammar') != GRAMMAR or profile.get('rows') != 6
            or profile.get('columns') != 4 or profile.get('sense_address') != 0x03000694
            or type(profile.get('presence_site')) is not int or type(profile.get('sense_site')) is not int):
        return None
    push = _thumb_function_start(image, profile['presence_site'])
    if push is None or _word(image, push) != 0xb5f0:
        return None
    entry = push - 2
    required = {4: 0x7900, 6: 0x2800, 8: 0xd000, 12: 0x2104,
        22: 0x2700, 24: 0x7930, 26: 0x0940, 30: 0x2751,
        36: 0x79a0, 38: 0x2800, 44: 0x3820, 46: 0x7800,
        48: 0x0940, 52: 0x2787}
    if any(_word(image, entry + offset) != value for offset, value in required.items()):
        return None
    branches = ((28, 0xd200, 34), (40, 0xd000, 56), (50, 0xd200, 56))
    if any(_word(image, entry + at) & 0xff00 != condition
           or set(_thumb_successors(image, entry + at, len(image))) != {entry + at + 2, entry + target}
           for at, condition, target in branches):
        return None
    joins = [_thumb_successors(image, entry + offset, len(image)) for offset in (32, 54)]
    if any(_word(image, entry + offset) & 0xf800 != 0xe000 for offset in (32, 54)):
        return None
    if len(joins[0]) != 1 or joins[0] != joins[1]:
        return None
    join = joins[0][0]
    if not profile['sense_site'] < join < entry + 0x400:
        return None
    facts = facts_for(image)
    state = facts.thumb_literal_value(entry, 0)
    if (state is None or not config.ram_base <= state <= config.ram_base + config.ram_size - 24
            or facts.thumb_literal_value(entry + 20, 6) != 0x03000690
            or facts.thumb_literal_value(entry + 34, 4) != state
            or facts.thumb_literal_value(entry + 42, 0) != 0x03000690
            or facts.thumb_literal_value(join, 0) != state):
        return None
    tail = DIRECT_MATRIX_TAIL.match(image, profile['sense_site'] - 2)
    event_load = profile['sense_site'] + 22
    if tail is None or _word(image, event_load) != 0x5d07:
        return None
    if any(_word(image, join + offset) != value for offset, value in
           ((2, 0x7882), (4, 0x2a01), (8, 0x2100), (10, 0x2a02), (14, 0x2a03), (18, 0x2f00))):
        return None
    candidate = set(_thumb_successors(image, join + 6, len(image))) - {join + 8}
    if (_word(image, join + 6) & 0xff00 != 0xd000 or len(candidate) != 1
            or not join < next(iter(candidate)) < entry + 0x400
            or _word(image, next(iter(candidate))) != 0x70c7):
        return None
    candidate = next(iter(candidate))
    stable = set(_thumb_successors(image, join + 12, len(image))) - {join + 14}
    released = set(_thumb_successors(image, join + 20, len(image))) - {join + 22}
    if (len(stable) != 1 or len(released) != 1
            or _word(image, join + 12) & 0xff00 != 0xd000
            or _word(image, join + 20) & 0xff00 != 0xd000):
        return None
    stable, released = next(iter(stable)), next(iter(released))
    shapes = ((candidate, ((2, 0x2f00), (6, 0x2102), (8, 0x7081))),
              (stable, ((0, 0x78c2), (2, 0x4297), (6, 0x2103), (8, 0x7081), (10, 0x1c38))),
              (released, ((0, 0x70c1), (2, 0x2201), (4, 0x7082), (6, 0x20ff))))
    if any(not join < pc < entry + 0x400 or any(_word(image, pc + offset) != value
           for offset, value in words) for pc, words in shapes):
        return None
    epilogue = candidate + 10
    if tuple(_word(image, epilogue + offset) for offset in (0, 2, 4)) != (0xbcf0, 0xbc08, 0x4718):
        return None
    mismatch = stable + 18
    if any(_word(image, mismatch + offset) != value for offset, value in
           ((0, 0x70c7), (2, 0x2f00), (6, 0x2201), (8, 0x7082), (10, 0x70c1))):
        return None
    if (set(_thumb_successors(image, stable + 4, len(image))) != {stable + 6, mismatch}
            or _word(image, stable + 4) & 0xff00 != 0xd100
            or set(_thumb_successors(image, mismatch + 4, len(image))) != {mismatch + 6, epilogue}
            or _word(image, mismatch + 4) & 0xff00 != 0xd100):
        return None
    idle = set(_thumb_successors(image, candidate + 4, len(image))) - {candidate + 6}
    if _word(image, candidate + 4) & 0xff00 != 0xd000 or len(idle) != 1:
        return None
    for pc, target in ((entry + 10, epilogue), (join + 22, epilogue),
                       (stable + 16, epilogue), (released + 12, next(iter(idle)))):
        if (_word(image, pc) & 0xf800 != 0xe000
                or _thumb_successors(image, pc, len(image)) != (target,)):
            return None
    forwarder = facts.thumb_call_target(stable + 12)
    if forwarder is None or facts.thumb_call_target(released + 8) != forwarder:
        return None
    literals = [facts.literal(CodeAddress(pc)) for pc in (entry, entry + 20, entry + 34, entry + 42, join)]
    if any(literal is None for literal in literals):
        return None
    source = 'byte-status-candidate-inputs-v1'
    return {'function': entry, 'event_load_site': event_load, 'event_register': 7,
        'sideband_input': {'register': 0x03000694, 'register_width': 1, 'mask': 16,
            'polarity': 'active-low', 'semantic_key': 7, 'event': 0x51,
            'release_event': 0xff,
            'physical_identity': 'unverified', 'read_sites': [entry + 24], 'source': source},
        'auxiliary_status': {'address': 0x03000670, 'width': 1, 'mask': 16, 'level': 16,
            'active_level': 0, 'event_codes': [0x87], 'physical_identity': 'unverified',
            'read_sites': [entry + 46], 'software_gate': {'address': state + 6, 'width': 1, 'nonzero': True},
            'source': source},
        'debounce': {'press_equal_scans': 2, 'release_equal_scans': 1,
            'state_address': state + 2, 'candidate_address': state + 3,
            'disabled_address': state + 4, 'forwarder': forwarder,
            'scope': 'candidate filter; original startup and callback guards retained'},
        'status_input_contract': {'grammar': source, 'state': state, 'filter_join': join,
            'dependencies': sorted({(entry, 56), (join, 24), (candidate, 16),
                                    (stable, 18), (mismatch, 12), (released, 14),
                                    (tail.start(), tail.end() - tail.start()),
                                    *((literal.pool, 4) for literal in literals)})}}


def _phase_navigation(codes):
    """Name the seven-row keys only when the table holds the whole set once."""
    if codes is None or any(codes.count(event) != 1 for event in
                            (*_PHASE_NAVIGATION.values(), 0x50, 0x52, *b"123456789*0#")):
        return {}
    return dict(_PHASE_NAVIGATION)


def find_byte_row_scanners(image, config):
    facts = facts_for(image)
    found = []
    for match in re.finditer(rb"\x00\x79\x00\x07\x00\x0f\x0f\x28", image):
        sense = match.start()
        if sense & 1:
            continue
        literal = facts.thumb_literal_value(sense - 2, 0)
        if literal is None or literal + 4 != 0x03000694:
            continue
        scan = _scan_loop(image, sense) or _electrical_loop(image, sense)
        if scan is None:
            continue
        row, slot, rows, end, finish, loop, event_load, events_at, lookup_dependencies = scan
        if slot is not None or rows != 6:
            continue
        entry = _thumb_function_start(image, loop)
        initial = _entry_values(image, entry, loop)
        if initial is None or initial.get(a.ARM_REG_R0 + row, _Bits()).value() != 0:
            continue
        table, copy = _copied_rows(image, loop, sense, row, config)
        if table is False:
            continue
        shadows = _ram_literals(image, entry, sense, config)
        if table is not None:
            shadows = {address for address in shadows if not table <= address < table + 6}
        byte_memory = tuple((address, 1) for address in sorted(shadows))
        outputs, dependencies, ram_dependencies = [], set(lookup_dependencies), set()
        used_shadows = set()
        dependencies.update((prefix_literal.pool, 4) for pc in range(entry, loop, 2)
                            if (prefix_literal := facts.literal(CodeAddress(pc))) is not None)
        for index in range(6):
            registers = dict(initial)
            registers[a.ARM_REG_R0 + row] = _Bits.constant(index)
            result = _row_outputs(image, loop, sense, registers, -0x10000, 0,
                byte_memory=byte_memory, byte_ports=_PORTS, capture_memory=True,
                preserved_registers={a.ARM_REG_R0 + row: index},
                copied_row=None if copy is None else (None, copy.source, copy.target, copy.size),
                ram_dependencies=ram_dependencies)
            if result is None:
                break
            outputs.append(result[0])
            dependencies.update(result[1]); used_shadows.update(result[2])
        if len(outputs) != 6:
            continue
        wiring = _row_wires(outputs)
        if wiring is None:
            continue
        ports, order = wiring
        presence = _presence(image, entry, loop, literal + 4, ports, byte_memory)
        if presence is None:
            continue
        from .byte_phase import phase_row_wiring
        phase = phase_row_wiring(image, entry, loop, sense, finish, row, initial,
                                 outputs, byte_memory, _PORTS, presence[0])
        if phase is False:
            continue
        phase_codes = None
        if phase is not None:
            wiring = _row_wires(phase[0])
            if wiring is None:
                continue
            ports, order = wiring
            presence = _presence(image, entry, loop, literal + 4, ports, byte_memory)
            if presence is None:
                continue
            rows = 7
            events_at = None
            table = phase[3]
            if 28 <= table <= min(len(image), config.flash_size) - 16:
                indices = [image[table + raw] for raw in (14, 13, 11, 7)]
                if sorted(indices) == list(range(4)):
                    phase_codes = [image[table - 28 + column * 7 + index]
                                   for column in indices for index in range(7)]
                    events_at, event_load = table - 28, sense + 22
                    dependencies.add((table - 28, 44))
            dependencies.update(phase[2])
            used_shadows.update(phase[4])
        dependencies.update(presence[1])
        dependencies.add((entry, finish - entry))
        if events_at is not None:
            dependencies.add((events_at, 24))
        if copy is not None:
            dependencies.update(copy.evidence)
            if any(copy.source_address(address, size) is None for address, size in ram_dependencies):
                continue
        navigation = _phase_navigation(phase_codes)
        found.append({"grammar": PHASE_GRAMMAR if phase is not None else GRAMMAR, "rows": rows, "columns": 4,
            **({"phase_sense_site": phase[1], "read_sites": [presence[0], sense, phase[1]]} if phase is not None else {}),
            "sense_address": literal + 4, "presence_site": presence[0], "sense_site": sense,
            **({"event_load_site": event_load, "event_register": _word(image, event_load) & 7,
                "event_table": events_at, "event_codes": phase_codes if phase_codes is not None else list(image[events_at:events_at + 24])}
               if events_at is not None else {"key_table_status": "not-source-closed"}),
            **({"navigation_events": navigation} if navigation else {}),
            "labels_verified": bool(navigation) or phase is None and events_at is not None and all(image[events_at:events_at + 24].count(event) == 1 for event in b"123456789*0#"),
            "row_ports": [port for port, _ in ports], "row_masks": [mask for _, mask in ports],
            "row_wire_order": order, "row_loop": loop, "no_key": 15, "row_active_level": 0,
            "single_key_column_sense": [14, 13, 11, 7],
            "dependencies": sorted(dependencies), "ram_dependencies": sorted(ram_dependencies),
            "byte_shadows": sorted(used_shadows)})
    if not found and getattr(config, 'load_address', None) == 0:
        from .matrix import find_direct_matrix_scanners
        for profile in find_direct_matrix_scanners(image):
            if (profile.get('grammar') != 'direct-low-nibble-6-row-v1'
                    or not profile.get('row_ports')):
                continue
            setup = profile.get('presence_site', profile.get('row_init'))
            if type(setup) is not int or not 0 <= setup < profile['sense_site']:
                continue
            found.append({**profile, 'grammar': GRAMMAR,
                'row_setup_site': setup, 'row_loop': profile['row_loop_start'],
                'sense_address': profile['register'], 'sense_site': profile['sense_site'] + 2,
                'dependencies': sorted(set(profile['row_wiring_dependencies']) | {
                    (profile['function'], profile['sense_site'] + 26 - profile['function']),
                    (profile['event_table'], 24), (profile['column_table'], 16)})})
    for profile in found:
        contacts = _status_inputs(image, profile, config)
        if contacts is None and profile['grammar'] == PHASE_GRAMMAR:
            from .byte_phase import phase_status_input
            contacts = phase_status_input(image, _thumb_function_start(image, profile['presence_site']), config)
        elif contacts is None:
            contacts = end_key_contact(image, profile)
        if contacts is not None:
            profile.update(contacts)
            contract = contacts.get('status_input_contract', contacts.get('sideband_input_contract'))
            profile['dependencies'] = sorted(set(profile['dependencies']) |
                set(contract['dependencies']))
    return found


def byte_row_property(image, config, *, status_descriptor_claimed=False):
    if status_descriptor_claimed or getattr(config, "load_address", None) != 0:
        return None, None
    profiles = find_byte_row_scanners(image, config)
    if len(profiles) != 1:
        return None, None
    profile = profiles[0]
    if any(not 0 <= at <= min(len(image), config.flash_size) - size
           for at, size in profile["dependencies"]):
        return None, None
    if any(not config.ram_base <= address < config.ram_base + config.ram_size
           for address in profile.get("byte_shadows", ())):
        return None, None
    status = getattr(config, "board_status_input", None)
    if status is not None and status.address == profile["sense_address"]:
        # The one-bank model computes the same electrical plane at every read.
        # A separately detected high-idle column therefore needs one owner.
        if (len(profile["row_ports"]) != 1 or type(status.mask) is not int
                or not 0 < status.mask <= 15 or status.default != status.mask):
            return None, None
        profile["shared_released_column"] = {
            "address": status.address, "mask": status.mask, "default": status.default}
    elif status is not None and status.address in profile["row_ports"]:
        return None, None
    # Physical GPIO levels do not require a global presence scan. For a
    # direct unconditional loop, its proved row initialization is the setup anchor.
    fields = [profile["sense_address"]]
    for port, mask in zip(profile["row_ports"], profile["row_masks"]):
        fields.extend((port, mask))
    fields.extend([0, 0] * (3 - len(profile["row_ports"])))
    return "matrix-gpio=" + ":".join(f"{value:x}" for value in fields), profile


def direct_row_wiring_from_profile(image, config, direct, *, status_descriptor_claimed=False):
    """Join a reset-owned byte row map to its exact direct event lookup."""
    if (direct.get('grammar') != 'direct-low-nibble-6-row-v1'
            or getattr(config, 'load_address', None) != 0):
        return None
    value, wiring = byte_row_property(image, config,
        status_descriptor_claimed=status_descriptor_claimed)
    if value is None or wiring is None:
        return None
    pairs = [('row_loop', 'row_loop_start'), ('sense_address', 'register'),
             ('event_table', 'event_table'), ('event_codes', 'event_codes'),
             ('rows', 'rows'), ('columns', 'columns'), ('no_key', 'no_key')]
    if (wiring['sense_site'] != direct.get('sense_site', -2) + 2
            or any(wiring.get(left) != direct.get(right) for left, right in pairs)):
        return None
    if any(key in direct and direct[key] != wiring[key]
           for key in ('row_ports', 'row_masks', 'row_wire_order')):
        return None
    return {'row_gpio_property': None if wiring.get('shared_released_column') else value,
            **{key: wiring[key] for key in
               ('row_ports', 'row_masks', 'row_wire_order', 'byte_shadows')},
            'row_active_level': 0,
            'row_wiring_dependencies': wiring['dependencies'],
            **{key: wiring[key] for key in ('sideband_input', 'auxiliary_status', 'status_input_contract', 'debounce')
               if key in wiring}}
