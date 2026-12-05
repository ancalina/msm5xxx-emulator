"""A seventh GPIO row selected after a six-row byte scan."""
from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_successors
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .row_execution import _Bits, _irq, _row_outputs, _word


def phase_row_wiring(image, entry, loop, sense, finish, row, initial,
                     outputs, byte_memory, byte_ports, presence):
    # shortcut: one column*7+6 tail phase; upgrade for multiple tail phases or
    # another source-proved column-index calculation.
    from .byte_rows import _entry_values
    facts = facts_for(image)
    common = (0x5c08, 0x00c3, 0x1a18, 0x391c, 0x1840)
    def table_at(site):
        if tuple(_word(image, site + offset) for offset in (12, 14, 16, 18, 20)) != common:
            return None
        return facts.thumb_literal_value(site + 10, 1)
    table = table_at(sense)
    if table is None:
        return None
    function = facts.function(CodeAddress(entry), budget=4096)
    if not function.complete:
        return False
    phases = [site.address for site in function.instructions
              if site.address >= finish and image[site.address:site.address + 8] ==
              bytes.fromhex('00790007000f0f28') and
              facts.thumb_literal_value(site.address - 2, 0) ==
              facts.thumb_literal_value(sense - 2, 0) and table_at(site.address) == table]
    if not phases:
        return None
    if len(phases) != 1:
        return False
    extra = phases[0]
    if (_word(image, sense + 22) != 0x5c07 | row << 6
            or _word(image, extra + 22) != 0x7987):
        return False
    skipped = [target for target in _thumb_successors(image, extra + 8, len(image))
               if target != extra + 10]
    if (_word(image, extra + 8) & 0xff00 != 0xd000 or len(skipped) != 1
            or skipped[0] < extra + 24 or row == 7):
        return False
    temporary = _word(image, presence + 2) & 7
    register = a.ARM_REG_R0 + temporary
    if (temporary not in (4, 5, 6) or temporary == row
            or facts.reaching_definitions(function, CodeAddress(loop), register) !=
            (CodeAddress(presence + 4),)):
        return False
    guards = []
    for pc in range(presence + 8, loop - 2, 2):
        if (_word(image, pc) != 0x2f00 or _word(image, pc + 2) & 0xff00 != 0xd100
                or not function.dominates(CodeAddress(pc), CodeAddress(loop))):
            continue
        destinations = [target for target in _thumb_successors(image, pc + 2, len(image))
                        if target != pc + 4]
        if len(destinations) != 1:
            continue
        tail = facts.function(CodeAddress(destinations[0]), budget=4096)
        if (tail.complete and CodeAddress(loop) not in tail.instructions
                and facts.reaching_definitions(function, CodeAddress(pc), a.ARM_REG_R7) ==
                facts.reaching_definitions(function, CodeAddress(loop), a.ARM_REG_R7)):
            guards.append(pc)
    if not guards:
        return False
    dependencies = {(entry, max(site.address + facts.decode(site).size
                                for site in function.instructions) - entry)}
    extra_outputs = None
    shadows = set()
    for raw in (14, 13, 11, 7):
        seeds = {register: _Bits.constant(raw), a.ARM_REG_R7: _Bits.constant(0)}
        final = _row_outputs(image, finish, extra, seeds, -0x10000, 0,
            byte_memory=byte_memory, byte_ports=byte_ports, capture_memory=True,
            preserved_registers={register: raw, a.ARM_REG_R7: 0})
        if final is None or extra_outputs is not None and final[0] != extra_outputs:
            return False
        extra_outputs = final[0]
        dependencies.update(final[1])
        shadows.update(final[2])
        for index in range(6):
            seeds.update(initial)
            seeds.update({register: _Bits.constant(raw), a.ARM_REG_R7: _Bits.constant(0),
                          a.ARM_REG_R0 + row: _Bits.constant(index)})
            normal = _row_outputs(image, loop, sense, seeds, -0x10000, 0,
                byte_memory=byte_memory, byte_ports=byte_ports,
                preserved_registers={register: raw, a.ARM_REG_R7: 0, a.ARM_REG_R0 + row: index})
            if normal is None or normal[0] != outputs[index]:
                return False
            dependencies.update(normal[1])
    results = []
    for start in range(max(entry, loop - 96), loop, 2):
        if _irq(image, facts.thumb_call_target(start)) is None:
            continue
        values = _entry_values(image, entry, start)
        if values is None:
            continue
        prelude = _row_outputs(image, start, loop, values, -0x10000, 0,
            byte_memory=byte_memory, byte_ports=byte_ports, capture_memory=True)
        if prelude is None or not prelude[0]:
            continue
        added = [(port, prelude[0][port].one & value.zero)
                 for port, value in extra_outputs.items() if port in prelude[0]]
        if sum(mask.bit_count() for port, mask in added) != 1:
            continue
        combined = [{**prelude[0], **value} for value in outputs] + [extra_outputs]
        dependencies.update(prelude[1])
        shadows.update(prelude[2])
        result = (combined, extra, sorted(dependencies))
        if result not in results:
            results.append(result)
    if len(results) != 1:
        return False
    for site in (sense + 10, extra + 10):
        literal = facts.literal(CodeAddress(site))
        dependencies.add((literal.pool, 4))
    return results[0][0], extra, sorted(dependencies), table, sorted(shadows)


def phase_status_input(image, entry, config):
    """Keep GPIO694 bit4 outside the seven-row matrix and its column mask."""
    from msm5xxx_emulator.detection.fact_bodies import match_thumb_contract
    required = {0: 0xb5f0, 4: 0x7b80, 6: 0x2800, 12: 0x7940,
                14: 0x2800, 20: 0x2104, 26: 0x2700, 30: 0x7928,
                32: 0x0940, 36: 0x2751}
    if any(_word(image, entry + offset) != value for offset, value in required.items()):
        return None
    facts = facts_for(image)
    if (facts.thumb_literal_value(entry + 28, 5) != 0x03000690
            or facts.thumb_call_target(entry + 22) is None
            or any(_word(image, entry + offset) & 0xff00 != 0xd100 for offset in (8, 16))
            or _word(image, entry + 34) & 0xff00 != 0xd200
            or set(_thumb_successors(image, entry + 34, len(image))) != {entry + 36, entry + 40}):
        return None
    function = facts.function(CodeAddress(entry), budget=4096)
    if not function.complete:
        return None
    join, visited = entry + 38, set()
    while _word(image, join) & 0xf800 == 0xe000:
        if join in visited or CodeAddress(join) not in function.instructions:
            return None
        visited.add(join)
        destinations = _thumb_successors(image, join, len(image))
        if len(destinations) != 1:
            return None
        join = destinations[0]
    if CodeAddress(join) not in function.instructions:
        return None
    body = match_thumb_contract(image, join, {
        'size': 88, 'sha256': 'a1d4fd8662a33910f2e413b833cdea2beb61e1067cfd6064dd3951d70088d529',
        'calls': [30, 60, 82], 'literals': {0: 0, 78: 0}}, len(image), facts=facts)
    if body is None or body['calls'][30] != body['calls'][60]:
        return None
    state, owner = body['literals'][0], body['literals'][78]
    if (not config.ram_base <= state <= config.ram_base + config.ram_size - 16
            or not config.ram_base <= owner <= config.ram_base + config.ram_size - 12
            or facts.thumb_literal_value(entry + 2, 0) != state
            or facts.thumb_literal_value(entry + 18, 0) != owner):
        return None
    # The contract retains mode 1/2/3, candidate +13, and the original guarded
    # press/release calls; code 0 never promotes a candidate.
    dependencies = {(entry, 40), (join, 88)} | {(site, 2) for site in visited}
    dependencies.update((start, end - start) for start, end in body['pools'])
    for offset in (2, 10, 18, 28):
        literal = facts.literal(CodeAddress(entry + offset))
        if literal is None:
            return None
        dependencies.add((literal.pool, 4))
    return {'function': entry, 'event_sink': body['calls'][60],
        'sideband_input': {'register': 0x03000694, 'register_width': 1,
            'mask': 16, 'polarity': 'active-low', 'event': 0x51,
            'physical_identity': 'unverified', 'read_sites': [entry + 30],
            'press_callsite': join + 60, 'release_callsite': join + 30,
            'release_event': 0xff, 'event_sink': body['calls'][60]},
        'debounce': {'press_equal_scans': 2, 'release_equal_scans': 1,
            'state_address': state + 12, 'candidate_address': state + 13,
            'no_key_event': 0, 'release_event': 0xff,
            'scope': 'source candidate filter; original disabled and call guards retained'},
        'sideband_input_contract': {'grammar': 'byte-seven-row-bit4-filter-v1',
            'dependencies': sorted(dependencies)}}
