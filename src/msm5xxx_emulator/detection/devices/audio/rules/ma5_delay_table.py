"""MA5 packet producers whose byte ports wait through a table of delay values."""
from __future__ import annotations

import re
import struct
from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue, facts_for
from .accesses import _MMIO_MIN, _MMIO_MAX
from .ma5_strobe import _dependencies

_FIRST_BANK = re.compile(rb'\xc0[\x20-\x27]')  # movs rN, #0xc0
_ARGUMENT = SymbolicValue.arg(0)


def _function(image, entry, budget=128):
    region = facts_for(image).function(CodeAddress(entry), budget=budget, stop_at_initial_return=True,
        symbolic_registers={a.ARM_REG_R0: _ARGUMENT})
    if not region.complete or any(target.isa != 'thumb' for _, target in region.calls):
        return None
    return region


def _verified_reader(image, entry):
    """Return the register reader of a loop pair over C0-CF == 60 and D0-DF == 3C."""
    region = _function(image, entry, 64)
    if region is None or len(region.calls) != 2 or len({target for _, target in region.calls}) != 1:
        return None
    compares = {}
    for pc in region.instructions:
        op = struct.unpack_from('<H', image, pc.address)[0]
        if op & 0xf800 == 0x2800:
            compares.setdefault(op & 0xff, []).append((pc.address, op >> 8 & 7))
    if any(len(compares.get(value, ())) != 1 for value in (0x60, 0xd0, 0x3c, 0xe0)):
        return None
    (first, value1), (end1, index1) = compares[0x60][0], compares[0xd0][0]
    (second, value2), (end2, index2) = compares[0x3c][0], compares[0xe0][0]
    call1, call2 = sorted(site.address for site, _ in region.calls)
    if (value1 or value2 or not index1 or index1 != index2
            or not entry < call1 < first < end1 < call2 < second < end2):
        return None
    loops = region.back_edges
    if (end1 + 2 not in {source for source, target in loops if entry < target <= call1}
            or end2 + 2 not in {source for source, target in loops if end1 < target <= call2}):
        return None
    return region.calls[0][1].address


def _port(image, entry):
    """Describe a function that touches one MMIO byte port after table-driven delays."""
    facts, region = facts_for(image), _function(image, entry)
    if region is None or region.back_edges or not region.calls:
        return None
    ports = [access for access in region.accesses if _MMIO_MIN <= access.address < _MMIO_MAX]
    delays = {target.address for _, target in region.calls}
    if len(ports) != 1 or ports[0].width != 1 or len(delays) != 1:
        return None
    port, delay = ports[0], delays.pop()
    # An empty stub (bx lr) or a wait that saves LR (push {.., lr}): r4-r7 hold the byte and the port state across both.
    if image[delay:delay + 2] != b'\x70\x47' and image[delay + 1:delay + 2] != b'\xb5':
        return None
    site = port.instruction.address
    if any(not call.address < site for call, _ in region.calls):
        return None
    if port.operation == 'read':
        exits = set(region.instructions) - {source for source, _ in region.control_edges}
        for pc in exits:
            value = facts.register_value(region, pc, a.ARM_REG_R0)
            if (value is None or value.kind != 'load' or value.site != port.instruction
                    or value.width != 1 or value.signed):
                return None
        if not exits:
            return None
    else:
        source = struct.unpack_from('<H', image, site)[0] & 7
        moved = {pc.address for pc in region.instructions
            if struct.unpack_from('<H', image, pc.address)[0] == 0x1c00 | source}  # adds rS, r0, #0
        if len(moved) != 1 or not entry <= min(moved) < site:
            return None
    ram = {(access.address, access.width) for access in region.accesses
        if 0x01000000 <= access.address <= 0x02000000 - access.width}
    if not ram:
        return None
    return {'entry': entry, 'address': port.address, 'kind': port.operation, 'site': site,
        'delay': delay, 'ram': ram, 'nor': _dependencies(facts, region) | {(delay, 2)}}


def _packet_reader(image, entry):
    """Follow bounded wrappers to the reader that sends an address packet and waits."""
    facts, pending, seen = facts_for(image), [(entry, 0)], set()
    while pending:
        at, depth = pending.pop(0)
        if at in seen:
            continue
        seen.add(at)
        region = _function(image, at)
        if region is None:
            continue
        calls = [(site, target.address) for site, target in region.calls]
        reads = [index for index, (_, target) in enumerate(calls)
            if (_port(image, target) or {}).get('kind') == 'read']
        if len(reads) == 1 and reads[0] >= 2:
            index = reads[0]
            (_, dataread), (select_at, select), (wait_at, wait) = calls[index], calls[index - 1], calls[index - 2]
            if (facts.register_value(region, wait_at, a.ARM_REG_R0) == SymbolicValue.const(0x40)
                    and facts.register_value(region, select_at, a.ARM_REG_R0) == SymbolicValue.const(0x41)
                    and calls[0][1] == select
                    and facts.register_value(region, calls[0][0], a.ARM_REG_R0) == SymbolicValue.const(3)):
                return at, select, wait, dataread, [target for _, target in calls[1:index - 2]]
        if depth < 3:
            pending.extend((target, depth + 1) for _, target in calls)
    return None


def _candidate(image, check, verified):
    from . import _transport_clusters
    packet = _packet_reader(image, verified)
    if packet is None:
        return None
    reader, select, wait, dataread, middle = packet
    index, read, waiter = _port(image, select), _port(image, dataread), _function(image, wait)
    if index is None or index['kind'] != 'write' or waiter is None or not waiter.back_edges:
        return None
    statuses = [_port(image, target) for target in {target.address for _, target in waiter.calls}]
    if len(statuses) != 1 or statuses[0] is None:
        return None
    status, stride = statuses[0], read['address'] - index['address']
    # The address and length bytes go through one data writer; the rest re-selects or polls.
    writers = {target for target in middle if (_port(image, target) or {}).get('address') == read['address']}
    if len(writers) != 1:
        return None
    write = _port(image, writers.pop())
    leaves = (index, status, write, read)
    if (stride != 2 or status['address'] != index['address'] or (status['kind'], write['kind']) != ('read', 'write')
            or middle.count(write['entry']) < 3 or len({leaf['delay'] for leaf in leaves}) != 1
            or not set.intersection(*(leaf['ram'] for leaf in leaves))):
        return None
    clusters = [cluster for cluster in _transport_clusters(image) if cluster['base'] == index['address']]
    if len(clusters) != 1 or clusters[0]['data_offset'] != stride:
        return None
    sites = {f'{kind}_{port}': [int(site['offset']) for site in clusters[0]['sites']
                 if site['kind'] == kind and site['port_offset'] == port]
             for kind in ('write', 'read') for port in (0, stride)}
    blocks = sorted(set(clusters[0]['block_write_offsets']))
    if (sites['write_0'] != [index['site']] or sites['read_0'] != [status['site']]
            or sites[f'read_{stride}'] != [read['site']] or not blocks
            or sorted(sites[f'write_{stride}']) != sorted([write['site'], *blocks])
            or sum(map(len, sites.values())) != len(clusters[0]['sites'])):
        return None
    nor = set().union(*(leaf['nor'] for leaf in leaves), {(at, 2) for at in blocks})
    for entry in (check, reader, wait):
        nor |= _dependencies(facts_for(image), _function(image, entry))
    return {'family': 'ma5', 'grammar': 'ma5-readback-v1', 'static_status': 'candidate',
        'reject_reason': None, 'protocol_status': 'temporary-evidence-gated',
        'base': index['address'], 'data_offset': stride, 'sites': sites, 'block_write_offsets': blocks,
        'structural_evidence': {'transport_class': 'delay-table-readback-v1',
            'entries': {'check': check, 'read': reader, 'select': select, 'index': select, 'wait': wait,
                'status': status['entry'], 'write': write['entry'], 'dataread': dataread},
            'default_ranges': [[0xc0, 0xd0, 0x60], [0xd0, 0xe0, 0x3c]]},
        'ram_dependencies': sorted(set().union(*(leaf['ram'] for leaf in leaves))),
        'nor_dependencies': sorted(nor)}


def find_ma5_delay_table_transports(image):
    """Find reset checkers linked down to byte-port accessors with table delays."""
    found = []
    for match in _FIRST_BANK.finditer(image):
        at = match.start()
        window = image[at:at + 0x50]
        if at & 1 or b'\x60\x28' not in window or b'\x3c\x28' not in window:
            continue
        for check in (at - 2, at - 4):
            if check < 0 or struct.unpack_from('<H', image, check)[0] & 0xff00 != 0xb500:
                continue
            verified = _verified_reader(image, check)
            candidate = None if verified is None else _candidate(image, check, verified)
            if candidate is not None:
                found.append(candidate)
            break
    return found
