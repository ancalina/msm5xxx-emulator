"""A separate GPIO switch used by the scanner's key acceptance filter."""
import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start, _thumb_successors
from msm5xxx_emulator.detection.fact_bodies import match_thumb_contract
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .contact_paths import queue_stores_argument
from .source_flow import closed_input_region

GRAMMAR = 'table-matrix-switch-v1'
_LITERALS = {0: 0, 18: 1, 26: 3, 32: 3, 50: 3, 52: 5,
             54: 6, 96: 0, 102: 0, 166: 0, 174: 0}
# Body, calls/literals, descriptor literal, state literal/field, GPIO read,
# and original enqueue call offsets. The enabled-state guard remains in code.
_CONTRACTS = (
    (188, '8bd4bf70d134ec7c39ee008b535bbdbf59ebd25dab22f475723f340da0c44cfc',
     (106, 112, 162), _LITERALS, 0, 18, 8, 6, (112, 162)),
    (188, 'dad5de77583d0388ad0324baa2c5867b4d65baa989448c08e6c3520b175c6900',
     (106, 112, 162), _LITERALS, 0, 18, 8, 6, (112, 162)),
    (156, 'd7a6355a4c701c0757d98a1514bf039e074e9cbeedd20b88e4e6223450c11599',
     (138, 144), {0: 0, 26: 1, 28: 2, 30: 5, 46: 0, 104: 0}, 0, 30, 8, 6, (144,)),
    (182, '7748ee01d67725a2158edbf57f8804abff3c90c42d79662bb58ed5fd750c1fea',
     (92, 104, 150, 154, 160), {0: 2, 16: 0, 36: 0, 42: 0, 52: 0,
                              96: 0, 164: 0, 172: 0}, 16, 0, 12, 20, (104, 160)),
)


def _record_switch_input(image, profile, config):
    """A separate bit-two qualifier enqueues high/low events after equal samples."""
    from .row_clear import _irq
    bound = min(len(image), config.flash_size)
    rom = profile.get('descriptor_source')
    if type(rom) is not int or not 0 <= rom <= bound - 0x48:
        return None
    address = struct.unpack_from('<I', image, rom + 0x14)[0]
    if address != 0x03000664 or any(port == address and mask & 4 for port, mask in
            zip(profile.get('row_ports', ()), profile.get('row_masks', ()))):
        return None
    facts = facts_for(image)
    presence = profile['presence_site']
    entry = _thumb_function_start(image, presence)
    stops = {presence}
    for pc in range(entry, presence, 2):
        word = int.from_bytes(image[pc:pc + 2], 'little')
        if word & 0xf800 == 0xe000 or word & 0xf000 == 0xd000:
            stops.update(target for target in _thumb_successors(image, pc, bound)
                         if not entry <= target < presence)
    region = closed_input_region(image, entry, tuple(sorted(stops)), budget=2048)
    if region is None:
        return None
    found = []
    for site, target in region.calls:
        if not region.dominates(site, CodeAddress(presence)):
            continue
        body = match_thumb_contract(image, target.address, dict(size=118,
            sha256='ec93a270b51517f18f04dfdc7a5722c768842b8e34af098cad9d9b9336b640b9',
            calls=(0x3c, 0x58, 0x5e, 0x66, 0x6e),
            literals={0: 1, 0xc: 2, 0x4c: 0, 0x6c: 0}), bound, facts=facts)
        if body is None or body['literals'][0] != profile['descriptor']:
            continue
        state = body['literals'][0xc]
        if any(not config.ram_base <= value <= config.ram_base + config.ram_size - size
               or value < profile['descriptor'] + 0x48 and profile['descriptor'] < value + size
               for value, size in ((state, 0x14), (body['literals'][0x4c], 1),
                                   (body['literals'][0x6c], 16))):
            continue
        sink = body['calls'][0x58]
        lock = _irq(image, body['calls'][0x3c])
        unlock = _irq(image, body['calls'][0x66])
        queued = queue_stores_argument(image, sink, config)
        if (sink != body['calls'][0x5e] or not lock or not unlock or not queued
                or body['calls'][0x3c] == body['calls'][0x66]):
            continue
        dependencies = {(entry, presence + 2 - entry), (target.address, 118),
                        (rom, 0x48), *lock, *unlock, *queued}
        dependencies.update((start, end - start) for start, end in body['pools'])
        if any(not 0 <= at <= bound - size for at, size in dependencies):
            continue
        switch = dict(address=address, mask=4, default=0, active_level=1,
            width=1, physical_identity='unverified', high_event=0xc8, low_event=0xff,
            high_equal_scans=4, low_equal_scans=4,
            cadence_scope='changed sample then three equal samples; original guards retained',
            event_sink=sink, read_sites=[target.address + 8], function=target.address,
            source='rom-row-bit2-switch-v1', dependencies=sorted(dependencies))
        owner = facts.function(CodeAddress(entry), budget=4096)
        calls = [call.address for call, callee in owner.calls
                 if call.address > profile.get('sense_site', presence) and callee.address == sink]
        if owner.complete and not owner.unresolved and not owner.truncated and calls:
            spans = {(pc.address, facts.decode(pc).size) for pc in owner.instructions}
            spans.update((literal.pool, 4) for literal in owner.literals)
            if all(0 <= at <= bound - size for at, size in spans):
                switch['matrix_event_sink_sites'] = sorted(calls)
                switch['dependencies'] = sorted(dependencies | spans)
        found.append(switch)
    return found[0] if len(found) == 1 else None


def matrix_switch_input(image, profile, config):
    # shortcut: these closed descriptor-bound qualifiers only; upgrade for
    # another source-proved helper before admitting its physical input.
    if profile.get('grammar') != 'table-row-halfword-seven-v1':
        return None
    if profile.get('wire_registers') is not None:
        return _record_switch_input(image, profile, config)
    bound = min(len(image), config.flash_size)
    rom = profile.get('descriptor_source')
    if type(rom) is not int or not 0 <= rom <= bound - 0x38:
        return None
    address = struct.unpack_from('<I', image, rom + 0x24)[0]
    if address not in (0x03000668, 0x03000728):
        return None
    if any(port == address and mask & 2 for port, mask in
           zip(profile.get('row_ports', ()), profile.get('row_masks', ()))):
        return None
    facts = facts_for(image)
    presence = profile['presence_site']
    entry = _thumb_function_start(image, presence)
    stops = {presence}
    for pc in range(entry, presence, 2):
        word = int.from_bytes(image[pc:pc + 2], 'little')
        if word & 0xf800 == 0xe000 or word & 0xf000 == 0xd000:
            stops.update(target for target in _thumb_successors(image, pc, bound)
                         if not entry <= target < presence)
    region = closed_input_region(image, entry, tuple(sorted(stops)))
    if region is None:
        return None
    owner = facts.function(CodeAddress(entry), budget=4096)
    found = []
    for site, target in region.calls:
        if not region.dominates(site, CodeAddress(presence)):
            continue
        for size, digest, calls, literals, descriptor_offset, state_offset, field, read, sinks in _CONTRACTS:
            body = match_thumb_contract(image, target.address, dict(
                size=size, sha256=digest, calls=calls, literals=literals), bound,
                facts=facts)
            if body is None or body['literals'][descriptor_offset] != profile['descriptor']:
                continue
            if any(not config.ram_base <= value <= config.ram_base + config.ram_size - 0x30
                   for value in body['literals'].values()):
                continue
            state = body['literals'][state_offset]
            sink = body['calls'][sinks[0]]
            if (any(body['calls'][offset] != sink for offset in sinks)
                    or not any(pc.address > presence and callee.address == sink
                               for pc, callee in owner.calls)):
                continue
            queued = queue_stores_argument(image, sink, config)
            consumer = facts.function(CodeAddress(sink), budget=1024)
            if (not queued or not consumer.complete or not any(
                    access.operation == 'read' and access.width == 1
                    and access.address == state + field for access in consumer.accesses)):
                continue
            dependencies = {(entry, presence + 2 - entry), (target.address, size),
                            (rom, 0x38), *queued}
            dependencies.update((start, end - start) for start, end in body['pools'])
            found.append(dict(address=address, mask=2, default=2, active_level=1,
                width=1, physical_identity='unverified', high_event=0x5f, low_event=0x60,
                high_equal_scans=1, low_equal_scans=2,
                cadence_scope='counter starts released; original software guards retained',
                filter_field=state + field, event_sink=sink,
                read_sites=[target.address + read], function=target.address,
                source=GRAMMAR, dependencies=sorted(dependencies)))
    return found[0] if len(found) == 1 else None
