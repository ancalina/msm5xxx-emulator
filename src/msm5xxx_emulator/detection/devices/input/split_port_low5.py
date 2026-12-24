"""Code-linked six-row low-five scanner and its two timer installer forms."""
from __future__ import annotations
import struct

from msm5xxx_emulator.detection.facts import facts_for, source_prefix
from msm5xxx_emulator.detection.signatures import find_all
from msm5xxx_emulator.detection.fact_patterns import match
from msm5xxx_emulator.detection.devices.input.descriptor import _descriptor_mmio_provenance
from msm5xxx_emulator.detection.devices.input.halfword import interrupt_helper
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS, classify_matrix_event_sink
REQUIRES = {'_legacy_timer_registration_at': ('rex.rules', 'legacy_timer_registration_at')}

_SCANNER_OPS = (
    (0x4, 0x7990), (0x6, 0x2800), (0xe, 0x7800), (0x10, 0x2801),
    (0x22, 0x6b40), (0x24, 0x8800), (0x26, 0x2310), (0x28, 0x4018),
    (0x80, 0x6b60), (0x82, 0x8800), (0x84, 0x0940), (0x86, 0xd201),
    (0x88, 0x2751), (0x90, 0x6b61), (0x92, 0x1c20), (0x94, 0x8809),
    (0x96, 0x06c9), (0x98, 0x0ec9), (0x9a, 0x291f), (0xb8, 0x2c04),
    (0xc0, 0x8db1), (0xc2, 0x231e), (0xc4, 0x4399), (0xc6, 0x1c62),
    (0xc8, 0x2301), (0xca, 0x4093), (0xd6, 0x4311), (0xd8, 0x85b1),
    (0xdc, 0x6a32), (0xde, 0x8011), (0x140, 0x8db1), (0x142, 0x0849),
    (0x144, 0x0049), (0x146, 0x85b1), (0x1a8, 0x8bb1), (0x1aa, 0x2301),
    (0x1ac, 0x039b), (0x1ae, 0x4399), (0x1b0, 0x83b1), (0x1b4, 0x6932),
    (0x1b6, 0x8011), (0x1c0, 0x6b70), (0x1c2, 0x8800), (0x1c4, 0x06c0),
    (0x1c6, 0x0ec0), (0x1c8, 0x281f), (0x1d0, 0x5c08), (0x1d8, 0x2306),
    (0x1dc, 0x4358), (0x1de, 0x391e), (0x1e0, 0x1840),
)


def find_split_port_low5_matrix_scanner(image: bytes, config: object) -> dict[str, object] | None:
    """Recover numeric contacts from the scanner, GPIO descriptor and C80 route."""
    flash = getattr(config, 'flash_size', None)
    candidate = getattr(config, 'rex_static_controller_candidate', None)
    if (getattr(config, 'load_address', None) != 0 or type(flash) is not int or flash <= 0
            or not isinstance(candidate, dict) or candidate.get('accepted') is not True
            or candidate.get('controller_class') != 'legacy-c80-index1e-delta5-controller-candidate-v1'
            or (candidate.get('status'), candidate.get('enable'), candidate.get('mask'))
                != (0x03000c80, 0x03000c94, 0x200)):
        return None
    image = source_prefix(image, flash)
    registration = candidate.get('registration_file_offset')
    callback = candidate.get('callback_file_offset')
    registrar = candidate.get('registrar_file_offset')
    if (any(type(value) is not int for value in (registration, callback, registrar))
            or not 8 <= registration <= len(image) - 6
            or not 0 <= callback <= len(image) - 2 or not 0 <= registrar <= len(image) - 2):
        return None
    facts = facts_for(image)
    if (facts.thumb_literal_value(registration - 8, 1) != 0x030007a0
            or struct.unpack_from('<2H', image, registration - 6) != (0x2002, 0x7008)
            or facts.thumb_literal_value(registration - 2, 1) != callback | 1
            or struct.unpack_from('<H', image, registration)[0] != 0x201e
            or facts.thumb_call_target(registration + 2) != registrar):
        return None
    found = []
    # shortcut: this six-row drive order and these two equivalent installer
    # forms; extend when another code-proven compiler form is available.
    for marker in find_all(image, struct.pack('<2H', 0x7990, 0x2800)):
        start = marker - 4
        if (start < 0 or start & 1 or start + 0x242 > len(image)
                or not match(image, ((start + off, word) for off, word in _SCANNER_OPS))):
            continue
        state = facts.thumb_literal_value(start, 2)
        ram_base, ram_size = getattr(config, 'ram_base', None), getattr(config, 'ram_size', None)
        if (type(ram_base) is not int or type(ram_size) is not int or state is None
                or not ram_base <= state <= ram_base + ram_size - 8
                or struct.unpack_from('<H', image, start + 2)[0] != 0xb5f0):
            continue
        descriptor = facts.thumb_literal_value(start + 0x1e, 0)
        if (descriptor is None or facts.thumb_literal_value(start + 0x7e, 4) != descriptor):
            continue
        provenance = _descriptor_mmio_provenance(image, descriptor)
        if provenance is None or provenance['kind'] != 'validated-scatter':
            continue
        columns_at = facts.thumb_literal_value(start + 0x1cc, 1)
        if (columns_at is None or not 30 <= columns_at <= len(image) - 32
                or facts.thumb_literal_value(start + 0x1da, 1) != columns_at):
            continue
        restore = facts.thumb_call_target(start + 0x8c)
        sink = facts.thumb_call_target(start + 0x23e)
        if (restore is None or sink is None or not 0 <= restore <= len(image) - 0x5a
                or not 0 <= sink <= len(image) - 4
                or facts.thumb_literal_value(restore + 6, 7) != descriptor):
            continue
        restore_ops = ((0, 0xb580), (8, 0x231e), (0xa, 0x8db9), (0xc, 0x4399),
            (0xe, 0x85b9), (0x10, 0x8db9), (0x12, 0x6a3a), (0x14, 0x8011),
            (0x22, 0x8db9), (0x24, 0x0849), (0x26, 0x0049), (0x28, 0x85b9),
            (0x2a, 0x8db9), (0x2c, 0x6a3a), (0x2e, 0x8011), (0x3c, 0x8bb9),
            (0x3e, 0x2301), (0x40, 0x039b), (0x42, 0x4399), (0x44, 0x83b9),
            (0x46, 0x8bb9), (0x48, 0x693a), (0x4a, 0x8011),
            (0x54, 0xbc80), (0x56, 0xbc08), (0x58, 0x4718))
        if not match(image, ((restore + off, word) for off, word in restore_ops)):
            continue
        lock = facts.thumb_call_target(restore + 2)
        unlock = facts.thumb_call_target(restore + 0x1a)
        if (not interrupt_helper(image, lock, False) or not interrupt_helper(image, unlock, True)
                or any(facts.thumb_call_target(restore + off) != lock for off in (0x1e, 0x38))
                or any(facts.thumb_call_target(restore + off) != unlock for off in (0x34, 0x50))):
            continue
        features = classify_matrix_event_sink(image, sink)['features']
        required = {'event_arg_r0_to_r7': 1, 'compare_0xff': 1, 'ring32_lsl27': 4,
                    'ring32_lsr27': 4, 'byte_write_index_store': 3, 'event_store_offset_2': 2}
        if any(len(features.get(name, ())) < count for name, count in required.items()):
            continue
        installers = []
        for literal in facts.literal_references(start | 1):
            at = literal.instruction.address
            if literal.instruction.isa != 'thumb' or facts.thumb_literal_value(at, 1) != start | 1:
                continue
            arguments = _legacy_timer_registration_at(image, start, at)
            if arguments is not None:
                installers.append(('adjusted-timer', arguments['timer_object'], arguments['registrar_file_offset']))
            elif (8 <= at <= len(image) - 8
                    and struct.unpack_from('<4H', image, at - 8) == (0x2201, 0x9200, 0x2319, 0x2219)):
                timer = facts.thumb_literal_value(at + 2, 0)
                target = facts.thumb_call_target(at + 4)
                if timer is not None and target is not None:
                    installers.append(('loaded-timer', timer, target))
        if (len(installers) != 2 or {row[0] for row in installers} != {'adjusted-timer', 'loaded-timer'}
                or installers[0][1:] != installers[1][1:]):
            continue
        timer, timer_registrar = installers[0][1:]
        ram_base, ram_size = getattr(config, 'ram_base', None), getattr(config, 'ram_size', None)
        if (type(ram_base) is not int or type(ram_size) is not int
                or not ram_base <= timer <= ram_base + ram_size - 4
                or not 0 <= timer_registrar <= len(image) - 2):
            continue
        raw = list(image[columns_at - 30:columns_at])
        columns = image[columns_at:columns_at + 32]
        if any(raw.count(event) != 1 for event in ASCII_KEY_EVENTS):
            continue
        try:
            senses = [next(s for s in (30, 29, 27, 23, 15) if columns[s] == col) for col in range(5)]
        except StopIteration:
            continue
        if len(set(senses)) != 5:
            continue
        order = (4, 0, 1, 2, 3, 5)
        events = [raw[column * 6 + row] for column in range(5) for row in order]
        found.append({'grammar': 'lg-descriptor-low5-6x5-raw-v1', 'family': 'split-port-low5-numeric-v1',
            'event_sink_family': 'split-port-low5-numeric-v1', 'function': start, 'descriptor_pointer': descriptor,
            'descriptor_mmio_provenance': provenance['kind'], 'raw_enqueue': sink,
            'event_sink_validation': 'validated-raw-enqueue-callsites', 'rows': 6, 'columns': 5,
            'no_key': 31, 'sense_bits': 5, 'register': 0x0300072c, 'event_codes': events,
            'row_ports': [0x03000728, 0x03000724], 'row_masks': [0x1f, 0x4000],
            'row_order': [1, 2, 3, 4, 0, 5], 'row_wire_order': [1, 2, 3, 4, 0, 5], 'row_active_level': 0,
            'single_key_column_sense': senses, 'provisional_mappings': {bit: {'event': event, 'rule': 'ascii-table-entry'}
            for bit, event in zip(range(11, 23), ASCII_KEY_EVENTS)}})
        if len(found) > 1:
            return None
    return found[0] if found else None
