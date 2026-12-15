"""Source closure for the low-five keypad and copied three-bank IRQ handler."""
from __future__ import annotations
import struct

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.arm import arm_b_target
from msm5xxx_emulator.detection.contracts import fields_match, match_thumb_pattern
from msm5xxx_emulator.detection.facts import facts_for, source_prefix
from msm5xxx_emulator.detection.devices.input.descriptor import _descriptor_mmio_provenance
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS
REQUIRES = {
    'legacy_irq_route_metadata_valid': ('rex.route_metadata', 'legacy_irq_route_metadata_valid'),
    '_legacy_timer_registration_at': ('rex.rules', 'legacy_timer_registration_at'),
    '_legacy_620_vector_copy': ('rex.rules', 'legacy_vector_copy'),
}


# level = *descriptor[1] & 1; post 6 (open) or 8 (closed) and then 0xff, and
# register the pin's edge callback for the opposite level.
_FOLD = bytes.fromhex("004840680088c007c00f1b220049920151180028004f09d04c72062000f000f8ff2000f0"
                      "00f83a1c002109e000204872082000f000f8ff2000f000f83a1c0121002000f000f8")

def sv130_fold_level(image: bytes) -> BoardStatusInput | None:
    """Return the fold contact, open by default, from the display task's start-up."""
    found = []
    cursor = 0
    while (cursor := image.find(_FOLD[2:12], cursor)) >= 0:
        match = match_thumb_pattern(image, cursor - 2, _FOLD, (0x1c, 0x22, 0x32, 0x38, 0x42), ((0, 0), (0x0c, 1), (0x14, 7)))
        if match is not None:
            found.append(match)
        cursor += 2
    if len(found) != 1:
        return None
    calls, literals = found[0]
    if len({calls[at] for at in (0x1c, 0x22, 0x32, 0x38)}) != 1:
        return None
    provenance = _descriptor_mmio_provenance(image, literals[0])
    if provenance is None:
        return None
    return BoardStatusInput(struct.unpack_from("<I", image, provenance["source"] + 4)[0], 1, 1)

def sv130_keypad_source(image: bytes, config: object, profile: dict[str, object] | None) -> bool:
    """Verify the scanner, restore helper, timer and copied vector as one source."""
    image = source_prefix(image, getattr(config, "flash_size", len(image)))
    if (profile is None or getattr(config, 'board_status_input', None) is not None
            or getattr(config, 'load_address', None) != 0
            or not fields_match(profile, (('grammar', 'lg-descriptor-low5-6x5-raw-v1'),
                ('row_order', [0, 1, 2, 3, 4, 5]),
                ('event_sink_validation', 'validated-raw-enqueue-callsites')))):
        return False
    scanner = profile.get('function')
    descriptor = profile.get('descriptor_pointer')
    if (type(scanner) is not int or not 0 <= scanner <= len(image) - 0x170
            or type(descriptor) is not int):
        return False
    provenance = _descriptor_mmio_provenance(image, descriptor)
    if (provenance is None or provenance['kind'] != profile.get('descriptor_mmio_provenance')
            or not 0 <= provenance['source'] <= len(image) - 8
            or struct.unpack_from('<I', image, provenance['source'] + 4)[0] != 0x03000720):
        return False
    events = profile.get('event_codes')
    if not isinstance(events, (list, tuple)) or any(events.count(x) != 1 for x in ASCII_KEY_EVENTS):
        return False
    bridge = profile.get('timer_bridge')
    if (not isinstance(bridge, dict) or bridge.get('scanner') != scanner
            or bridge.get('initial') != 25 or bridge.get('reload') != 25):
        return False
    timer = bridge.get('timer_object')
    registrar = bridge.get('registrar')
    ram_base = getattr(config, 'ram_base', None)
    ram_size = getattr(config, 'ram_size', None)
    if (any(type(value) is not int for value in (timer, registrar, ram_base, ram_size))
            or not ram_base <= timer <= ram_base + ram_size - 4
            or not 0 <= registrar <= len(image) - 2):
        return False
    registration = bridge.get('registration_callsite_file_offset')
    if type(registration) is not int:
        return False
    arguments = _legacy_timer_registration_at(image, scanner, registration - 2)
    if (arguments is None or arguments['timer_object'] != timer
            or arguments['registrar_file_offset'] != registrar
            or arguments['callback_literal_file_offset'] != bridge.get('callback_literal_file_offset')):
        return False
    route = bridge.get('irq_route')
    if (not isinstance(route, dict)
            or route.get('controller_class') != 'legacy-c80-three-bank-group14-v1'
            or not legacy_irq_route_metadata_valid(route)
            or (route.get('status'), route.get('enable'), route.get('mask'), route.get('index'))
                != (0x03000c80, 0x03000c94, 0x200, 43)):
        return False
    fields = ('outer_callback', 'wrapper', 'handler', 'handler_file_offset',
              'handler_validation_size', 'vector_target')
    if (any(type(route.get(key)) is not int for key in fields)
            or bridge.get('outer_callback') != route['outer_callback']
            or getattr(config, 'rex_tick_address', None) != route['outer_callback']
            or getattr(config, 'rex_irq_handler_address', None) != route['handler']
            or getattr(config, 'rex_irq_status_address', None) != route['status']
            or getattr(config, 'rex_irq_enable_address', None) != route['enable']
            or arm_b_target(image, 0x18) != route['vector_target']):
        return False
    if (route['vector_target'] != ram_base
            or bridge.get('outer_callback_file_offset') != route['outer_callback']
            or route.get('wrapper_file_offset') != route['wrapper']
            or getattr(config, 'rex_irq_wrapper_address', None) != route['wrapper']):
        return False
    for field in ('handler_slot', 'callback_slot'):
        slot = route.get(field)
        attribute = 'rex_irq_handler_slot' if field == 'handler_slot' else 'rex_irq_callback_slot'
        if (type(slot) is not int or slot & 3 or not ram_base <= slot <= ram_base + ram_size - 4
                or getattr(config, attribute, None) != slot):
            return False
    overlays = getattr(config, 'overlays', ())
    handler_file = route['handler_file_offset']
    handler_size = route['handler_validation_size']
    if handler_size <= 0 or not 0 <= handler_file <= len(image) - handler_size:
        return False
    handlers = [item for item in overlays if 0 <= item.source
                and item.source + item.size <= len(image) and item.source <= handler_file
                and handler_file + handler_size <= item.source + item.size
                and item.target + handler_file - item.source == route['handler']]
    if len(handlers) != 1:
        return False
    vector = _legacy_620_vector_copy(image, ram_base=ram_base, ram_size=ram_size)
    if vector is None or vector[1] != route['vector_target'] or vector[3] != route['wrapper']:
        return False
    outer = route['outer_callback']
    if not 0 <= outer <= len(image) - 0x76:
        return False
    facts = facts_for(image)
    restore = facts.thumb_call_target(scanner + 0x20)
    if (restore is None or not 0 <= restore <= len(image) - 0x30
            or facts.thumb_literal_value(outer + 0x6c, 1) != 0x030007a0
            or struct.unpack_from('<2H', image, outer + 0x6e) != (0x2002, 0x7008)
            or facts.thumb_literal_value(outer + 0x72, 1) != outer | 1
            or struct.unpack_from('<H', image, outer + 0x74)[0] != 0x202b
            or facts.thumb_literal_value(scanner + 0x24, 5) != descriptor
            or facts.thumb_literal_value(restore + 6, 7) != descriptor):
        return False
    scanner_ops = ((0x26, 0x6b68), (0x28, 0x8800), (0x14c, 0x6b68),
                   (0x14e, 0x8800), (0x150, 0x06c0), (0x152, 0x0ec0),
                   (0x168, 0x6b68), (0x16a, 0x8800), (0x16c, 0x0940), (0x16e, 0xd203))
    restore_ops = ((8, 0x8db9), (0xa, 0x0949), (0xc, 0x0149), (0xe, 0x85b9),
                   (0x12, 0x6a3a), (0x22, 0x89b9), (0x24, 0x2310),
                   (0x26, 0x4399), (0x28, 0x81b9), (0x2e, 0x8011))
    return all(struct.unpack_from('<H', image, start + offset)[0] == word
               for start, ops in ((scanner, scanner_ops), (restore, restore_ops))
               for offset, word in ops)
