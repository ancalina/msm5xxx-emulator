"""Close MA3 callback registration to the C80 GPIO and parent tables."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.devices.audio.rules import find_ma3_readback_candidate


def _words(image: bytes, offset: int, count: int, width: int = 2):
    if offset < 0 or offset + count * width > len(image):
        return ()
    return struct.unpack_from('<' + ('H' if width == 2 else 'I') * count, image, offset)


def find_ma3_gpio_irq_candidate(image: bytes, controller=None) -> dict[str, object]:
    """Decode the 48-pin registrar ABI and its linked MA3 callback.

    Both registrar variants split pin/16 and pin%16, index 24-byte bank
    rows, store callbacks by pin*4, and update enable/polarity halfwords.
    The already proven REX controller supplies the parent descriptor mapping.
    """
    rejected = {'status': 'rejected', 'profile': 'ma3-c80-gpio-v1',
                'reject_reason': 'gpio-registration-unmatched'}
    audio = find_ma3_readback_candidate(image)
    if audio.get('static_status') != 'accepted':
        return rejected
    if controller is None:
        controller = find_rex_static_controller_callback_candidate(
            image, ram_base=0x01000000, ram_size=0x00800000)
    if not isinstance(controller, dict) or controller.get('accepted') is not True:
        return rejected
    banks = controller.get('status_bank_count', 2)
    if banks not in (2, 3) or controller.get('status') != 0x03000C80:
        return rejected
    seed = controller.get('rom_seed', controller.get('descriptor_file_offset'))
    if not isinstance(seed, int):
        return rejected
    timer_index = 30 if banks == 2 else 43
    parent_source = seed - timer_index * 28
    timer = _words(image, seed, 7, 4)
    if len(timer) != 7:
        return rejected
    parent_table = timer[3] + (12 if banks == 2 else 16)
    facts = facts_for(image)
    calls = facts.call_candidates()
    registrars = {}
    # Literal offsets differ with register allocation and the nested lock tail.
    for call, target in calls:
        if target in registrars:
            continue
        w = _words(image, target, 58)
        if (len(w) != 58 or w[:2] != (0xB5F0, 0x1C07) or
                w[2] not in (0x1C0D, 0x1C0E) or w[3:10] !=
                (0x1C14, 0x2800, 0xDB01, 0x2F2F, 0xDD03, 0x2000, 0xBCF0)):
            continue
        old = w[2] == 0x1C0D
        # Keep each transport within its verified registrar ABI.
        if audio.get('grammar') != ('ma3-indexed-v1' if old else 'ma3-readback-v1'):
            continue
        table = facts.thumb_literal_value(target + 44, 3 if old else 7)
        # The newer allocation loads the row table at +44 too, into R7.
        callbacks = facts.thumb_literal_value(target + (46 if old else 56), 6 if old else 7)
        default = facts.thumb_literal_value(target + (54 if old else 54), 7 if old else 3)
        if old:
            shape = w[14:22] == (0x00BA, 0x073B, 0x0F1B, 0x2101, 0x4099, 0x093F, 0x2318, 0x435F)
        else:
            shape = w[16:22] == (0x073A, 0x0F12, 0x2001, 0x4090, 0x093A, 0x2318) and w[23] == 0x4353
        if not shape or not all(isinstance(v, int) for v in (table, callbacks, default)):
            continue
        # shortcut: close the extended registrar's GPIO43 coordination tail,
        # qualify other coordination layouts after a native boot check.
        if not old and (facts.thumb_literal_value(target + 0x8A, 7) != 0x03000CA0 or
                _words(image, target + 0x8C, 12) !=
                (0x8ACA, 0x89BB, 0x89BC, 0x439A, 0x2301, 0x02DB,
                 0x439C, 0x1C23, 0x431A, 0x82CA, 0x8AC9, 0x81B9)):
            continue
        dispatcher = default + 4
        dispatch = dispatcher & ~1
        if (_words(image, dispatch, 1) != (0xB5B0,) or
                facts.thumb_literal_value(dispatch + 2, 4) != 0x03000C80 or
                _words(image, dispatch + 4, 1) != (0x8920,) or
                facts.thumb_literal_value(dispatch + 6, 1) != table or
                _words(image, dispatch + 8, 2) != (0x8A0A, 0x4002)):
            continue
        gpio_source = parent_source + (timer_index + 1) * 28 + (44 if banks == 2 else 60)
        expected_ports = tuple(v for bank in range(3) for v in
            (0x03000C88 + bank * 4, 0x03000CA4 + bank * 4,
             0x03000CB0 + bank * 4, 0x0300074C + bank * 4))
        if any(_words(image, gpio_source + bank * 24, 6, 4) != expected_ports[bank * 4:bank * 4 + 4] + (0xFFFF0000, 0)
               for bank in range(3)):
            continue
        # Setup registers the GPIO dispatcher through the controller registrar.
        parents = []
        parent_registrar = controller.get('registrar', controller.get('registrar_file_offset'))
        for site, callee in calls:
            resolved = callee
            veneer = _words(image, callee, 8)
            if len(veneer) == 8 and veneer[:6] == (0x4778, 0x46C0, 0xC000, 0xE59F, 0xFF1C, 0xE12F):
                resolved = (veneer[6] | veneer[7] << 16) & ~1
            index_word = _words(image, site - 2, 1)
            if (resolved != parent_registrar or not index_word or
                    index_word[0] & 0xFF00 != 0x2000 or
                    facts.thumb_literal_value(site - 4, 1) != dispatcher):
                continue
            index = index_word[0] & 255
            row = _words(image, parent_source + index * 28, 7, 4)
            if index <= timer_index and row[:3] == (0x03000C84, 0x03000C98, 0x2000):
                parents.append(index)
        if len(parents) != 1:
            continue
        registrars[target] = (table, callbacks, dispatcher, parents[0], gpio_source)
    candidates = []
    for call, target in calls:
        if target not in registrars:
            continue
        # R1=active-low, R0=pin, optional PUSH LR, LDR R2=callback, BL.
        load = call - 2
        callback = facts.thumb_literal_value(load, 2)
        before = call - 4
        if _words(image, before, 1) == (0xB500,):
            before -= 2
        pin_word = _words(image, before, 1)
        if (callback is None or not callback & 1 or not 0 <= (callback & ~1) <= len(image) - 2 or not pin_word or
                pin_word[0] & 0xFF00 != 0x2000 or pin_word[0] & 255 >= 48 or
                _words(image, before - 2, 1) != (0x2100,)):
            continue
        pin = pin_word[0] & 255
        table, callbacks, dispatcher, parent, gpio_source = registrars[target]
        # Require the registered callback's call graph to reach the MA3 bus.
        # shortcut: four call levels and 192 instructions per function, extend for a proven deeper ISR ABI.
        frontier, seen = {callback & ~1}, set()
        sites = {p for values in audio.get('sites', {}).values() for p in values}
        linked = False
        for _ in range(4):
            next_frontier = set()
            for entry in frontier - seen:
                seen.add(entry)
                body = facts.function(CodeAddress(entry), budget=192, stop_at_initial_return=True)
                linked |= any(pc.address in sites for pc in body.instructions)
                next_frontier.update(t.address for _, t in body.calls
                    if t.isa == 'thumb' and 0 <= t.address <= len(image) - 2)
            frontier = next_frontier
        if not linked:
            continue
        fields = [pin, parent, table, callbacks, parent_table, dispatcher,
                  controller.get('handler_runtime_address', controller.get('handler_file_offset')),
                  callback, 0x2000, 0x03000C84, 0x03000C98]
        candidates.append({'status': 'candidate', 'profile': 'ma3-c80-gpio-v1',
            'reject_reason': None, 'fields': fields,
            'vector_copy': [controller.get('vector_copy_source'), controller.get('vector_target'), controller.get('vector_copy_size')],
            'parent_descriptor_source': parent_source + parent * 28,
            'gpio_table_source': gpio_source, 'gpio_pin': pin, 'gpio_bank': pin // 16, 'gpio_mask': 1 << (pin % 16),
            'registration_sites': [call], 'registrar': target})
    return candidates[0] if len(candidates) == 1 else rejected


REQUIRES = {'find_rex_static_controller_callback_candidate': ('rex.rules', 'find_rex_static_controller_callback_candidate')}
