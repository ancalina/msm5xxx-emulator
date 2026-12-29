"""Close MA3 callback registration to the C80 GPIO and parent tables."""
from __future__ import annotations

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.devices.audio.rules import find_ma3_readback_candidate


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
        controller = copied_c80_controller(image)
    if controller is None:
        return rejected
    registrars = {entry: values[:5] for entry, values in
                  c80_gpio_registrars(image, controller).items()
                  if ('registrars' in controller or audio.get('grammar') == 'ma3-readback-v1'
                      or values[5] and audio.get('grammar') == 'ma3-indexed-v1')
                  # The bank rows follow the parent groups; a four-group table is one word longer.
                  and values[4] - controller.get('rom_seed', controller.get('descriptor_file_offset'))
                  in ((72,) if controller.get('status_bank_count', 2) == 2 else (88, 92))}
    if not registrars:
        return rejected
    banks = controller.get('status_bank_count', 2)
    seed = controller.get('rom_seed', controller.get('descriptor_file_offset'))
    timer_index = 30 if banks == 2 else 43
    parent_source = seed - timer_index * 28
    timer = _words(image, seed, 7, 4)
    parent_table = timer[3] + (12 if banks == 2 else 16)
    facts = facts_for(image)
    calls = facts.call_candidates()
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
        if callback is None:
            # The same three moves with the callback, chosen by a branch, loaded first.
            callback = facts.thumb_literal_value(call - 6, 2)
            before = call - 2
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
        ports = {audio['base'], audio['base'] + audio['data_offset']}
        linked = False
        for _ in range(4):
            next_frontier = set()
            for entry in frontier - seen:
                seen.add(entry)
                body = facts.function(CodeAddress(entry), budget=192, stop_at_initial_return=True)
                linked |= (any(pc.address in sites for pc in body.instructions) or
                           any(access.address in ports for access in body.accesses))
                next_frontier.update(t.address for _, t in body.calls
                    if t.isa == 'thumb' and 0 <= t.address <= len(image) - 2)
            frontier = next_frontier
        if not linked:
            continue
        fields = [pin, parent, table, callbacks, parent_table, dispatcher,
                  controller.get('handler_runtime_address', controller.get('handler_file_offset')),
                  callback, 0x2000, 0x03000C84, 0x03000C98]
        if candidates and candidates[0]['fields'] == fields:
            # Reopening the sound path registers the same pin and callback again.
            candidates[0]['registration_sites'].append(call)
            continue
        candidates.append({'status': 'candidate', 'profile': 'ma3-c80-gpio-v1',
            'reject_reason': None, 'fields': fields,
            'vector_copy': [controller.get('vector_copy_source'), controller.get('vector_target'), controller.get('vector_copy_size')],
            'parent_descriptor_source': parent_source + parent * 28,
            'gpio_table_source': gpio_source, 'gpio_pin': pin, 'gpio_bank': pin // 16, 'gpio_mask': 1 << (pin % 16),
            'registration_sites': [call], 'registrar': target})
    return candidates[0] if len(candidates) == 1 else rejected


REQUIRES = {
    'find_rex_static_controller_callback_candidate': ('rex.rules', 'find_rex_static_controller_callback_candidate'),
    '_words': ('rex.gpio_irq', 'gpio_words'),
    'copied_c80_controller': ('rex.gpio_irq', 'copied_c80_controller'),
    'c80_gpio_registrars': ('rex.gpio_irq', 'c80_gpio_registrars'),
}
