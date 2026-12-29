"""Code-qualified C80 GPIO callback and bank descriptor discovery."""
from __future__ import annotations
import struct
from msm5xxx_emulator.detection.arm import thumb_veneer_pointer
from msm5xxx_emulator.detection.arm import arm_b_word_target
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_layouts import late_copy_records, layouts, StartupLayoutError
from .block import enabled_controller_layout


def gpio_words(image: bytes, offset: int, count: int, width: int = 2):
    if offset < 0 or offset + count * width > len(image):
        return ()
    return struct.unpack_from('<' + ('H' if width == 2 else 'I') * count, image, offset)


def veneer_target(image: bytes, address: int) -> int:
    """Follow a BX PC / LDR R12 / BX R12 veneer to its code address."""
    pointer = thumb_veneer_pointer(image, address)
    return pointer & ~1 if pointer is not None and pointer & 1 else address


def _reset_copies(image: bytes) -> list[tuple]:
    """Reset copies, including a record that stands after a large boot region."""
    result = layouts(image)
    for offset in late_copy_records(image):
        source, target, size, end, zero = struct.unpack_from('<5I', image, offset)
        if (0 < size <= 0x800000 and source <= len(image) - size and 0x01000000 <= target < 0x02000000
                and target + size == end and end + zero <= 0x02000000 and all(row[0] != offset for row in result)):
            result.append((offset, source, target, size, end + zero))
    return result


def copied_c80_controller(image: bytes) -> dict | None:
    """Close a three-bank parent table whose registrar runs from code RAM.

    The reset copy supplies the RAM table. The registrar is matched in the
    file by its body and its table and default-callback literals, and tied to
    the code address that the GPIO setup calls through a veneer.
    """
    if enabled_controller_layout(image) != (0x03000C80, 3):
        return None
    try:
        copies = _reset_copies(image)
    except StartupLayoutError:
        return None
    prefix = struct.pack('<3I', 0x03000C80, 0x03000C94, 0x200)
    matched = []
    for _, source, target, size, _ in copies:
        at = source + 43 * 28
        while (at := image.find(prefix, at, source + size)) >= 0:
            row = gpio_words(image, at, 7, 4)
            table = target + at - source - 43 * 28
            if (not table & 3 and at + 28 <= source + size and len(row) == 7
                    and row[3:5] == (table - 16, table - 8) and row[5] & 1 and not row[6]):
                matched.append((source, target, size, at, table, row[5]))
            at += 1
    if len(matched) != 1:
        return None
    source, target, size, seed, table, default = matched[0]
    facts = facts_for(image)
    bodies = []
    offset = 0
    while (offset := image.find(struct.pack('<2H', 0x1C04, 0x1C0F), offset)) >= 0:
        entry = offset - 2
        words = gpio_words(image, entry, 34)
        # The range check branches over an assertion of either length to the row arithmetic.
        row = 15 + (words[13] & 0xFF) if len(words) == 34 else 0
        if (not entry & 1 and row in (20, 24) and words[0] in (0xB5F0, 0xB5F8) and words[5:7] == (0x1C05, 0x2F00) and
                words[8:13] == (0xD100, 0x1C37, 0x2C00, 0xDB01, 0x2C2C) and words[13] >> 8 == 0xDB and
                (words[row], *words[row + 2:row + 4]) == (0x201C, 0x4360, 0x1840) and
                words[row + 7:row + 10] == (0x620F, 0xE000, 0x6147) and
                facts.thumb_literal_value(entry + 14, 6) == default and
                facts.thumb_literal_value(entry + row * 2 + 2, 1) == table):
            bodies.append(entry)
        offset += 1
    if len(bodies) != 1:
        return None
    # The default callback only counts; it sits at the same file-to-code distance.
    registrars = {code for _, callee in facts.call_candidates()
                  if (code := veneer_target(image, callee)) != callee and
                  gpio_words(image, bodies[0] + default + 1 - code, 4) ==
                  (0x8848, 0x3001, 0x8048, 0x4770)}
    if len(registrars) != 1:
        return None
    # The vectors may have a reset copy of their own.
    vector = arm_b_word_target(struct.unpack_from('<I', image, 0x18)[0], 0x18)
    source, target, size = next((copy[1:4] for copy in copies if copy[2] == vector), (source, target, size))
    return {'accepted': True, 'status': 0x03000C80, 'status_bank_count': 3,
            'rom_seed': seed, 'registrars': registrars, 'handler_runtime_address': 0,
            'vector_copy_source': source, 'vector_target': target, 'vector_copy_size': size}


def c80_gpio_registrars(image: bytes, controller: dict) -> dict:
    """Decode the shared 48-pin ABI and close it to the parent controller."""
    if not isinstance(controller, dict) or controller.get('accepted') is not True:
        return {}
    banks = controller.get('status_bank_count', 2)
    if banks not in (2, 3) or controller.get('status') != 0x03000C80:
        return {}
    seed = controller.get('rom_seed', controller.get('descriptor_file_offset'))
    if not isinstance(seed, int):
        return {}
    timer_index = 30 if banks == 2 else 43
    parent_source = seed - timer_index * 28
    timer = gpio_words(image, seed, 7, 4)
    if len(timer) != 7:
        return {}
    facts = facts_for(image)
    calls = facts.call_candidates()
    registrars = {}
    try:
        copies = _reset_copies(image)
    except StartupLayoutError:
        copies = []
    # Literal offsets differ with register allocation and the nested lock tail.
    for call, target in calls:
        if target in registrars:
            continue
        w = gpio_words(image, target, 58)
        if (len(w) != 58 or w[:2] != (0xB5F0, 0x1C07) or
                w[2] not in (0x1C0D, 0x1C0E) or w[3:10] !=
                (0x1C14, 0x2800, 0xDB01, 0x2F2F, 0xDD03, 0x2000, 0xBCF0)):
            continue
        old = w[2] == 0x1C0D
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
                gpio_words(image, target + 0x8C, 12) !=
                (0x8ACA, 0x89BB, 0x89BC, 0x439A, 0x2301, 0x02DB,
                 0x439C, 0x1C23, 0x431A, 0x82CA, 0x8AC9, 0x81B9)):
            continue
        dispatcher = default + 4
        dispatch = dispatcher & ~1
        head = gpio_words(image, dispatch, 6)
        # Builds swap the registers that take the bank status and the table.
        if (len(head) != 6 or facts.thumb_literal_value(dispatch + 2, 4) != 0x03000C80 or
                not any((head[0], head[2], *head[4:]) == shape and
                        facts.thumb_literal_value(dispatch + 6, pointer) == table
                        for shape, pointer in (((0xB5B0, 0x8920, 0x8A0A, 0x4002), 1),
                                               ((0xB5F0, 0x8921, 0x8A02, 0x400A), 0)))):
            continue
        adjacent = parent_source + (timer_index + 1) * 28 + (44 if banks == 2 else 60)
        sources = {source + table - target for _, source, target, size, _ in copies
                   if target <= table and table + 72 <= target + size}
        sources.add(adjacent)
        expected_ports = tuple(v for bank in range(3) for v in
            (0x03000C88 + bank * 4, 0x03000CA4 + bank * 4,
             0x03000CB0 + bank * 4, 0x0300074C + bank * 4))
        sources = {source for source in sources if all(
            gpio_words(image, source + bank * 24, 6, 4) ==
            expected_ports[bank * 4:bank * 4 + 4] + (0xFFFF0000, 0)
            for bank in range(3))}
        if adjacent in sources:
            gpio_source = adjacent
        elif len(sources) == 1:
            gpio_source = sources.pop()
        else:
            continue
        # Setup registers the GPIO dispatcher through the controller registrar.
        parents = []
        parent_registrars = controller.get('registrars', {
            controller.get('registrar', controller.get('registrar_file_offset'))})
        for site, callee in calls:
            index_word = gpio_words(image, site - 2, 1)
            if (veneer_target(image, callee) not in parent_registrars or not index_word or
                    index_word[0] & 0xFF00 != 0x2000 or
                    facts.thumb_literal_value(site - 4, 1) != dispatcher):
                continue
            index = index_word[0] & 255
            row = gpio_words(image, parent_source + index * 28, 7, 4)
            if index <= timer_index and row[:3] == (0x03000C84, 0x03000C98, 0x2000):
                parents.append(index)
        if len(parents) != 1:
            continue
        registrars[target] = (table, callbacks, dispatcher, parents[0], gpio_source, old)
    return registrars
