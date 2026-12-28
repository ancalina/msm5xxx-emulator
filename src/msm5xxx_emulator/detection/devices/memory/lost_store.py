"""Find firmware accesses whose scrambled address reaches no chip select."""
import re

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

_QUEUE_INIT = bytes.fromhex('0060406000218160c1600182f746')
# push {r4, r7, lr}; stack check; enter critical section; link the item at the tail
_QUEUE_PUT = ((0, '90b5d54501da'), (0x0a, '071c0c1c'), (0x12, '2760e7607968616079680c607c60398a01313982002801d1'),
              (0x2e, '90bd'))
_QUEUE_PUT_CALLS = (0x06, 0x0e, 0x2a)
_LINK_STORE = 0x1c
# push {r0-r2, r4-r7, lr} ... movs r0, #0; r1 = r7 * 20; str r0, [r5, r1] before r7 is ever set
_MENU_CLEAR = re.compile(b'\xf7\xb5' + b''.join(
    (b'' if part == 'd54501da' else b'[\x00-\xff]') + re.escape(bytes.fromhex(part)) for part in (
        'd54501da', 'f0', 'f99cb000240022', '4b1a70', '4ef21d1932137a002b01d0041c05e0537a002b02d01e9d2b011c18',
        '48c31d59335b78', '4d1b951e9d4d1b1a95', '4d002b', 'd0927a002a', 'd00020b900c91989006850')))
_MENU_BASE, _MENU_STORE = 0x42, 0x56
# push {r4-r7, lr} ... r6 = one of two layout records; [r6, r7 << 2] is read before r7 is ever set
_LAYOUT_READ = re.compile(b''.join(
    rb'.[\xf0-\xf7].[\xf8-\xff]' if part == 'BL' else b'.' + bytes([0x48 + int(part[3])]) if part.startswith('LDR')
    else re.escape(bytes.fromhex(part)) for part in (
        'f0b5 BL LDR1 0880e120 LDR1 80010818007a002801d1 LDR6 01e0 LDR6 1836 LDR1 800030314518 LDR2 002108321170 BL LDR4 '
        '002801d0a87803e0207a002805d06878 LDR2 0832117840181070 LDR0 LDR1 4018407a002805d0 LDR2 28780832117840181070 LDR0 LDR5 '
        'c08b LDR3 2035984224d0 LDR1 09884a00bb00f35a').split()), re.S)
_LAYOUT_BASE = 0x18


def _queue_puts(image):
    facts = facts_for(image)
    found = []
    anchor = bytes.fromhex(_QUEUE_PUT[2][1])
    cursor = 0
    while (at := image.find(anchor, cursor)) >= 0:
        cursor = at + 2
        entry = at - _QUEUE_PUT[2][0]
        if (entry >= 0 and not entry & 1
                and all(image[entry + offset:entry + offset + len(code) // 2] == bytes.fromhex(code)
                        for offset, code in _QUEUE_PUT)
                and all(facts.thumb_call_target(entry + offset) is not None for offset in _QUEUE_PUT_CALLS)):
            found.append(entry)
    return found


def find_lost_queue_store(image):
    """Return the link store of the one queue routine used with a misaligned queue.

    ``ldr`` from a misaligned word rotates on ARM7, so the tail pointer read from
    such a queue is a scrambled address and the store through it reaches no RAM.
    """
    puts = _queue_puts(image)
    init = image.find(_QUEUE_INIT)
    if len(puts) != 1 or init < 0 or init & 1 or image.find(_QUEUE_INIT, init + 1) >= 0:
        return None
    facts = facts_for(image)
    calls = facts.call_candidates('thumb')
    putters = {_thumb_function_start(image, site) for site, target in calls if target == puts[0]} - {None}
    for site, target in calls:
        if target != init:
            continue
        start = _thumb_function_start(image, site)
        if start not in putters:
            continue
        queue = facts.register_value(facts.function(CodeAddress(start)), CodeAddress(site), a.ARM_REG_R0)
        if queue.kind == 'const' and queue.value & 3:
            return puts[0] + _LINK_STORE
    return None


def find_lost_menu_store(image):
    """Return the store a menu routine indexes with the r7 its caller left behind.

    r7 still holds the caller's own pointer there, so the product is no RAM address.
    """
    found = [match.start() for match in _MENU_CLEAR.finditer(image) if not match.start() & 1]
    if len(found) != 1:
        return None
    entry = found[0]
    facts = facts_for(image)
    base = facts.thumb_literal_value(entry + _MENU_BASE, 5)
    if base is None:
        return None
    for site, target in facts.call_candidates('thumb'):
        start = _thumb_function_start(image, site) if target == entry else None
        if start is None:
            continue
        left = facts.register_value(facts.function(CodeAddress(start)), CodeAddress(site), a.ARM_REG_R7)
        if left.kind == 'const' and (base + left.value * 20 & 0xFFFFFFFF) >= 0x10000000:
            return entry + _MENU_STORE
    return None


def _left_register(facts, start, site, register):
    """Return the one literal a caller puts in a register before the call."""
    values = []
    for at in range(start + 2, site, 2):
        item = facts.decode(CodeAddress(at, 'thumb'))
        if item is not None and register in item.regs_access()[1]:
            values.append(facts.thumb_literal_value(at, register - a.ARM_REG_R0))
    return values[0] if len(values) == 1 else None


def find_lost_layout_load(image):
    """Return a layout routine whose table index is the r7 its caller left behind.

    r7 still holds the caller's own RAM pointer, so the scaled sum reaches no chip select.
    """
    found = [match for match in _LAYOUT_READ.finditer(image) if not match.start() & 1]
    if len(found) != 1:
        return None
    entry, facts = found[0].start(), facts_for(image)
    base = facts.thumb_literal_value(entry + _LAYOUT_BASE, 6)
    for site, target in facts.call_candidates('thumb'):
        start = _thumb_function_start(image, site) if target == entry else None
        left = _left_register(facts, start, site, a.ARM_REG_R7) if start is not None else None
        # Chip selects end at 03000000; the on-chip registers end at 04900000.
        if None not in (base, left) and (0x03001000 <= (address := base + left * 4 & 0xFFFFFFFF) < 0x04800000 or address >= 0x04900000):
            return entry
    return None
