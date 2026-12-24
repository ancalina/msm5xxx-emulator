"""Code evidence for the C80-family sleep counter."""
import struct
from collections import Counter

from msm5xxx_emulator.detection.arm import _thumb_writes_register
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.values import CodeAddress
from .sleep_counter import find_sleep_counter_wait


def _has_descriptor_rows(image, status, enable):
    """Find adjacent interrupt descriptors with literal register addresses."""
    prefix = struct.pack('<II', status, enable)
    cursor = 0
    while (site := image.find(prefix, cursor)) >= 0:
        cursor = site + 1
        if site & 3 or site + 40 > len(image):
            continue
        mask = struct.unpack_from('<I', image, site + 8)[0]
        next_mask = struct.unpack_from('<I', image, site + 36)[0]
        if (mask and not mask & (mask - 1) and next_mask and
                not next_mask & (next_mask - 1) and
                image[site + 28:site + 36] == prefix):
            return True
    return False


def _has_descriptor_table(image, base):
    """Find a table of {status, enable, mask, enable shadow} rows for both banks."""
    row = struct.pack('<II', base, base + 8)
    cursor = 0
    while (site := image.find(row, cursor)) >= 0:
        cursor = site + 1
        if site & 3:
            continue
        lines, shadows = {0: set(), 4: set()}, {0: set(), 4: set()}
        for at in range(site, len(image) - 15, 16):
            status, enable, mask, shadow = struct.unpack_from('<4I', image, at)
            bank = status - base
            if (bank not in lines or not 0 < mask <= 0x8000 or mask & (mask - 1)
                    or mask in lines[bank] or not 0x01000000 <= shadow < 0x02000000):
                break
            lines[bank].add(mask)
            if enable == status + 8:
                shadows[bank].add(shadow)
        if (len(lines[0]) >= 8 and len(lines[4]) >= 4
                and len(shadows[0]) == len(shadows[4]) == 1 and shadows[0] != shadows[4]):
            return True
    return False


def _has_controller(image, base):
    """Find status reads, acknowledgements and masks in Thumb driver code."""
    if base == 0x03000620 and _has_descriptor_table(image, base):
        return True
    facts = facts_for(image)
    accesses = []
    for bias in (0, -0x10):
        literal = struct.pack('<I', base + bias)
        cursor = scanned_end = 0
        while (pool := image.find(literal, cursor)) >= 0:
            cursor = pool + 1
            if pool & 3:
                continue
            for site in range(max(0, pool - 1024, scanned_end) & ~1, pool, 2):
                word = struct.unpack_from('<H', image, site)[0]
                if word & 0xf800 != 0x4800:
                    continue
                target = ((site + 4) & ~3) + 4 * (word & 255)
                if image[target:target + 4] != literal:
                    continue
                register = word >> 8 & 7
                pc = site + 2
                while pc + 2 <= min(site + 0x30, len(image)):
                    ins = facts.decode(CodeAddress(pc, 'thumb'))
                    if ins is None:
                        break
                    word = struct.unpack_from('<H', image, pc)[0]
                    kind = word & 0xf800
                    if kind in (0x8000, 0x8800) and (word >> 3 & 7) == register:
                        accesses.append((pc, 'read' if kind == 0x8800 else 'write',
                                         (word >> 6 & 31) * 2 + bias))
                    if (_thumb_writes_register(word, register) or
                            (ins.mnemonic in ('bl', 'blx') and register < 4) or
                            ins.mnemonic in ('b', 'b.w', 'bx', 'pop')):
                        break
                    pc += ins.size
            scanned_end = pool
    mask = 8 if base == 0x03000620 else 0x14
    required = {('read', 0), ('read', 4), ('write', 0), ('write', 4)}
    descriptor_masks = _has_descriptor_rows(image, base, base + mask)
    accesses.sort()
    counts = Counter()
    left = 0
    for pc, kind, offset in accesses:
        counts[kind, offset] += 1
        while pc - accesses[left][0] >= 0x200:
            _, old_kind, old_offset = accesses[left]
            counts[old_kind, old_offset] -= 1
            left += 1
        if (all(counts[item] for item in required) and
                (descriptor_masks or (counts['write', mask] and counts['write', mask + 4]))):
            return True
    return False


def detect_controller_layout(image):
    """Identify a controller from its Thumb register-access instructions."""
    bases = [base for base in (0x03000620, 0x03000fb0, 0x03000c80)
             if _has_controller(image, base)]
    if len(bases) != 1:
        return None
    base = bases[0]
    third_bank = (base == 0x03000c80 and
                  (_has_third_bank_accesses(image) or
                   _has_descriptor_rows(image, 0x03000ccc, 0x03000cc4)))
    return base, 3 if third_bank else 2


def enabled_controller_layout(image):
    layout = detect_controller_layout(image)
    if layout is not None and layout[0] == 0x03000620 and not _has_620_timer_arm(image):
        return None
    return layout


def _has_620_timer_arm(image):
    """Require the source byte write that enables the 620-family timer."""
    facts = facts_for(image)
    literal = struct.pack('<I', 0x030006e0)
    cursor = 0
    while (pool := image.find(literal, cursor)) >= 0:
        cursor = pool + 1
        if pool & 3:
            continue
        for site in range(max(0, pool - 1024) & ~1, pool, 2):
            load = struct.unpack_from('<H', image, site)[0]
            if (load & 0xf800 != 0x4800 or
                    facts.thumb_literal_value(site, load >> 8 & 7) != 0x030006e0):
                continue
            if any(facts.decode(CodeAddress(at, 'thumb')) is None
                   for at in (site, site + 2, site + 4)):
                continue
            move, store = struct.unpack_from('<2H', image, site + 2)
            if site >= 2 and move & 0xf800 == 0x7000:
                # The value may be loaded before the register address.
                move, store = struct.unpack_from('<H', image, site - 2)[0], move
            value_register = move >> 8 & 7
            if (move & 0xf800 == 0x2000 and move & 0xff == 2 and
                    store & 0xf800 == 0x7000 and
                    (store >> 6 & 0x1f) == 0 and
                    (store >> 3 & 7) == (load >> 8 & 7) and
                    (store & 7) == value_register):
                return True
    return False


def has_620_timer_counter_reads(image):
    """Find repeated byte reads from the armed 620 timer counter."""
    # shortcut: only repeated zero-offset Thumb byte reads match; extend when other firmware access forms are decoded.
    facts = facts_for(image)
    literal = struct.pack('<I', 0x030006e0)
    cursor = 0
    while (pool := image.find(literal, cursor)) >= 0:
        cursor = pool + 1
        if pool & 3:
            continue
        for site in range(max(0, pool - 1024) & ~1, pool, 2):
            load = struct.unpack_from('<H', image, site)[0]
            if (load & 0xf800 != 0x4800 or
                    facts.thumb_literal_value(site, load >> 8 & 7) != 0x030006e0):
                continue
            register = load >> 8 & 7
            reads = 0
            pc = site + 2
            while pc + 2 <= min(site + 0x30, len(image)):
                instruction = facts.decode(CodeAddress(pc, 'thumb'))
                if instruction is None:
                    break
                word = struct.unpack_from('<H', image, pc)[0]
                if (word & 0xf800 == 0x7800 and
                        (word >> 3 & 7) == register and
                        (word >> 6 & 0x1f) == 0):
                    reads += 1
                    if reads == 2:
                        return True
                conditional_branch = (word & 0xf000 == 0xd000 and
                                      (word >> 8 & 0xf) < 0xe)
                if (_thumb_writes_register(word, register) or
                        (instruction.mnemonic in ('bl', 'blx') and register < 4) or
                        conditional_branch or word & 0xf800 == 0xe000 or
                        word & 0xff87 == 0x4700 or word & 0xff00 == 0xbd00):
                    break
                pc += instruction.size
    return False


def _has_third_bank_accesses(image):
    """Find Thumb code accessing all three third-bank register addresses."""
    facts = facts_for(image)
    sites = []
    for address, kind in ((0x03000cb0, 0x8800), (0x03000cc4, 0x8000),
                          (0x03000ccc, 0x8000)):
        literal = struct.pack('<I', address)
        cursor = 0
        while (pool := image.find(literal, cursor)) >= 0:
            cursor = pool + 1
            if pool & 3:
                continue
            for site in range(max(0, pool - 1024) & ~1, pool, 2):
                word = struct.unpack_from('<H', image, site)[0]
                if word & 0xf800 != 0x4800 or ((site + 4) & ~3) + 4 * (word & 255) != pool:
                    continue
                register = word >> 8 & 7
                pc = site + 2
                while pc + 2 <= min(site + 0x30, len(image)):
                    ins = facts.decode(CodeAddress(pc, 'thumb'))
                    if ins is None:
                        break
                    word = struct.unpack_from('<H', image, pc)[0]
                    if word & 0xf800 == kind and (word >> 3 & 7) == register and not (word >> 6 & 31):
                        sites.append((pc, address))
                    if (_thumb_writes_register(word, register) or
                            (ins.mnemonic in ('bl', 'blx') and register < 4) or
                            ins.mnemonic in ('b', 'b.w', 'bx', 'pop')):
                        break
                    pc += ins.size
    sites.sort()
    return any(len({address for pc, address in sites if first <= pc < first + 0x400}) == 3
               for first, _ in sites)


def _has_c80_controller(image):
    return _has_controller(image, 0x03000c80)


def machine_properties(image, config):
    properties = []
    layout = enabled_controller_layout(image)
    if layout is not None and layout[0] != 0x03000620:
        properties.append(f'chip-irq-controller={layout[0]:x}:{layout[1]}')
    if (getattr(config, 'board_revision_register', None) != 0x03000740
            and find_sleep_counter_wait(image) is not None
            and _has_c80_controller(image)):
        properties.append('chip-sleep-counter=on')
    return properties
