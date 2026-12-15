"""Code evidence for the C80-family sleep counter."""
import struct
from collections import Counter

from msm5xxx_emulator.detection.arm import _thumb_writes_register
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.values import CodeAddress
from .sleep_counter import find_sleep_counter_wait


def _has_c80_controller(image):
    """Find status reads, W1C writes and mask writes in one Thumb handler."""
    literal = struct.pack('<I', 0x03000c80)
    facts = facts_for(image)
    accesses = []
    cursor = 0
    scanned_end = 0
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
                                     (word >> 6 & 31) * 2))
                if (_thumb_writes_register(word, register) or
                        (ins.mnemonic in ('bl', 'blx') and register < 4) or
                        ins.mnemonic in ('b', 'b.w', 'bx', 'pop')):
                    break
                pc += ins.size
        scanned_end = pool
    required = {('read', 0), ('read', 4), ('write', 0), ('write', 4),
                ('write', 0x14), ('write', 0x18)}
    accesses.sort()
    counts = Counter()
    left = 0
    for pc, kind, offset in accesses:
        counts[kind, offset] += 1
        while pc - accesses[left][0] >= 0x200:
            _, old_kind, old_offset = accesses[left]
            counts[old_kind, old_offset] -= 1
            left += 1
        if all(counts[item] for item in required):
            return True
    return False


def machine_properties(image, config):
    if (getattr(config, 'board_revision_register', None) != 0x03000740
            and find_sleep_counter_wait(image) is not None
            and _has_c80_controller(image)):
        return ['chip-sleep-counter=on']
    return []
