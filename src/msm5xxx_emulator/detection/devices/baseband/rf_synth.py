"""Select the external serial synthesizer from its GPIO writer and lock consumer."""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
from msm5xxx_emulator.detection.facts import facts_for


def _half(image, at):
    return struct.unpack_from('<H', image, at)[0] if 0 <= at <= len(image) - 2 else None


def _word(image, at):
    return struct.unpack_from('<I', image, at)[0] if 0 <= at <= len(image) - 4 else None


def _literal(image, at, register):
    return facts_for(image).thumb_literal_value(at, register)


def _instructions(image, at, size):
    if at < 0 or at + size > len(image):
        return ()
    return tuple((i.mnemonic, i.op_str) for i in
                 Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(image[at:at + size], at))


def _call(image, at):
    return facts_for(image).thumb_call_target(at)


def _routing(image, descriptor):
    matches = []
    at = 0
    while (at := image.find(struct.pack('<H', 0x2201), at)) >= 0:
        start = at
        at += 2
        if start & 1 or _half(image, start + 2) != 9 << 6 | 2 << 3 | 2:
            continue
        groups = (
            (0, (('movs', 'r2, #1'), ('lsls', 'r2, r2, #9'),
                 ('movs', 'r1, #2'), ('movs', 'r0, #0'))),
            (12, (('movs', 'r2, #1'), ('lsls', 'r2, r2, #0xa'),
                  ('movs', 'r1, #2'), ('movs', 'r0, #1'))),
            (24, (('movs', 'r2, #0xff'), ('adds', 'r2, #1'),
                  ('movs', 'r1, #2'), ('movs', 'r0, #2'))),
        )
        if any(_instructions(image, start + off, 8) != ops for off, ops in groups):
            continue
        calls = [_call(image, start + off) for off in (8, 20, 32)]
        if calls[0] is None or len(set(calls)) != 1:
            continue
        veneer = calls[0]
        arm = tuple((i.mnemonic, i.op_str) for i in
                    Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(image[veneer+4:veneer+12], veneer+4))
        pointer = _word(image, veneer + 12)
        if (_instructions(image, veneer, 4) != (('bx', 'pc'), ('mov', 'r8, r8'))
                or arm != (('ldr', 'ip, [pc]'), ('bx', 'ip'))
                or pointer is None or not pointer & 1):
            continue
        wrapper = pointer - 1
        setter = _call(image, wrapper + 2)
        if setter is None or _literal(image, setter + 6, 3) != descriptor:
            continue
        if (_instructions(image, setter, 6) != (
                ('push', '{r4}'), ('movs', 'r4, #0'), ('cmp', 'r0, #0'))
                or _instructions(image, setter + 8, 10) != (
                    ('beq', '#' + hex(setter + 0x1e)), ('cmp', 'r0, #1'),
                    ('beq', '#' + hex(setter + 0x28)), ('cmp', 'r0, #2'),
                    ('bne', '#' + hex(setter + 0x1a)))):
            continue
        if _instructions(image, setter + 0x12, 8) != (
                ('str', 'r1, [r3, #0xc]'), ('str', 'r2, [r3, #0x10]'),
                ('adds', 'r3, #0x14'), ('stm', 'r3!, {r2, r4}')):
            continue
        if _instructions(image, setter + 0x1e, 8) != (
                ('str', 'r1, [r3, #0x1c]'), ('str', 'r2, [r3, #0x20]'),
                ('adds', 'r3, #0x24'), ('stm', 'r3!, {r2, r4}')):
            continue
        if _instructions(image, setter + 0x28, 8) != (
                ('str', 'r1, [r3, #0x2c]'), ('str', 'r2, [r3, #0x30]'),
                ('adds', 'r3, #0x34'), ('stm', 'r3!, {r2, r4}')):
            continue
        matches.append((start, veneer, wrapper, setter))
    return matches[0] if len(matches) == 1 else None


def find_serial_rf_synth(image):
    readers = []
    pool = 0
    while (pool := image.find(struct.pack('<I', 0x03000720), pool)) >= 0:
        for at in range(max(4, pool - 1024) & ~1, pool, 2):
            if _literal(image, at, 0) != 0x03000720:
                continue
            if (_instructions(image, at - 4, 4) != (
                    ('push', '{r3, r4, r5, r6, r7, lr}'),
                    ('adds', 'r4, r0, #0'))):
                continue
            if (_instructions(image, at + 2, 8) == (
                    ('ldrh', 'r0, [r0, #0x10]'), ('lsls', 'r0, r0, #0x1f'),
                    ('movs', 'r3, #0'), ('cmp', 'r0, #0'))):
                # PC-relative pool displacements do not identify a board.
                readers.append(at - 4)
        pool += 4
    if len(readers) != 1:
        return None
    writers = []
    # Architectural Thumb MOVS R1,#17; the following shift forms slave 4's
    # 0x44 command header. Operands, GPIO table, and framing are checked below.
    needle = struct.pack('<H', 0x2000 | 1 << 8 | 17)
    at = 0
    while (at := image.find(needle, at)) >= 0:
        entry = at - 0x24
        if not at & 1 and _instructions(image, at, 4) == (
                ('movs', 'r1, #0x11'), ('lsls', 'r1, r1, #0x12')):
            table = _literal(image, entry + 0x40, 0)
            if (table is not None and 0 <= table <= len(image) - 36
                    and tuple(struct.unpack_from('<9I', image, table)) == (
                        0x030006e8, 0x03000720, 0x030006f4,
                        0x030006ec, 0x03000724, 0x030006f8,
                        0x09000008, 0x09000060, 0x09000000)
                    and _instructions(image, entry + 0x1e, 6) == (
                        ('lsls', 'r1, r4, #0x19'),
                        ('lsrs', 'r1, r1, #0x11'), ('orrs', 'r0, r1'))
                    and _instructions(image, entry + 0xde, 6) == (
                        ('movs', 'r7, #8'), ('lsls', 'r6, r1, #8'),
                        ('bpl', '#' + hex(entry + 0xe8)))
                    and _instructions(image, entry + 0xee, 12) == (
                        ('str', 'r6, [r0]'), ('str', 'r2, [r0]'),
                        ('lsls', 'r1, r1, #1'), ('str', 'r6, [r0]'),
                        ('subs', 'r7, #1'), ('bne', '#' + hex(entry + 0xe0)))):
                writers.append((entry, table))
        at += 2
    if len(writers) != 1:
        return None
    writer, table = writers[0]
    descriptor = _literal(image, writer + 0x28, 5)
    routing = _routing(image, descriptor) if descriptor is not None else None
    if routing is None:
        return None
    initializer, veneer, wrapper, setter = routing
    return {'consumer': readers[0], 'writer': writer, 'ports': table, 'descriptor': descriptor,
            'initializer': initializer, 'setter': setter,
            'spans': ((readers[0], 0x70), (writer, 0x1b2), (table, 36),
                      (initializer, 36), (veneer, 16), (wrapper, 12), (setter, 0x32))}


def machine_properties(original, loaded):
    profile = find_serial_rf_synth(original)
    if original != loaded and find_serial_rf_synth(loaded) != profile:
        return ''
    if profile is None or any(original[a:a+n] != loaded[a:a+n]
                              for a, n in profile['spans']):
        return ''
    return ',serial-rf-synth=on'
