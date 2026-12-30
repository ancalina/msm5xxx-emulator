"""Resolve the bus outputs and high scratch space used by reset and its callbacks."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def _branch(at, word):
    displacement = (word & 0xffffff) << 2
    return at + 8 + (displacement ^ 0x2000000) - 0x2000000


def reset_bus(image: bytes) -> tuple[int, list[str]]:
    """Return extra boot-input bank bits and options proved on the reset path."""
    facts = facts_for(image)

    def covered(at, size):
        return 0 <= at <= len(image) - size and facts.view.covers(
            at, size, phase='reset', bank='primary')

    def word(at):
        if at & 3 or not covered(at, 4):
            return -1
        return struct.unpack_from('<I', image, at)[0]

    if word(0) >> 24 != 0xea:
        return 0, []
    entry = _branch(0, word(0))
    if not covered(entry, 12):
        return 0, []
    reset = facts.function(CodeAddress(entry, 'arm', 'reset', 'primary'), budget=512)
    pcs = {p.address for p in reset.instructions if p.isa == 'arm'}
    stack = set()
    calls = set()
    reset_blx = False
    context = None
    accesses = list(reset.accesses)
    for pc in sorted(pcs):
        ins = word(pc)
        if ins >> 16 != 0xe59f:
            continue
        reg = (ins >> 12) & 15
        value = word(pc + 8 + (ins & 0xfff))
        if value < 0 or pc + 4 not in pcs:
            continue
        following = word(pc + 4)
        if reg == 13 or following == 0xe1a0d000 + reg:
            stack.add(value)
        if (reg == 12 and following == 0xe8ac67ff and word(pc + 8) == 0xe10fb000 and
                word(pc + 12) == 0xe8ac0800 and word(pc + 16) == 0xe14fb000 and
                word(pc + 20) == 0xe8ac0800 and value <= 0xffffff00):
            context = value
        if (following == 0xe12fff30 + reg and covered(value & 0xfffe, 4) and
                (value & 1 or not value & 3)):
            reset_blx = True
            if 0xffff0000 <= value < 0xffff3000:
                calls.add(value & 0xffff)
        # LDR r4, table; LDR r0,[r4],#4; CMP r0,#0; BEQ; mode switch; BLX r0.
        if (reg != 4 or following != 0xe4940004 or word(pc + 8) != 0xe3500000 or
                word(pc + 12) >> 24 != 0x0a or pc + 28 not in pcs or
                [word(pc + k) for k in (16, 20, 24, 28)] !=
                [0xe321f0d2, 0xe1a0e004, 0xe321f0d3, 0xe12fff30]):
            continue
        # shortcut: follow the first eight constructor slots; extend on later evidence.
        for pos in range(value, value + 32, 4):
            target = word(pos)
            if target <= 0 or not covered(target & ~1, 2 if target & 1 else 4):
                break
            reset_blx = True
            if target & 1:
                callback = CodeAddress(target - 1, 'thumb', 'reset', 'primary')
                accesses.extend(facts.function(callback, budget=128).accesses)

    mode, options = _windows(facts, accesses, calls, stack, context)
    if reset_blx:
        options.append('reset-blx=on')
    return mode, options


def _windows(facts, accesses, calls, stack, context):
    writes = [(a.address, a.width, a.value) for a in accesses
              if a.operation == 'write' and a.address is not None]
    words = {address for address, width, _ in writes if width == 4}
    bytes_ = {address for address, width, _ in writes if width == 1}
    slots = [(addr - 0x60000000, width) for addr, width, _ in writes
             if 0x600000b0 <= addr < 0x600000d0 or addr == 0x600000a0]
    timings = (0x80001600 in words and slots[:9] ==
               [(i, 4) for i in range(0xb0, 0xd0, 8)] +
               [(i, 1) for i in range(0xb4, 0xd0, 8)] + [(0xa0, 4)])
    pins = {0x84005708, 0x84005700} <= words
    halfword = (0x600001b0, 2, 0x20) in writes and 0x80001600 in words
    control = [v for addr, width, v in writes if addr == 0x60000240 and width == 4] == [3, 0]
    events = (timings or halfword or {0x80000500, 0x80000504, 0x8000050c} <= words or
              (pins and {0x8000072c, 0x80000730} <= words) or
              (control and 0x80001b3c in words) or {0x80001220, 0x80001224} <= bytes_)
    mode = 0
    options = []
    if pins:
        mode |= 0x20
    if events:
        options.append('standalone-boot-events=on')
        if 0x48000008 in words:
            mode |= 1
        if 0x60000040 in words:
            mode |= 0x10
        if control:
            options.append('boot-output-600=on')
        if all(addr in words for addr in range(0x60000180, 0x600001b0, 4)):
            mode |= 0x100
        if timings:
            options.append('boot-ebi-config=on')
            if 0x64000210 in stack:
                mode |= 0x80
        elif halfword:
            mode |= 0x40
            # The pin masks follow timing setup, sometimes in a separate callback.
            halves = {addr for addr, width, _ in writes if width == 2}
            if all(addr in halves for addr in range(0x58000020, 0x58000030, 4)):
                options.append('boot-board-580=on')
            if (0x60000014 in bytes_ and
                    all(addr in words for addr in range(0x88008030, 0x88008040, 4))):
                mode |= 0x400
    pages = set()
    if events or pins:
        pages.update((sp - 1) & ~4095 for sp in stack if 0xffff0000 < sp <= 0xfffff000)
        if context is not None and context >= 0xffff0000:
            pages.add(context & ~4095)
        for at in sorted(calls):
            if at & 1:
                target = CodeAddress(at - 1, 'thumb', 'reset', 'primary')
                init = facts.function(target, budget=128)
                if {0x63800000, 0x63800008} <= {
                        a.address for a in init.accesses if a.operation == 'write' and a.width == 4}:
                    mode |= 0x200
                    break
    if calls and (events or pins):
        options.append('boot-shadow=ram')
        pages = {p for p in pages if p >= 0xffff3000}
    # The signal-memory property accepts at most eight page ranges.
    if 0 < len(pages) <= 8:
        options.append('signal-memory=' + ':'.join(f'{p:x}:1000' for p in sorted(pages)))
    return mode, options


def add_reset_windows(image: bytes, properties: list[str], machine: str) -> bool:
    """Merge disjoint boot routes and report reset BLX evidence for CPU selection."""
    mode, options = reset_bus(image)
    if mode:
        current = next((p for p in properties if p.startswith('boot-inputs=')), None)
        if current:
            mode |= int(current.split('=')[1], 16)
            properties.remove(current)
            if mode & 8:  # Existing controller mode already includes the DRAM port.
                mode &= ~0x200
        properties.append(f'boot-inputs={mode:x}')
    requires_armv5 = 'reset-blx=on' in options
    for option in options:
        if option == 'reset-blx=on':
            continue
        key = option.split('=')[0] + '='
        if key in machine or option in properties:
            continue
        if key == 'boot-shadow=':
            signal = next((p for p in machine.split(',') if p.startswith('signal-memory=')), None)
            if signal:
                ranges = [int(v, 16) for v in signal.split('=')[1].split(':')]
                if any(base < 0xffff3000 and base + size > 0xffff0000
                       for base, size in zip(ranges[::2], ranges[1::2])):
                    continue
        if not any(p.startswith(key) for p in properties):
            properties.append(option)
    return requires_armv5
