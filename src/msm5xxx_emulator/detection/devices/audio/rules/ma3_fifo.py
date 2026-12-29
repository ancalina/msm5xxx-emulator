"""Thumb MA3 register reads, burst writes and shared readiness pollers."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.arm import (
    _thumb_writes_register, thumb_bl_target, thumb_literal_value,
)
from .accesses import _THUMB_BL, _synthesized_base_accesses


def _word(image, pos):
    return struct.unpack_from('<H', image, pos)[0]


def _entry(image, call):
    # The compiler can put literal loads before the saved-register frame.
    return next((i for i in range(call, max(-1, call - 0x400), -2)
                 if _word(image, i) >> 8 == 0xb5), None)


def _packet_sites(image, start, end, base, data):
    """Follow synthesized index pointers and literal data pointers.

    Some routines restore the index by subtracting the port stride from
    the data pointer. The short error returns share a success continuation.
    """
    sites = {f'{kind}_{port}': [] for kind in ('write', 'read') for port in (0, data - base)}
    regs = {}
    for pos in range(start, end, 2):
        op = _word(image, pos)
        reg, dest, src = (op >> 8) & 7, op & 7, (op >> 3) & 7
        address = regs.get(src)
        code = op & 0xf800
        if code in (0x7000, 0x7800) and address is not None:
            address += (op >> 6) & 31
            if address in (base, data):
                kind = 'write' if code == 0x7000 else 'read'
                sites[f'{kind}_{address - base}'].append(pos)
        if code == 0x4800:
            regs[reg] = thumb_literal_value(image, pos, reg)
        elif code == 0x2000:
            regs[reg] = op & 255
        elif code == 0 and address is not None:
            regs[dest] = (address << ((op >> 6) & 31)) & 0xffffffff
        elif code in (0x3000, 0x3800) and regs.get(reg) is not None:
            regs[reg] += (-1 if code == 0x3800 else 1) * (op & 255)
        elif op & 0xfc00 == 0x1c00 and address is not None:
            regs[dest] = address + (-1 if op & 0x200 else 1) * ((op >> 6) & 7)
        elif code == 0xf000:
            for r in range(4):
                regs.pop(r, None)
        elif op & 0xfe00 != 0xbc00:  # POP on the returning path only
            for r in tuple(regs):
                if _thumb_writes_register(op, r):
                    regs.pop(r)
    return sites


def _linked(calls, edges):
    """Find a unique caller of the given device helpers, allowing each to move."""
    first, target = next(iter(edges.items()))
    matches = [at - first for at, callee in calls.items()
               if callee == target and at >= first
               and all(calls.get(at - first + off) == expected for off, expected in edges.items())]
    return matches[0] if len(matches) == 1 else None


def _packet_links(calls, reader, fifo, writer, block, configure, status):
    # Command and bulk packets share two writers. Their dispatcher also
    # reads registers and queues four FIFO transfers.
    command = _linked(calls, {0x80: writer, 0xae: writer, 0xd6: block})
    bulk = _linked(calls, {0x40: reader, 0xd8: writer, 0x104: block,
                           0x110: writer, 0x156: writer, 0x164: block,
                           0x190: writer, 0x204: writer, 0x212: block, 0x23a: writer})
    if command is None or bulk is None:
        return False
    dispatch = _linked(calls, {0x6a: reader, 0xa0: reader, 0xc0: fifo, 0x152: command,
                               0x178: fifo, 0x1b0: reader, 0x22c: fifo, 0x23e: reader,
                               0x25c: fifo, 0x280: bulk})
    mix = _linked(calls, {0x40: fifo, 0x66: fifo, 0x82: fifo})
    if mix is None:
        return False
    stream = _linked(calls, {0x38: fifo, 0x6e: status, 0x19a: mix, 0x1bc: fifo})
    if None in (dispatch, stream) or calls.get(configure + 0x132) != fifo:
        return False
    flush = calls.get(stream + 0x2a)
    if flush is None or calls.get(flush + 0x56) != fifo or calls.get(stream + 0x7a) != flush:
        return False
    return (_linked(calls, {0x56: flush, 0x168: dispatch, 0x1aa: stream, 0x1b2: mix}) is not None
            and _linked(calls, {0x1c: flush, 0x7c: configure}) is not None
            and any(target == configure and (start := calls.get(at + 8)) is not None
                    and calls.get(start + 0x20) == fifo
                    for at, target in calls.items())
            and _linked(calls, {0x30: fifo, 0x34: status + 0x46, 0x40: fifo}) is not None)


def _fifo_profile(image, verifier, reader):
    if not (2 <= verifier <= len(image) - 0x60 and 0 <= reader <= len(image) - 0xc0):
        return None
    # Select read command 3, encode the variable-length address in seven-bit
    # groups, send it through the data port, then poll the read-ready mask.
    mov, shift, store = struct.unpack_from('<3H', image, reader + 6)
    reg = (mov >> 8) & 7
    if (mov & 0xf800 != 0x2000 or shift & 0xf83f != reg * 9
            or store != 0x7001 | reg << 3
            or _word(image, reader + 4) != 0x2103
            or _word(image, reader + 0xc) != 0x2880
            or _word(image, reader + 0x48) != 0x2080):
        return None
    base = (mov & 255) << ((shift >> 6) & 31)
    data = thumb_literal_value(image, reader + 0x6a, 6)
    packet = data is not None
    stride = data - base if packet else (_word(image, reader + 0x70) >> 6) & 31
    if (not 0x02001000 <= base <= 0x02ffff00 or packet and base != 0x02800000
            or stride != (128 if packet else 4)
            or _word(image, reader + (0x72 if packet else 0x70)) !=
                (0x7031 if packet else 0x7001 | reg << 3 | stride << 6)
            or _word(image, reader + (0xb0 if packet else 0x98)) !=
                (0x7830 if packet else 0x7800 | reg << 3 | stride << 6)):
        return None
    state = thumb_literal_value(image, reader + 0x62, 5 if packet else 6)
    ready = thumb_bl_target(image, reader + 0x5e)
    poll = thumb_bl_target(image, reader + (0x8a if packet else 0x88))
    if (not state or state & 3 or ready is None or poll is None
            or not 0 <= poll < ready <= len(image) - 12):
        return None
    calls = {}
    for match in _THUMB_BL.finditer(image):
        pos = match.start()
        if not pos & 1:
            target = thumb_bl_target(image, pos)
            if 0 <= target < len(image):
                calls[pos] = target
    # The FIFO and both packet emitters wait on the reader's status port.
    waits = sorted({owner for at, target in calls.items()
                    if target == ready and (owner := _entry(image, at)) is not None})
    if len(waits) != 4 or waits[1] != reader or waits[0] < 2:
        return None
    fifo, _, writer, block = waits
    if (fifo + 0x40 > reader or _word(image, fifo + 4) != 0x2002
            or _word(image, fifo + 0xe) != 0x09ac
            or thumb_literal_value(image, fifo + (0x3c if packet else 0x3a), 1) != state
            or not all(calls.get(fifo + off) == ready for off in
                       ((0x14, 0x34) if packet else (0x12, 0x32)))):
        return None
    callback = _entry(image, fifo - 2)
    if callback is None or callback + 0x20 > fifo:
        return None
    reset_calls = [at for at, target in calls.items() if target == verifier - 2]
    if len(reset_calls) != 4:
        return None
    reset, setup = (_entry(image, reset_calls[i]) for i in (0, 2))
    if (reset is None or setup is None or setup + 0x98 > len(image)
            or not block < verifier < reset < setup
            or reset_calls[:2] != [reset + 0x5e, reset + 0xd4]
            or reset_calls[2:] != [setup + off for off in ((0x24, 0x50) if packet else (0x26, 0x46))]):
        return None
    configure = calls.get(reset_calls[2] - 4)
    if (configure is None or not reset < configure < setup
            or not all(calls.get(setup + offset) == fifo for offset in
                       ((0x74, 0x8a) if packet else (0x6a, 0x80)))
            or _linked(calls, {0x142: configure, 0x148: reset, 0x166: fifo, 0x17c: fifo}) is None):
        return None
    # The status decoder starts with a zero accumulator and polls four flags.
    accesses = [a for a in _synthesized_base_accesses(image) if a['base'] == base]
    reads = [a['offset'] for a in accesses if a['kind'] == 'read' and not a['port_offset']]
    status = [at - 8 for at in reads if poll < at - 8 < ready and _word(image, at - 8) == 0x2000
              and calls.get(at + 0x42) == at - 8
              and all(at + delta in reads for delta in (8, 0x1e, 0x28))]
    if len(status) != 1:
        return None
    status = status[0]
    if poll + (8 if packet else 10) not in reads or ready + (6 if packet else 8) not in reads:
        return None
    if packet:
        if (not _packet_links(calls, reader, fifo, writer, block, configure, status)
                or thumb_literal_value(image, callback + 0xe, 2) != state
                or thumb_literal_value(image, reset + 0xfc, 1) != state):
            return None
        sites = _packet_sites(image, callback, setup + 0x98, base, data)
        sites['read_0'] = [i for i in reads if poll - 0x26 <= i <= ready + 6]
        if (sites['read_128'] != [callback + 12, reader + 0xb0]
                or fifo + 0x24 not in sites['write_128'] or reset + 0x28 not in sites['write_0']):
            return None
        writers = [fifo, block]
        pollers = [status, poll, ready]
        grammar = 'ma3-readback-fifo-v1'
    else:
        # Registration passes the Thumb byte callback to the GPIO initializer.
        if (thumb_literal_value(image, callback + 0x1a, 1) != state
                or _linked(calls, {4: reset, 0x1c: reset}) is None):
            return None
        installers = [calls.get(at + 0x9a) for at, target in calls.items() if target == setup]
        if not any(entry is not None and thumb_literal_value(image, entry + 0x38, 2) == (callback - 2) | 1
                   and entry + 0x42 in calls for entry in installers):
            return None
        sites = {f'{kind}_{port}': [] for kind in ('write', 'read') for port in (0, stride)}
        for access in accesses:
            at = access['offset']
            if callback <= at < setup + 0x98 or poll <= at <= ready + 8:
                name = f"{access['kind']}_{access['port_offset']}"
                if name not in sites:
                    return None
                sites[name].append(at)
        if sites['read_4'] != [callback + 0x18] or fifo + 0x22 not in sites['write_4']:
            return None
        writers = [fifo]
        pollers = [ready, poll, status]
        grammar = 'ma3-callback-readback-fifo-v1'
    # Reject a lost byte store or an unrelated port owner even if all calls
    # remain. The two drivers have distinct reset and burst transactions.
    counts = (66, 76, 7, 2) if packet else (63, 67, 6, 1)
    if tuple(map(len, sites.values())) != counts:
        return None
    return dict(family='ma3', grammar=grammar, static_status='accepted', reject_reason=None,
                base=base, data_offset=stride, verifier_entry=verifier, register_reader=reader,
                fifo_writers=writers, status_pollers=pollers, block_write_offsets=[], sites=sites,
                register_readback=[[0x90, 0xa0, 0x60], [0xa0, 0xb0, 0x3c], [0x14a, 0x152, 0x40]])


def find_ma3_fifo_candidate(image):
    from .ma3 import _thumb_readback_verifiers
    found = [profile for verifier, reader in _thumb_readback_verifiers(image)
             if (profile := _fifo_profile(image, verifier, reader)) is not None]
    if len(found) == 1:
        return found[0]
    return dict(family='ma3', grammar='ma3-readback-fifo-v1', static_status='rejected',
                reject_reason='ambiguous-fifo' if found else 'unlinked-fifo')
