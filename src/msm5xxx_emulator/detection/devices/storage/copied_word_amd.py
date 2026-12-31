"""Source-linked word-addressed AMD partition selected from a copied table."""
from __future__ import annotations
import struct
from msm5xxx_emulator.detection.arm import arm_b_target
from msm5xxx_emulator.detection.facts import facts_for, source_prefix, CodeAddress
from .copied_word_amd_boot import (
    _Unclosed,
    _need,
    _u32,
    _hits,
    _decode,
    _normalized,
    _sequence,
    _target,
    _literal,
    _guard_cfg,
    _stack_leaf_return,
    _bounded_zero_helper,
    _manual_zero_return,
    _root_stack,
    _reset_handoff_reachable,
)


def _copy(image, ram, ram_size, guards):
    # Eight 32-bit load/store pairs, not a fixed ROM offset or an image digest.
    anchor = struct.pack('<2H', 0xcd01, 0xc401) * 8  # LDM r5!,{r0}; STM r4!,{r0}
    candidates = []
    reset = arm_b_target(image, 0)
    _need(reset is not None and 0 <= reset < len(image) - 4, 'copy-reset-vector')
    for hit in _hits(image, anchor):
        at = hit - 36
        if at < 0 or at & 1:
            continue
        local = []
        try:
            ins = _decode(image, at, 84)
            _need(_sequence(ins, ['ldr r1, [pc]', 'push {r7}', 'movs r0, #1', 'strb r0, [r1]',
                'movs r2, #0', 'strb r2, [r1]', 'ldr r0, [pc]', 'ldr r4, [pc]',
                'ldr r0, [r0]', 'ldr r5, [r4]', 'ldr r4, [pc]', 'ldr r3, [pc]',
                'lsrs r0, r0, #5', 'movs r2, #1', 'ldr r4, [r4]', 'str r0, [r3]',
                'adds r7, r3, #0', 'b #target'] + ['ldm r5!, {r0}', 'stm r4!, {r0}'] * 8 + [
                'strb r2, [r1]', 'movs r0, #0', 'strb r0, [r1]', 'ldr r0, [r7]',
                'subs r0, #1', 'str r0, [r7]', 'adds r3, r0, #1', 'bne #target']), 'copy-loop-grammar')
            _need(_target(ins[17]) == ins[37].address and _target(ins[41]) == hit, 'copy-loop-edges')
            n_cell, src_cell, dst_cell = (_literal(image, ins[i], local) for i in (6, 7, 10))
            _need(src_cell + 4 == dst_cell and dst_cell + 4 == n_cell, 'copy-header-link')
            src, dst, length = (_u32(image, x) for x in (src_cell, dst_cell, n_cell))
            _need(ram <= dst < dst + length <= ram + ram_size and length > 0 and length % 4 == 0 and
                not src & 3 and not dst & 3 and 0 <= src < src + length <= len(image), 'copy-bounds')
            tail = _decode(image, at+84, 0x2e)
            _need(_sequence(tail, ['ldr r0, [pc]', 'ldr r0, [r0]', 'lsls r0, r0, #0x1b',
                'lsrs r0, r0, #0x1d', 'str r0, [r7]', 'b #target', 'ldm r5!, {r0}', 'stm r4!, {r0}',
                'strb r2, [r1]', 'movs r3, #0', 'strb r3, [r1]', 'ldr r0, [r7]', 'subs r0, #1',
                'str r0, [r7]', 'adds r3, r0, #1', 'bne #target', 'strb r2, [r1]', 'strb r3, [r1]',
                'ldr r0, [pc]', 'ldr r0, [r0]', 'str r0, [r7]', 'ldr r0, [pc]', 'ldr r4, [r0]']),
                'copy-tail-grammar')
            _need(_literal(image,tail[0],local)==n_cell and _target(tail[5])==tail[11].address and
                _target(tail[15])==tail[6].address, 'copy-tail-edges')
            zero_n,zero_dst=(_literal(image,tail[j],local) for j in (18,21))
            zbase,zlen=(_u32(image,j) for j in (zero_dst,zero_n))
            _need(ram <= zbase < zbase+zlen <= ram+ram_size and zbase>=dst+length, 'copy-zero-overlap')
            local.append((min(zero_dst,zero_n),max(zero_dst,zero_n)+4))
            # Pulsed byte writes are in the established low peripheral
            # aperture, disjoint from supplied ROM and RAM. Bind the literal
            # rather than letting a redirected pulse overwrite copied data.
            pulse = _literal(image, ins[0], local)
            _need(0x03000000 <= pulse < 0x04000000 and pulse>=len(image) and
                  not ram<=pulse<ram+ram_size,'copy-pulse-alias')
            counter = _literal(image, ins[11], local)
            _need(ram <= counter <= ram + ram_size - 4 and not dst <= counter < dst + length, 'copy-counter-overlap')
            # Find a reset-root ARM branch into the stack setup + interworking handoff.
            owners = []
            for site in range(reset, min(reset + 0x200, len(image) - 4), 4):
                entry = arm_b_target(image, site)
                if entry is None or not 0 <= entry <= len(image) - 0x34:
                    continue
                arm = _decode(image, entry, 0x34, arm=True)
                if len(arm) != 13:
                    continue
                # Every instruction from entry to the interworking branch
                # is checked, including the physical register feeding BX.
                # This is an unconditional straight-line mode-stack setup;
                # arbitrary branches or writes cannot occupy its slots.
                if not _sequence(arm[:10], [
                    'msr cpsr_c, #0xd2','ldr sp, [pc]','msr cpsr_c, #0xdf',
                    'ldr sp, [pc]','msr cpsr_c, #0xd1','eor sp, sp, sp',
                    'ldr sp, [pc]','msr cpsr_c, #0xd3','ldr r0, [pc]','tst r0, #1']):
                    continue
                if arm[10].mnemonic!='ldrne' or arm[11].mnemonic!='ldreq' or _normalized(arm[12])!='bx r0':
                    continue
                own = []
                stack_values=[_literal(image,arm[j],own,arm=True) for j in (1,3,6)]
                if not all(ram+4<=sp<=ram+ram_size and sp%4==0 for sp in stack_values):
                    continue
                if _literal(image, arm[8], own, arm=True) != at | 1:
                    continue
                if not (arm[10].op_str.startswith('lr, [pc,') and arm[11].op_str.startswith('lr, [pc,') and
                    _literal(image, arm[10], own, arm=True) == (entry + 0x34) | 1 and
                    _literal(image, arm[11], own, arm=True) == entry + 0x38):
                    continue
                try:
                    sp=_reset_handoff_reachable(image, reset, site, ram, ram_size, own)
                    _need(all(not(a<sp and sp-4<b) for a,b in (
                        (dst,dst+length),(zbase,zbase+zlen),(counter,counter+4))),
                        'copy-svc-stack-alias')
                except (_Unclosed, ValueError, IndexError, struct.error):
                    continue
                owners.append((site, entry, own))
            _need(len(owners) == 1, 'copy-reset-handoff')
            site, entry, own = owners[0]
            local.extend(own + [(0, 4), (site, site + 4), (entry, entry + 0x34),
                                 (at, at + 84 + 0x2e), (src_cell, n_cell + 4), (src, src + length)])
            candidates.append((src, dst, length, local))
        except (_Unclosed, ValueError, IndexError, struct.error):
            continue
    _need(len(candidates) == 1, 'copy-owner-ambiguous' if candidates else 'copy-owner-unclosed')
    src, dst, length, proof = candidates[0]
    guards.extend(proof)
    return src, dst, length


def _descriptor(image, src, length, flash, guards):
    # The field offsets follow the linked callback's +0x80/+0x30/+0x34 and
    # +0xc0 dispatch; the sector count and all media geometry are read, not selected.
    found = []
    for at in range(src + 8, src + length - 0xd0 + 1, 4):
        count = _u32(image, at + 4)
        if not 1 <= count <= 39:
            continue
        sectors = struct.unpack_from('<39I', image, at + 8)
        sector = sectors[0]
        if sector < 0x1000 or sector & (sector - 1) or any(x != sector for x in sectors[:count]) or any(sectors[count:]):
            continue
        ident, reserved, banks, start, words = struct.unpack_from('<5I', image, at + 0xa4)
        base, size = start * 2, words * 2
        if reserved or banks != 1 or size != sector * count or not 0 < base < base + size <= flash or base % sector:
            continue
        methods = struct.unpack_from('<6I', image, at + 0xb8)
        if not all(x & 1 and x < len(image) for x in methods) or len(set(methods)) != 6:
            continue
        # The captured partition must be present; padding missing EFS is forbidden.
        if base + size > len(image):
            continue
        found.append((at, base, size, sector, ident, methods))
    _need(len(found) == 1, 'descriptor-unclosed' if not found else 'descriptor-ambiguous')
    at, base, size, sector, ident, methods = found[0]
    _need((ident & 0xffff) not in (0, 0xffff) and (ident >> 16) not in (0, 0xffff), 'descriptor-id')
    guards.append((at - 8, at + 0xd0))
    return at, base, size, sector, ident, methods


def _closed_function(image, entry, guards):
    facts = facts_for(image)
    f = facts.function(CodeAddress(entry, 'thumb'), budget=512)
    _need(f.complete and not f.truncated and not f.unresolved, 'nor-callback-cfg-unclosed')
    sites = {site.address for site in f.instructions}
    for site in f.instructions:
        ins = facts.decode(site)
        _need(ins is not None, 'nor-callback-decode')
        guards.append((site.address,site.address+ins.size))
    guards.extend((literal.pool,literal.pool+4) for literal in f.literals)
    return sites


def _semantic_contains(ins, expected, reachable):
    return any(_sequence(ins[i:], expected) and
               all(x.address in reachable for x in ins[i:i+len(expected)])
               for i in range(len(ins) - len(expected) + 1))


def _reachable_all(reachable, *instructions):
    _need(all(x.address in reachable for x in instructions), 'nor-callback-dead-code')


def _program_predicates(p, reachable, variant_a):
    # Both paths accept only the documented zero/2 service states.
    eq_i = 12 if variant_a else 15
    register = 'r4' if variant_a else 'r1'
    _need(_sequence(p[eq_i-1:], [f'cmp {register}, #0', 'beq #target',
              f'cmp {register}, #2', 'bne #target']), 'nor-program-state-predicates')
    _reachable_all(reachable,*p[eq_i-1:eq_i+3])


def _erase_command_proof(image, e, reachable, state, variant_a, guards):
    # The target is derived from the selected partition word offset plus the
    # caller sector offset, then converted to a bus address. Both observed
    # register allocations carry the six ordered command writes to the same
    # two computed unlock addresses, not unrelated nearby constants/stores.
    if variant_a:
        geometry = ['ldr r0, [pc]', 'lsrs r1, r5, #1', 'ldr r0, [r0]', 'movs r5, #0xaa',
            'adds r0, #0x80', 'ldr r0, [r0, #0x30]', 'adds r0, r0, r1', 'ldr r1, [pc]',
            'str r0, [r1]', 'ldr r1, [pc]', 'lsls r0, r0, #1', 'ldr r1, [r1]',
            'adds r0, r0, r1']
        commands = ['lsls r1, r5, #4', 'adds r1, r0, r1', 'strh r5, [r1, #0xa]',
            'movs r2, #0x15', 'lsls r2, r2, #6', 'movs r3, #0x55', 'adds r2, r0, r2',
            'strh r3, [r2, #0x14]', 'movs r6, #0x80', 'strh r6, [r1, #0xa]',
            'strh r5, [r1, #0xa]', 'strh r3, [r2, #0x14]', 'movs r2, #0x30',
            'strh r2, [r1, #0xa]']
        links = (19,26,28)
        entry = ['ldr r4, [pc]', 'adds r5, r0, #0']
    else:
        geometry = ['ldr r0, [pc]', 'lsrs r1, r4, #1', 'ldr r0, [r0]',
            'adds r0, #0x80', 'ldr r0, [r0, #0x30]', 'adds r0, r0, r1', 'ldr r1, [pc]',
            'str r0, [r1]', 'ldr r1, [pc]', 'lsls r0, r0, #1', 'ldr r1, [r1]',
            'adds r4, r0, r1', 'adds r0, r4, #0', 'bl #target']
        commands = ['movs r3, #0xaa', 'lsls r0, r3, #4', 'adds r0, r4, r0',
            'strh r3, [r0, #0xa]', 'movs r1, #0x15', 'lsls r1, r1, #6',
            'movs r2, #0x55', 'adds r1, r4, r1', 'strh r2, [r1, #0x14]',
            'movs r6, #0x80', 'strh r6, [r0, #0xa]', 'strh r3, [r0, #0xa]',
            'strh r2, [r1, #0x14]', 'movs r1, #0x30', 'strh r1, [r0, #0xa]']
        links = (19,25,27)
        entry = ['ldr r5, [pc]', 'adds r4, r0, #0']
    _need(_sequence(e[1:], entry) and _literal(image,e[1],guards)==state and
          _sequence(e[19:], geometry+commands), 'nor-erase-address-data-sequence')
    _need(tuple(_literal(image,e[j],guards) for j in links)==(state+4,state+12,state+8),
          'nor-erase-media-global-link')
    _reachable_all(reachable,*e[1:3],*e[19:19+len(geometry)+len(commands)])


def _selector_irq_save(image, at, guards):
    # This pre-probe helper enters ARM state and returns the original CPSR
    # interrupt mask through r0. Require the actual source-owned return, not
    # an assumed successful BL continuation after an arbitrary target.
    _need(not at & 3 and _sequence(_decode(image,at,2), ['bx pc']) and
          _sequence(_decode(image,at+4,20,arm=True), [
              'mrs r0, apsr','orr r1, r0, #0xc0','msr cpsr_c, r1',
              'and r0, r0, #0xc0','bx lr']), 'nor-preprobe-irq-save')
    facts=facts_for(image); entry=CodeAddress(at,'thumb')
    fn=facts.function(entry,budget=32,stop_at_initial_return=True)
    _guard_cfg(facts,fn,guards)
    expected={entry,*(CodeAddress(at+offset,'arm') for offset in range(4,24,4))}
    _need(set(fn.instructions)==expected and not fn.calls and
          set(fn.instructions)-{source for source,_ in fn.control_edges}=={CodeAddress(at+20,'arm')},
          'nor-preprobe-return')


def supplied_intervals(image, intervals):
    view=facts_for(image).view
    return all(0<=a<b<=len(image) and view.covers(a,b-a,phase='reset',bank='primary')
               for a,b in intervals)


def _callback_proof(image, methods, guards):
    reset, read, program, erase, poll, result = (x & ~1 for x in methods)
    _need(_sequence(_decode(image, reset, 4), ['movs r0, #0', 'bx lr']), 'nor-reset-callback')
    reachable = _closed_function(image,program,guards)
    read_sites = _closed_function(image,read,guards)
    erase_sites = _closed_function(image,erase,guards)
    poll_sites = _closed_function(image,poll,guards)
    result_sites = _closed_function(image,result,guards)
    r = _decode(image, read, 32)
    _need(_sequence(r, ['push {r4, r5, r6, lr}', 'ldr r5, [pc]', 'adds r4, r1, r2',
        'ldr r3, [r5, #4]', 'adds r3, #0x80', 'ldr r6, [r3, #0x34]', 'lsls r6, r6, #1',
        'cmp r4, r6', 'bhi #target', 'ldrb r4, [r5]', 'cmp r4, #1']), 'nor-read-geometry')
    _reachable_all(read_sites,*r[:11])
    state = _literal(image, r[1], guards)
    p = _decode(image, program, 0x126)
    # Both compiler layouts have bounds on one media-word array and the same
    # AMD unlock/program sequence, preserving byte-lane RMW and DQ7/DQ5 polling.
    variant_a = _sequence(p, ['push {r3, r4, r5, r6, r7, lr}', 'ldr r3, [pc]',
        'adds r4, r1, r2', 'ldr r3, [r3]', 'adds r3, #0x80', 'ldr r5, [r3, #0x34]',
        'lsls r5, r5, #1', 'cmp r4, r5', 'bhi #target', 'ldr r4, [pc]', 'ldrb r4, [r4]', 'cmp r4, #0'])
    variant_b = _sequence(p, ['push {r3, r4, r5, r6, r7, lr}', 'adds r5, r0, #0', 'ldr r0, [pc]',
        'adds r7, r1, #0', 'ldr r0, [r0]', 'adds r1, r1, r2', 'adds r4, r2, #0', 'adds r0, #0x80',
        'ldr r2, [r0, #0x34]', 'lsls r2, r2, #1', 'cmp r1, r2', 'bhi #target', 'ldr r1, [pc]',
        'ldrb r1, [r1]', 'cmp r1, #0'])
    _need(variant_a != variant_b, 'nor-program-geometry')
    # Explicit shared failure stub and the accepted service-state branch. A
    # reachable but redirected conditional must not skip the bounds contract.
    fail_i,eq_i,neq_i,base_i=(8,12,14,15) if variant_a else (11,15,17,18)
    _reachable_all(reachable,*p[:base_i+1])
    _program_predicates(p,reachable,variant_a)
    _need(_target(p[fail_i])==_target(p[neq_i]) and _target(p[eq_i])==p[base_i].address,
          'nor-program-state-branches')
    failure_stub=next((x for x in p if x.address==_target(p[fail_i])),None)
    _need(failure_stub is not None and failure_stub.address in reachable and failure_stub.mnemonic=='b',
          'nor-program-failure-stub')
    failure=next((x for x in p if x.address==_target(failure_stub)),None)
    _need(failure is not None and failure.address in reachable and _normalized(failure)=='movs r0, #1',
          'nor-program-failure-return')
    _need(_literal(image, p[1 if variant_a else 2], guards) == state + 4 and
          _literal(image, p[9 if variant_a else 12], guards) == state and
          _literal(image, p[15 if variant_a else 18], guards) == state + 8, 'nor-program-global-link')
    if variant_a:
        arithmetic = ['movs r1, #0x15', 'lsls r1, r1, #6', 'adds r1, r3, r1', 'movs r6, #0x55',
            'lsls r6, r6, #5', 'mov ip, r3', 'add ip, r6', 'movs r5, #0x80']
        word_write = ['ldrh r3, [r0]', 'movs r6, #0xaa', 'mov r7, ip', 'strh r6, [r7, #0xa]',
            'movs r6, #0x55', 'strh r6, [r1, #0x14]', 'movs r6, #0xa0', 'mov r7, ip',
            'strh r6, [r7, #0xa]', 'strh r3, [r4]']
        lane = ['lsrs r1, r4, #1', 'lsls r1, r1, #1', 'ldrb r3, [r0]', 'ldrh r5, [r1]']
        byte_write = ['orrs r3, r6', 'ands r3, r5', 'strh r3, [r1]']
        poll_seq = ['ldrh r3, [r1]', 'adds r6, r3, #0', 'ands r6, r7', 'cmp r6, r5', 'beq #target',
            'lsls r3, r3, #0x1a', 'bpl #target', 'ldrh r1, [r1]', 'ands r1, r7', 'cmp r1, r5', 'beq #target']
    else:
        arithmetic = ['movs r1, #0x15', 'lsls r1, r1, #6', 'adds r1, r0, r1', 'movs r6, #0x55',
            'lsls r6, r6, #5', 'mov ip, r0', 'add ip, r6', 'movs r3, #0x80']
        word_write = ['ldrh r0, [r5]', 'movs r6, #0xaa', 'mov r7, ip', 'strh r6, [r7, #0xa]',
            'movs r6, #0x55', 'strh r6, [r1, #0x14]', 'movs r6, #0xa0', 'mov r7, ip',
            'strh r6, [r7, #0xa]', 'strh r0, [r2]']
        lane = ['lsrs r0, r2, #1', 'lsls r0, r0, #1', 'ldrb r1, [r5]', 'ldrh r3, [r0]']
        byte_write = ['orrs r1, r6', 'ands r1, r3', 'strh r1, [r0]']
        poll_seq = ['ldrh r1, [r0]', 'adds r6, r1, #0', 'ands r6, r7', 'cmp r6, r3', 'beq #target',
            'lsls r1, r1, #0x1a', 'bpl #target', 'ldrh r0, [r0]', 'ands r0, r7', 'cmp r0, r3', 'beq #target']
    for expected in (arithmetic, word_write, lane, byte_write, poll_seq):
        _need(_semantic_contains(p, expected, reachable), 'nor-program-address-data-poll')
    # The backwards DQ5 polling edge must reread the same bus halfword;
    # equality exits must remain in the program routine.
    poll_at = next(j for j in range(len(p)) if _sequence(p[j:],poll_seq) and
                   all(x.address in reachable for x in p[j:j+len(poll_seq)]))
    _need(_target(p[poll_at+6]) == p[poll_at].address and
          _target(p[poll_at+4]) == _target(p[poll_at+10]) and
          program <= _target(p[poll_at+10]) < program+0x126, 'nor-program-poll-edges')
    # Word unlock AA/55/A0 and byte-path AA/55/A0 using aligned halfwords;
    # two independent sites must exist within the bounded routine.
    for command, pair in ((0xaa, '#0xa'), (0x55, '#0x14'), (0xa0, '#0xa')):
        value = f'movs r6, #{hex(command)}'
        sites = [i for i, x in enumerate(p) if _normalized(x) == value and x.address in reachable and any(y.mnemonic == 'strh' and pair in y.op_str and y.address in reachable for y in p[i+1:i+4])]
        _need(len(sites) == 2, 'nor-program-unlock')
    _need(any(x.mnemonic == 'lsrs' and x.op_str.endswith(', #0xc') for x in p) and
          any(x.mnemonic == 'lsls' and x.op_str.endswith(', #0xc') for x in p) and
          any(x.mnemonic == 'ldrb' for x in p) and any(x.mnemonic == 'ands' for x in p) and
          sum(x.mnemonic == 'lsls' and x.op_str.endswith(', #0x1a') for x in p) == 2 and
          sum(x.mnemonic == 'movs' and x.op_str.endswith(', #0x80') for x in p) >= 2 and
          any(x.mnemonic == 'movs' and x.op_str == 'r0, #1' for x in p), 'nor-program-poll-lanes')
    e = _decode(image, erase, 0xb8)
    _need(_sequence(e,['push {r4, r5, r6, lr}']), 'nor-erase-entry')
    _erase_command_proof(image,e,erase_sites,state,variant_a,guards)
    po = _decode(image, poll, 0x32)
    _need(_sequence(po, ['ldr r0, [pc]', 'ldr r1, [pc]', 'ldr r0, [r0]', 'ldr r1, [r1]',
              'lsls r0, r0, #1', 'adds r0, r0, r1', 'ldrh r1, [r0]']) and
          _literal(image, po[0], guards) == state+12 and _literal(image, po[1], guards) == state+8, 'nor-poll-global-link')
    _reachable_all(poll_sites,*po[:7])
    le = _decode(image, result, 0x20)
    _need(len(le) >= 8 and _literal(image, le[5], guards) == state+12 and _literal(image, le[6], guards) == state+8,
          'nor-result-global-link')
    _reachable_all(result_sites,*le[:7])
    # The active media write service, rather than an unused command body,
    # reads this object's +0xc0 entry and invokes the Thumb callback.
    wrappers=[]
    for hit in _hits(image,struct.pack('<3H',0x30c0,0x6803,0x1c31)):
        start=hit-0x2c
        if start<0 or start&1: continue
        local=[]
        try:
            w=_decode(image,start,0x3a)
            expected=['push {r3, r4, r5, r6, r7, lr}','ldr r4, [pc]','adds r5, r0, #0','ldr r0, [r4, #4]',
                'adds r7, r2, #0','adds r6, r1, #0','cmp r0, #0','bne #target']
            if not _sequence(w,expected) or _literal(image,w[1],local)!=state: continue
            tail=['ldrb r0, [r4]','cmp r0, #1','bne #target','pop {r3, r4, r5, r6, r7}','pop {r3}','bx r3',
                'ldr r0, [r4, #4]','adds r2, r7, #0','adds r0, #0xc0','ldr r3, [r0]','adds r1, r6, #0','adds r0, r5, #0','bl #target']
            j=next((j for j in range(len(w)) if _sequence(w[j:],tail)),None)
            if j is None or not _sequence(_decode(image,_target(w[j+12]),2),['bx r3']): continue
            write_sites=_closed_function(image,start,local)
            _reachable_all(write_sites,*w[:8],*w[j:j+13])
            _need(_target(w[7])==w[j].address and _target(w[j+2])==w[j+6].address,
                  'nor-write-wrapper-branches')
            local.extend([(start,start+0x3a),(_target(w[j+12]),_target(w[j+12])+2)])
            wrappers.append(local)
        except (_Unclosed,ValueError,IndexError,struct.error): continue
    _need(len(wrappers)==1,'nor-active-write-wrapper')
    guards.extend(wrappers[0])
    for ins in (r,p,e,po,le):
        for instruction in ins:
            if instruction.mnemonic=='ldr' and '[pc,' in instruction.op_str:
                _literal(image,instruction,guards)
    guards.extend([(reset,reset+4),(read,read+32),(program,program+0x126), (erase,erase+0xb8), (poll,poll+0x32), (result,result+0x20)])
    return state


def _state_disjoint_from_copy(state, dst, length, ram, ram_size):
    # The initializer and callbacks access the full aligned 16-byte object.
    return (not state & 3 and ram <= state <= ram + ram_size - 16 and
            (state + 16 <= dst or dst + length <= state))


def _selection(image, src, dst, length, at, state, ram, ram_size, guards):
    # Singleton selected-device table in the verified copied data range.
    obj = dst + (at-src)
    _need(_u32(image, at-8) == obj and _u32(image, at-4) == 0, 'nor-selection-table')
    _need(_state_disjoint_from_copy(state, dst, length, ram, ram_size), 'nor-state-range')
    initializers = []
    # MOVS r5,#0; STR r5,[r4,#8]; STR r5,[r4,#4].
    for hit in _hits(image, struct.pack('<3H', 0x2500, 0x60a5, 0x6065)):
        at_init = hit - 2
        if at_init < 0 or at_init & 1:
            continue
        local = []
        try:
            _need(_sequence(_decode(image,at_init-2,2),['push {r4, r5, r7, lr}']), 'nor-initializer-entry')
            i = _decode(image, at_init, 0x40)
            if not _sequence(i, ['ldr r4, [pc]', 'movs r5, #0', 'str r5, [r4, #8]', 'str r5, [r4, #4]',
                'bl #target', 'str r0, [r4, #4]', 'cmp r0, #0']):
                continue
            if _literal(image, i[0], local) != state:
                continue
            init_sites=_closed_function(image,at_init-2,local)
            _reachable_all(init_sites,*i[:8])
            _need(i[7].mnemonic=='bne' and _target(i[7])==i[13].address and
                  _sequence(i[13:19],['ldr r0, [r4, #4]','adds r0, #0x80','ldr r0, [r0, #0x38]',
                                      'bl #target','cmp r0, #0','beq #target']) and
                  _sequence(i[24:],['strb r5, [r4]','pop {r4, r5, r7}','pop {r3}','bx r3']) and
                  _target(i[18])==i[24].address and
                  _sequence(_decode(image,_target(i[16]),2),['bx r0']), 'nor-initializer-call-return')
            _reachable_all(init_sites,*i[13:19],*i[24:28])
            veneer = _target(i[16])
            local.append((veneer,veneer+2))
            sel = _target(i[4]); s = _decode(image, sel, 0x4c)
            sel_sites=_closed_function(image,sel,local)
            _need(_sequence(s, ['ldr r0, [pc]', 'push {r4, r5, r7, lr}', 'ldr r1, [pc]', 'ldr r0, [r0, #0x30]',
                'ldr r1, [r1]', 'lsls r0, r0, #1', 'adds r4, r0, r1', 'bl #target',
                'lsls r5, r0, #0x10', 'lsrs r5, r5, #0x10', 'adds r0, r4, #0', 'ldr r1, [pc]', 'bl #target']), 'nor-selection-grammar')
            _reachable_all(sel_sites,*s[:13])
            _selector_irq_save(image,_target(s[7]),local)
            _need(_literal(image, s[0], local) == obj+0x80 and _literal(image,s[2],local)==state+8, 'nor-selection-base')
            probe = _literal(image, s[11], local)
            _need(probe & 1 and dst <= probe-1 <= dst+length-0x46 and
                  _sequence(_decode(image, _target(s[12]), 2), ['bx r1']), 'nor-autoselect-call')
            pr = _decode(image, src+probe-1-dst, 0x46, address=probe-1)
            _need(_sequence(pr, ['push {r4, r5, lr}', 'ldr r3, [pc]', 'adds r1, r0, #0', 'adds r4, r1, r3',
                'ldr r5, [pc]', 'ldr r3, [pc]', 'strh r5, [r4]', 'strh r3, [r4]', 'ldr r3, [pc]',
                'adds r2, r1, r3', 'ldr r3, [pc]', 'strh r3, [r2]', 'ldr r3, [pc]', 'strh r3, [r4]',
                'ldrh r0, [r1]', 'ldrh r3, [r1, #2]', 'lsls r0, r0, #0x10', 'lsls r3, r3, #0x10',
                'lsrs r0, r0, #0x10', 'orrs r0, r3', 'strh r5, [r4]', 'b #target']), 'nor-autoselect-grammar')
            _need(tuple(_literal(image,pr[j],local,source_delta=src-dst, runtime_copy=(dst,dst+length))
                        for j in (1,4,5,8,10,12)) ==
                  (0xaaa,0xf0,0xaa,0x554,0x55,0x90), 'nor-autoselect-commands')
            pr_sites=_closed_function(image,src+probe-1-dst,local)
            _need(all(x.address+src-dst in pr_sites for x in pr[:22]), 'nor-autoselect-dead-code')
            _need(_target(pr[21]) == probe-1+0x44 and _sequence(_decode(image,src+probe-1-dst+0x44,2), ['pop {r4, r5, pc}']), 'nor-autoselect-return')
            # Validate both source selectors; the second compares IDs but, with a
            # singleton table, returns the same first object on either outcome.
            ret = [j for j in range(13,len(s)) if s[j].mnemonic == 'ldr' and '[pc,' in s[j].op_str and _literal(image,s[j],local)==obj-8]
            _need(len(ret)==1, 'nor-selection-return-table')
            j=ret[0]
            if s[j].op_str.startswith('r0,'):
                _need(_sequence(s[j:],['ldr r0, [pc]','ldr r0, [r0]','pop {r4, r5, r7}','pop {r3}','bx r3']), 'nor-single-selection')
                _need(s[j-2].mnemonic=='bne' and _target(s[j-2])==s[j].address,'nor-single-select-branch')
                _reachable_all(sel_sites,*s[j:j+5])
            else:
                _need(_sequence(s[j:],['ldr r2, [pc]','adds r0, r2, #0','b #target','adds r1, #0xa0','ldrh r3, [r1, #4]',
                    'ldrh r1, [r1, #6]','lsls r1, r1, #0x10','orrs r1, r3','cmp r1, r4','beq #target','adds r0, #4',
                    'ldr r1, [r0]','cmp r1, #0','bne #target','ldr r0, [r2]','pop {r4, r5, r7}','pop {r3}','bx r3']), 'nor-id-selection')
                _need(s[j-2].mnemonic=='bne' and _target(s[j-2])==s[j].address and
                      _target(s[j+2])==s[j+11].address and _target(s[j+9])==s[j+14].address and
                      _target(s[j+13])==s[j+3].address,'nor-id-select-branches')
                _reachable_all(sel_sites,*s[j:j+18])
            local.extend([(at_init-2,at_init+0x40),(sel,s[-1].address+s[-1].size),(_target(s[12]),_target(s[12])+2)])
            initializers.append(local)
        except (_Unclosed, ValueError, IndexError, struct.error):
            continue
    _need(len(initializers)==1,'nor-initializer-unclosed' if not initializers else 'nor-initializer-ambiguous')
    guards.extend(initializers[0])


def find_copied_word_amd_profile(image: bytes, load: int, flash: int, ram: int, ram_size: int):
    """Return only one source-owned, fully captured logical NOR partition."""
    if load != 0 or not 0 < flash <= len(image) or ram_size <= 0:
        return None
    image=source_prefix(image,flash)
    guards = []
    try:
        src, dst, length = _copy(image, ram, ram_size, guards)
        at, base, size, sector, ident, methods = _descriptor(image, src, length, flash, guards)
        state = _callback_proof(image, methods, guards)
        _selection(image, src, dst, length, at, state, ram, ram_size, guards)
        _need(all(0<=a<b<=flash and not(a<base+size and base<b) for a,b in guards),'nor-source-overlap')
        _need(supplied_intervals(image,[(base,base+size),*guards]),'nor-source-hole')
        return dict(signature='copied-word-amd-x16-bank-v1', admission='temporary-evidence-gated', base=base,
            size=size, sector_size=sector, backing_size=1 << (size-1).bit_length(), id0=ident&0xffff, id1=ident>>16,
            guard_intervals=[list(x) for x in sorted(set(guards))])
    except (_Unclosed, ValueError, IndexError, struct.error):
        return None
