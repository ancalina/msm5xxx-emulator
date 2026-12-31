"""Bounded reset-copy proof for indirect serial callback storage."""
from __future__ import annotations
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_REG_SP, ARM_REG_LR, ARM_INS_BL, ARM_INS_BLX
from msm5xxx_emulator.detection.facts import facts_for, CodeAddress
from msm5xxx_emulator.detection.arm import arm_b_target

class _Unclosed(ValueError):
    pass


def _need(condition, reason):
    if not condition:
        raise _Unclosed(reason)


def _u32(image, at):
    _need(0 <= at <= len(image) - 4, 'copy-word-range')
    return struct.unpack_from('<I', image, at)[0]


def _hits(data, pattern):
    start = 0
    while (at := data.find(pattern, start)) >= 0:
        yield at
        start = at + 1


def _decode(image, at, size, *, arm=False, address=None):
    _need(0 <= at < at + size <= len(image), 'instruction-range')
    return list(Cs(CS_ARCH_ARM, CS_MODE_ARM if arm else CS_MODE_THUMB).disasm(
        image[at:at + size], at if address is None else address))


def _normalized(ins):
    if ins.mnemonic == 'ldr' and '[pc,' in ins.op_str:
        return ins.mnemonic + ' ' + ins.op_str.split(', [pc,')[0] + ', [pc]'
    if ins.mnemonic in ('b', 'beq', 'bne', 'bhi', 'blo', 'bmi', 'bpl', 'bl'):
        return ins.mnemonic + ' #target'
    return ' '.join((ins.mnemonic, ins.op_str))


def _sequence(ins, expected):
    return [_normalized(x) for x in ins[:len(expected)]] == expected


def _target(ins):
    return int(ins.op_str.removeprefix('#'), 0)


def _literal(image, ins, guards, *, source_delta=0, arm=False):
    """Read a decoded literal, preserving its immutable backing interval."""
    _need(ins.mnemonic.startswith('ldr') and '[pc,' in ins.op_str, 'literal-grammar')
    value = ins.op_str.split('#', 1)[1].split(']', 1)[0]
    pc = ins.address + 8 if arm else (ins.address + 4) & ~3
    at = pc + int(value, 0) + source_delta
    guards.append((at, at + 4))
    return _u32(image, at)


def _guard_cfg(facts, fn, guards):
    _need(fn.complete and not fn.truncated and not fn.unresolved, 'copy-reset-cfg')
    for site in fn.instructions:
        ins = facts.decode(site)
        _need(ins is not None, 'copy-reset-cfg-decode')
        guards.append((site.address, site.address + ins.size))
    guards.extend((literal.pool, literal.pool + 4) for literal in fn.literals)


def _stack_leaf_return(image, facts, at, guards):
    # The boot comparison leaf uses its own five-word frame. The halfword
    # scratch write is indexed by a counter initialized at zero and bounded
    # to three iterations; no instruction writes into its caller's frame.
    ins = _decode(image, at, 0x4e)
    expected = ['push {r0, r1, r2, r3, r4}', 'ldr r0, [pc]', 'subs r0, #8', 'ldr r1, [r0]',
        'ldr r0, [r0, #4]', 'str r1, [sp, #8]', 'movs r1, #1', 'lsls r1, r1, #0x10',
        'str r0, [sp, #0xc]', 'movs r0, #0', 'ldrh r2, [r1]', 'lsls r3, r0, #1',
        'adds r0, #1', 'lsls r0, r0, #0x10', 'lsrs r0, r0, #0x10', 'adds r1, #2',
        'mov r4, sp', 'strh r2, [r4, r3]', 'cmp r0, #3', 'blo #target', 'movs r0, #1',
        'movs r1, #0', 'lsls r2, r1, #1', 'mov r3, sp', 'ldrh r3, [r3, r2]',
        'add r4, sp, #8', 'ldrh r2, [r4, r2]', 'cmp r3, r2', 'beq #target', 'movs r0, #0',
        'add sp, #0x10', 'pop {r4}', 'bx lr', 'adds r1, #1', 'lsls r1, r1, #0x10',
        'lsrs r1, r1, #0x10', 'cmp r1, #3', 'blo #target', 'b #target']
    _need(_sequence(ins, expected) and all(_target(ins[a]) == ins[b].address for a,b in
        ((19,10),(28,33),(37,22),(38,30))), 'copy-return-leaf-stack')
    fn=facts.function(CodeAddress(at,'thumb'),budget=512,stop_at_initial_return=True)
    _guard_cfg(facts,fn,guards)
    _need(not fn.calls and {x.address for x in fn.instructions} == {x.address for x in ins},
          'copy-return-leaf-dead-code')


def _bounded_zero_helper(image,facts,at,guards):
    # Only the proved stack-local comparison leaf is currently admitted.
    # Ordinary call chains require incoming LR provenance and transitive
    # nonaliasing memory effects; incomplete closure must not grant NOR.
    _stack_leaf_return(image,facts,at,guards)


def _manual_zero_return(image,facts,veneer,sp,guards):
    w=_decode(image,veneer,20,arm=True)
    _need(len(w)==5 and w[0].mnemonic=='ldr' and w[0].op_str.startswith('r4, [pc,') and
        w[1].mnemonic=='tst' and w[1].op_str=='r4, #1' and w[2].mnemonic=='ldrne' and
        w[2].op_str.startswith('lr, [pc,') and w[3].mnemonic=='ldreq' and w[3].op_str.startswith('lr, [pc,') and
        w[4].mnemonic=='bx' and w[4].op_str=='r4', 'copy-reset-veneer-grammar')
    pointer,odd,even=(_literal(image,w[j],guards,arm=True) for j in (0,2,3))
    _need(pointer&1 and odd==(veneer+20)|1 and even==veneer+24 and
        _sequence(_decode(image,veneer+20,2),['bx pc']), 'copy-reset-veneer-continuation')
    c=_decode(image,veneer+24,8,arm=True)
    _need(_sequence(c,['cmp r0, #0','bne #target']) and _target(c[1])!=veneer+32,
          'copy-reset-return-condition')
    target=CodeAddress(pointer&~1,'thumb')
    fn=facts.function(target,budget=8192,initial_registers={ARM_REG_SP:sp},symbolic_registers={},stop_at_initial_return=True)
    _guard_cfg(facts,fn,guards)
    ends=set(fn.instructions)-{a for a,b in fn.control_edges}
    first=facts.decode(target); saved=first.op_str.strip('{}').split(', ')
    _need(len(ends)==1 and first.mnemonic=='push' and saved[-1]=='lr' and len(saved)>1,
          'copy-reset-return-frame')
    frame_bytes=4*len(saved); restore='pop {'+', '.join(saved[:-1])+'}'
    ret=next(iter(ends)); ret_start=CodeAddress(ret.address-4,'thumb')
    _need(_sequence(_decode(image,ret_start.address,6),[restore,'pop {r3}','bx r3']) and
          (ret_start,CodeAddress(ret.address-2,'thumb')) in fn.control_edges and
          (CodeAddress(ret.address-2,'thumb'),ret) in fn.control_edges, 'copy-reset-return-epilogue')
    frame_sites={target,ret_start,CodeAddress(ret.address-2,'thumb')}
    for pc in fn.instructions:
        op=facts.decode(pc);_,wrote=op.regs_access()
        _need((ARM_REG_SP not in wrote or pc in frame_sites) and
              (ARM_REG_LR not in wrote or op.mnemonic=='bl') and op.mnemonic not in ('msr','cps'),
              'copy-reset-return-register-overwrite')
    unknown=facts.unmodelled_memory(fn)
    _need(unknown is not None and set(unknown)<=frame_sites, 'copy-reset-unclosed-frame-memory')
    concrete_writes=[a for a in fn.accesses if a.operation=='write']
    _need({a.instruction for a in fn.symbolic_accesses if a.operation=='write'} <=
          {a.instruction for a in concrete_writes} and all(not(a.address<sp and sp-frame_bytes<a.address+a.width)
          for a in concrete_writes), 'copy-reset-frame-clobber')
    _need(len(fn.calls)==1,'copy-reset-return-helper-ambiguous')
    call,helper=fn.calls[0]
    _need(facts.decode(call).mnemonic=='bl' and helper.isa=='thumb','copy-reset-return-helper')
    _bounded_zero_helper(image,facts,helper.address,guards)
    zeros=[]
    for a,b in fn.control_edges:
        if b==ret_start and facts.decode(a).mnemonic=='b':
            zeros.extend(z for z,to in fn.control_edges if to==a and _normalized(facts.decode(z))=='movs r0, #0')
    _need(bool(zeros),'copy-reset-zero-return-unproved')
    guards.append((veneer,veneer+32))


def _root_stack(facts,prefix,endpoint,ram,ram_size):
    # The trampoline ends in SVC; its incoming banked SP is not one of
    # its three literal loads. Establish the preserved SVC stack at root.
    _need(not prefix.calls and all(facts.decode(pc).id not in (ARM_INS_BL,ARM_INS_BLX)
          for pc in prefix.instructions if pc!=endpoint),'copy-reset-opaque-call')
    stacks=[(addr,sp) for addr,mode,sp in prefix.mode_stacks if mode==0x13]
    _need(len(stacks)==1,'copy-reset-stack-source')
    stack_site,sp=stacks[0]; stack_pc=CodeAddress(stack_site,'arm')
    _need(ram+40<=sp<=ram+ram_size and sp%4==0 and prefix.dominates(stack_pc,endpoint),
          'copy-reset-stack-range')
    edges={}
    for a,b in prefix.control_edges: edges.setdefault(a,set()).add(b)
    pending=list(edges.get(stack_pc,())); seen=set()
    while pending:
        pc=pending.pop()
        if pc in seen or pc==endpoint: continue
        seen.add(pc); op=facts.decode(pc)
        _need(op is not None and ARM_REG_SP not in op.regs_access()[1] and
              op.mnemonic not in ('msr','cps'), 'copy-reset-stack-overwrite')
        pending.extend(edges.get(pc,()))
    return sp


def _reset_handoff_reachable(image, reset, site, ram, ram_size, guards):
    """Prove the reset branch itself, not dead bytes in its neighborhood."""
    facts=facts_for(image)
    root=CodeAddress(reset,'arm'); branch=CodeAddress(site,'arm')
    direct=facts.function_region(root,stop_before=branch,budget=8192)
    if direct.complete and not direct.truncated and not direct.unresolved and branch in direct.scope_before:
        _guard_cfg(facts,direct,guards)
        return _root_stack(facts,direct,branch,ram,ram_size)
    # The decoder follows stackless veneers but not the saved-LR pop/BX
    # returns. A bounded chain of these source-proved wrappers may precede
    # the final direct handoff. Work backward to a complete root region.
    chain=[]; prefix=None
    for step in range(1,5):
        veneer=site-0x20*step
        _need(veneer>=reset,'copy-reset-veneer-range')
        chain.insert(0,veneer); wrapper=CodeAddress(veneer,'arm')
        candidate=facts.function_region(root,stop_before=wrapper,budget=8192)
        if candidate.complete and not candidate.truncated and not candidate.unresolved and wrapper in candidate.scope_before:
            prefix=candidate; break
    _need(prefix is not None,'copy-reset-dead-handoff')
    _guard_cfg(facts,prefix,guards)
    sp=_root_stack(facts,prefix,wrapper,ram,ram_size)
    for veneer in chain:
        _manual_zero_return(image,facts,veneer,sp,guards)
    return sp


def copy_region(image, ram, ram_size, guards):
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
                0 <= src < src + length <= len(image), 'copy-bounds')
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
            candidates.append((src, dst, length, at, local))
        except (_Unclosed, ValueError, IndexError, struct.error):
            continue
    _need(len(candidates) == 1, 'copy-owner-ambiguous' if candidates else 'copy-owner-unclosed')
    src, dst, length, at, proof = candidates[0]
    guards.extend(proof)
    return src, dst, length, at


def _preserved_copy_tail(image, entry, protected, guards):
    """The remaining copy/zero loops must not replace the chosen initial cell."""
    first = ['ldr r0, [r7]', 'lsrs r0, r0, #5', 'str r0, [r7]', 'b #target',
             'movs r0, #0'] + ['stm r4!, {r0}'] * 8 + [
             'strb r2, [r1]', 'strb r0, [r1]', 'ldr r0, [r7]',
             'subs r0, #1', 'str r0, [r7]', 'adds r3, r0, #1', 'bne #target',
             'ldr r0, [pc]', 'ldr r0, [r0]', 'lsls r0, r0, #0x1b',
             'lsrs r0, r0, #0x1d', 'str r0, [r7]', 'b #target',
             'movs r0, #0', 'stm r4!, {r0}', 'strb r2, [r1]', 'strb r0, [r1]',
             'ldr r0, [r7]', 'subs r0, #1', 'str r0, [r7]',
             'adds r3, r0, #1', 'bne #target', 'strb r2, [r1]', 'strb r3, [r1]']
    second = ['ldr r0, [pc]', 'ldr r0, [r0]', 'str r0, [r7]',
              'ldr r0, [pc]', 'ldr r5, [r0]', 'ldr r0, [pc]', 'ldr r4, [r0]',
              'ldr r0, [r7]', 'lsrs r0, r0, #5', 'str r0, [r7]', 'b #target'
              ] + ['ldm r5!, {r0}', 'stm r4!, {r0}'] * 8 + [
              'strb r2, [r1]', 'movs r3, #0', 'strb r3, [r1]',
              'ldr r0, [r7]', 'subs r0, #1', 'str r0, [r7]',
              'adds r3, r0, #1', 'bne #target',
              'ldr r0, [pc]', 'ldr r0, [r0]', 'lsls r0, r0, #0x1b',
              'lsrs r0, r0, #0x1d', 'str r0, [r7]', 'b #target',
              'ldm r5!, {r0}', 'stm r4!, {r0}', 'strb r2, [r1]', 'movs r3, #0',
              'strb r3, [r1]', 'ldr r0, [r7]', 'subs r0, #1', 'str r0, [r7]',
              'adds r3, r0, #1', 'bne #target', 'strb r2, [r1]', 'strb r3, [r1]']
    third = ['ldr r0, [pc]', 'ldr r0, [r0]', 'str r0, [r7]',
             'ldr r0, [pc]', 'ldr r4, [r0]', 'ldr r0, [r7]', 'lsrs r0, r0, #5',
             'str r0, [r7]', 'b #target', 'movs r0, #0'] + ['stm r4!, {r0}'] * 8 + [
             'strb r2, [r1]', 'strb r0, [r1]', 'ldr r0, [r7]', 'subs r0, #1',
             'str r0, [r7]', 'adds r3, r0, #1', 'bne #target',
             'ldr r0, [pc]', 'ldr r0, [r0]', 'lsls r0, r0, #0x1b',
             'lsrs r0, r0, #0x1d', 'str r0, [r7]', 'movs r0, #0', 'b #target',
             'stm r4!, {r0}', 'strb r2, [r1]', 'strb r0, [r1]',
             'ldr r3, [pc]', 'ldr r7, [r3]', 'subs r7, #1', 'str r7, [r3]',
             'adds r3, r7, #1', 'bne #target', 'strb r2, [r1]', 'strb r0, [r1]',
             'pop {r7}', 'bx lr']
    # The initial copy helper checks the prefix and first header. Verify all its
    # subsequent writes and the actual return, not just the first matching loop.
    for offset, grammar in ((0x82, first), (0xcc, second), (0x136, third)):
        _need(_sequence(_decode(image, entry + offset, 2 * len(grammar)), grammar),
              'copy-later-loop-grammar')
    f = facts_for(image)
    fn = f.function(CodeAddress(entry, 'thumb'), budget=1024)
    _need(fn.complete and not fn.unresolved and not fn.truncated and not fn.calls,
          'copy-later-cfg')
    _need(all(entry <= pc.address <= entry + 0x18e for pc in fn.instructions),
          'copy-later-return')
    for a, b in ((0x88,0xa0),(0xa8,0x8a),(0xb4,0xbe),(0xc6,0xb6),
                 (0xe0,0x108),(0x110,0xe2),(0x11c,0x128),(0x130,0x11e),
                 (0x146,0x15e),(0x166,0x148),(0x174,0x17c),(0x186,0x176)):
        _need(_target(_decode(image, entry+a, 2)[0]) == entry+b, 'copy-later-loop-edge')
    def cell(offset, register):
        at = entry + offset
        literal = f.thumb_literal_value(at, register)
        _need(literal is not None, 'copy-tail-cell')
        ins = _decode(image, at, 2)[0]
        _literal(image, ins, guards)
        guards.append((literal,literal+4))
        return _u32(image,literal),literal
    z1n,c1 = cell(0x78,0); z1,_ = cell(0x7e,0)
    n2,c2 = cell(0xcc,0); src2,_ = cell(0xd2,0); dst2,_ = cell(0xd6,0)
    z2n,c3 = cell(0x136,0); z2,_ = cell(0x13c,0)
    for at,ct in ((0xaa,c1),(0x112,c2),(0x168,c3)):
        _need(cell(at,0)[1] == ct, 'copy-tail-count-link')
    count=f.thumb_literal_value(entry+22,3)
    last_count=f.thumb_literal_value(entry+0x17c,3)
    _need(count is not None and last_count==count and
          not any(count<hi and lo<count+4 for lo,hi in protected),
          'copy-tail-counter-owner')
    _need(src2+n2 <= len(image), 'copy-tail-source')
    for address, length in ((z1,z1n),(dst2,n2),(z2,z2n)):
        _need(address % 4 == length % 4 == 0 and address+length <= 1 << 32,
              'copy-tail-range')
        _need(not any(address < hi and lo < address+length for lo,hi in protected),
              'copy-tail-overwrites-callback')
    guards.append((entry+0x82,entry+0x190))
    _guard_cfg(f,fn,guards)


def copied_callback(image, slot, selector, descriptor, guards):
    """Recover an initial pointer from supplied reset-copy data, not live RAM."""
    _need(slot is not None and selector is not None and descriptor is not None
          and slot % 4 == descriptor % 4 == 0, 'serial-copied-cell')
    protected = ((slot,slot+4),(selector,selector+1))
    _need(not any(lo < descriptor+48 and descriptor < hi for lo,hi in protected)
          and not slot <= selector < slot+4, 'serial-copy-alias')
    # A bounded address window derived from the callback cell, not a handset
    # name or image extent. The precise destination/length come from the copy.
    ram = slot & 0xff000000
    src,dst,length,entry = copy_region(image,ram,1 << 24,guards)
    _need(all(dst <= lo < hi <= dst+length for lo,hi in protected),
          'serial-copied-cell-outside')
    _preserved_copy_tail(image,entry,protected,guards)
    p = _u32(image,src+slot-dst)
    _need(p & 1 and p-1 < len(image) and image[src+selector-dst] == 0x44,
          'serial-copied-target-selector')
    # shortcut: this proves the reset initialization and later copy bounds,
    # not immutability across every arbitrary computed runtime RAM alias.
    return p-1, entry
