"""Closed boot-copy reachability and shared source-proof primitives."""
from __future__ import annotations
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_REG_SP, ARM_REG_LR, ARM_INS_BL, ARM_INS_BLX
from msm5xxx_emulator.detection.facts import facts_for, CodeAddress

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


def _literal(image, ins, guards, *, source_delta=0, arm=False, runtime_copy=None):
    """Read a decoded literal, preserving its immutable backing interval.

    A relocated instruction is only backed by the copy it executes from.
    Translate the complete, aligned runtime word after checking that span.
    """
    _need(ins.mnemonic.startswith('ldr') and '[pc,' in ins.op_str, 'literal-grammar')
    value = ins.op_str.split('#', 1)[1].split(']', 1)[0]
    pc = ins.address + 8 if arm else (ins.address + 4) & ~3
    runtime = pc + int(value, 0)
    at = runtime + source_delta
    if runtime_copy is not None:
        start, end = runtime_copy
        _need(not runtime & 3 and not at & 3 and start <= runtime and runtime + 4 <= end,
              'literal-outside-runtime-copy')
    result = _u32(image, at)
    guards.append((at, at + 4))
    return result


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
