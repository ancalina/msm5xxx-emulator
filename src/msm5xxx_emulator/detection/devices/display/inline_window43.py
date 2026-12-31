"""Inline 43/42 writer proofs for the low-byte or halfword command lane.

Only fully bounded inline or argument-forwarding compiler loop forms are admitted. Geometry comes from
six constant command writes and must equal both loop limits, not an image name.
"""
from __future__ import annotations
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue, facts_for


def _imm(value):
    return '#'+(str(value) if 0<=value<10 else hex(value))


def _ops(ins):
    return (ins.mnemonic, ins.op_str) if ins is not None else None


def _fill_loop(code, after, store, width, height):
    # Canonical ascending nested loops. The two backedges, exits, zero starts,
    # unit increments and matching comparisons close the exact pixel count.
    s=after
    expected=[('movs','r0, #0'),('cmp',f'r0, {_imm(height)}'),('bge',f'#{hex(s+36)}'),
      ('b',f'#{hex(s+14)}'),('adds','r3, r0, #1'),('adds','r0, r3, #0'),('b',f'#{hex(s+2)}'),
      ('movs','r1, #0'),('cmp',f'r1, {_imm(width)}'),('bge',f'#{hex(s+8)}'),
      ('b',f'#{hex(s+28)}'),('adds','r3, r1, #1'),('adds','r1, r3, #0'),('b',f'#{hex(s+16)}'),
      ('movs','r3, #1'),('lsls','r3, r3, #0x19'),('strh','r2, [r3, #4]'),('b',f'#{hex(s+22)}')]
    return store==s+32 and all(p in code and _ops(code[p])==v for p,v in zip(range(s,s+36,2),expected))


def _copy_loop(code, after, store, width, height):
    # Byte counters, packed row-major RGB565 source. Require a power-of-two row
    # stride, one halfword load/store and exact inner/outer bounded loops.
    if width & (width-1): return False
    shift=width.bit_length()-1;s=after
    expected=[('movs','r1, #0'),('movs','r5, #1'),('movs','r6, #0'),('movs','r0, #0')]
    if not all(p in code and _ops(code[p])==v for p,v in zip(range(s,s+8,2),expected)):return False
    load=code.get(s+8)
    if load is None or load.id!=a.ARM_INS_LDR or load.operands[0].reg!=a.ARM_REG_R4 or load.operands[1].mem.base!=a.ARM_REG_PC:return False
    expected=[('lsls',f'r3, r1, #{shift}'),('adds','r2, r3, r0'),('lsls','r2, r2, #1'),
      ('ldrh','r2, [r4, r2]'),('strh','r2, [r7, #2]'),('adds','r0, #1'),
      ('lsls','r0, r0, #0x18'),('lsrs','r0, r0, #0x18'),('cmp',f'r0, {_imm(width)}'),('blt',f'#{hex(s+12)}')]
    if store!=s+18 or not all(p in code and _ops(code[p])==v for p,v in zip(range(s+10,s+30,2),expected)):return False
    # GPIO watchdog pulse does not alter either counter, source or pixel lane.
    pulse=code.get(s+30)
    if pulse is None or pulse.id!=a.ARM_INS_LDR or pulse.operands[0].reg!=a.ARM_REG_R0 or pulse.operands[1].mem.base!=a.ARM_REG_PC:return False
    expected=[('strb','r5, [r0]'),('strb','r6, [r0]'),('adds','r1, #1'),
      ('lsls','r1, r1, #0x18'),('lsrs','r1, r1, #0x18'),('cmp',f'r1, {_imm(height)}'),('blt',f'#{hex(s+6)}')]
    return all(p in code and _ops(code[p])==v for p,v in zip(range(s+32,s+46,2),expected))


def find_inline_window43(image):
    if not isinstance(image,bytes):return None
    facts=facts_for(image);found=[]
    calls=facts.call_candidates('thumb');callers={}
    for site,target in calls:callers.setdefault(target,site)
    # A candidate starts with a push before 43 and must be directly called.
    for entry,caller in sorted(callers.items()):
        if not 0<=entry<=len(image)-10:continue
        if not any(struct.pack('<H',0x2043|(reg<<8)) in image[entry:entry+10] for reg in range(8)):continue
        if not facts.view.covers(entry,10,phase='reset',bank='primary'):continue
        b=facts.function(CodeAddress(entry,'thumb'),budget=160)
        if not b.complete or b.unresolved or b.truncated or b.calls:continue
        code={pc.address:facts.decode(pc) for pc in b.instructions}
        writes=[u for u in b.accesses if u.operation=='write' and u.address==0x02000000]
        if len(writes)!=6 or any(u.width not in (1,2) or u.predicate!=a.ARM_CC_AL or type(u.value) is not int for u in writes):continue
        if len({u.width for u in writes})!=1:continue
        vals=[u.value for u in writes]
        if vals[0]!=0x43 or vals[3]!=0x42:continue
        _,x0,x1,_,y0,y1=vals;width=x1-x0+1;height=y1-y0+1
        if not(0<=x0<x1<=255 and 0<=y0<y1<=255 and 1<width<=255 and 1<height<=255):continue
        pixels=[u for u in b.accesses if u.operation=='write' and u.address in (0x02000002,0x02000004)]
        if len(pixels)!=1 or pixels[0].width!=2 or pixels[0].predicate!=a.ARM_CC_AL:continue
        pixel=pixels[0];after=writes[-1].instruction.address+2
        if not all(b.dominates(u.instruction,pixel.instruction) for u in writes):continue
        if pixel.address==0x02000004:
            if writes[0].width!=1 or pixel.value!=0xffff or not _fill_loop(code,after,pixel.instruction.address,width,height):continue
        elif writes[0].width!=2 or not _copy_loop(code,after,pixel.instruction.address,width,height):continue
        spans=[(entry,max(pc.address+facts.decode(pc).size for pc in b.instructions)-entry),(caller,4)]
        spans.extend((lit.pool,4) for lit in b.literals)
        found.append(dict(width=width,height=height,x_origin=x0,y_origin=y0,command_port=0x02000000,
           data_port=pixel.address,command_size=writes[0].width,spans=tuple(spans)))
    found.extend(_wrapped_candidates(image,facts,calls))
    if len({tuple(p[k] for k in ('width','height','x_origin','y_origin','command_port','data_port','command_size')) for p in found})!=1:return None
    return {**found[0],'spans':tuple(sorted({span for p in found for span in p['spans']}))}


def _constant(value):
    if type(value) is int:return value
    return value.value if getattr(value,'kind',None)=='const' else None


def _stack_only_unmodelled(facts, body):
    # Stack save/restore instructions are not scalar MMIO writes. Other
    # unmodelled memory operations cannot be assumed harmless.
    unknown = facts.unmodelled_memory(body)
    stack = facts.stack_frame(body)
    return (stack is not None and stack.complete and stack.balanced
            and unknown is not None
            and all(facts.decode(pc).id in (a.ARM_INS_PUSH, a.ARM_INS_POP) for pc in unknown))


def _once_on_all_returns(body, site):
    edges = {}
    for left, right in body.control_edges:
        edges.setdefault(left, set()).add(right)
    exits = set(body.instructions) - set(edges)
    if not exits or not all(body.dominates(site, end) for end in exits):
        return False
    pending, seen = list(edges.get(site, ())), set()
    while pending:
        pc = pending.pop()
        if pc == site:
            return False
        if pc not in seen:
            seen.add(pc)
            pending.extend(edges.get(pc, ()))
    return True


def _delay(facts, entry):
    delay = facts.function(entry, budget=96, symbolic_registers={})
    if (not delay.complete or delay.unresolved or delay.truncated or delay.calls
            or not _stack_only_unmodelled(facts, delay)
            or any(u.operation == 'write' for u in delay.symbolic_accesses)):
        return None
    return delay


def _writer(facts, entry, ports):
    # Prove identity for an arbitrary argument, not a chosen sentinel value.
    # The write must occur exactly once on every return path. A bounded delay
    # is allowed only after that write, and must not have unknown write effects.
    arg = SymbolicValue.arg(0)
    body = facts.function(CodeAddress(entry, 'thumb'), budget=64,
                          symbolic_registers={a.ARM_REG_R0: arg})
    if not body.complete or body.unresolved or body.truncated or not _stack_only_unmodelled(facts, body):
        return None
    writes = [u for u in body.symbolic_accesses if u.operation == 'write']
    if len(writes) != 1:
        return None
    write = writes[0]
    if (write.address.kind != 'const' or write.address.value not in ports
            or write.value != arg or write.predicate != a.ARM_CC_AL
            or not _once_on_all_returns(body, write.instruction)):
        return None
    concrete = next((u for u in body.accesses if u.instruction == write.instruction
                     and u.operation == 'write' and u.address == write.address.value
                     and u.width == write.width), None)
    if concrete is None:
        return None
    extras = []
    for site, callee in body.calls:
        if not body.dominates(write.instruction, site):
            return None
        delay = _delay(facts, callee)
        if delay is None:
            return None
        extras.append(delay)
    return body, concrete, extras


def _wrapped_clear(facts, body, after, width, height, writer_target):
    code={pc.address:facts.decode(pc) for pc in body.instructions}
    # Register-counter clear: optional command pair then a zero-filled pixel
    # loop. Its count is derived from MOV/LSL and equal to the programmed area.
    for s in sorted(code):
        if s<after:continue
        first=[('movs','r0, #0'),('movs','r1, #1'),('lsls','r1, r1, #0x19'),('movs','r2, #0'),('strh','r2, [r1, #2]'),('adds','r0, #1')]
        if not all(p in code and _ops(code[p])==v for p,v in zip(range(s,s+12,2),first)):continue
        mov,shift=code.get(s+12),code.get(s+14)
        if (mov is None or shift is None or mov.id!=a.ARM_INS_MOV or shift.id!=a.ARM_INS_LSL
          or mov.operands[0].reg!=a.ARM_REG_R3 or mov.operands[1].type!=a.ARM_OP_IMM
          or shift.operands[0].reg!=a.ARM_REG_R3 or shift.operands[1].reg!=a.ARM_REG_R3
          or shift.operands[2].type!=a.ARM_OP_IMM
          or (mov.operands[1].imm<<shift.operands[2].imm)!=width*height):continue
        if _ops(code.get(s+16))!=('cmp','r0, r3') or _ops(code.get(s+18))!=('blt',f'#{hex(s+8)}'):continue
        uses=[u for u in body.accesses if u.instruction.address==s+8 and u.operation=='write' and u.address==0x02000002 and u.width==2 and u.value==0]
        if len(uses)==1:return 0x02000002,uses[0].instruction,[]
    # Stack-counter clear through a one-store halfword writer. Stack offset is
    # a compiler detail of this closed form, never a firmware identifier.
    for s in sorted(code):
        if s<after:continue
        first=[('str','r0, [sp, #0x10]'),('ldr','r0, [sp, #0x10]')]
        if not all(p in code and _ops(code[p])==v for p,v in zip(range(s,s+4,2),first)):continue
        initial=facts.register_value(body,CodeAddress(s,'thumb'),a.ARM_REG_R0)
        if _constant(initial)!=0:continue
        mov,shift=code.get(s+4),code.get(s+6)
        if (mov is None or shift is None or mov.id!=a.ARM_INS_MOV or shift.id!=a.ARM_INS_LSL
          or mov.operands[0].reg!=a.ARM_REG_R3 or mov.operands[1].type!=a.ARM_OP_IMM
          or shift.operands[0].reg!=a.ARM_REG_R3 or shift.operands[1].reg!=a.ARM_REG_R3
          or shift.operands[2].type!=a.ARM_OP_IMM
          or (mov.operands[1].imm<<shift.operands[2].imm)!=width*height):continue
        expected=[('cmp','r0, r3'),('bge',f'#{hex(s+30)}'),('b',f'#{hex(s+22)}'),
            ('ldr','r0, [sp, #0x10]'),('adds','r0, #1'),('str','r0, [sp, #0x10]'),('b',f'#{hex(s+2)}')]
        if not all(p in code and _ops(code[p])==v for p,v in zip(range(s+8,s+22,2),expected)):continue
        load,call,back=code.get(s+22),code.get(s+24),code.get(s+28)
        if (load is None or load.id!=a.ARM_INS_LDR or load.operands[0].reg!=a.ARM_REG_R0 or load.operands[1].mem.base!=a.ARM_REG_PC
            or call is None or call.id!=a.ARM_INS_BL or _ops(back)!=('b',f'#{hex(s+14)}')):continue
        target=call.operands[0].imm
        literal=next((l for l in body.literals if l.instruction.address==s+22),None)
        if literal is None or not 0<=literal.value<=0xffff:continue
        proof=_writer(facts,target,(0x02000002,0x02000004))
        if proof is None or proof[1].width!=2:continue
        return proof[1].address,CodeAddress(call.address,'thumb'),[proof[0],*proof[2]]
    return None


def _wrapped_candidates(image,facts,calls):
    from msm5xxx_emulator.detection.arm import _thumb_function_start
    found=[];seen=set();caller_map={}
    for site,target in calls:caller_map.setdefault(target,site)
    for site,target in calls:
        if not 2<=site<=len(image)-4 or image[site-2:site]!=b'\x43\x20':continue
        if not facts.view.covers(site-2,6,phase='reset',bank='primary'):continue
        entry=_thumb_function_start(image,site)
        if entry is None or entry in seen or entry not in caller_map:continue
        seen.add(entry);b=facts.function(CodeAddress(entry,'thumb'),budget=768)
        if not b.complete or b.unresolved or b.truncated:continue
        proof=_writer(facts,target,(0x02000000,))
        if proof is None or proof[1].width not in (1,2):continue
        cmdsize=proof[1].width
        calls_by_site={c.site.address:c for c in b.call_sites}
        six=[calls_by_site.get(site+6*i) for i in range(6)]
        if any(c is None or c.target.address!=target for c in six):continue
        vals=[_constant(dict(c.registers).get(a.ARM_REG_R0)) for c in six]
        if any(v is None for v in vals) or vals[0]!=0x43 or vals[3]!=0x42:continue
        _,x0,x1,_,y0,y1=vals
        width,height=x1-x0+1,y1-y0+1
        if not(0<=x0<x1<=255 and 0<=y0<y1<=255 and 1<width<=255 and 1<height<=255):continue
        clear=_wrapped_clear(facts,b,six[-1].site.address+4,width,height,target)
        if clear is None:continue
        data,store,extra=clear
        if not all(b.dominates(c.site,store) for c in six):continue
        bodies=[b,proof[0],*proof[2],*extra];spans=[(caller_map[entry],4)]
        for body in bodies:
            spans.append((body.entry.address,max(pc.address+facts.decode(pc).size for pc in body.instructions)-body.entry.address))
            spans.extend((l.pool,4) for l in body.literals)
        found.append(dict(width=width,height=height,x_origin=x0,y_origin=y0,command_port=0x02000000,data_port=data,command_size=cmdsize,spans=tuple(spans)))
    return found
