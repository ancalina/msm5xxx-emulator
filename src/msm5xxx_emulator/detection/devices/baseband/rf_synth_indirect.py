"""Source-linked indirect GPIO serial synthesizer writer variant."""
from __future__ import annotations

import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_OP_REG, ARM_OP_IMM
from msm5xxx_emulator.detection.facts import facts_for, CodeAddress
from .rf_serial_copy import _Unclosed, _need, _decode, _sequence, _normalized, _literal, _guard_cfg, copied_callback


def _body(image, start, expected):
    actual=[_normalized(i) for i in _decode(image, start, 2*len(expected))]
    _need(len(actual)==len(expected) and all(
        a==e or (e.endswith('#?') and a.startswith(e[:-1])
                  and _integer_operand(a[len(e)-1:]))
        for a,e in zip(actual,expected)), 'serial-body')


def _integer_operand(value):
    try:
        int(value,0)
        return True
    except ValueError:
        return False


def _ordered(fn, sites):
    pcs=[CodeAddress(x,'thumb') for x in sites]
    _need(all(p in fn.instructions for p in pcs) and
          all(fn.dominates(a,b) for a,b in zip(pcs,pcs[1:])),
          'serial-ordered-calls')



def _edges(image, start, edges):
    for site, target in edges:
        ins = _decode(image, start + site, 2)
        _need(len(ins) == 1 and ins[0].op_str == '#' + hex(start + target),
              'serial-branch-target')


def _fn(image, start, guards, *, return_site=None):
    facts = facts_for(image)
    fn = facts.function(CodeAddress(start, 'thumb'), budget=2048)
    if return_site is None:
        _need(fn.complete and not fn.unresolved and not fn.truncated, 'serial-cfg')
    else:
        # The writer's restored LR is popped into a general register. The CFG
        # engine does not prove that return; bind its exact stack epilogue.
        _need(not fn.truncated and {p.address for p in fn.unresolved} <= {return_site}
              and any(p.address == return_site for p in fn.instructions), 'serial-writer-cfg')
        _body(image, return_site-6, ['pop {r3, r4, r5, r6, r7}', 'pop {r3}', 'movs r0, #1', 'bx r3'])
    # The CFG guard utility requires complete proof; preserve all known spans
    # and literal pools for the explicitly verified return variant instead.
    if return_site is None:
        _guard_cfg(facts, fn, guards)
    else:
        for pc in fn.instructions:
            ins=facts.decode(pc)
            _need(ins is not None, 'serial-decode')
            guards.append((pc.address,pc.address+ins.size))
        guards.extend((x.pool,x.pool+4) for x in fn.literals)
    return fn


def _closed_call_owner(image, site, target, guards):
    from .rf_synth import _call
    _need(_call(image,site)==target,'serial-disconnected-call')
    f=facts_for(image);owners=[]
    for root in range(max(0,site-1024)&~1,site,2):
        if struct.unpack_from('<H',image,root)[0]&0xff00!=0xb500:continue
        fn=f.function(CodeAddress(root,'thumb'),budget=2048)
        if fn.complete and not fn.unresolved and not fn.truncated and any(
                p.address==site and t.address==target for p,t in fn.calls):
            owners.append(fn)
    _need(len(owners)==1,'serial-call-owner')
    _guard_cfg(f,owners[0],guards)


def _pointer_veneer(image, at, guards):
    _need(at is not None and 0 <= at <= len(image)-16, 'serial-veneer-bounds')
    _body(image, at, ['bx pc','mov r8, r8'])
    arm = tuple((i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(
        image[at+4:at+12],at+4))
    value=struct.unpack_from('<I',image,at+12)[0]
    _need(arm == (('ldr','ip, [pc]'),('bx','ip')) and value&1 and value-1<len(image),
          'serial-veneer-target')
    guards.append((at,at+16))
    return value-1


def _indirect_veneer(image, at, guards):
    _need(at is not None and 0 <= at <= len(image)-16, 'serial-indirect-veneer')
    _body(image,at,['bx pc','mov r8, r8'])
    arm=tuple((i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(
        image[at+4:at+12],at+4))
    # Thumb bridge reaches a tiny ARM register-dispatch thunk.
    _need(arm == (('ldr','ip, [pc]'),('bx','ip')), 'serial-indirect-bridge')
    pointer=struct.unpack_from('<I',image,at+12)[0]
    dest=pointer&~1
    mode,width=(CS_MODE_THUMB,2) if pointer&1 else (CS_MODE_ARM,4)
    _need(dest % width == 0 and 0 <= dest <= len(image)-width, 'serial-indirect-target')
    thunk=tuple((i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM,mode).disasm(
        image[dest:dest+width],dest))
    _need(thunk == (('bx','r3'),), 'serial-register-dispatch')
    guards.extend(((at,at+16),(dest,dest+width)))


def _program_sequence(image, at, guards):
    """Three ordered masked divider writes through one live loaded callback."""
    from .rf_synth import _call, _literal as literal
    seq=['ldr r5, [pc]', 'lsrs r2, r0, #0x18', 'movs r1, #0xf', 'movs r0, #0x12',
         'ldr r3, [r5]', 'bl #target',
         'lsls r0, r4, #0x10','lsrs r2, r0, #0x18','movs r1, #0xff','movs r0, #0x13',
         'ldr r3, [r5]','bl #target',
         'lsls r2, r4, #0x18','lsrs r2, r2, #0x18','movs r1, #0xff','movs r0, #0x14',
         'ldr r3, [r5]','bl #target']
    # BL is four bytes, so check the three explicit contiguous groups rather
    # than interpreting a truncated halfword as a new instruction.
    for off, body in ((0,seq[:6]),(14,seq[6:12]),(28,seq[12:])):
        _need(_sequence(_decode(image,at+off,14),body),'serial-divider-order')
    calls=[_call(image,at+x) for x in (10,24,38)]
    _need(calls[0] is not None and len(set(calls))==1,'serial-divider-callback')
    slot=literal(image,at,5)
    _need(slot is not None and slot%4==0,'serial-divider-slot')
    _literal(image,_decode(image,at,2)[0],guards)
    _indirect_veneer(image,calls[0],guards)
    guards.append((at,at+42))
    return slot,calls[0]


def _route_setter(image, at, descriptor, guards):
    from .rf_synth import _literal as literal
    expected=['push {r4}','movs r4, #0','cmp r0, #0','ldr r3, [pc]',
              'beq #target','cmp r0, #1','beq #target','cmp r0, #2','bne #target',
              'stm r3!, {r1, r2}','subs r3, #8','adds r3, #8','stm r3!, {r2, r4}',
              'pop {r4}','bx lr','str r1, [r3, #0x10]','str r2, [r3, #0x14]',
              'adds r3, #0x18','stm r3!, {r2, r4}','b #target',
              'str r1, [r3, #0x20]','str r2, [r3, #0x24]','adds r3, #0x28',
              'stm r3!, {r2, r4}','b #target']
    _body(image,at,expected)
    _need(literal(image,at+6,3)==descriptor,'serial-route-descriptor')
    _edges(image,at,((8,0x1e),(12,0x28),(16,0x1a),(0x26,0x1a),(0x30,0x1a)))
    _fn(image,at,guards)
    _literal(image,_decode(image,at+6,2)[0],guards)
    guards.append((at,at+0x32))


def _routing(image, descriptor, guards):
    from .rf_synth import _call
    candidates=[]
    anchor=struct.pack('<HH',0x2201,9<<6|2<<3|2)
    pos=0
    while (start:=image.find(anchor,pos))>=0:
        pos=start+2
        if start&1 or start<2:continue
        local=[]
        try:
            for off,role,mask in ((0,0,9),(12,1,10)):
                _body(image,start+off,['movs r2, #1', f'lsls r2, r2, #{mask:#x}' if mask>=10 else f'lsls r2, r2, #{mask}',
                    'movs r1, #2',f'movs r0, #{role}'])
            _body(image,start+24,['movs r2, #0xff','adds r2, #1','movs r1, #2','movs r0, #2'])
            calls=[_call(image,start+x) for x in (8,20,32)]
            _need(calls[0] is not None and len(set(calls))==1,'serial-route-call')
            wrapper=_pointer_veneer(image,calls[0],local)
            _body(image,wrapper,['push {r7, lr}'])
            setter=_call(image,wrapper+2)
            _need(setter is not None,'serial-route-setter')
            _body(image,wrapper+6,['pop {r7}','pop {r3}','bx r3'])
            _route_setter(image,setter,descriptor,local)
            fn=_fn(image,start-2,local)
            _ordered(fn,[start+x for x in (8,20,32)])
            local.extend(((start-2,start+36),(wrapper,wrapper+12)))
            candidates.append((start-2,setter,local))
        except (_Unclosed,ValueError,IndexError,struct.error):
            continue
    _need(len(candidates)==1,'serial-route-ambiguous')
    init,setter,local=candidates[0]
    callers=[p for p,t in facts_for(image).call_candidates('thumb') if t==init]
    _need(len(callers)==1,'serial-route-caller')
    _closed_call_owner(image,callers[0],init,local)
    guards.extend(local)
    return init,setter


def _wire_frame(image, writer):
    # Same-port frame: source branch masks the data bit, three eight-bit
    # loops, per-octet turnaround and deasserted idle clock. No inferred lock.
    body=['lsls r2, r6, #3','ldr r6, [pc]','ldr r2, [r6, r2]','bics r2, r3',
          'adds r6, r2, #0','orrs r6, r3','str r6, [r0]','movs r7, #8',
          'lsls r6, r1, #8','bpl #target','orrs r2, r4','b #target','bics r2, r4',
          'adds r6, r2, #0','orrs r6, r3','str r6, [r0]','str r2, [r0]',
          'lsls r1, r1, #1','str r6, [r0]','subs r7, #1','bne #target',
          'str r2, [r0]','subs r5, #1','bne #target','orrs r2, r4',
          'adds r1, r2, #0','orrs r1, r3','str r1, [r0]']
    _body(image,writer+0xb8,body)
    _edges(image,writer,((0xca,0xd0),(0xce,0xd2),(0xe0,0xc8),(0xe6,0xc0)))


def _writer(image, at, guards):
    from .rf_synth import _literal as literal, _gpio_table, _call
    _body(image,at,['push {r3, r4, r5, r6, r7, lr}','adds r5, r1, #0',
                    'adds r4, r0, #0','adds r6, r2, #0'])
    _need(_call(image,at+8) is not None,'serial-writer-save')
    _body(image,at+0xc,['mov ip, r0','ldr r0, [pc]','lsls r1, r4, #0x19',
        'ldrb r0, [r0]','lsrs r1, r1, #0x11','ands r6, r5','lsls r0, r0, #0x1a',
        'lsrs r0, r0, #0xa','orrs r1, r0','ldr r0, [pc]','ldr r2, [pc]',
        'ldrb r0, [r0, r4]','bics r0, r5','orrs r0, r6','strb r0, [r2, r4]',
        'orrs r0, r1','movs r1, #1','lsls r1, r1, #0x16','ldr r5, [pc]','orrs r1, r0'])
    selector=literal(image,at+0xe,0)
    descriptor=literal(image,at+0x30,5)
    table=literal(image,at+0x4a,0)
    _need(selector is not None and descriptor is not None and _gpio_table(image,table),
          'serial-writer-ports')
    # Resolve select, clock and data route from the descriptor's actual
    # indexed stores, not merely a literal address in an unused pool.
    _body(image,at+0x34,['ldr r0, [r5]','ldr r2, [pc]','lsls r3, r0, #3',
        'ldr r4, [r2, r3]','ldr r6, [r5, #4]','bics r4, r6','ldr r6, [r5, #0xc]',
        'orrs r4, r6','str r4, [r2, r3]','movs r3, #0xc','muls r3, r0, r3',
        'ldr r0, [pc]','ldr r3, [r0, r3]','str r4, [r3]'])
    for off,field,index in ((0x50,0x18,4),(0x6a,0x1c,4),(0x84,0x18,2)):
        _body(image,at+off,['ldr r3, [r5, #0x10]','ldr r7, [r5, #0x14]',
            'lsls r4, r3, #3','ldr r6, [r2, r4]','bics r6, r7',
            f'ldr r7, [r5, #{field:#x}]','orrs r6, r7','str r6, [r2, r4]',
            f'adds r{index}, r3, #0','movs r3, #0xc',
            'muls r3, r4, r3' if index==4 else 'muls r2, r3, r2',
            f'ldr r{3 if index==4 else 2}, [r0, r{3 if index==4 else 2}]',
            f'str r6, [r{3 if index==4 else 2}]'])
    _body(image,at+0x9e,['ldr r6, [r5, #0x20]','ldr r4, [r5, #0x10]','adds r2, r6, #0',
        'muls r2, r3, r2','ldr r2, [r0, r2]','muls r3, r4, r3','ldr r0, [r0, r3]',
        'ldr r3, [r5, #0x18]','mov lr, r4','ldr r4, [r5, #0x28]',
        'movs r5, #3','cmp r2, r0','bne #target'])
    _edges(image,at,((0xb6,0xfc),))
    _wire_frame(image,at)
    _body(image,at+0x150,['ldr r5, [pc]','ldr r3, [pc]','ldr r0, [r5]',
        'ldr r4, [r5, #4]','lsls r1, r0, #3','ldr r2, [r3, r1]',
        'bics r2, r4','ldr r4, [r5, #8]','orrs r2, r4','str r2, [r3, r1]',
        'movs r3, #0xc','ldr r1, [pc]','muls r0, r3, r0','ldr r0, [r1, r0]',
        'str r2, [r0]'])
    _need(literal(image,at+0x150,5)==descriptor and literal(image,at+0x166,1)==table,
          'serial-release-route')
    fn=_fn(image,at,guards,return_site=at+0x198)
    _need(all(CodeAddress(at+x,'thumb') in fn.instructions for x in (0x4e,0xb8,0xd6,0xd8,0xdc,0xe2,0xee,0x16c)),
          'serial-writer-disconnected')
    guards.extend(((at,at+0x19a),(table,table+36)))
    return selector,descriptor,table


def _slot_references(image, slot, veneer, guards):
    """Every exact direct literal reference must load the callback, not store it."""
    facts=facts_for(image)
    refs=facts.literal_references(slot)
    _need(bool(refs),'serial-slot-unreferenced')
    for ref in refs:
        _need(ref.instruction.isa=='thumb','serial-slot-alternate-isa')
        start=ref.instruction.address
        engine=Cs(CS_ARCH_ARM,CS_MODE_THUMB);engine.detail=True
        loaded=False
        for ins in engine.disasm(image[start+2:start+24],start+2):
            mem=[op for op in ins.operands if op.type==ARM_OP_MEM and op.mem.base==ref.register]
            if mem:
                _need(ins.mnemonic=='ldr' and ins.op_str.startswith('r3, [') and
                      mem[0].mem.disp==0 and not mem[0].mem.index,'serial-slot-write-or-alias')
                loaded=True
                guards.append((start,ins.address+ins.size))
                guards.append((ref.pool,ref.pool+4))
                break
            if ref.register in ins.regs_access()[1] or ins.mnemonic in ('b','bx','bl','blx'):
                break
        _need(loaded,'serial-slot-load-unlinked')
    # shortcut: exact lexical loads are checked, including direct competing
    # stores; arbitrary computed aliases/task activation are not fully proved.


def _direct_slot_overlap(image, slot, guards):
    """Reject a demonstrated direct or constant-index store into the slot."""
    f=facts_for(image)
    for ref in f.literal_references_in(((max(0,slot-4095),slot+4),)):
        engine=Cs(CS_ARCH_ARM,CS_MODE_THUMB if ref.instruction.isa=='thumb' else CS_MODE_ARM)
        engine.detail=True
        width=2 if ref.instruction.isa=='thumb' else 4
        start=ref.instruction.address
        constants={}
        for ins in engine.disasm(image[start+width:start+96],start+width):
            if ins.mnemonic.startswith(('str','stm')):
                if (ins.mnemonic in ('stm','stmia') and len(ins.operands)>1 and
                    ins.operands[0].type==ARM_OP_REG and ins.operands[0].reg==ref.register):
                    _need(not (ref.value<slot+4 and slot<ref.value+4*(len(ins.operands)-1)),
                          'serial-slot-alias-store')
                for op in ins.operands:
                    if op.type!=ARM_OP_MEM or op.mem.base!=ref.register:continue
                    index=0 if not op.mem.index else constants.get(op.mem.index)
                    if index is not None and not op.shift.value:
                        address=ref.value+op.mem.disp+index
                        n=1 if ins.mnemonic.startswith('strb') else 2 if ins.mnemonic.startswith('strh') else 4
                        _need(not (address<slot+4 and slot<address+n),'serial-slot-alias-store')
            if ref.register in ins.regs_access()[1] or ins.mnemonic in ('b','bx','bl','blx'):
                break
            for reg in ins.regs_access()[1]:constants.pop(reg,None)
            if (ins.mnemonic in ('mov','movs') and len(ins.operands)==2 and
                ins.operands[0].type==ARM_OP_REG and ins.operands[1].type==ARM_OP_IMM):
                constants[ins.operands[0].reg]=ins.operands[1].imm
    # shortcut: computed aliases with unknown register values and opaque
    # callees remain a measured risk; no arbitrary memory is synthesized.


def _program_owner(image, reader, guards):
    from .rf_synth import _call
    f=facts_for(image);calls=[site for site,target in f.call_candidates('thumb') if target==reader]
    paths=[]
    for site in calls:
        if site<0x20:continue
        ins=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[site-0x20:site],site-0x20))
        if len(ins)>=12 and ins[0].mnemonic=='bl' and [x.mnemonic for x in ins[-11:]]==[
                'muls','subs','adds','cmp','bgt','adds','strh','subs','cmp','bgt','movs']:
            target=_call(image,site-0x20)
            if target is not None:
                paths.append((site,target))
    _need(len(paths)==2 and len({t for _,t in paths})==1,'serial-program-owner')
    earliest=min(site for site,_ in paths)
    roots=[]
    for root in range(max(0,earliest-1024)&~1,earliest,2):
        half=struct.unpack_from('<H',image,root)[0]
        if half&0xff00!=0xb500:continue
        fn=f.function(CodeAddress(root,'thumb'),budget=1024)
        if not fn.complete or fn.unresolved or fn.truncated:continue
        if all(fn.dominates(CodeAddress(site-0x20,'thumb'), CodeAddress(site,'thumb'))
               for site,_ in paths):
            roots.append((root,fn))
    _need(len(roots)==1,'serial-program-root')
    root,fn=roots[0];_guard_cfg(f,fn,guards)
    root_calls=[site for site,t in f.call_candidates('thumb') if t==root]
    _need(bool(root_calls),'serial-program-root-disconnected')
    guards.extend((site,site+4) for site in root_calls)
    helper=paths[0][1];hf=_fn(image,helper,guards)
    call=helper+0x52
    _need(any(p.address==call for p,t in hf.calls),'serial-program-helper-disconnected')
    wrapper=_pointer_veneer(image,_call(image,call),guards)
    _body(image,wrapper,['push {r7, lr}'])
    dispatch=_call(image,wrapper+2);_need(dispatch is not None,'serial-program-dispatch')
    _body(image,wrapper+6,['pop {r7}','pop {r3}','bx r3'])
    guards.append((wrapper,wrapper+12))
    df=_fn(image,dispatch,guards)
    program=dispatch+0xb8
    slot,veneer=_program_sequence(image,program,guards)
    _ordered(df,[program+x for x in (10,24,38)])
    # The branch selecting this programming service is source-specific. The
    # enclosing paths are CFG-bound; scheduler activation is a measured risk.
    return slot,veneer,root


def _task_registration(image, root, copy, guards):
    """Bind one reachable task entry and its initial stack callback to reset."""
    from .rf_synth import _call
    f=facts_for(image)
    entries=[]
    # Source caller entries are discovered from their complete local CFGs.
    for site,t in f.call_candidates('thumb'):
        if t!=root:continue
        for owner in range(max(0,site-1024)&~1,site,2):
            if struct.unpack_from('<H',image,owner)[0]&0xff00!=0xb500:continue
            fn=f.function(CodeAddress(owner,'thumb'),budget=2048)
            if not fn.complete or fn.unresolved or fn.truncated:continue
            if not any(p.address==site and q.address==root for p,q in fn.calls):continue
            for ref in f.literal_references(owner|1):
                if ref.instruction.isa!='thumb' or ref.instruction.address<0xe:continue
                creator=ref.instruction.address-0xe
                local=[]
                try:
                    _body(image,creator,['push {r0, r1, r2, r3, r7, lr}','adr r1, #?','movs r0, #?'])
                    _body(image,creator+0xa,['movs r2, #0','str r2, [sp, #0xc]','ldr r1, [pc]',
                        'movs r0, #?','adds r0, #?','ldr r2, [pc]','str r1, [sp, #8]',
                        'movs r1, #?','str r0, [sp, #4]','str r2, [sp]','ldr r2, [pc]',
                        'ldr r0, [pc]','lsls r1, r1, #3','ldr r3, [pc]'])
                    _need(_call(image,creator+6) is not None,'serial-task-creator-call')
                    wrapper=_call(image,creator+0x26)
                    _need(wrapper is not None,'serial-task-register-call')
                    local.append((creator,creator+0x2a));local.append((ref.pool,ref.pool+4))

                    # The already-proved reset copy returns to an interworking
                    # continuation which branches directly into this creator.
                    handoffs=[]
                    for rr in f.literal_references(copy|1):
                        if rr.instruction.isa!='arm':continue
                        a=rr.instruction.address
                        if a+32>len(image):continue
                        c=Cs(CS_ARCH_ARM,CS_MODE_ARM)
                        first=list(c.disasm(image[a:a+20],a))
                        if (len(first)!=5 or first[0].mnemonic!='ldr' or
                            not first[0].op_str.startswith('r0, [pc') or
                            (first[1].mnemonic,first[1].op_str)!=('tst','r0, #1') or
                            first[2].mnemonic!='ldrne' or first[3].mnemonic!='ldreq' or
                            (first[4].mnemonic,first[4].op_str)!=('bx','r0')):
                            continue
                        th=_decode(image,a+20,2)
                        nxt=list(c.disasm(image[a+24:a+32],a+24))
                        if (len(th)!=1 or _sequence(th,['bx pc']) is False or len(nxt)!=2
                            or nxt[0].mnemonic!='ldr' or not nxt[0].op_str.startswith('r2, [pc')
                            or (nxt[1].mnemonic,nxt[1].op_str)!=('bx','r2')):
                            continue
                        ptr=f.literal(CodeAddress(a+24,'arm'))
                        if ptr is not None and ptr.value==creator|1:
                            handoffs.append((a,ptr.pool))
                    _need(len(handoffs)==1,'serial-task-reset-handoff')
                    a,pool=handoffs[0];local.extend(((a,a+32),(pool,pool+4)))

                    # Follow the initial entry pointer across each stack
                    # wrapper into the task context constructor.
                    wf=_fn(image,wrapper,local)
                    _body(image,wrapper,['push {r0, r1, r2, r3, r4, r5, r6, r7, lr}',
                        'adds r4, r0, #0','adds r6, r2, #0','movs r0, #0xd3','sub sp, #0x14'])
                    _body(image,wrapper+0x78,['ldr r0, [sp, #0x44]','ldr r2, [sp, #0x40]',
                        'str r0, [sp, #4]','ldr r0, [sp, #0x38]','str r2, [sp]',
                        'adr r1, #?','str r1, [sp, #8]','lsls r2, r0, #2',
                        'adds r0, r6, #0','ldr r1, [sp, #0x20]','ldr r3, [sp, #0x3c]'])
                    second=_call(image,wrapper+0x8e)
                    _need(second is not None and any(p.address==wrapper+0x8e and t.address==second
                          for p,t in wf.calls),'serial-task-wrapper-disconnected')
                    _need(wf.dominates(CodeAddress(wrapper+0x7a,'thumb'),CodeAddress(wrapper+0x8e,'thumb'))
                        and wf.dominates(CodeAddress(wrapper+0x80,'thumb'),CodeAddress(wrapper+0x8e,'thumb')),
                        'serial-task-wrapper-optional-pointer')

                    sf=_fn(image,second,local)
                    _body(image,second,['push {r0, r1, r2, r3, r4, r5, r6, r7, lr}',
                        'sub sp, #0x1c'])
                    _body(image,second+0x26,['ldr r2, [sp, #0x40]','str r1, [sp, #0x10]',
                        'str r1, [sp, #0x14]','mov r1, lr','subs r0, r5, r4','str r2, [sp]'])
                    constructor=_call(image,second+0x40)
                    _need(constructor is not None and any(p.address==second+0x40 and t.address==constructor
                          for p,t in sf.calls),'serial-task-context-disconnected')
                    _need(sf.dominates(CodeAddress(second+0x26,'thumb'),CodeAddress(second+0x40,'thumb'))
                        and sf.dominates(CodeAddress(second+0x30,'thumb'),CodeAddress(second+0x40,'thumb')),
                        'serial-task-context-optional-pointer')

                    cf=_fn(image,constructor,local)
                    _body(image,constructor,['push {r0, r1, r2, r3, r4, r5, r6, r7, lr}',
                        'sub sp, #4','add r1, sp, #8','adds r4, r0, #0','ldm r1, {r0, r1}',
                        'adds r7, r3, #0','adds r0, r0, r1','adds r6, r0, #0','subs r6, #0x44'])
                    _body(image,constructor+0x1c,['adds r1, r6, #4','ldr r0, [sp, #0x28]'])
                    store=_call(image,constructor+0x20)
                    _need(store is not None and any(p.address==constructor+0x20 and t.address==store
                         for p,t in cf.calls),'serial-task-entry-store-disconnected')
                    _need(cf.dominates(CodeAddress(constructor+0x1e,'thumb'),CodeAddress(constructor+0x20,'thumb')),
                        'serial-task-entry-optional-pointer')
                    _body(image,store,['bx pc','movs r0, r0'])
                    arm=tuple((x.mnemonic,x.op_str)for x in Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(
                        image[store+4:store+36],store+4))
                    _need(arm==(('strb','r0, [r1]'),('lsr','r2, r0, #8'),('strb','r2, [r1, #1]'),
                        ('lsr','r2, r0, #0x10'),('strb','r2, [r1, #2]'),('lsr','r2, r0, #0x18'),
                        ('strb','r2, [r1, #3]'),('bx','lr')),'serial-task-entry-store')
                    local.append((store,store+36));_guard_cfg(f,fn,local)
                    entries.append((owner,creator,local))
                except (_Unclosed,ValueError,IndexError,struct.error):
                    continue
    _need(len(entries)==1,'serial-task-registration')
    guards.extend(entries[0][2])
    # shortcut: the reset registration and local caller are linked; this is
    # not a whole-scheduler or arbitrary dynamic task activation proof.


def find_indirect_serial_rf_synth(image, reader):
    from .rf_synth import _selector_linkage, _literal as literal
    guards=[]
    try:
        _need(reader is not None and 0<=reader<=len(image)-0x60,'serial-reader')
        _body(image,reader,['push {r3, r4, r5, r6, r7, lr}','adds r4, r0, #0',
             'ldr r0, [pc]','ldrh r0, [r0, #0x10]','lsls r0, r0, #0x1f',
             'movs r3, #0','cmp r0, #0','ldr r6, [pc]'])
        _need(literal(image,reader+4,0)==0x03000720,'serial-reader-status')
        _need(_decode(image,reader+0x10,2)[0].mnemonic=='blt','serial-reader-polarity')
        _edges(image,reader,((0x10,0x54),))
        _body(image,reader+0x54,['movs r5, #1','strb r3, [r6, #4]','adds r0, r5, #0',
             'pop {r3, r4, r5, r6, r7}','pop {r3}','bx r3'])
        _fn(image,reader,guards)
        slot,veneer,root=_program_owner(image,reader,guards)
        # Candidate writer shapes are found independently of the callback
        # pointer, then the copy proof must select that *unique* target.
        needle=struct.pack('<HH',0x2101,22<<6|1<<3|1)
        candidates=[];pos=0
        while (hit:=image.find(needle,pos))>=0:
            pos=hit+2;at=hit-0x2c
            if at<0 or at&1:continue
            local=[]
            try:
                selector,descriptor,table=_writer(image,at,local)
                candidates.append((at,selector,descriptor,table,local))
            except (_Unclosed,ValueError,IndexError,struct.error):
                continue
        _need(len(candidates)==1,'serial-copied-writer-ambiguous')
        writer,selector,descriptor,table,local=candidates[0]
        owner,copy=copied_callback(image,slot,selector,descriptor,local)
        _need(owner==writer,'serial-copy-owner-mismatch')
        guards.extend(local)
        _task_registration(image,root,copy,guards)
        _need(not any(t==writer for _,t in facts_for(image).call_candidates('thumb')),
              'serial-competing-direct-writer')
        init,setter=_routing(image,descriptor,guards)
        linkage=_selector_linkage(image,selector)
        _need(linkage is not None,'serial-selector-linkage')
        s,v,i,roots=linkage
        for site in roots:
            _closed_call_owner(image,site,i,guards)
        guards.extend(((s,s+0x30),(v,v+16),(i,i+8),*((site,site+4)for site in roots)))
        _slot_references(image,slot,veneer,guards)
        _direct_slot_overlap(image,slot,guards)
        _need(all(0<=a<b<=len(image) for a,b in guards),'serial-source-guard-bounds')
        return dict(consumer=reader,writer=writer,ports=table,descriptor=descriptor,
                    initializer=init,setter=setter,signature='indirect-same-port-serial-v1',
                    spans=tuple((a,b-a) for a,b in sorted(set(guards))))
    except (_Unclosed,ValueError,IndexError,struct.error):
        return None
