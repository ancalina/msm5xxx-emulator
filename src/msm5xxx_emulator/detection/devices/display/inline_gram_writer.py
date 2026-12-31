"""Source-backed GRAM admission from an inline full-frame writer and init.

The writer supplies row stride, row count and the real command/data ports.
The independently linked initializer must program the matching 16/17 window,
21 counter and 05 entry mode through exact halfword helpers. Neither names,
hashes nor an observed picture select this controller.
"""
from __future__ import annotations
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.facts import facts_for, CodeAddress


def _scan(image, words):
    marker = struct.pack('<'+'H'*len(words),*words)
    at = image.find(marker)
    while at >= 0:
        if not at & 1:
            yield at
        at = image.find(marker, at+1)


def _instruction(facts, at):
    return facts.decode(CodeAddress(at,'thumb'))


def _helper_port(facts, at):
    ins=[_instruction(facts,at+i*2) for i in range(4)]
    if any(x is None or x.size != 2 for x in ins):return None
    if [(x.mnemonic,x.op_str) for x in (ins[0],ins[1],ins[3])] != [
            ('movs','r1, #1'),('lsls','r1, r1, #0x19'),('bx','lr')]:return None
    store=ins[2]
    if (store.id != a.ARM_INS_STRH or len(store.operands)!=2
            or store.operands[0].reg != a.ARM_REG_R0
            or store.operands[1].type != a.ARM_OP_MEM
            or store.operands[1].mem.base != a.ARM_REG_R1
            or store.operands[1].mem.index):return None
    return 0x02000000+store.operands[1].mem.disp


def _blit(facts, at):
    ins=[_instruction(facts,at+i*2) for i in range(29)]
    if any(x is None or x.size != 2 for x in ins):return None
    # Source-pointer literal and loop dimensions are recovered, not fixed.
    if (ins[4].id != a.ARM_INS_LDR or ins[4].operands[0].reg != a.ARM_REG_R1
            or ins[20].id != a.ARM_INS_MOV or ins[20].operands[0].reg != a.ARM_REG_R3
            or ins[20].operands[1].type != a.ARM_OP_IMM
            or ins[21].id != a.ARM_INS_LSL or ins[21].operands[-1].type != a.ARM_OP_IMM):return None
    height=ins[20].operands[1].imm;shift=ins[21].operands[-1].imm
    if not (1 <= shift <= 8 and 1 <= height <= 256):return None
    width=1<<shift
    for idx,reg in ((5,a.ARM_REG_R7),(8,a.ARM_REG_R0),(10,a.ARM_REG_R0),(12,a.ARM_REG_R0),(14,a.ARM_REG_R0),(18,a.ARM_REG_R3),(24,a.ARM_REG_R7),(26,a.ARM_REG_R0)):
        x=ins[idx]
        if (x.id!=a.ARM_INS_STRH or x.operands[0].reg!=reg
                or x.operands[1].type!=a.ARM_OP_MEM
                or x.operands[1].mem.base!=a.ARM_REG_R2 or x.operands[1].mem.index):return None
    command=0x02000000+ins[5].operands[1].mem.disp
    data=0x02000000+ins[8].operands[1].mem.disp
    if data!=command+2:return None
    expected={0:'push {r7}',1:'movs r7, #5',2:'movs r2, #1',3:'lsls r2, r2, #0x19',
              6:'movs r0, #0x23',7:'lsls r0, r0, #4',9:'movs r0, #0x21',
              11:'movs r0, #0',13:'movs r0, #0x22',15:'movs r0, #0',
              16:'ldrh r3, [r1]',17:'adds r1, #2',19:'adds r0, #1',
              22:'cmp r0, r3',25:'movs r0, #0x30',27:'pop {r7}',28:'bx lr'}
    if any(ins[i].mnemonic+' '+ins[i].op_str!=s for i,s in expected.items()):return None
    if (ins[21].operands[0].reg != a.ARM_REG_R3 or ins[21].operands[1].reg != a.ARM_REG_R3
            or ins[23].mnemonic!='blt' or ins[23].operands[0].imm!=at+32):return None
    if any(0x02000000+ins[i].operands[1].mem.disp!=(command if i in (5,10,14,24) else data)
           for i in (5,8,10,12,14,18,24,26)):return None
    literal=facts.literal(CodeAddress(at+8,'thumb'))
    if literal is None:return None
    return width,height,command,data,literal.pool



def _ordered_registers(facts, body, command_helper, data_helper, command, data):
    """Recover one mandatory command/data sequence on every path to GRAM.

    A sorted call-site dictionary is not a path. Limit the proof to the
    predecessor region of the unique 0x22 call, reject conditional or cyclic
    register writes, and prove any intervening non-controller helper has no
    write effects. Only the ordered mandatory transactions determine values.
    """
    from .inline_window43 import _delay
    calls = {call.site: call for call in body.call_sites}
    gram_sites = [site for site, call in calls.items()
                  if call.target.address == command_helper
                  and dict(call.registers).get(a.ARM_REG_R0) == 0x22]
    if len(gram_sites) != 1:
        return None
    gram = gram_sites[0]
    predecessors, successors = {}, {}
    for src, dst in body.control_edges:
        predecessors.setdefault(dst, set()).add(src)
        successors.setdefault(src, set()).add(dst)
    prefix, pending = set(), [gram]
    while pending:
        site = pending.pop()
        if site not in prefix:
            prefix.add(site)
            pending.extend(predecessors.get(site, ()))
    if body.entry not in prefix:
        return None
    # No hidden direct controller store may change the proven sequence.
    # Allow ordinary balanced local stack accesses, but reject unresolved
    # memory writes rather than assuming their destination cannot alias LCD.
    stack = facts.stack_frame(body)
    stack_writes = set()
    if stack is not None and stack.complete and stack.balanced:
        stack_writes = {u.site for u in stack.accesses if u.operation == 'write'
                        and u.offset < 0 and u.offset + u.width <= 0}
    for use in body.symbolic_accesses:
        if use.instruction not in prefix or use.operation != 'write':
            continue
        if use.instruction in stack_writes:
            continue
        if use.address.kind != 'const' or any(use.address.value < port + 2
                and port < use.address.value + use.width for port in (command, data)):
            return None
    unknown = facts.unmodelled_memory(body)
    if unknown is None or any(site in prefix and facts.decode(site).id not in
            (a.ARM_INS_PUSH,a.ARM_INS_POP) for site in unknown):
        return None
    if any(site in prefix and facts.decode(site).id == a.ARM_INS_PUSH
           and site not in stack_writes for site in unknown):
        return None
    ordered = [call for call in body.call_sites if call.site in prefix and call.site != gram]
    extra_bodies = []
    for call in ordered:
        if call.target.address not in (command_helper, data_helper):
            delay = _delay(facts, call.target)
            if delay is None:
                return None
            extra_bodies.append(delay)
            continue
        if not body.dominates(call.site, gram):
            return None
        # The controller call cannot execute again before the GRAM boundary.
        seen, pending = set(), list(successors.get(call.site, ()))
        while pending:
            site = pending.pop()
            if site == call.site:
                return None
            if site in prefix and site != gram and site not in seen:
                seen.add(site)
                pending.extend(successors.get(site, ()))
    ordered = [call for call in ordered if call.target.address in (command_helper, data_helper)]
    if not all(body.dominates(first.site, second.site) for first, second in zip(ordered, ordered[1:])):
        return None
    registers, index = {}, None
    for call in ordered:
        value = dict(call.registers).get(a.ARM_REG_R0)
        if type(value) is not int:
            return None
        if call.target.address == command_helper:
            if index is not None:
                return None
            index = value
        else:
            if index is None:
                return None
            registers[index] = value
            index = None
    return (registers, extra_bodies) if index is None else None

def find_inline_gram_windows(image):
    if not isinstance(image,bytes):return []
    facts=facts_for(image)
    candidates={}
    for at in _scan(image,(0x2101,0x0649)):
        port=_helper_port(facts,at)
        if port is not None:candidates.setdefault(port,[]).append(at)
    helpers={port:entries[0] for port,entries in candidates.items() if len(entries)==1}
    found=[]
    for entry in _scan(image,(0xb480,0x2705)):
        blit=_blit(facts,entry)
        if blit is None:continue
        width,height,command,data,pool=blit
        if command not in helpers or data not in helpers:continue
        command_helper,data_helper=helpers[command],helpers[data]
        for init in range(command_helper+8,min(command_helper+128,len(image)-8),2):
            first=_instruction(facts,init)
            if first is None or first.id!=a.ARM_INS_PUSH:continue
            body=facts.function(CodeAddress(init,'thumb'),budget=512,symbolic_registers={})
            if not body.complete or body.truncated or body.unresolved:continue
            ordered = _ordered_registers(facts, body, command_helper, data_helper, command, data)
            if ordered is None:
                continue
            registers, extra_bodies = ordered
            if (registers.get(0x16)!=(width-1)<<8
                    or registers.get(0x17)!=(height-1)<<8 or registers.get(0x21)!=0
                    or registers.get(0x05)!=0x230 or 1 not in registers):continue
            rows=((registers[1]&31)+1)*8
            if not height<=rows<=256:continue
            # Preserve every initializer instruction and literal that proved
            # the protocol; source_plan later compares these against loaded ROM.
            spans=[(entry,58),(pool,4),(command_helper,8),(data_helper,8),
                   (init,max(x.address for x in body.instructions)+2-init)]
            spans.extend((x.pool,4) for x in body.literals)
            for extra in extra_bodies:
                spans.append((extra.entry.address,max(x.address+facts.decode(x).size for x in extra.instructions)-extra.entry.address))
                spans.extend((x.pool,4) for x in extra.literals)
            found.append(dict(width=width,height=height,columns=width,rows=rows,
                command_port=command,data_port=data,spans=sorted(set(spans))))
            break
    return found
