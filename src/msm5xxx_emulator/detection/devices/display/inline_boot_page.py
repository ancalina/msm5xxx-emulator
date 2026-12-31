"""Recognize a source-linked inline monochrome page clear and initializer.

No image identity, absolute code address, or framebuffer contents select this
model. The bounded Thumb grammar proves the page/column loops and byte-valued
halfword data lane. Actual initialization and complete coverage still qualify
scanout in BootPagePanel. The ninth controller page is retained as a source
canvas, not a claim about the physical glass dimensions.
"""
from __future__ import annotations
from capstone import arm as a
from msm5xxx_emulator.detection.facts import facts_for, CodeAddress

# Decoded Thumb operations, with relative branch edges. Register allocation is
# intentionally narrow; other compiler shapes fail closed rather than guessing.
_CLEAR = (
 'movs r0, #0x40', 'lsls r2, r0, #0x13', 'push {r4, r5}', 'strh r0, [r2]',
 'movs r1, #0', 'movs r3, #0x10', 'movs r4, #0', 'adds r0, r1, #0',
 'adds r0, #0xb0', 'strh r0, [r2]', 'movs r0, #0', 'asrs r5, r0, #4',
 'orrs r5, r3', 'strh r5, [r2]', 'lsls r5, r0, #0x1c', 'lsrs r5, r5, #0x1c',
 'strh r5, [r2]', 'strh r4, [r2, #2]', 'adds r0, #1', 'cmp r0, #0x80',
 'blt @22', 'adds r1, #1', 'cmp r1, #8', 'blt @14', 'pop {r4, r5}', 'bx lr')


def _shape(facts, entry, shape):
    pc = entry
    for wanted in shape:
        ins = facts.decode(CodeAddress(pc, 'thumb'))
        if ins is None or ins.size != 2:
            return False
        if '@' in wanted:
            mnemonic, delta = wanted.split(' @')
            if (ins.mnemonic != mnemonic or len(ins.operands) != 1
                    or ins.operands[0].type != a.ARM_OP_IMM
                    or ins.operands[0].imm != entry + int(delta)):
                return False
        elif ins.mnemonic + ' ' + ins.op_str != wanted:
            return False
        pc += ins.size
    return True


def find_inline_boot_page_profile(image):
    if not isinstance(image, bytes):
        return None, 'inline-page-bytes-required'
    facts = facts_for(image)
    # Search every supplied primary region with a cheap opcode prefilter.
    # Instruction decoding then verifies the complete, potentially relocated
    # body; a hole or truncated body cannot be used as code evidence.
    entries = []
    marker = b'\x40\x20\xc2\x04'
    for lo, hi in facts.view.contiguous_ranges(phase='reset', bank='primary'):
        lo, hi = max(lo, 0), min(hi, len(image))
        at = image.find(marker, lo, hi)
        while at >= 0:
            if not at & 1 and at + 52 <= hi and _shape(facts, at, _CLEAR):
                entries.append(at)
            at = image.find(marker, at + 1, hi)
    accepted = []
    for clear in entries:
        init = clear + 52
        body = facts.function(CodeAddress(init, 'thumb'), budget=128)
        if (not body.complete or body.truncated or body.unresolved
                or len(body.instructions) != 61):
            continue
        calls = list(body.calls)
        if (len(calls) != 4 or calls[-1][1].address != clear
                or len({target for _, target in calls[:3]}) != 1):
            continue
        writes = [(x.address, x.width, x.value) for x in body.accesses if x.operation == 'write']
        commands = [v for address,width,v in writes if address == 0x02000000 and width == 2]
        if commands != [0xae,0x40,0xa0,0x10,0,0xa6,0xa2,0xc0,0x2c,0x2e,0x2f,0x25,0x81,0x2e,0xb8,None,None,0xaf]:
            continue
        if [x for x in writes if x[0] != 0x02000000] != [(0x02000002,2,0)]:
            continue
        # Close the final ninth-page column loop and enable, not just a list
        # of command constants which could appear in an unrelated function.
        tail = calls[-1][0].address + 4
        if not _shape(facts, tail, (
                'movs r0, #0xb8','strh r0, [r4]','movs r0, #0',
                'movs r2, #0x10','lsls r1, r2, #0x15','asrs r3, r0, #4',
                'orrs r3, r2','strh r3, [r1]','lsls r3, r0, #0x1c',
                'lsrs r3, r3, #0x1c','strh r3, [r1]','strh r6, [r1, #2]',
                'adds r0, #1','cmp r0, #0x80','blt @10',
                'movs r0, #0xaf','strh r0, [r1]',
                'pop {r4, r5, r6}','pop {r3}','bx r3')):
            continue
        if body.back_edges != ((tail+28,tail+10),):
            continue
        end = tail + 40
        accepted.append(dict(signature='source-halfword-boot-page128-v1',
            admission='temporary-evidence-gated', width=128,height=72,
            clear_pages=9,planes=1,command_port=0x02000000,
            data_port=0x02000002,access_width=2,
            code_intervals=((clear,init),(init,end)), literal_intervals=(),
            data_intervals=(),ram_intervals=(),
            source_pcs={'clear':clear,'init':init},
            inline_page_grammar=True,optical_properties=None))
    return ((accepted[0], 'source-inline-page-candidate') if len(accepted) == 1
            else (None, 'inline-page-source-unclosed'))
