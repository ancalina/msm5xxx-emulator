"""Source proofs for descriptor-owned row-clear helpers."""
import struct
from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .halfword.scanners import _mapped_irq, interrupt_helper
from .matrix.scanners import _distributed_irq

def _word(image, pc):
    return struct.unpack_from("<H", image, pc)[0] if 0 <= pc <= len(image) - 2 else -1


def _irq(image, target):
    if target is None or target & 1:
        return None
    for enabled in (False, True):
        if _mapped_irq(image, target, enabled):
            return ((target, 24),)
        profile = interrupt_helper(image, target, enabled)
        if profile:
            return ((target, 16), (int(profile["body"], 16), 20))
        if _distributed_irq(image, target, enabled):
            return ((target, 28),)
    return None


def _row_clear_helper(image, entry, descriptor):
    """Close the linked clear-and-commit helper used before a row switch."""
    facts = facts_for(image)
    if entry is None or entry & 1 or not 0 <= entry <= len(image) - 36:
        return None
    if _word(image,entry)==0xb580:
        from msm5xxx_emulator.detection.fact_bodies import match_thumb_contract
        contract={'size':66,'sha256':'2728b328c49e3094bac4987042fbe2d8ea0c922739228c9b032cfe18349e5486',
                  'calls':[2,28,32,56],'literals':{6:7}}
        body=match_thumb_contract(image,entry,contract,len(image),facts=facts)
        if body is None or body['literals'][6]!=descriptor:return None
        calls=body['calls']
        if calls[2]!=calls[32] or calls[28]!=calls[56] or calls[2]==calls[28]:return None
        spans={(entry,66)}|{(start,end-start)for start,end in body['pools']}
        for target in calls.values():
            irq=_irq(image,target)
            if irq is None:return None
            spans.update(irq)
        return body['pools'][0][0],tuple(sorted(spans)),((0x1c,0x3f00),(0x2c,0x200))
    mask_word = _word(image, entry + 8)
    if mask_word not in (0x233f, 0x237f):
        return None
    expected = {
        0: ("push", "{lr}"), 8: ("movs", f"r3, #{mask_word & 255:#x}"), 12: ("lsls", "r3, r3, #8"),
        14: ("bics", "r2, r3"), 18: ("ldrh", "r2, [r1, #0x1c]"), 20: ("ldr", "r1, [r1, #0x10]"),
        22: ("strh", "r2, [r1]"), 24: ("cmp", "r0, #0"), 32: ("pop", "{r3}"),
        34: ("bx", "r3"),
    }
    for offset, (mnemonic, operands) in expected.items():
        ins = facts.decode(CodeAddress(entry + offset))
        if ins is None or (ins.mnemonic, ins.op_str) != (mnemonic, operands):
            return None
    first = facts.decode(CodeAddress(entry + 2))
    literal_load = facts.decode(CodeAddress(entry + 6))
    load_shadow = facts.decode(CodeAddress(entry + 10))
    store_shadow = facts.decode(CodeAddress(entry + 16))
    branch = facts.decode(CodeAddress(entry + 26))
    unlock = facts.decode(CodeAddress(entry + 28))
    literal = facts.literal(CodeAddress(entry + 6))
    if (first is None or first.id != a.ARM_INS_BL or literal_load is None
            or literal_load.id != a.ARM_INS_LDR or literal is None
            or literal.value != descriptor or literal.pool + 4 > len(image)
            or load_shadow is None or (load_shadow.mnemonic, load_shadow.op_str)
            != ("ldrh", "r2, [r1, #0x1c]")
            or store_shadow is None or (store_shadow.mnemonic, store_shadow.op_str)
            != ("strh", "r2, [r1, #0x1c]")
            or branch is None or branch.id != a.ARM_INS_B
            or branch.cc != a.ARM_CC_NE or not branch.operands
            or branch.operands[0].imm != entry + 32
            or unlock is None or unlock.id != a.ARM_INS_BL):
        return None
    lock_spans = _irq(image, facts.thumb_call_target(entry + 2))
    unlock_spans = _irq(image, facts.thumb_call_target(entry + 28))
    if lock_spans is None or unlock_spans is None:
        return None
    if facts.thumb_call_target(entry + 2) == facts.thumb_call_target(entry + 28):
        return None
    return (literal.pool, ((entry, 36), (literal.pool, 4), *lock_spans, *unlock_spans),
            ((0x1c, (mask_word & 255) << 8),))


