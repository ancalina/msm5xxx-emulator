"""Code evidence for a keypad scanner sharing GPIO pads with reset reads."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def _zero_register_copy(instruction, registers):
    operands = instruction.operands
    return (instruction.id in (a.ARM_INS_MOV, a.ARM_INS_ADD)
            and len(operands) >= 2
            and operands[0].type == a.ARM_OP_REG
            and operands[1].type == a.ARM_OP_REG
            and operands[1].reg in registers
            and (len(operands) == 2
                 or operands[-1].type == a.ARM_OP_IMM
                 and operands[-1].imm == 0))


def _shared_pad_registers(image, profile):
    """Resolve data and output-enable pairs in the reset-copied GPIO table."""
    source = profile["descriptor_source"]
    sense = profile["sense_address"]
    controls = []
    for offset, port in zip((0, 0x10), profile["row_ports"]):
        data, _, control = struct.unpack_from("<3I", image, source + offset)
        if not port or data != port or control != port + 12:
            return None
        controls.append(control)
    if sense != controls[0]:
        return None
    return [sense, *controls]


def _reset_sense_compare(facts, site, value_register):
    registers = {value_register}
    left_shift = right_shift = False
    for delta in range(2, 28, 2):
        instruction = facts.decode(CodeAddress(site + delta, "thumb"))
        if instruction is None:
            return False
        operands = instruction.operands
        if (instruction.id == a.ARM_INS_LSL and len(operands) >= 3
                and operands[0].type == a.ARM_OP_REG
                and operands[1].type == a.ARM_OP_REG
                and operands[1].reg in registers
                and operands[-1].type == a.ARM_OP_IMM):
            left_shift |= operands[-1].imm == 28
            registers.add(operands[0].reg)
            continue
        if (instruction.id == a.ARM_INS_LSR and len(operands) >= 3
                and operands[0].type == a.ARM_OP_REG
                and operands[1].type == a.ARM_OP_REG
                and operands[1].reg in registers
                and operands[-1].type == a.ARM_OP_IMM):
            right_shift |= left_shift and operands[-1].imm == 28
            registers.add(operands[0].reg)
            continue
        if _zero_register_copy(instruction, registers):
            registers.add(operands[0].reg)
            continue
        if (instruction.id == a.ARM_INS_CMP and len(operands) == 2
                and operands[0].type == a.ARM_OP_REG
                and operands[0].reg in registers
                and operands[1].type == a.ARM_OP_IMM
                and operands[1].imm == 7):
            return left_shift and right_shift
        try:
            _, writes = instruction.regs_access()
        except Exception:
            return False
        registers.difference_update(writes)
    return False


def _shared_pad_reset_read_sites(image, profile):
    """Find code that tests a shared sense pad before its keypad scan."""
    ports = profile.get("row_ports")
    sense = profile.get("sense_address")
    if (not isinstance(ports, list) or not ports or type(ports[0]) is not int
            or type(sense) is not int or sense - ports[0] != 12):
        return ()
    scan_sites = set()
    for source in (profile, *profile.get("source_sites", ())):
        if not isinstance(source, dict):
            continue
        for key in ("presence_site", "sense_site"):
            site = source.get(key)
            if type(site) is int:
                scan_sites.add(site)
    facts = facts_for(image)
    readers = set()
    for literal in facts.literal_references(ports[0]):
        if literal.instruction.isa != "thumb":
            continue
        start = literal.instruction.address
        aliases = {literal.register}
        initialized = set()
        for delta in range(2, 80, 2):
            site = start + delta
            instruction = facts.decode(CodeAddress(site, "thumb"))
            if instruction is None:
                break
            operands = instruction.operands
            access = None
            if (len(operands) >= 2 and operands[0].type == a.ARM_OP_REG
                    and operands[1].type == a.ARM_OP_MEM
                    and operands[1].mem.base in aliases
                    and not operands[1].mem.index):
                access = (operands[0].reg, operands[1].mem.disp)
            if (instruction.id == a.ARM_INS_STRH and access is not None
                    and access[1] in (0, 4, 8, 12, 16, 20)):
                initialized.add(access[1])
            if (instruction.id == a.ARM_INS_LDRH and site not in scan_sites
                    and access is not None and access[1] == sense - ports[0]
                    and initialized == {0, 4, 8, 12, 16, 20}
                    and _reset_sense_compare(facts, site, access[0])):
                readers.add(site)
            if instruction.id in (a.ARM_INS_B, a.ARM_INS_BX, a.ARM_INS_POP):
                break
            try:
                _, writes = instruction.regs_access()
            except Exception:
                break
            aliases.difference_update(writes)
            if _zero_register_copy(instruction, aliases):
                aliases.add(operands[0].reg)
    return tuple(sorted(readers))
