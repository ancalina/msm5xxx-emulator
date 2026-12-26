"""A boot power guard whose input bit must not be overwritten by GPIO stores."""
from __future__ import annotations
import struct

from msm5xxx_emulator.detection.arm import arm_literal_value
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.core.config import BoardStatusInput


def _reset_guard(image: bytes) -> BoardStatusInput | None:
    # Reset tests the high input before an unconditional stop. Some controllers
    # also accept a second wake source on the low path.
    prefix = image[:0x1000]
    port = 0x03040e20
    if struct.pack('<I', port) not in prefix:
        return None
    reset = facts_for(bytes(prefix)).function(CodeAddress(0, 'arm'), budget=192)
    for read in reset.accesses:
        if (read.operation, read.address, read.width) != ('read', port, 2):
            continue
        pc = read.instruction.address
        if (read.instruction.isa != 'arm' or pc + 28 > len(prefix)
                or arm_literal_value(prefix, pc - 4, 0) != port):
            continue
        # LDRH value,[r0] / MOV mask,#0x20 / AND value,value,mask / CMP value,mask
        load, move, mask, compare, branch = struct.unpack_from('<5I', prefix, pc)
        rd, rm = (load >> 12) & 15, (move >> 12) & 15
        if (not 0 < rd < 13 or not 0 < rm < 13 or rd == rm
                or load != 0xe1d000b0 | rd << 12 or move != 0xe3a00020 | rm << 12
                or mask != 0xe0000000 | rd << 16 | rd << 12 | rm
                or compare != 0xe1500000 | rd << 16 | rm):
            continue
        if branch == 0x0a000006 and pc + 52 <= len(prefix):
            # The alternate input also branches past the same stop when set.
            *test, wake = struct.unpack_from('<5I', prefix, pc + 24)
            if (arm_literal_value(prefix, pc + 20, 0) != 0x03040c3c
                    or test != [load, 0xe3a00010 | rm << 12, mask, 0xe3500000 | rd << 16]
                    or wake >> 24 != 0x1a or pc + 52 + (wake & 0xffffff) * 4 > len(prefix)):
                continue
            stop = pc + 44
        elif branch == 0x0a000000:
            stop = pc + 20
        else:
            continue
        if struct.unpack_from('<I', prefix, stop)[0] == 0xeafffffe:
            # shortcut: hold the wake line high until a release consumer is traced.
            return BoardStatusInput(port, 0x20, 0x20, "power", "ARM reset power guard", 1)
    return None


def find_cold_power_guard(image: bytes) -> BoardStatusInput | None:
    # GPIO+0xc bit4 selects the boot path. GPIO+0 bit2 admits either path.
    # The other path additionally tests the external 0x04800020 bit0 input.
    # The physical switch name is not established by this instruction shape.
    shape = bytes.fromhex("b0b40020134901220a7000220a70114fbc89102323402024002b08d1" "3888c00814d2bc813a80012008700a70fce73d88eb080bd2094b1b88"
        "5b0807d2bc813a8001230b700a700130ff28fad3b0bc7047")
    at = 0
    found = 0
    while (at := image.find(shape, at)) >= 0:
        if not at & 1 and (facts_for(image).thumb_literal_value(at + 4, 1) == 0x03001080 and facts_for(image).thumb_literal_value(at + 14, 7) == 0x03000720 and
            facts_for(image).thumb_literal_value(at + 52, 3) == 0x04800020):
            found += 1
        at += 2
    # Require the two matching guard copies to agree on this external pin.
    if not found:
        return _reset_guard(image)
    return BoardStatusInput(0x03000720, 4, 4, "power", "cold power guard", 1) if found == 2 else None
