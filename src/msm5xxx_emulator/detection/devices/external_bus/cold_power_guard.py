"""A boot power guard whose input bit must not be overwritten by GPIO stores."""
from __future__ import annotations
import struct

from msm5xxx_emulator.detection.arm import arm_literal_value
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.layout_queries.ram import _reset_called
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


def _sampled_wake_input(image):
    """Find the high wake input that returns from the reset contact test."""
    facts = facts_for(image)
    for target in _reset_called(image) or ():
        if not target & 1 or target >= len(image):
            continue
        body = facts.function(CodeAddress(target - 1), budget=128)
        if not body.complete or body.unresolved or body.truncated or body.calls:
            continue
        ports = [u for u in body.accesses if u.width == 2 and 0x03000600 <= u.address < 0x03000800]
        if len(ports) < 4:
            continue
        if [(u.operation, u.address) for u in ports[:3]] == [
                ('read', 0x0300066c), ('read', 0x0300066c), ('read', 0x03000668)]:
            # High on the first sample returns immediately. The alternate path
            # samples two lines, then pulses the service port indefinitely.
            pc = ports[0].instruction.address
            pulse = [u for u in body.accesses if u.operation == 'write' and u.width == 1
                     and u.address == 0x03000600]
            if len(pulse) < 2 or [u.value for u in pulse[-2:]] != [1, 0]:
                continue
            stop = pulse[-1].instruction.address + 2
            if (pc + 6 > len(image) or stop + 4 > len(image)
                    or struct.unpack_from('<2H', image, stop) != (0xe7f8, 0x4770)):
                continue
            load, shift, branch = struct.unpack_from('<3H', image, pc)
            if (load & 7 or shift != 0x0940 or branch >> 8 != 0xd2
                    or pc + 8 + 2 * (branch & 0xff) != stop + 2):
                continue
        elif [(u.operation, u.address, u.value) for u in ports[:4]] == [
                ('write', 0x0300072c, 4), ('write', 0x03000720, 4),
                ('read', 0x0300072c, None), ('read', 0x03000720, None)]:
            # Save the wake bit across the debounce loop. If set, the
            # predicate returns zero instead of requesting power down.
            pc = ports[2].instruction.address
            if pc + 6 > len(image):
                continue
            load, mask, test = struct.unpack_from('<3H', image, pc)
            rd = mask >> 8 & 7
            if (mask & 0xf8ff != 0x2010 or rd < 4 or test != 0x4000 | (load & 7) << 3 | rd):
                continue
            for site in body.instructions:
                at = site.address
                if at <= ports[3].instruction.address or at + 4 > len(image):
                    continue
                cmp, branch = struct.unpack_from('<2H', image, at)
                clear = at + 6 + 2 * (branch & 0xff)
                if (cmp == 0x2800 | rd << 8 and branch >> 8 == 0xd1
                        and clear + 4 <= len(image) and image[clear:clear + 2] == b'\x00\x20'
                        and struct.unpack_from('<3H', image, clear - 6) == (0x2001, 0xbc90, 0x4770)
                        and struct.unpack_from('<H', image, clear + 2)[0] == 0xe7fb):
                    break
            else:
                continue
        else:
            continue
        return BoardStatusInput(ports[0].address, 0x10, 0x10, "power", "reset wake contact", 1)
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
        return _reset_guard(image) or _sampled_wake_input(image)
    return BoardStatusInput(0x03000720, 4, 4, "power", "cold power guard", 1) if found == 2 else None
