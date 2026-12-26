"""Released boot-download input from a closed GPIO consumer and loader route."""
from __future__ import annotations
from msm5xxx_emulator.detection.arm import arm_literal_value
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
import struct
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.layout_queries.ram import _reset_called, _reset_call_target
from msm5xxx_emulator.core.config import BoardStatusInput

# GPIO+0xC bit 2: high skips the UART framed downloader.
_HALFWORD_BOOT_DOWNLOAD = bytes.fromhex(
    "00b5042088820020088101300004000c6428fadb8889c008"
)


def halfword_boot_download_input_at(image: bytes, at: int) -> BoardStatusInput | None:
    """Close a halfword GPIO+0xC bit2 gate into the UART framed downloader."""
    if at < 2 or at & 1 or at + 0x30 > len(image):
        return None
    if image[at:at + len(_HALFWORD_BOOT_DOWNLOAD)] != _HALFWORD_BOOT_DOWNLOAD:
        return None
    branch = struct.unpack_from("<H", image, at + 0x18)[0]
    if branch & 0xFF00 != 0xD200 or (branch & 0xFF) < 4:
        return None
    if (facts_for(image).thumb_literal_value(at - 2, 1) != 0x03000660 or
            struct.unpack_from("<HH", image, at + 0x1C) != (0x8208, 0x8088)):
        return None
    hello = facts_for(image).thumb_call_target(at + 0x20)
    veneer = facts_for(image).thumb_call_target(at + 0x24)
    if (hello is None or hello & 1 or hello + 0x40 > len(image) or
            veneer is None or veneer & 3 or veneer + 8 > len(image)):
        return None
    if (0x227E not in struct.unpack_from("<32H", image, hello) or
            struct.unpack_from("<HHI", image, veneer) != (0x4778, 0, 0xE321F0D3)):
        return None
    if struct.unpack_from("<HHH", image, at + 0x28) != (0x2000, 0xBC08, 0x4718):
        return None
    return BoardStatusInput(0x0300066C, 4, 4, "boot", "download predicate", 0)


def boot_download_input_at(image: bytes, at: int) -> BoardStatusInput | None:
    if at < 0 or at & 1 or at + 0x1C > len(image):
        return None
    words = struct.unpack_from('<14H', image, at)
    expected = { 0: 0xB500, 3: 0x7108, 4: 0x2000, 6: 0x7008, 8: 0x7900, 9: 0x08C0, 10: 0xD201, 13: 0xBD00, }
    if any(words[index] != word for index, word in expected.items()):
        return None
    # The GPIO direction/row producer differs between the two board wirings.
    if words[1] not in (0x2004, 0x2008):
        return None
    if (facts_for(image).thumb_literal_value(at + 4, 1) != 0x03000670 or facts_for(image).thumb_literal_value(at + 10, 1) != 0x03000660 or facts_for(image).thumb_literal_value(at
        + 14, 0) != 0x03000690):
        return None
    loader = facts_for(image).thumb_call_target(at + 22)
    if loader is None or loader & 3 or loader + 12 > len(image):
        return None
    # BL enters an ARM downloader through BX pc, preserves Thumb return state,
    # then masks interrupts in supervisor mode. It cannot be an ordinary key.
    if struct.unpack_from('<HHII', image, loader) != (0x4778, 0, 0xE38EE001, 0xE321F0D3):
        return None
    return BoardStatusInput(0x03000694, 4, 4, "boot", "download predicate", 0)

def direct_boot_download_input_at(image: bytes, at: int) -> BoardStatusInput | None:
    """Close a selected GPIO gate into the in-image framed downloader."""
    if at < 0 or at & 1 or at + 0x1E > len(image):
        return None
    words = struct.unpack_from('<15H', image, at)
    expected = {0: 0x2010, 2: 0x7108, 3: 0x2000, 5: 0x7008, 7: 0x7900, 8: 0x08C0, 9: 0xD202, 13: 0x2C0B}
    if any(words[index] != word for index, word in expected.items()):
        return None
    if (facts_for(image).thumb_literal_value(at + 2, 1) != 0x03000670 or facts_for(image).thumb_literal_value(at + 8, 1) != 0x03000660 or facts_for(image).thumb_literal_value(at
        + 12, 0) != 0x03000690 or words[12] & 0xF800 != 0xE000 or words[14] & 0xFF00 != 0xD100):
        return None
    loader = facts_for(image).thumb_call_target(at + 20)
    if loader is None or loader & 1 or loader + 0x24 > len(image):
        return None
    # Dispatcher allocates its packet buffer, calls its receiver and bounds the
    # command byte before indexing the command table. The key gate skips it.
    body = struct.unpack_from('<18H', image, loader)
    fixed = {0: 0xB580, 2: 0x6800, 3: 0x2301, 4: 0x035B, 5: 0x1AC0, 7: 0x6048, 9: 0x6840, 12: 0x1C07, 14: 0x6840, 15: 0x7800, 16: 0x280F}
    receiver = facts_for(image).thumb_call_target(loader + 20)
    if (any(body[index] != word for index, word in fixed.items()) or body[17] & 0xFF00 != 0xD200 or receiver is None or receiver & 1 or not 0 <= receiver < len(image)):
        return None
    return BoardStatusInput(0x03000694, 4, 4, "boot", "download predicate", 0)

# The same halfword GPIO register accepts row configuration writes and reads
# externally pulled input pins. Echoing 0x47f7 as an input asserts a service chord.
_CHORD_GATE = BodySpec.thumb(0x52, {
    0: 0xb580, 2: 0x2002, 6: 0x8288, 8: 0x8108, 12: 0x8188,
    16: 0x8008, 20: 0x8208, 24: 0x8088, 26: 0x1c08, 28: 0x8980,
    30: 0x0707, 32: 0x0f3f, 34: 0x2f07, 36: 0xd106, 44: 0x2001,
    46: 0xbc80, 48: 0xbc08, 50: 0x4718, 52: 0x2f0d, 54: 0xd10a,
    58: 0x8880, 60: 0x08c0, 62: 0xd304, 70: 0x2002, 72: 0xe7f1,
    74: 0x2000, 76: 0xe7ef, 78: 0x2000, 80: 0xe7ed,
}, literals=((4, 1), (10, 0), (14, 0), (18, 0), (22, 0),
             (38, 0), (56, 0), (64, 0)), calls=(40, 66))


def chord_boot_download_input_at(image: bytes, at: int) -> BoardStatusInput | None:
    """Admit the reset-called 7/d key-chord service-mode predicate."""
    body = _CHORD_GATE.match(facts_for(image), at)
    if body is None:
        return None
    values, targets = dict(body.values), dict(body.targets)
    if (tuple(values[off] for off in (4, 10, 14, 18, 22, 38, 56, 64)) !=
            (0x03000660, 0x47f7, 0xfbff, 0x2d12, 0xbeff,
             40000, 0x03000660, 40000) or
            targets[40] != targets[66] or
            not 0 <= targets[40] <= len(image) - 2 or
            (at | 1) not in (_reset_called(image) or set())):
        return None
    return BoardStatusInput(0x0300066c, 0x0f, 0x0f, "boot", "download predicate", 0)


def _supervisor_entry(image, veneer):
    # BX PC, optional Thumb return fixup, enter supervisor mode and switch stacks.
    if (veneer & 3 or not 0 <= veneer <= len(image) - 36
            or struct.unpack_from('<I', image, veneer)[0] != 0x4778):
        return None
    pc = veneer + 4
    if struct.unpack_from('<I', image, pc)[0] == 0xe38ee001:
        pc += 4
    entry = _reset_call_target(image, pc + 8, allow_even_lr=True)
    if (struct.unpack_from('<I', image, pc)[0] != 0xe321f0d3
            or not arm_literal_value(image, pc + 4, 13)
            or not entry or not entry & 1 or entry + 7 > len(image)):
        return None
    return entry


def _serial_loader(image, veneer, bank):
    entry = _supervisor_entry(image, veneer)
    if entry is None:
        return False
    # Loader disables the adjacent halfword block before serial initialization.
    push, zero, _, store = struct.unpack_from('<4H', image, entry - 1)
    return (push & 0xff00 == 0xb500 and zero == 0x2000 and store == 0x8008
            and facts_for(image).thumb_literal_value(entry + 3, 1) == bank + 0x20)


def _row_download_inputs(image):
    facts = facts_for(image)
    for target in _reset_called(image, allow_even_lr=True) or ():
        if not target & 1 or target >= len(image):
            continue
        body = facts.function(CodeAddress(target - 1), budget=128)
        if not body.complete or body.unresolved or body.truncated:
            continue
        for read in body.accesses:
            if (read.operation != 'read' or read.width != 1
                    or read.address not in (0x0300066c, 0x0300072c)):
                continue
            bank = read.address - 12
            pc = read.instruction.address
            if pc + 20 > len(image):
                continue
            setup = [(u.address - bank, u.value) for u in body.accesses
                     if u.operation == 'write' and u.width == 2 and bank <= u.address < bank + 24
                     and body.dominates(u.instruction, read.instruction)]
            if len(setup) < 2 or setup[-1] != (8, 0) or setup[-2] not in (
                    (20, 4), (20, 8), (20, 16)):
                continue
            load, shift, branch, following = struct.unpack_from('<4H', image, pc)
            if load & 7:
                continue
            if shift in (0x0880, 0x08c0):  # LSRS r0,r0,#2 or #3
                mask = 1 << ((shift >> 6 & 31) - 1)
                if branch == 0xd201:  # carry set skips BL
                    call = pc + 6
                elif (branch, following) == (0xd300, 0xe001):  # carry clear enters BL
                    call = pc + 8
                else:
                    continue
            elif (shift, branch, following) == (0x07c7, 0x0fff, 0xd105):
                # Shift bit zero into and back out of the sign bit. High skips
                # the two row-release stores as well as the loader call.
                mask = 1
                call = pc + 16
                if [(u.address - bank, u.value) for u in body.accesses
                        if u.operation == 'write' and u.width == 2
                        and pc < u.instruction.address < call] != [(16, 2), (4, 2)]:
                    continue
            else:
                continue
            if any(site.site.address == call and _serial_loader(image, site.target.address, bank)
                   for site in body.call_sites):
                yield BoardStatusInput(read.address, mask, mask, "boot", "serial loader row", 0)


def find_boot_download_inputs(image: bytes) -> set[BoardStatusInput]:
    found, at = set(), 0
    marker = struct.pack('<H', 0xB500)  # PUSH {lr}.
    while (at := image.find(marker, at)) >= 0:
        result = boot_download_input_at(image, at)
        if result is not None:
            found.add(result)
        result = halfword_boot_download_input_at(image, at)
        if result is not None:
            found.add(result)
        at += 2
    at = 0
    marker = struct.pack('<H', 0x2010)  # MOV r0, #0x10, row/direction selector.
    while (at := image.find(marker, at)) >= 0:
        result = direct_boot_download_input_at(image, at)
        if result is not None:
            found.add(result)
        at += 2
    at = 0
    while (at := image.find(b"\x80\xb5\x02\x20", at)) >= 0:
        result = chord_boot_download_input_at(image, at)
        if result is not None:
            found.add(result)
        at += 2
    found.update(_row_download_inputs(image))
    return found
