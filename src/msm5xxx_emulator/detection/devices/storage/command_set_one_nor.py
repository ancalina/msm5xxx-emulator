"""Intel command-set NOR that follows the code NOR and holds the file system."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

# device[0] = 0 (bank base); device[4] = 0; device[4] = probe()
_OPEN = re.compile(rb'\x98\xb5.\x4c\x00\x27\x27\x60\x67\x60(?=.[\xf0-\xf7].[\xf8-\xff]\x60\x60\x00\x28)', re.S)
# p = part.start * 2 + device[0]; [p] = 0x90; read [p] and [p + 2]; [p] = 0xff;
# then walk the part list until both ID words match.
_PROBE = re.compile(rb'\x81\xb0.\x48.\x49\x00\x6b\x09\x68\x40\x00\x40\x18\x90\x21\x01\x80\x01\x88\x00\xab\x19\x80'
                    rb'\x41\x88\x59\x80\xff\x21\x01\x80.\x48\x0b\xe0\xa0\x31\x8a\x88\x00\xab\x1b\x88\x9a\x42\x04\xd1'
                    rb'\x00\xaa\x52\x88\xc9\x88\x8a\x42\x03\xd0\x04\x30\x01\x68\x00\x29\xf0\xd1\x00\x68\x01\xb0\x70\x47', re.S)
# ARM: unlock (60, d0), then block erase (20, d0) or word program (40, data)
_ERASE = bytes.fromhex('6000a0e3b000c2e1d000a0e3b000c2e12000a0e3b000c2e1d000a0e3b000c2e1')
_PROGRAM = bytes.fromhex('6000a0e3b000c4e1d000a0e3b000c4e14000a0e3b000c4e1b050c4e1')
_ID = 0xa4
_BLOCK = 0x10000


def _parts(image, table):
    """Yield (base, size, manufacturer, device) of each part in the RAM-copied list."""
    for copy in facts_for(image).scatter_candidates():
        if not copy.target <= table <= copy.target + copy.size - 4:
            continue
        at = copy.source + table - copy.target
        while at + 4 <= len(image):
            part = struct.unpack_from('<I', image, at)[0]
            if not 0 < part <= len(image) - _ID - 0x14:
                break
            count = struct.unpack_from('<I', image, part + 4)[0]
            manufacturer, device, reserved, banks, start, words = struct.unpack_from('<2H4I', image, part + _ID)
            if (not reserved and banks == 1 and 8 + count * 4 <= _ID
                    and struct.unpack_from(f'<{count}I', image, part + 8) == (_BLOCK,) * count):
                yield start * 2, words * 2, count * _BLOCK, manufacturer, device
            at += 4


def find_command_set_one_nor(image: bytes, flash_size: int):
    """Return (base, size, erase regions, manufacturer, device) or None."""
    probes = [match.start() for match in _PROBE.finditer(image) if not match.start() & 1]
    if len(probes) != 1 or _ERASE not in image or _PROGRAM not in image:
        return None
    facts = facts_for(image)
    probe = probes[0]
    owner = facts.thumb_literal_value(probe + 4, 1)
    opens = [match.start() for match in _OPEN.finditer(image)
             if not match.start() & 1 and facts.thumb_call_target(match.end()) == probe
             and facts.thumb_literal_value(match.start() + 2, 4) == owner]
    table = facts.thumb_literal_value(probe + 0x20, 0)
    if len(opens) != 1 or owner is None or table is None:
        return None
    for base, used, size, manufacturer, device in _parts(image, table):
        # The driver leaves the boot sectors, the chip's last 64 KiB, alone.
        # shortcut: top-boot parts only, add bottom-boot when a dump has one.
        if (used == size - _BLOCK and size and not size & size - 1 and base and not base % size
                and base + size <= min(flash_size, len(image)) and manufacturer not in (0, 0xffff) and device not in (0, 0xffff)
                and image[base + used:base + size] == b'\xff' * _BLOCK):
            return base, size, ((size // _BLOCK - 1, _BLOCK), (8, 0x2000)), manufacturer, device
    return None
