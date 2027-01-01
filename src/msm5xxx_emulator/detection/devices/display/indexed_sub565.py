"""Find the writers of an RGB565 sub display behind an indexed byte port."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

_MOV_PORT = re.compile(rb"[\x00-\xff]{2}\xa0\xe3[\x00-\xff]{2}[\xc0-\xcf]\xe5\x21[\x00-\xf0]\xa0\xe3")
WIDTH, HEIGHT = 96, 64


def _immediate(word: int) -> int:
    value, rotation = word & 255, (word >> 8 & 15) * 2
    return (value >> rotation | value << (32 - rotation)) & 0xFFFFFFFF


def _writer_port(words: tuple[int, ...]) -> int | None:
    """Decode mov port; index 0,0x21; data 0,0; then a 96x64 loop of index 0,0x22 and high/low bytes."""
    move, select, index, start, *_ = words
    register, zero = move >> 12 & 15, select >> 12 & 15
    port = _immediate(move)

    def store(source: int, offset: int) -> int:
        return 0xE5C00000 | register << 16 | source << 12 | offset

    if (move & 0xFFFF0000 != 0xE3A00000 or not 0x02000000 < port < 0x03000000 or port & 0xFFF
            or select != store(zero, 0) or index & 0xFFFF0FFF != 0xE3A00021
            or start != store(index >> 12 & 15, 0) or words[4:6] != (store(zero, 0x80),) * 2):
        return None
    # The remaining steps in program order; other instructions may sit between them.
    step = 0
    expected = [
        lambda word: word & 0xFFFF0FFF == 0xE3A00022,
        lambda word: word == store(zero, 0),
        lambda word: word & 0xFFFF0FFF == store(0, 0),
        lambda word: word & 0xFFFF0FF0 == 0xE1A00420,  # lsr #8: high byte first
        lambda word: word & 0xFFFF0FFF == store(0, 0x80),
        lambda word: word & 0xFFFF0FFF == store(0, 0x80),
        lambda word: word & 0xFFF0FFFF == 0xE3500000 | WIDTH,
        lambda word: word & 0xFFF0FFFF == 0xE3500000 | HEIGHT,
    ]
    for word in words[6:]:
        if expected[step](word):
            step += 1
            if step == len(expected):
                return port
    return None


def find_indexed_sub565_port(image: bytes) -> int | None:
    """Return the index port; its data port is at +0x80. None unless exactly one port is proven."""
    ports = set()
    for match in _MOV_PORT.finditer(image):
        at = match.start()
        if at + 4 * 32 <= len(image):
            port = _writer_port(struct.unpack_from("<32I", image, at))
            if port is not None:
                ports.add(port)
    return ports.pop() if len(ports) == 1 else None


# index = 0x16; data = RIGHT; data = LEFT: the column window of a Thumb fill
_COLUMNS = re.compile(rb"\x16[\x20-\x27][\x00-\x3f]\x70(?:.[\x20-\x27][\x80-\xbf]\x70){2}", re.S)


def _fill_registers(accesses, port: int) -> dict[int, int] | None:
    """Decode index 0,R then data high,low byte pairs that end in the pixel register."""
    sent = [(use.address - port, use.value) for use in accesses
            if use.operation == "write" and port <= use.address < port + 0x100 and use.width == 1]
    registers = {}
    for at in range(0, len(sent), 4):
        row = sent[at:at + 4]
        if len(row) != 4 or [offset for offset, _ in row] != [0, 0, 2, 2] or row[0][1] != 0 or row[1][1] is None:
            return None
        if row[1][1] == 0x22:
            return registers if at + 4 == len(sent) else None
        if None in (row[2][1], row[3][1]):
            return None
        registers[row[1][1]] = row[2][1] << 8 | row[3][1]
    return None


def _thumb_fill(image: bytes) -> dict[str, int] | None:
    """Return the panel that one whole-screen clear programs, counting down from the far corner."""
    facts, panels = facts_for(image), set()
    for match in _COLUMNS.finditer(image):
        entry = None if match.start() & 1 else _thumb_function_start(image, match.start())
        if entry is None:
            continue
        # The compiler may load arguments before the push; the code then starts after the last return.
        for start in range(entry, max(entry - 16, 0), -2):
            if image[start - 2:start] == b"\x70\x47":  # bx lr
                entry = start
                break
        fill = facts.function(CodeAddress(entry, "thumb"), budget=128)
        ports = {use.address & ~0xFFF for use in fill.accesses if 0x02000000 < use.address < 0x03000000}
        if not fill.complete or fill.truncated or len(ports) != 1 or len(fill.back_edges) != 1:
            continue
        registers = _fill_registers(fill.accesses, port := ports.pop())
        if registers is None or registers.keys() != {0x05, 0x16, 0x17, 0x21} or registers[0x05]:
            continue
        right, left = divmod(registers[0x16], 256)
        bottom, top = divmod(registers[0x17], 256)
        if left < right and top == 0 < bottom and registers[0x21] == bottom << 8 | right:
            panels.add((port, right - left + 1, bottom + 1, left))
    if len(panels) != 1:
        return None
    port, width, height, left = panels.pop()
    return {"port": port, "width": width, "height": height, "data_offset": 2, "left": left, "flipped": True}


_BL = rb"[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]"
# register(0x21, row << 8); index(0x22); then pixel(*source++) until the column and row counts are reached
_RASTER = re.compile(rb"\x21\x20(" + _BL + rb")\x22\x20(" + _BL + rb")[\x00-\xff]{4,24}?(" + _BL
                     + rb")\x01([\x30-\x37])([\x08-\x80])([\x28-\x2f])[\x00-\xff]\xdb"
                     + rb"\x01([\x30-\x37])([\x08-\x80])([\x28-\x2f])[\x00-\xff]\xdb")


def _halfword_raster(image: bytes) -> dict[str, int] | None:
    """Return the panel that one whole-screen copy fills through halfword stores of single bytes."""
    facts, panels = facts_for(image), set()
    for match in _RASTER.finditer(image):
        column, row = (match[at][0] & 7 for at in (4, 7))
        if match.start() & 1 or column == row or match[6][0] & 7 != column or match[9][0] & 7 != row:
            continue
        sent = []
        for group in (1, 2, 3):
            target = facts.thumb_call_target(match.start(group))
            leaf = facts.function(CodeAddress(target, "thumb"), budget=32) if target is not None else None
            sent.append([] if leaf is None or not leaf.complete else
                        [use.address for use in leaf.accesses if use.operation == "write" and use.width == 2])
        register, index, pixel = sent
        # Each value goes out high byte first: two index stores, then two data stores.
        if (len(index) == 2 and index[0] == index[1] and pixel == [index[0] + 2] * 2 and register == index + pixel
                and 0x02000000 <= index[0] < 0x03000000 and not index[0] & 0xFFF):
            panels.add((index[0], match[5][0], match[8][0]))
    if len(panels) != 1:
        return None
    port, width, height = panels.pop()
    return {"port": port, "width": width, "height": height, "data_offset": 2}


def find_indexed_sub565(image: bytes) -> dict[str, int] | None:
    """Return the arguments of the sub panel model, or None unless exactly one panel is proven."""
    port = find_indexed_sub565_port(image)
    return _thumb_fill(image) or _halfword_raster(image) if port is None else {"port": port}
