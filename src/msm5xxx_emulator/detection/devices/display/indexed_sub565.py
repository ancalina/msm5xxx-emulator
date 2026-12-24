"""Find a copied ARM writer of a 96x64 RGB565 sub display behind an indexed byte port."""
from __future__ import annotations

import re
import struct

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
