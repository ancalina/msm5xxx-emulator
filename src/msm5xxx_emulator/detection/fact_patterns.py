"""Small declarative Thumb-1 instruction patterns for source admission."""
import struct
from .contracts import BodySpec

def mov(register, immediate):
    return 0x2000 | register << 8 | immediate

def cmp_imm(register, immediate):
    return 0x2800 | register << 8 | immediate

def lsl(destination, source, amount):
    return amount << 6 | source << 3 | destination

def halfword(load, target, base, offset=0):
    return (0x8800 if load else 0x8000) | (offset // 2) << 6 | base << 3 | target

def match(image, instructions):
    return all(0 <= at <= len(image) - 2 and struct.unpack_from('<H', image, at)[0] == word for at, word in instructions)


# Literal 0 is an inhibit byte; literal 8 is the output port. Consumers prove
# ownership and device meaning; this instruction shape alone selects neither.
INHIBITED_BYTE_PULSE = BodySpec.thumb(20, {
    2: 0x7800, 4: cmp_imm(0, 0), 6: 0xd104,
    10: mov(0, 1), 12: 0x7008, 14: mov(0, 0), 16: 0x7008, 18: 0x4770,
}, {0: 0, 8: 1})
