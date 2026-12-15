"""24LCxx bit-bang driver that drives its pins through a GPIO latch table.

Each bank of the table holds an output, an input and a direction port pointer
followed by the two halfword shadows.  The data and clock masks and the bank
are operands of the byte writer and its ACK sampler, so boards that route the
bus to other pins share the same code body.
"""
from __future__ import annotations
import struct
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_reset_copy import reset_linked_copy
from .catalog import EEPROM_24LCXX_X430_INIT_SIGNATURE

_CAPACITY = 0x8000  # MOV r0,#1; LSL r0,r0,#15 in the matched initializer.

def _spec(size, fixed, masks, halfwords, pointers, literals, calls):
    """Body whose MOV masks, shadow offsets and pointer offsets are captures."""
    words = [(off, word, 0xFFFF) for off, word in fixed.items()]
    words += [(off, 0x2000 | register << 8, 0xFF00) for off, register in masks.items()]
    words += [(off, word, 0xF83F) for word, offsets in (*halfwords.items(), *pointers.items()) for off in offsets]
    return BodySpec(size, tuple(sorted(words)), tuple(sorted(literals.items())), calls)

# Release SDA, raise SCL, sample SDA, lower SCL, take SDA back.
_ACK = _spec(0x96, {0x00: 0xB5B0, 0x0C: 0x4399, 0x14: 0x8011, 0x16: 0x2800, 0x18: 0xD101, 0x26: 0x4311, 0x2E: 0x8011, 0x30: 0x2800, 0x32: 0xD101,
    0x3E: 0x2501, 0x40: 0x8809, 0x42: 0x1C28, 0x46: 0xD200, 0x48: 0x2000, 0x4A: 0x0607, 0x4C: 0x0E3F, 0x4E: 0x2004, 0x5C: 0x4399, 0x64: 0x8011,
    0x66: 0x2800, 0x68: 0xD101, 0x70: 0x7005, 0x72: 0x7005, 0x7C: 0x4311, 0x84: 0x8011, 0x86: 0x2800, 0x88: 0xD101, 0x8E: 0x1C38, 0x90: 0xBCB0,
    0x92: 0xBC08, 0x94: 0x4718},
    {0x08: 3, 0x24: 2, 0x5A: 3, 0x7A: 2},
    {0x8821: (0x0A, 0x10, 0x22, 0x2A, 0x58, 0x60, 0x78, 0x80), 0x8021: (0x0E, 0x28, 0x5E, 0x7E)},
    {0x6822: (0x12, 0x2C, 0x62, 0x82), 0x6821: (0x3C,), 0x0809: (0x44,)},
    {0x06: 4, 0x6E: 0}, (0x02, 0x1A, 0x1E, 0x34, 0x38, 0x50, 0x54, 0x6A, 0x74, 0x8A))
# Eight bits, most significant first: set or clear SDA, then one SCL pulse.
_WRITER = _spec(0xE4, {0x00: 0xB5F0, 0x02: 0x1C07, 0x04: 0x2680, 0x06: 0x2407, 0x0C: 0x1C05, 0x0E: 0x1C38, 0x10: 0x4030, 0x12: 0xD02D, 0x1E: 0x4319,
    0x26: 0x8011, 0x28: 0x2800, 0x2A: 0xD101, 0x30: 0x0078, 0x32: 0x0607, 0x34: 0x0E3F, 0x40: 0x4319, 0x48: 0x8011, 0x4A: 0x2800, 0x4C: 0xD101,
    0x60: 0x4399, 0x68: 0x8011, 0x6A: 0x2800, 0x6C: 0xD12F, 0x6E: 0xE02C, 0x7A: 0x4399, 0x82: 0x8011, 0x84: 0x2800, 0x86: 0xD101, 0x8C: 0x0078,
    0x8E: 0x0607, 0x90: 0x0E3F, 0x9C: 0x4319, 0xA4: 0x8011, 0xA6: 0x2800, 0xA8: 0xD101, 0xBC: 0x4399, 0xC4: 0x8011, 0xC6: 0x2800, 0xC8: 0xD101,
    0xCE: 0x2D00, 0xD0: 0xD101, 0xD6: 0x3C01, 0xD8: 0xD596, 0xDE: 0xBCF0, 0xE0: 0xBC08, 0xE2: 0x4718},
    {0x1A: 3, 0x3C: 3, 0x5C: 3, 0x76: 3, 0x98: 3, 0xB8: 3},
    {0x8811: (0x1C, 0x22, 0x3E, 0x44, 0x5E, 0x64, 0x78, 0x7E, 0x9A, 0xA0, 0xBA, 0xC0), 0x8011: (0x20, 0x42, 0x62, 0x7C, 0x9E, 0xBE)},
    {0x6812: (0x24, 0x46, 0x66, 0x80, 0xA2, 0xC2)},
    {0x18: 2, 0x3A: 2, 0x5A: 2, 0x74: 2, 0x96: 2, 0xB6: 2},
    (0x08, 0x14, 0x2C, 0x36, 0x4E, 0x52, 0x56, 0x70, 0x88, 0x92, 0xAA, 0xAE, 0xB2, 0xCA, 0xD2, 0xDA))

def _wires(image: bytes, facts, writer: int):
    """Return table, bank offset and the SDA/SCL masks of one byte writer."""
    body = _WRITER.match(facts, writer)
    ack = None if body is None else body.targets[0xDA]
    sampler = None if ack is None else _ACK.match(facts, ack)
    if sampler is None or len(set(body.values.values()) | {sampler.values[0x06]}) != 1:
        return None
    def operand(base, offsets, shift, scale):
        found = {(struct.unpack_from("<H", image, base + off)[0] >> shift & 0x1F) * scale for off in offsets}
        return found.pop() if len(found) == 1 else None
    def mask(base, offsets):
        found = {image[base + off] for off in offsets}
        value = found.pop() if len(found) == 1 else 0
        return value if value and not value & (value - 1) else None
    data, clock = mask(writer, (0x1A, 0x76)), mask(writer, (0x3C, 0x5C, 0x98, 0xB8))
    bank = operand(writer, (0x24, 0x46, 0x66, 0x80, 0xA2, 0xC2), 6, 4)
    if (None in (data, clock, bank) or data == clock or bank not in (0, 0x10, 0x20)
            or mask(ack, (0x08, 0x7A)) != data or mask(ack, (0x24, 0x5A)) != clock
            or 1 << operand(ack, (0x44,), 6, 1) != data * 2
            or operand(ack, (0x2C, 0x62), 6, 4) != bank or operand(ack, (0x3C,), 6, 4) != bank + 4
            or operand(ack, (0x12, 0x82), 6, 4) != bank + 8
            or operand(writer, (0x1C, 0x20, 0x22, 0x3E, 0x42, 0x44, 0x5E, 0x62, 0x64, 0x78, 0x7C, 0x7E, 0x9A, 0x9E, 0xA0, 0xBA, 0xBE, 0xC0), 6, 2) != bank + 0xC
            or operand(ack, (0x22, 0x28, 0x2A, 0x58, 0x5E, 0x60), 6, 2) != bank + 0xC
            or operand(ack, (0x0A, 0x0E, 0x10, 0x78, 0x7E, 0x80), 6, 2) != bank + 0xE):
        return None
    return sampler.values[0x06], bank, data, clock

def find_latched_driver(image: bytes):
    """Return read, write and geometry entries plus the latch-table wires."""
    if b"nv24lcxx.c\0" not in image.lower():
        return None
    facts = facts_for(image)
    writers = [(site, wires) for site in facts.string_candidates(bytes.fromhex("f0b5071c80260724")) if not site & 1
               and (wires := _wires(image, facts, site)) is not None]
    if len(writers) != 1:
        return None
    writer, wires = writers[0]
    # The byte reader follows the writer: PUSH {r4-r7,lr}; MOV r7,#0.
    reader = writer + 0xE8
    if image[reader:reader + 4] != bytes.fromhex("f0b50027"):
        return None
    sites = {writer: [], reader: []}
    for site, target in facts.call_candidates():
        if target in sites:
            sites[target].append(site)
    if not sites[writer] or not sites[reader]:
        return None
    write, read = (_thumb_function_start(image, min(sites[target])) for target in (writer, reader))
    geometries = {facts.thumb_literal_value(site + 2, 1) for site in facts.string_candidates(EEPROM_24LCXX_X430_INIT_SIGNATURE) if not site & 1}
    def uses(entry, value):
        return any(facts.thumb_literal_value(at, register) == value for at in range(entry, entry + 0x20, 2) for register in range(8))
    geometries = {value for value in geometries if value is not None and uses(write, value) and uses(read, value)}
    if write == read or len(geometries) != 1:
        return None
    return read, write, geometries.pop(), wires

def latched_gpio_profile(image: bytes, config: object) -> tuple[int, int, int, int, int, int, int] | None:
    """Resolve the bank's three ports through the startup data copy."""
    driver = find_latched_driver(image)
    load = getattr(config, "load_address", 0)
    if driver is None or (getattr(config, "eeprom_read_address", None), getattr(config, "eeprom_write_address", None),
            getattr(config, "eeprom_geometry_address", None)) != (driver[0] + load, driver[1] + load, driver[2]):
        return None
    table, bank, data, clock = driver[3]
    copy = reset_linked_copy(image, ((table + bank, 12),), ram_base=config.ram_base, ram_size=config.ram_size, flash_size=config.flash_size)
    source = None if copy is None else copy.source_address(table + bank, 12)
    if source is None or not 0 <= source <= len(image) - 12:
        return None
    output, sense, direction = struct.unpack_from("<3I", image, source)
    if output != sense or output not in (0x03000720, 0x03000724, 0x03000728) or direction != output + 12:
        return None
    return 0x03000720, output - 0x03000720, data, output - 0x03000720, clock, direction - 0x03000720, _CAPACITY
