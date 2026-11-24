"""Qualcomm BSP generation detection."""

def _high_ram_controller_boot(image: bytes) -> bool:
    """Identify a reset stack and controller writes without BSP strings."""
    import struct
    from msm5xxx_emulator.detection.devices.external_bus.observations import (
        _literal_window_accesses_many, _reset_called, _thumb_reset_function_end,
    )
    from msm5xxx_emulator.detection.facts import source_prefix
    if len(image) < 8:
        return False
    vector = struct.unpack_from('<I', image, 0)[0]
    if vector & 0xFF000000 != 0xEA000000:
        return False
    delta = (vector & 0xFFFFFF) << 2
    if delta & 0x2000000:
        delta -= 0x4000000
    reset = 8 + delta
    if not 0 <= reset < min(len(image) - 8, 0x10000) or reset & 3:
        return False
    stack = False
    for pc in range(reset, min(reset + 0x400, len(image) - 8), 4):
        word, following = struct.unpack_from('<2I', image, pc)
        if not (word & 0xFFFFF000 == 0xE59FD000 or
                word & 0xFFFFF000 == 0xE59F0000 and following == 0xE1A0D000):
            continue
        literal = pc + 8 + (word & 0xFFF)
        if literal <= len(image) - 4 and 0x14000000 <= struct.unpack_from('<I', image, literal)[0] < 0x15000000:
            stack = True
            break
    if not stack:
        return False
    targets = _reset_called(image)
    if not targets:
        return False
    accesses = _literal_window_accesses_many(source_prefix(image, 0x10000), (0x0A000000,))[0x0A000000]
    for target in targets:
        if not target & 1:
            continue
        start = target & ~1
        end = _thumb_reset_function_end(image, start)
        if end is not None and any(item['thumb'] and item['operation'] == 'write' and
                                   0x0A000080 <= item['address'] < 0x0A000100 and
                                   start <= item['load'] <= item['use'] < end for item in accesses):
            return True
    return False

def detect_chipset(image: bytes, model: str) -> str:
    if _high_ram_controller_boot(image):
        return "MSM5xxx"
    lowered = image.lower()
    if (b"clkrgm_5500.c" in lowered or b"boothw_5500.c" in lowered or b"dmddown_5500.c" in lowered):
        return "MSM5500"
    if b"mclk_5105.c" in lowered:
        return "MSM5105"
    if b"clkrgm_5100.c" in lowered or b"boothw_510x.c" in lowered:
        return "MSM5100"
    if b"mclk_5000.c" in lowered or b"dec5000.c" in lowered or b"dec5000_.c" in lowered:
        return "MSM5000"
    upper = image.upper()
    has_5500, has_5100 = b"MSM5500" in upper, b"MSM5100" in upper
    if has_5500 and not has_5100:
        return "MSM5500"
    if has_5100 and not has_5500:
        return "MSM5100"
    return "MSM5xxx"

def chipset_confidence(image: bytes, chipset: str) -> str:
    lowered = image.lower()
    markers = { "MSM5500": (b"clkrgm_5500.c", b"boothw_5500.c", b"dmddown_5500.c"), "MSM5105": (b"mclk_5105.c",), "MSM5100": (b"clkrgm_5100.c", b"boothw_510x.c"),
        "MSM5000": (b"mclk_5000.c",) , }
    if chipset in markers and any(marker in lowered for marker in markers[chipset]):
        return "high"
    return "medium" if chipset != "MSM5xxx" else "unknown"
