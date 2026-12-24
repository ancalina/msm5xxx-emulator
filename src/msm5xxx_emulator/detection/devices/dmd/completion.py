"""Source-bound completion protocol and native property contract."""
from msm5xxx_emulator.detection.facts import facts_for
import struct
from ...facts import facts_for, source_prefix
from ...signatures import find_all

DMD_DOWNLOAD_5500_LITERALS = struct.pack("<5I", 0x030E0000, 0x030F0120, 0x00001388, 0x030E01A0, 0x0000FFFF)
DMD_DOWNLOAD_5500_SIZE = 0x54
DMD_DOWNLOAD_5500_DIAGNOSTIC_SIZE = 0x84
# Same protocol with the start and completion words moved within the same blocks.
DMD_DOWNLOAD_5500_MOVED_LITERALS = struct.pack("<5I", 0x030E0000, 0x030F0120, 0x00001388, 0x030E01C0, 0x0000FFFF)
DMD_DOWNLOAD_5500_MOVED_SIZE = 0x70

def is_dmd_download_5500_moved(image: bytes, entry: int) -> bool:
    """Match the start/wait/ack grammar that uses 0x030F013A and 0x030E01DE."""
    size = DMD_DOWNLOAD_5500_MOVED_SIZE
    if not 0 <= entry <= len(image) - size or not facts_for(image).view.covers(entry, size):
        return False
    fixed = {
        0: bytes.fromhex("b0b50020"),
        8: bytes.fromhex("0023002803d000220021114807e011480188"),
        0x1b: bytes.fromhex("2909d001880d48"),
        0x23: bytes.fromhex("222830"),
        0x2a: bytes.fromhex("0020b0bc08bc18470b481c1c4383"),
        0x3c: bytes.fromhex("094f0a4d02e0381c"),
        0x48: bytes.fromhex("e88b084b9842f8d1ec830120eae7"),
        0x5c: DMD_DOWNLOAD_5500_MOVED_LITERALS,
    }
    return (all(image[entry + offset:entry + offset + len(value)] == value for offset, value in fixed.items())
            and all(facts_for(image).thumb_call_target(entry + offset) is not None for offset in (4, 0x26, 0x38, 0x44)))

def is_dmd_download_5500(image: bytes, entry: int = 0, *, moved: bool = False) -> bool:
    """Match complete MSM5500 DMD start/wait/ack grammar at one entry, optionally with the moved words."""
    start, wait, ack, literals = (("4483", "e88b", "ec83", DMD_DOWNLOAD_5500_MOVED_LITERALS) if moved else
                                  ("8480", "e889", "ec81", DMD_DOWNLOAD_5500_LITERALS))
    fixed = { 0: bytes.fromhex("b0b50020"), 8: bytes.fromhex("002803d10c480088"), 17: bytes.fromhex("2803d00020b0bc08bc184709480024" + start), 38: bytes.fromhex("084f084d02e0381c"),
        50: bytes.fromhex(wait + "064b9842f8d1" + ack + "0120eae7"), 64: literals, }
    if (not 0 <= entry <= len(image) - DMD_DOWNLOAD_5500_SIZE or not facts_for(image).view.covers(entry, DMD_DOWNLOAD_5500_SIZE)):
        return False
    if not all(image[entry + offset:entry + offset + len(value)] == value for offset, value in fixed.items()):
        return False
    return all(facts_for(image).thumb_call_target(entry + offset) is not None for offset in (4, 34, 46))

def is_dmd_download_5500_diagnostic(image: bytes, entry: int) -> bool:
    """Match the diagnostic-bearing start, completion poll and acknowledge."""
    size = DMD_DOWNLOAD_5500_DIAGNOSTIC_SIZE
    if not 0 <= entry <= len(image) - size or not facts_for(image).view.covers(entry, size):
        return False
    # shortcut: fixed diagnostic instruction layout; generalize for another verified layout.
    fixed = {
        0: bytes.fromhex("b0b50020"),
        8: bytes.fromhex("00230028164908d00888032804dc002200211448"),
        0x20: bytes.fromhex("0ce013480288"),
        0x27: bytes.fromhex("2a0cd00988032905dc01880e4864222430"),
        0x3c: bytes.fromhex("0020b0bc08bc18470b481c1c8380"),
        0x4e: bytes.fromhex("0a4f0a4d02e0381c"),
        0x5a: bytes.fromhex("e889084b9842f8d1ec810120eae7"),
        0x70: DMD_DOWNLOAD_5500_LITERALS,
    }
    if not all(image[entry + offset:entry + offset + len(value)] == value for offset, value in fixed.items()):
        return False
    facts = facts_for(image)
    if not all(facts.thumb_call_target(entry + offset) is not None for offset in (4, 0x1c, 0x38, 0x4a, 0x56)):
        return False
    return all(facts.thumb_literal_value(entry + offset, reg) == value for offset, reg, value in (
        (0x22, 0, 0x030e0000), (0x44, 0, 0x030f0120),
        (0x4e, 7, 0x1388), (0x50, 5, 0x030e01a0), (0x5c, 3, 0xffff)))

def detect_dmd_download_5500(image: bytes) -> int | None:
    """Find one source-backed MSM5500 DMD download completion routine."""
    entries = [entry for literal in find_all(image, DMD_DOWNLOAD_5500_LITERALS) for entry, matcher in ((literal - 64, is_dmd_download_5500), (literal - 0x70, is_dmd_download_5500_diagnostic)) if matcher(image, entry)]
    for literal in find_all(image, DMD_DOWNLOAD_5500_MOVED_LITERALS):
        entries += [literal - 0x5c] if is_dmd_download_5500_moved(image, literal - 0x5c) else []
        entries += [literal - 64] if is_dmd_download_5500(image, literal - 64, moved=True) else []
    return entries[0] if len(entries) == 1 else None

def qemu_5500_property(image: bytes, config: object, immutable_limit: int | None = None,) -> tuple[str | None, str | None]:
    """Admit only the unique complete MSM5500 DMD completion grammar."""
    entry = getattr(config, "dmd_download_address", None)
    if entry is None:
        return None, None
    load = getattr(config, "load_address", None)
    flash_size = getattr(config, "flash_size", None)
    if (type(entry) is not int or type(load) is not int or type(flash_size) is not int or flash_size <= 0):
        return None, "malformed-config"
    limit = min(len(image), flash_size, immutable_limit if immutable_limit is not None else len(image))
    primary = source_prefix(image, limit)
    detected = detect_dmd_download_5500(primary)
    if detected is None:
        return None, None
    if getattr(config, "chipset", None) != "MSM5500":
        return None, "unsupported-chipset"
    if entry != load + detected:
        return None, "address-mismatch"
    diagnostic = is_dmd_download_5500_diagnostic(primary, detected)
    moved = is_dmd_download_5500_moved(primary, detected)
    size = (DMD_DOWNLOAD_5500_DIAGNOSTIC_SIZE if diagnostic else
            DMD_DOWNLOAD_5500_MOVED_SIZE if moved else DMD_DOWNLOAD_5500_SIZE)
    if detected + size > limit:
        return None, "outside-immutable-primary-nor"
    if diagnostic:
        return f"dmd-5500={entry:x}:{primary[detected + 0x26]:x}:1", None
    if moved:
        return f"dmd-5500={entry:x}:{primary[detected + 0x1a]:x}:2", None
    suffix = ":3" if is_dmd_download_5500(primary, detected, moved=True) else ""
    return f"dmd-5500={entry:x}:{primary[detected + 16]:x}{suffix}", None
