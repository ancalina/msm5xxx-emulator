"""Find a list release that uses item numbers behind the end of its own table."""
import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

# r2 = table + r0 * 32; its record pointer is read when it is not zero
_RELEASE = re.compile(rb"(.)\x49\x40\x01\x42\x18\x90\xb5\x10\x69\x00\x28\x00\xd1.\xe0\x01\x78\x01\x29", re.S)
# clear the record pointer of items 0..last in the table at r7
_CLEAR = re.compile(rb"\x43\x01\xdb\x19\x10\x33\x06\xc3(.)\x23(.)\x33\x01\x30\x98\x42\xf6\xd9", re.S)
_RAM = 0x01000000


def _startup_word(image, address):
    """Return the word startup copies to a RAM address: source, RAM base, size, RAM end."""
    values = set()
    at = -1
    while (at := image.find(struct.pack("<I", _RAM), at + 1)) >= 0:
        if at & 3 or at < 4 or at + 12 > len(image):
            continue
        source, start, size, end = struct.unpack_from("<4I", image, at - 4)
        if start + size == end and start <= address <= end - 4 and source + size <= len(image):
            values.add(struct.unpack_from("<I", image, source + address - start)[0])
    return values.pop() if len(values) == 1 else None


def find_table_overread(image):
    """Return the release call whose item lies behind the table, on data that is no address.

    Leaving the idle screen makes this call, so the handset must survive the read.
    """
    releases = [match for match in _RELEASE.finditer(image) if not match.start() & 1]
    clears = [match for match in _CLEAR.finditer(image) if not match.start() & 1]
    if len(releases) != 1 or len(clears) != 1:
        return None
    facts = facts_for(image)
    entry, clear = releases[0].start(), clears[0]
    table = facts.thumb_literal_value(entry, 1)
    if table is None or table not in (facts.thumb_literal_value(at, 7) for at in range(max(0, clear.start() - 0x40), clear.start(), 2)):
        return None
    last = clear[1][0] + clear[2][0]
    for site, target in facts.call_candidates("thumb"):
        if target != entry or site < 4 or (image[site - 3], image[site - 1]) != (0x20, 0x30):
            continue
        item = image[site - 4] + image[site - 2]  # movs r0, #a; adds r0, #b
        if item > last and (_startup_word(image, table + item * 32 + 0x10) or 0) >= 0x10000000:
            return site
    return None
