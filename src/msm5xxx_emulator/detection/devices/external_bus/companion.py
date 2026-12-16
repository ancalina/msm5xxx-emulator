"""Companion processor reached through shared memory behind one chip select.

The ARM uploads the companion's program, releases it through the gate port and
then talks to it through words in the shared memory:

* a ready word the companion fills once its program runs;
* a grant word: the ARM clears it, pulses a GPIO line and waits for 1 before it
  touches the display bus;
* a state word the companion clears when told to sleep and sets to 1 when the
  GPIO pulse wakes it;
* a panel word the companion answers after the display is switched on;
* a command box whose top bit is set while it is empty. The ARM fills the
  buffer, clears the bit and writes 2 to the gate port.

The companion's program is not executed. Every address comes from the ARM
driver; the fixed protocol values are part of the matched code.
"""

from __future__ import annotations
import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

REQUIRES = {"_descriptor_mmio_provenance": ("input.descriptor", "descriptor_mmio_provenance")}

WINDOW = 0x40000
_BUS = (0x02800000, 0x03000000)
# ORR r0, r0, #base; LDRH r0, [r0] or STRH r1, [r0]; BX lr -- from the ORR opcode on.
_READ = bytes.fromhex("80e3b000d0e11eff2fe1")
_WRITE = bytes.fromhex("80e3b010c0e11eff2fe1")
_THUNK = bytes.fromhex("7847c04604f01fe5")
# ?? bytes are calls and literal loads; the code fixes every protocol value.
_CODE = {
    "pulse": "90b5??????????4c0123a1895b039943a181a18922681180002801d1????????",
    "boot": "??48??????????4b9842c7d1??48012106602e7061720020e4e7",
    "grant": "??48b0b5407b0027022828d1????????0404240c??4d0021281c????????????????14e0",
    "granted": "281c????????0128e5d1",
    "sleep": "80b5??4f787b012805d0ff201930????????01207873",
    "asleep": "??????????48??????????4d281c????????7d26f600",
    "panel": "407b022854d1????????0404240c??4d1121281c??????????4e0021103e301c????????????????",
    "panel_on": "6320c000??????????4d",
    "box_wait": "0025??4f05e03868????????000c04d20135??4800698542f5db",
    "box_fill": "??4f0025bf682188381c????????0237023401350b2df6db",
    "box_post": "??4f3868????????4104490c3868????????",
    "command": "162000ab1880142058800022002168469c80????????",
    "ring": "0221??208004????????06b0f0bc08bc1847",
}


def _sites(image: bytes, mask: str) -> list[int]:
    fixed = mask.lstrip("?")
    lead = (len(mask) - len(fixed)) // 2
    pattern = b"".join(b"." if fixed[i:i + 2] == "??" else re.escape(bytes.fromhex(fixed[i:i + 2]))
                       for i in range(0, len(fixed), 2))
    return [at for match in re.finditer(pattern, image, re.S) if (at := match.start() - lead) >= 0 and not at & 1]


def arm_immediate(image: bytes, at: int) -> int:
    word = struct.unpack_from("<I", image, at)[0]
    imm, rotate = word & 0xFF, (word >> 8 & 0xF) * 2
    return (imm >> rotate | imm << (32 - rotate)) & 0xFFFFFFFF


def _accessors(image: bytes, code: bytes) -> dict[int, int]:
    found, at = {}, image.find(code)
    while at >= 0:
        start = at - 2
        if start >= 0 and not start & 3 and image[start + 1] < 0x10 and _in_bus(base := arm_immediate(image, start)):
            found[start] = base
        at = image.find(code, at + 1)
    return found


def _in_bus(value: int) -> bool:
    return _BUS[0] <= value < _BUS[1] and not value % WINDOW


def find_companion_link(image: bytes) -> dict[str, int] | None:
    """Return the link's addresses, or None unless every step closes."""
    if not isinstance(image, bytes):
        return None
    reads, writes = _accessors(image, _READ), _accessors(image, _WRITE)
    if len(set(reads.values())) != 1 or len(set(writes.values())) != 1:
        return None
    read, write = next(iter(reads.values())), next(iter(writes.values()))
    sites = {}
    for name, mask in _CODE.items():
        found = _sites(image, mask)
        if len(found) != 1:
            return None
        sites[name] = found[0]
    facts = facts_for(image)
    literal, call = facts.thumb_literal_value, facts.thumb_call_target

    def accessor(name, offset):
        """Run-time address behind the Thumb-to-ARM thunk called at an offset."""
        at = call(sites[name] + offset)
        if at is None or image[at:at + 8] != _THUNK:
            return None
        return int.from_bytes(image[at + 8:at + 12], "little")

    # The accessors run from copied code: one copy distance must fit them all.
    loads = {accessor(*item) for item in (("boot", 2), ("granted", 2), ("asleep", 14), ("box_wait", 8))}
    stores = {accessor(*item) for item in (("grant", 26), ("panel", 20), ("panel", 32), ("box_fill", 10), ("box_post", 14))}
    if None in loads | stores or not any(
            all(at - distance in reads for at in loads) and all(at - distance in writes for at in stores)
            for distance in {at - base for at in loads for base in reads}):
        return None
    pulse = sites["pulse"]
    if call(sites["grant"] + 30) != pulse or call(sites["panel"] + 36) != pulse:
        return None
    if call(sites["panel_on"] + 4) != call(sites["sleep"] + 14):
        return None
    descriptor = literal(pulse + 6, 4)
    gpio = _descriptor_mmio_provenance(image, descriptor) if descriptor is not None else None
    if gpio is None:
        return None
    table = literal(sites["box_wait"] + 2, 7)
    if (table is None or table & 3 or not 0 <= table <= len(image) - 12
            or literal(sites["box_fill"], 7) != table or literal(sites["box_post"], 7) != table
            or literal(sites["boot"] + 6, 3) != 0x1111):
        return None
    box, _, buffer = struct.unpack_from("<3I", image, table)
    link = {
        "gate": image[sites["ring"] + 2] << 18, "write": write, "read": read,
        "gpio": int.from_bytes(image[gpio["source"]:gpio["source"] + 4], "little"), "mask": 1 << 13,
        "ready": literal(sites["boot"], 0), "grant": literal(sites["grant"] + 20, 5),
        "state": literal(sites["asleep"] + 10, 5), "panel": literal(sites["panel"] + 14, 5),
        "box": box, "buffer": buffer,
    }
    words = [link[name] for name in ("ready", "grant", "state", "panel", "box")]
    if (None in words or len(set(words)) != 5 or any(word & 1 or word >= WINDOW for word in (*words, buffer))
            or len({link["gate"], read, write}) != 3 or not _in_bus(link["gate"])
            or len({base & 0x1FFFFF for base in (link["gate"], read, write)}) != 1):
        return None
    return link


def companion_property(image: bytes) -> str | None:
    link = find_companion_link(image)
    if link is None:
        return None
    return "companion-mailbox=" + ":".join(f"{value:x}" for value in link.values())
