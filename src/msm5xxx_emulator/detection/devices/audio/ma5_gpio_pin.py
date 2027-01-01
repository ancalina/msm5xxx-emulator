"""GPIO pin on which a handset registers its MA5 interrupt handler."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_layouts import StartupLayoutError, layouts
from .ma5_gpio_irq.contracts import _scan

REQUIRES = {'enabled_controller_layout': ('rex.block', 'enabled_controller_layout')}

# r1 = falling edge, r0 = pin, r2 = handler, then the call that registers it
_INSTALL = re.compile(rb"\x00\x21(.)\x20(.)\x4a.[\xf0-\xf7].[\xf8-\xff]", re.S)
# cmp pin, #47 of the registrar
_PINS = re.compile(rb"\x2f[\x28-\x2f]\x00?.\xdd", re.S)
# pending, enable, polarity and trigger ports of the three GPIO banks
_ROWS = [(0x03000C88 + bank, 0x03000CA4 + bank, 0x03000CB0 + bank, 0x0300074C + bank) for bank in (0, 4, 8)]


def _registers_pins(image, entry):
    """True when the function guards 48 pins and loads the three-bank port table."""
    if entry is None or entry & 1 or not 0 <= entry <= len(image) - 0xC0 or not _PINS.search(image, entry, entry + 0x20):
        return False
    tables = {facts_for(image).thumb_literal_value(at, image[at + 1] & 7) for at in range(entry, entry + 0x60, 2)
              if image[at + 1] & 0xF8 == 0x48}
    try:
        rows = layouts(image)
    except StartupLayoutError:
        return False
    return any(target <= table <= target + size - 72 and
               [struct.unpack_from("<4I", image, source + table - target + 24 * bank) for bank in range(3)] == _ROWS
               for table in tables if table is not None for _, source, target, size, _ in rows)


def find_ma5_gpio_pin(image: bytes, audio: dict) -> int | None:
    """Return the pin, or None unless one registration of the matched chip's handler is proven."""
    evidence = audio.get("structural_evidence", {})
    if evidence.get("transport_class") != "delay-table-readback-v1" or enabled_controller_layout(image) not in (
            (0x03000C80, 2), (0x03000C80, 3)):
        return None
    entries = evidence["entries"]
    handlers = {isr["entry"] | 1 for isr in _scan(image, "chip_isr")
                if {entries["select"], entries["dataread"]} <= set(isr["calls"].values())}
    facts = facts_for(image)
    pins = [call[1][0] for call in _INSTALL.finditer(image)
            if not call.start() & 1 and facts.thumb_literal_value(call.start(2), 2) in handlers
            and _registers_pins(image, facts.thumb_call_target(call.start() + 6))]
    return pins[0] if len(pins) == 1 and pins[0] < 48 else None
