"""Machine properties carrying detected chip-layout facts to QEMU."""
from __future__ import annotations

_BLOCKS = ("uart", "uart-secondary", "irq", "timer", "gpio", "sbi", "watchdog")


def machine_properties(image, config) -> list[str]:
    layout = getattr(config, "chip_layout", None)
    if layout is None:
        return []
    properties: list[str] = []
    family = getattr(layout, "family", None)
    if family and family != "unknown":
        properties.append(f"chip-family={family}")
    for name in _BLOCKS:
        block = getattr(layout, name.replace("-", "_"), None)
        if block is None:
            continue
        variant = getattr(block, "variant", None)
        if not variant or variant == "unknown":
            continue
        base = getattr(block, "base", None)
        if base is None:
            properties.append(f"chip-layout-{name}={variant}")
        else:
            properties.append(f"chip-layout-{name}={variant}:{base:08x}")
    return properties
