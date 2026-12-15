"""Source-linked memory block properties."""
from .boot_rules import (has_boot_event_control_reset, has_boot_event_direct_reset,
                         has_boot_event_table_580_reset)
from .boot_shadow import (
    boot_shadow_low_ram_reset, has_boot_shadow_ram_reset, has_boot_shadow_reset,
)


def machine_properties(image, config):
    properties = []
    if has_boot_event_direct_reset(image) or has_boot_event_table_580_reset(image):
        properties.append('boot-board-580=on')
    if not has_boot_shadow_reset(image):
        return properties
    if has_boot_event_control_reset(image):
        return properties + ['boot-shadow=rom']
    if has_boot_shadow_ram_reset(image):
        return properties + ['boot-shadow=ram']
    low = boot_shadow_low_ram_reset(image)
    return properties + ([f'boot-shadow=rom:{low[0]:x}:{low[1]:x}'] if low else [])
