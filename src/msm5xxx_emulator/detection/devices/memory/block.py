"""Source-linked memory block properties."""
from .boot_rules import (has_boot_event_control_reset, has_boot_event_direct_reset,
                         has_boot_event_table_580_reset)
from .boot_shadow import (
    boot_shadow_low_ram_reset, has_boot_shadow_ram_reset, has_boot_shadow_reset,
)
from .lost_store import find_lost_layout_load, find_lost_menu_store, find_lost_queue_store
from .placeholder_load import find_placeholder_load


def machine_properties(image, config):
    properties = []
    if has_boot_event_direct_reset(image) or has_boot_event_table_580_reset(image):
        properties.append('boot-board-580=on')
    if find_lost_queue_store(image) is not None or find_lost_menu_store(image) is not None:
        properties.append('open-bus-store=on')
    if find_placeholder_load(image) is not None or find_lost_layout_load(image) is not None:
        properties.append('open-bus-load=on')
    if not has_boot_shadow_reset(image):
        return properties
    if has_boot_event_control_reset(image):
        return properties + ['boot-shadow=rom']
    if has_boot_shadow_ram_reset(image):
        return properties + ['boot-shadow=ram']
    low = boot_shadow_low_ram_reset(image)
    return properties + ([f'boot-shadow=rom:{low[0]:x}:{low[1]:x}'] if low else [])
