"""Code evidence for the on-chip pause and revision registers."""
from .revision_floor import find_revision_floor
from .transport_projection import has_pause_timer_code


def machine_properties(image, config):
    properties = []
    if has_pause_timer_code(image):
        # The fixed helper multiplies microseconds by 20 before dividing by 64.
        # shortcut: reuse 20 MHz for the RAM-calibrated helper until clock-select
        # writes can be linked to its changing multipliers. A single launch-time
        # frequency cannot represent both its startup and switched regimes.
        properties += ['chip-pause-timer=on', 'chip-pause-clock-hz=20000000']
    floor = find_revision_floor(image) if getattr(config, 'board_revision_register', None) is None else None
    if floor is not None:
        # shortcut: the lowest family digit that passes the check, upgrade when a handset's revision is read.
        properties.append(f"board-revision={floor['register']:x}:{-(-floor['minimum'] >> 12) << 4:x}")
    return properties
