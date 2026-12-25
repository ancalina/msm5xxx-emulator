"""Code evidence for the on-chip pause register."""
from .transport_projection import has_pause_timer_code


def machine_properties(image, config):
    # The fixed helper multiplies microseconds by 20 before dividing by 64.
    # shortcut: reuse 20 MHz for the RAM-calibrated helper until clock-select
    # writes can be linked to its changing multipliers. A single launch-time
    # frequency cannot represent both its startup and switched regimes.
    return (['chip-pause-timer=on', 'chip-pause-clock-hz=20000000']
            if has_pause_timer_code(image) else [])
