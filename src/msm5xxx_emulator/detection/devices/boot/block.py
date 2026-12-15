"""Code evidence for the on-chip pause register."""
from .transport_projection import has_pause_timer_code


def machine_properties(image, config):
    # shortcut: 20 MHz board clock, upgrade when another board clock is established.
    return (['chip-pause-timer=on', 'chip-pause-clock-hz=20000000']
            if has_pause_timer_code(image) else [])
