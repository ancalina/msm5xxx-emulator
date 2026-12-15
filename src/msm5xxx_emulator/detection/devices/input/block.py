"""Bind source-proved GPIO input wiring to the pad bank."""
from .gpio_sense import detect_gpio_board


def machine_properties(image, config):
    wiring = detect_gpio_board(image)
    if wiring is None:
        return []
    address, mask = wiring
    return [f'gpio-pad-input={address:x}:{mask:x}:{mask:x}']
