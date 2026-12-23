"""Bind source-proved GPIO input wiring to the pad bank."""
from .flip_contacts import find_descriptor_flip
from .gpio_sense import detect_gpio_board


def machine_properties(image, config):
    properties = []
    flip = find_descriptor_flip(image, config)
    # shortcut: fixed open; the frontend flip control needs config.board_status_input.
    if flip is not None and getattr(config, 'board_status_input', None) is None:
        properties.append(f'board-status-input={flip.address:x}:{flip.mask:x}:{flip.default:x}')
    wiring = detect_gpio_board(image)
    if wiring is not None:
        address, mask = wiring
        properties.append(f'gpio-pad-input={address:x}:{mask:x}:{mask:x}')
    return properties
