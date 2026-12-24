"""Bind source-proved GPIO input wiring to the pad bank."""
from msm5xxx_emulator.core.board_inputs import board_properties
from .flip_contacts import find_descriptor_flip
from .gpio_sense import detect_gpio_board


def machine_properties(image, config):
    inputs = []
    flip = find_descriptor_flip(image, config)
    # shortcut: fixed open; the frontend flip control needs config.board_status_input.
    if flip is not None and getattr(config, 'board_status_input', None) is None:
        inputs.append(flip)
    wiring = detect_gpio_board(image)
    if wiring is not None:
        inputs.append(wiring)
    return board_properties(inputs)
