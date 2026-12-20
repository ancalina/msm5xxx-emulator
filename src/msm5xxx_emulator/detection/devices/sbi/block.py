"""Bind the early SBI controller from the firmware's initializer."""
from .bootstrap import find_bootstraps


def machine_properties(image, config):
    # Retain the existing attached ADC until it is modelled as a serial slave.
    if getattr(config, 'board_adc_reader_address', None) is not None:
        return []
    if find_bootstraps(image, 'thumb') or find_bootstraps(image, 'arm'):
        return ['early-sbi-controller=on']
    return []
