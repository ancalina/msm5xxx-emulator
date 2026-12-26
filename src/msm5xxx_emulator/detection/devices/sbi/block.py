"""Bind the early SBI controller from the firmware's initializer."""
from .bootstrap import find_bootstraps


def machine_properties(image, config):
    if getattr(config, 'board_adc_reader_address', None) is not None:
        return []
    if find_bootstraps(image, 'thumb') or find_bootstraps(image, 'arm'):
        return ['early-sbi-controller=on']
    return []
