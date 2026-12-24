"""Bind the early SBI controller from the firmware's initializer."""
from .bootstrap import find_bootstraps
from .charger_sense import find_charger_sense


def machine_properties(image, config):
    # Retain the existing attached ADC until it is modelled as a serial slave.
    if getattr(config, 'board_adc_reader_address', None) is not None:
        return []
    properties = []
    # 0xc2 is the untouched default; a configured ADC input stays as set.
    if (getattr(config, 'board_adc_value', None) == 0xc2 and
            getattr(config, 'dc0_board_adc_profile', None) is None):
        sense = find_charger_sense(image)
        if sense is not None:
            properties += [f'dc0-board-adc-value={sense[0]}', f'dc0-battery-mux={sense[1]}']
    if find_bootstraps(image, 'thumb') or find_bootstraps(image, 'arm'):
        properties.append('early-sbi-controller=on')
    return properties
