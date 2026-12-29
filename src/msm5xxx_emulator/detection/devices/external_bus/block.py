"""Source-linked reset input, controller, companion and DSP host port properties."""
from .boot_config import boot_config_inputs, config_boot_features
from .c54x_hpi import c54x_hpi_base
from .companion import companion_property
from .companion_ring import companion_ring_property

REQUIRES = {'has_boot_shadow_reset': ('memory.boot_shadow', 'has_boot_shadow_reset')}


def _boot_properties(image):
    inputs = boot_config_inputs(image)
    if not inputs:
        return []
    mode = 0
    if 0x48000050 in inputs or 0x60000044 in inputs:
        mode |= 1
    if 0x60000044 in inputs:
        mode |= 2
    if 0x80005320 in inputs:
        mode |= 4
    shadow, controller = config_boot_features(image)
    if controller:
        mode |= 8
    properties = [f'boot-inputs={mode:x}']
    if shadow and not has_boot_shadow_reset(image):
        properties.append('boot-shadow=ram')
    return properties


def machine_properties(image, config):
    properties = _boot_properties(image)
    image = image[:getattr(config, "flash_size", None)]
    companion = companion_property(image) or companion_ring_property(image)
    if companion is not None:
        properties.append(companion)
        if config is not None:
            config.detection_notes.append("companion processor link answered by the device; companion program not executed")
    base = c54x_hpi_base(image)
    if base is not None:
        properties.append(f"c54x-hpi={base:x}")
        if config is not None:
            config.detection_notes.append("TMS320C54x host port and DSP memory present; DSP program not executed")
    return properties
