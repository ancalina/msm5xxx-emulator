"""Source-linked reset input, controller and companion properties."""
from .boot_config import boot_config_inputs, config_boot_features
from .companion import companion_property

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
    companion = companion_property(image[:getattr(config, "flash_size", None)])
    if companion is not None:
        properties.append(companion)
        if config is not None:
            config.detection_notes.append("companion chip select windows mapped as a floating bus; chip protocol not modelled")
    return properties
