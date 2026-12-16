"""Machine options for the companion chip-select block (native msm5xxx-poc-companion.c)."""
from .companion import companion_property


def machine_properties(image, config):
    flash_size = getattr(config, "flash_size", None)
    prop = companion_property(image[:flash_size])
    if prop is None:
        return []
    if config is not None:
        config.detection_notes.append("companion processor mailbox answered by the device; companion program not executed")
    return [prop]
