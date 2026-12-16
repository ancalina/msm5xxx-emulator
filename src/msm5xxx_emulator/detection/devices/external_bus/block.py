"""Machine options for the external chip-select blocks (native msm5xxx-poc-companion.c and msm5xxx-poc-hpi.c)."""
from .c54x_hpi import c54x_hpi_base
from .companion import companion_property


def machine_properties(image, config):
    flash_size = getattr(config, "flash_size", None)
    image = image[:flash_size]
    properties = []
    prop = companion_property(image)
    if prop is not None:
        properties.append(prop)
        if config is not None:
            config.detection_notes.append("companion processor mailbox answered by the device; companion program not executed")
    base = c54x_hpi_base(image)
    if base is not None:
        properties.append(f"c54x-hpi={base:x}")
        if config is not None:
            config.detection_notes.append("TMS320C54x host port and DSP memory present; DSP program not executed")
    return properties
