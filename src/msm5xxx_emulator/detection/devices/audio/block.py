"""Machine options for the QDSP vocoder block (native msm5xxx-poc-qdsp.c)."""
from .qdsp import qdsp_vocoder_property


def machine_properties(image, config):
    flash_size = getattr(config, "flash_size", None)
    prop = qdsp_vocoder_property(image[:flash_size])
    if prop is None:
        return []
    if config is not None:
        config.detection_notes.append("QDSP vocoder mailbox answered by the device; DSP program not executed")
    return [prop]
