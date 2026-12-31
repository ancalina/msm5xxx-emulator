"""Audio and DSP host-transfer machine options."""
from .dsp_host import dsp_host_transfer_property
from .qdsp import qdsp_vocoder_property


def machine_properties(image, config):
    flash_size = getattr(config, "flash_size", None)
    image = image[:flash_size]
    properties = []
    vocoder = qdsp_vocoder_property(image)
    if vocoder is not None:
        properties.append(vocoder)
        if config is not None:
            config.detection_notes.append(
                "QDSP vocoder mailbox answered by the device; DSP program not executed")
    transfer = dsp_host_transfer_property(image)
    if transfer is not None:
        properties.append(transfer)
        if config is not None:
            config.detection_notes.append(
                "DSP host port stores the firmware-selected 4,096-word image; DSP program not executed")
    return properties
