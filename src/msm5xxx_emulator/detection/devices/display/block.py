"""Source-linked display block properties."""
from .indexed_sub565 import find_indexed_sub565_port


def machine_properties(image, config):
    port = find_indexed_sub565_port(image)
    return [] if port is None else [f"sub-lcd={port:x}"]
