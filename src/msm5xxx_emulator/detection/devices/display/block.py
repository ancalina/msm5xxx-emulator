"""Source-linked display block properties."""
from .indexed_sub565 import find_indexed_sub565


def machine_properties(image, config):
    panel = find_indexed_sub565(image)
    return [] if panel is None else [f"sub-lcd={panel['port']:x}"]
