"""Source-linked display block properties."""
from .gray_pair_window import find_gray_pair_window
from .indexed_sub565 import find_indexed_sub565


def machine_properties(image, config):
    panel = find_indexed_sub565(image)
    if panel is not None:
        return [f"sub-lcd={panel['port']:x}"]
    gray = find_gray_pair_window(image)
    return [] if gray is None else [f"sub-lcd={gray[0]:x}"]
