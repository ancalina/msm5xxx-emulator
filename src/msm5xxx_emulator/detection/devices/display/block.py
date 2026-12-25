"""Source-linked display block properties."""
from .gray_pair_window import find_gray_pair_window
from .indexed_sub565 import find_indexed_sub565_port


def machine_properties(image, config):
    port = find_indexed_sub565_port(image)
    if port is None and (gray := find_gray_pair_window(image)) is not None:
        port = gray[0]
    return [] if port is None else [f"sub-lcd={port:x}"]
