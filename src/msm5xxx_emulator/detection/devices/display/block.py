"""Source-linked display block properties."""
from .gray_pair_window import find_gray_pair_window
from .indexed_sub565 import find_indexed_sub565


# The machine always records these LCD selects.
_RECORDED = (0x02000000, 0x02200000, 0x02800000, 0x02C00000)


def machine_properties(image, config):
    panel = find_indexed_sub565(image)
    if panel is not None:
        return [] if panel["port"] in _RECORDED else [f"sub-lcd={panel['port']:x}"]
    gray = find_gray_pair_window(image)
    return [] if gray is None else [f"sub-lcd={gray[0]:x}"]
