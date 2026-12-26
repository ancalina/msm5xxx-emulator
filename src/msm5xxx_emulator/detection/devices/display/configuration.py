"""Projection of captured evidence into firmware configuration."""

def configuration_fields(layout, drivers, storage):
    return {'width': drivers.width, 'height': drivers.height, 'display_geometry_source': 'framebuffer-descriptor' if drivers.framebuffer is not None else
        'interleaved-page-driver' if drivers.page_panel is not None else 'auto-default', 'framebuffer_address': drivers.framebuffer_address,
        'framebuffer_stride': drivers.framebuffer_stride, 'framebuffer_format': drivers.framebuffer_format, 'framebuffer_flush_address': drivers.framebuffer_flush_address,
        'framebuffer_rect_flush_address': drivers.framebuffer_rect_flush_address}

from .selector_lcd import find_selector_lcd_profile
from msm5xxx_emulator.core.config import BoardDisplay
from .window_fifo import find_window_fifo_geometry, find_fifo_pair, fifo_displays
from .aperture_clear import find_aperture_clear_geometry
from .selector_window import find_selector_window_geometry
from .byte_window43 import find_byte_window43, find_linear_window43, find_selector_window43
from .padded_gray_writer import find_padded_gray_writer
from .panel_descriptor import find_main_panel_descriptor
from .byte_register import find_byte_register_panel
from .cursor_raster import find_cursor_raster
from .packed_window2_writer import has_packed_window2_writer
from .packed_pair import find_packed_pair

def bind_geometry(config, image):
    panel = None
    if config.load_address == 0 and config.image_kind == "firmware":
        selector_panel, _ = find_selector_lcd_profile(image)
        if selector_panel is not None and config.display_geometry_source == "auto-default":
            config.width = selector_panel["width"]
            config.height = selector_panel["height"]
            config.display_geometry_source = "source-selector-window-clear"
        if config.display_geometry_source == "auto-default":
            geometry = find_window_fifo_geometry(image)
            if geometry is not None:
                config.width, config.height = geometry
                config.display_geometry_source = "source-window-fifo-clear"
        if config.display_geometry_source == "auto-default":
            geometry = find_aperture_clear_geometry(image)
            if geometry is not None:
                config.width, config.height = geometry
                config.display_geometry_source = "source-aperture-clear"
        if config.display_geometry_source == "auto-default":
            geometry = find_selector_window_geometry(image)
            if geometry is not None:
                config.width, config.height = geometry
                config.display_geometry_source = "source-selector-register-window"
        if config.display_geometry_source == "auto-default":
            panel = find_byte_window43(image) or find_selector_window43(image) or find_linear_window43(image)
            if panel is None:
                panel = find_byte_register_panel(image)
            if panel is not None and not has_packed_window2_writer(image):
                config.width, config.height = panel['width'], panel['height']
                config.display_geometry_source = "source-byte-window-clear"
        if config.display_geometry_source == "auto-default":
            pair = find_packed_pair(image)
            if pair is not None:
                config.width, config.height = pair['width'], pair['height']
                config.display_geometry_source = "source-packed-pair"
        if config.display_geometry_source == "auto-default":
            raster = find_cursor_raster(image)
            if raster is not None:
                config.width, config.height = raster['width'], raster['height']
                config.display_geometry_source = "source-cursor-raster"
        if config.display_geometry_source == "auto-default":
            padded = find_padded_gray_writer(image, getattr(config, 'overlays', ()))
            if padded is not None:
                config.width, config.height = padded[-2:]
                config.display_geometry_source = "source-padded-gray-writer"
        if config.display_geometry_source == "auto-default":
            geometry = find_main_panel_descriptor(image)
            if geometry is not None:
                config.width, config.height = geometry
                config.display_geometry_source = "source-main-panel-descriptor"

    config.displays = [BoardDisplay('auto', config.width, config.height)]
    if config.display_geometry_source == 'source-window-fifo-clear':
        pair = find_fifo_pair(image)
        if pair is not None:
            config.displays = fifo_displays(pair['geometry'])
    elif panel is not None and config.display_geometry_source == 'source-byte-window-clear':
        protocol = panel['protocol']
        command, data = {
            'byte-window43': (0x1c000000, 0x1c002000),
            'byte-register': (0x1c000000, 0x1c002000),
            'selector-window43': (0x1c000000, 0x1c000002),
            'byte-window43-byte-pixels': (0x1c000000, 0x1c000004),
            'linear-window43': (0x02800000, 0x02800004),
        }[protocol]
        config.displays = [BoardDisplay(protocol, config.width, config.height, command, data,
                                         panel['x_origin'], panel['y_origin'])]


def apply_overrides(config, overrides):
    if (getattr(overrides, "width", None) is not None or getattr(overrides, "height", None) is not None):
        config.display_geometry_source = "override"
    if (getattr(overrides, "framebuffer_stride", None) is None and config.framebuffer_address is not None and (getattr(overrides, "width", None) is not None or
        config.framebuffer_stride <= 0)):
        config.framebuffer_stride = ((config.width + 7) // 8) * 16
    if (getattr(overrides, "framebuffer_address", None) is not None and getattr(overrides, "framebuffer_format", None) is None):
        config.framebuffer_format = "rgb565le"
    if (getattr(overrides, "framebuffer_address", None) == 0 or getattr(overrides, "framebuffer_format", None) == "none"):
        config.framebuffer_address = None
        config.framebuffer_stride = 0
        config.framebuffer_format = "none"
        config.framebuffer_flush_address = None
        config.framebuffer_rect_flush_address = None
