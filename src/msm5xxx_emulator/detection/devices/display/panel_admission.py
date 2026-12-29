"""Admission check shared by the source display writers."""


def matches_panel(panel, original, loaded, cfg):
    """The panel fits the configured geometry and its code is loaded unchanged."""
    if panel is None or (getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                         and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return False
    return all(start + length <= len(loaded) and original[start:start + length] == loaded[start:start + length]
               for start, length in panel['spans'])
