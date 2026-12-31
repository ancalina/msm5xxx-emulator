"""Bind the source-qualified inline window without growing the display registry."""
from ...capabilities import Capability, Evidence, ResourceClaim
from .inline_window43 import find_inline_window43


def bind_inline_window43(original, loaded, cfg, matches_panel):
    panel = find_inline_window43(original)
    if not matches_panel(panel, original, loaded, cfg):
        return None
    geometry = tuple(panel[k] for k in ('width','height','x_origin','y_origin','command_port','data_port','command_size'))
    evidence = Evidence('display-writer', ('inline-window43', *geometry), tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,), parameters=(('inline_window43', geometry),),
        claims=tuple(ResourceClaim('address','source-display-writer',port,port+size) for port,size in
                     ((panel['command_port'],panel['command_size']),(panel['data_port'],2))))
