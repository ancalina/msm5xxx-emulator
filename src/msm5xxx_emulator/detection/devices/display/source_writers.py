"""Plan source-linked display writers and their loaded-image ownership."""
from types import SimpleNamespace
from ...capabilities import Capability, CapabilityPredicate, CapabilityRegistry, Evidence, ResourceClaim
from .b0_page_writer import (has_paired_page_writer, has_byte_paired_page_writer,
    has_separate_mono_page_writer, has_offset_mono_page_writer)
from .mono_cursor_writer import has_mono_cursor_writer
from .binary_window_writer import has_binary_window_writer
from .packed_window2_writer import has_packed_window2_writer
from .reverse565_writer import find_reverse565_writer
from .row565_writer import has_row565_writer
from .source_cursor_writer import find_source_packed_cursor
from .source_packed12_writer import find_source_packed12
from .window51_writer import find_window51
from .window43_writer import find_window43
from .mode_window_writer import find_mode_window
from .mode_page_window import MAIN_PORT, MODE_PORT, SUB_PORT, find_mode_page_window
from .byte_window43 import find_byte_window43, find_linear_window43, find_selector_window43
from .byte_register import find_byte_register_panel
from .cursor_raster import find_cursor_raster
from .packed_pair import find_packed_pair
from .dcs_window_writer import find_dcs_window
from .byte_dcs_writer import find_byte_dcs_writer
from .indexed28_boot import find_indexed28_boot
from .indexed28_writer import find_indexed28
from .indexed20_writer import find_indexed20
from .indexed44_writer import find_indexed44, find_indexed44_boot, find_indexed44_low_boot
from .indexed1c_writer import find_indexed1c_profile
from .padded_gray_writer import find_padded_gray_writer
from .register_window_writer import has_register_window_writer, register_window_geometry
from .companion_window import find_companion_window
from .format_window import find_format_window
from .companion_writer import find_companion_panel
from .split_window_writer import find_split_window
from .index_window_writer import find_index_window
from .page_clock_writer import find_page_clock_panel
from .gram_window_writer import find_gram_window
from .linear_gram_writer import find_linear_gram
from .paired_window import COMMAND, DATA, find_paired_window


def _companion(original, loaded, cfg):
    """Admit the panel that a companion processor drives, with its command lane."""
    panel = find_companion_panel(original)
    if (panel is None
            or any(start + length > len(loaded) or original[start:start + length] != loaded[start:start + length]
                   for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = tuple(panel[key] for key in ('width', 'height', 'base', 'command_port', 'data_port', 'backdrop'))
    evidence = Evidence('display-writer', ('companion', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('companion', geometry),),
        properties=(('companion-link', f"{panel['status']:x}:{panel['base']:x}"),),
        claims=tuple(ResourceClaim('address', 'source-display-writer', port, port + 2)
                     for port in (panel['command_port'], panel['data_port'])))


def _gram_window(original, loaded, cfg):
    """Admit the panel whose boot code owns its window and index-22 stream."""
    panel = find_gram_window(original)
    if (panel is None
            or any(start + length > len(loaded) or original[start:start + length] != loaded[start:start + length]
                   for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = tuple(panel[key] for key in ('width', 'height', 'columns', 'rows', 'command_port', 'data_port'))
    evidence = Evidence('display-writer', ('gram-window', *geometry), tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,), parameters=(('gram_window', geometry),),
        claims=tuple(ResourceClaim('address', 'source-display-writer', port, port + 2)
                     for port in (panel['command_port'], panel['data_port'])))


def _split_window(original, loaded, cfg):
    """Admit a main panel and its outside panel from their own factory test and writers."""
    panel = find_split_window(original)
    if (panel is None
            or any(start + length > len(loaded) or original[start:start + length] != loaded[start:start + length]
                   for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = (panel['width'], panel['height'], *panel['secondary'], *panel['origin'])
    evidence = Evidence('display-writer', ('split-window', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('split_window', geometry),),
        claims=(ResourceClaim('address', 'source-display-writer', 0x02000000, 0x02000004),
                ResourceClaim('address', 'source-display-writer', 0x02800000, 0x02800003)))

def _page_clock(original, loaded, cfg):
    """Admit the byte window panel and its outside panel from their initializers and writers."""
    panel = find_page_clock_panel(original)
    if (panel is None
            or any(start + length > len(loaded) or original[start:start + length] != loaded[start:start + length]
                   for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = (panel['width'], panel['height'], *panel['origin'], *panel['outside'])
    evidence = Evidence('display-writer', ('page-clock', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('page_clock', geometry),),
        claims=(ResourceClaim('address', 'source-display-writer', 0x02000000, 0x02000003),
                ResourceClaim('address', 'source-display-writer', 0x02800000, 0x02800003)))
def _index_window(original, loaded, cfg):
    """Admit the byte-indexed window panel and its paged outside panel from their writers."""
    panel = find_index_window(original)
    if (panel is None
            or any(start + length > len(loaded) or original[start:start + length] != loaded[start:start + length]
                   for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = (panel['width'], panel['height'], *panel['outside'])
    evidence = Evidence('display-writer', ('index-window', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('index_window', geometry),),
        claims=(ResourceClaim('address', 'source-display-writer', 0x02000000, 0x02000004),
                ResourceClaim('address', 'source-display-writer', 0x02800000, 0x02800003)))


def _companion_window(original, loaded, cfg):
    """Admit the panel pair on a companion processor's chip select."""
    panel = find_companion_window(original)
    if (panel is None
            or any(original[start:start + length] != loaded[start:start + length] for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') not in ('auto-default', 'framebuffer-descriptor')
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    ports = (panel['port'], panel['secondary_port'])
    geometry = (panel['width'], panel['height'], ports[0], *panel['secondary'], ports[1], *panel['secondary_origin'])
    evidence = Evidence('display-writer', ('companion-window', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('companion_window', geometry),),
        properties=(('companion-lcd', f"{ports[0]:x}:{ports[1]:x}"),),
        claims=tuple(ResourceClaim('address', 'source-display-writer', port, port + 4) for port in ports))


def _format_window(original, loaded, cfg):
    """Admit the byte-wide window panel with its selected pixel format."""
    panel = find_format_window(original)
    if (panel is None
            or any(original[start:start + length] != loaded[start:start + length] for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = tuple(panel[key] for key in ('width', 'height', 'port', 'x_origin'))
    evidence = Evidence('display-writer', ('format-window', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('format_window', geometry),),
        claims=(ResourceClaim('address', 'source-display-writer', panel['port'], panel['port'] + 4),))


def _mode_page_window(original, loaded, cfg):
    """Admit the window panel and the page panel that share one mode port."""
    panel = find_mode_page_window(original)
    if (panel is None
            or any(original[start:start + length] != loaded[start:start + length] for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = (panel['width'], panel['height'], *panel['secondary'])
    evidence = Evidence('display-writer', ('mode-page-window', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('mode_page_window', geometry),),
        claims=tuple(ResourceClaim('address', 'source-display-writer', port, port + size)
                     for port, size in ((MODE_PORT, 2), (MAIN_PORT, 2), (SUB_PORT, 1))))


def _paired_window(original, loaded, cfg):
    """Admit the main and sub panel that sit on their own chip selects."""
    panel = find_paired_window(original)
    if (panel is None
            or any(original[start:start + length] != loaded[start:start + length] for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') not in ('auto-default', 'framebuffer-descriptor')
            and (cfg.width, cfg.height) != panel['geometry'][:2]):
        return None
    ports = panel['geometry'][2], panel['geometry'][5]
    evidence = Evidence('display-writer', ('paired-window', *panel['geometry']),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('paired_window', panel['geometry']),),
        properties=(('sub-lcd', '+'.join(f'{port:x}' for port in ports)),),
        claims=tuple(ResourceClaim('address', 'source-display-writer', port + offset, port + offset + 2)
                     for port in ports for offset in (COMMAND, DATA)))


def _linear_gram(original, loaded, cfg):
    """Admit the memory-mapped panel from its boot initializer and frame copy."""
    panel = find_linear_gram(original)
    if (panel is None
            or any(original[start:start + length] != loaded[start:start + length] for start, length in panel['spans'])
            or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
            and (cfg.width, cfg.height) != (panel['width'], panel['height'])):
        return None
    geometry = (panel['width'], panel['height'], panel['port'])
    evidence = Evidence('display-writer', ('linear-gram', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('linear_gram', geometry),),
        claims=(ResourceClaim('address', 'source-display-writer', panel['port'], panel['port'] + 0x40),))


def _decision(ctx):
    original, loaded, cfg = ctx.original, ctx.loaded, ctx.config
    if not isinstance(original, bytes) or not isinstance(loaded, bytes):
        return None
    packed2 = has_packed_window2_writer(original)
    layout = (getattr(cfg, 'image_kind', None) == 'firmware'
              and (getattr(cfg, 'load_address', None), getattr(cfg, 'image_offset', None),
                   getattr(cfg, 'entry', None)) == (0, 0, 0)
              and not getattr(cfg, 'missing_overlays', None)
              and getattr(cfg, 'ram_bootstrap_profile', None) is None)
    companion = (_companion(original, loaded, cfg) or _companion_window(original, loaded, cfg)
                 or _paired_window(original, loaded, cfg) or _format_window(original, loaded, cfg)
                 or _mode_page_window(original, loaded, cfg)) if layout else None
    if companion is not None:
        return companion
    gram_window = _gram_window(original, loaded, cfg) if layout else None
    if gram_window is not None:
        return gram_window
    cursor = bool(layout and len(original) >= 0x10000 and len(loaded) >= 0x10000
                  and original[:0x10000] == loaded[:0x10000]
                  and find_source_packed_cursor(original) is not None)
    page = None
    register_geometry = None
    padded_dimensions = None
    evidence_end = min(len(original), 0x80000)
    window51 = None
    indexed28 = None
    indexed44 = None
    indexed1c = None
    if (layout and len(original) >= 0x10000 and len(loaded) >= 0x10000
            and original[:0x10000] == loaded[:0x10000]):
        window51 = find_window51(original)
        dcs = find_dcs_window(original)
        if window51 is not None and dcs is not None:
            window51 = None
        elif dcs is not None:
            window51 = dcs
        elif window51 is None:
            window51 = find_window43(original) or find_mode_window(original)
        if window51 is None:
            window51 = (find_byte_window43(original) or find_selector_window43(original)
                        or find_linear_window43(original))
        if window51 is None:
            window51 = find_byte_register_panel(original)
        if window51 is not None:
            spans = [span for item in window51['evidence']
                     for span in (item['span'], *item.get('extra_spans', ()))]
            if any(not 0 <= start < start + length <= min(len(original), len(loaded))
                   or original[start:start + length] != loaded[start:start + length]
                   for start, length in spans):
                window51 = None
        if (window51 is not None
                and getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                and (cfg.width, cfg.height) != (window51['width'], window51['height'])):
            window51 = None
    if layout and len(original) >= 0x80000 and len(loaded) >= 0x80000 and original[:0x80000] == loaded[:0x80000]:
        for name, finder in (('paired', has_paired_page_writer), ('byte-paired', has_byte_paired_page_writer),
                             ('mono', has_separate_mono_page_writer), ('offset-mono', has_offset_mono_page_writer),
                             ('cursor-mono', has_mono_cursor_writer), ('row565', has_row565_writer),
                             ('binary', has_binary_window_writer),
                             ('register-window', has_register_window_writer)):
            if finder(original):
                if name == 'register-window':
                    register_geometry = register_window_geometry(original)
                    if register_geometry is None or register_geometry != register_window_geometry(loaded):
                        continue
                page = name
                break
        if page is None:
            reverse = find_reverse565_writer(original)
            if reverse is not None and reverse == find_reverse565_writer(loaded):
                _, source, length, thunk, color, _ = reverse
                end = max(source + length, thunk + 12, color + 0x100)
                if original[:end] == loaded[:end]:
                    page = 'reverse565'
            if page is None:
                packed = find_source_packed12(original)
                if packed is not None and packed == find_source_packed12(loaded):
                    _, source, length, init, writer, _ = packed
                    end = max(source + length, init + 0x48, writer + 0xb0)
                    if original[:end] == loaded[:end]:
                        page = 'packed12'
            if page is None:
                padded = find_padded_gray_writer(original, getattr(cfg, 'overlays', ()))
                if padded is not None:
                    table, source, length, writer, thunk, call, _, _ = padded
                    end = max(table + 12, source + length, writer + 0xa4, thunk + 16, call + 4)
                    if original[:end] == loaded[:end]:
                        page = 'padded-gray'
                        padded_dimensions = padded[-2:]
                        evidence_end = end
        dimensions = {'paired': (128, 128), 'byte-paired': (120, 128), 'mono': (128, 64),
                      'offset-mono': (128, 64), 'cursor-mono': (128, 80), 'row565': (128, 160), 'binary': (120, 143),
                      'reverse565': (120, 133), 'packed12': (128, 128),
                      'padded-gray': padded_dimensions, 'register-window': register_geometry}
        if page and getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default' and (cfg.width, cfg.height) != dimensions[page]:
            page = None
    if layout and len(original) >= 0x14000 and len(loaded) >= 0x14000:
        indexed28 = find_indexed28(original) or find_indexed20(original) or find_indexed28_boot(original)
        if indexed28 is not None:
            spans = [span for item in indexed28['evidence']
                     for span in (item['span'], *item.get('extra_spans', ()))]
            if (any(not 0 <= start < start + length <= min(len(original), len(loaded))
                    or original[start:start + length] != loaded[start:start + length]
                    for start, length in spans)
                    or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                    and (cfg.width, cfg.height) != (indexed28['width'], indexed28['height'])):
                indexed28 = None
        if indexed28 is not None:
            page, window51, packed2, cursor = None, None, False, False
        else:
            indexed1c = find_indexed1c_profile(original)
            if indexed1c is not None:
                spans = [span for item in indexed1c['evidence']
                         for span in (item['span'], *item.get('extra_spans', ()))]
                if (indexed1c['command_port'] != 0x1c000000
                        or indexed1c['data_port'] != 0x1c000004
                        or not spans
                        or any(not 0 <= start < start + length <= min(len(original), len(loaded))
                            or original[start:start + length] != loaded[start:start + length]
                            for start, length in spans)
                        or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                        and (cfg.width, cfg.height) != (indexed1c['width'], indexed1c['height'])):
                    indexed1c = None
                if indexed1c is not None:
                    page, window51, packed2, cursor = None, None, False, False
    ram_base, ram_size = getattr(cfg, 'ram_base', None), getattr(cfg, 'ram_size', None)
    if layout and indexed1c is None:
        if (type(ram_base) is int and type(ram_size) is int
                and 0x10000000 <= ram_base < ram_base + ram_size <= 0x20000000):
            indexed44 = find_indexed44(original)
        if indexed44 is None:
            indexed44 = find_indexed44_boot(original) or find_indexed44_low_boot(original)
        if indexed44 is not None:
            spans = [span for item in indexed44['evidence']
                     for span in (item['span'], *item.get('extra_spans', ()))]
            ports = (indexed44['command_port'], indexed44['data_port'])
            if (not spans or ports not in ((0x18000000, 0x18000010), (0x28000000, 0x28000100), (0x30000000, 0x30040000))
                    or any(not 0 <= start < start + length <= min(len(original), len(loaded))
                        or original[start:start + length] != loaded[start:start + length]
                        for start, length in spans)
                    or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                    and (cfg.width, cfg.height) != (indexed44['width'], indexed44['height'])):
                indexed44 = None
        if indexed44 is not None:
            indexed28, indexed1c, page, window51, packed2, cursor = None, None, None, None, False, False
    if window51 is not None and window51['protocol'] in ('byte-window43', 'selector-window43', 'byte-window43-byte-pixels', 'byte-register', 'linear-window43'):
        page, cursor = None, False
    if page:
        window51 = None
    pair = None
    if layout and not (packed2 or cursor or page or window51 or indexed28 or indexed44 or indexed1c):
        pair = find_packed_pair(original)
        if pair is not None:
            spans = [span for item in pair['evidence']
                     for span in (item['span'], *item.get('extra_spans', ()))]
            if (any(not 0 <= start < start + length <= min(len(original), len(loaded))
                    or original[start:start + length] != loaded[start:start + length]
                    for start, length in spans)
                    or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                    and (cfg.width, cfg.height) != (pair['width'], pair['height'])):
                pair = None
    raster = None
    if layout and not (packed2 or cursor or page or window51 or indexed28 or indexed44 or indexed1c or pair):
        raster = find_cursor_raster(original)
        if raster is not None:
            spans = [span for item in raster['evidence']
                     for span in (item['span'], *item.get('extra_spans', ()))]
            if (any(not 0 <= start < start + length <= min(len(original), len(loaded))
                    or original[start:start + length] != loaded[start:start + length]
                    for start, length in spans)
                    or getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                    and (cfg.width, cfg.height) != (raster['width'], raster['height'])):
                raster = None
    byte_dcs = find_byte_dcs_writer(original) if layout and raster is None and pair is None else ()
    if (byte_dcs and (packed2 or cursor or page or window51 or indexed28 or indexed44 or indexed1c
            or any(start + length > len(loaded) or original[start:start + length] != loaded[start:start + length]
                   for start, length in byte_dcs)
            or (getattr(cfg, 'display_geometry_source', 'external-config') != 'auto-default'
                and (cfg.width, cfg.height) != (128, 128)))):
        byte_dcs = ()
    if not (packed2 or cursor or page or window51 or indexed28 or indexed44 or indexed1c or byte_dcs or raster or pair):
        return (_split_window(original, loaded, cfg) or _page_clock(original, loaded, cfg)
                or _linear_gram(original, loaded, cfg)
                or _index_window(original, loaded, cfg)) if layout else None
    selected = (packed2, cursor, page) + (('byte-dcs', 128, 128),) if byte_dcs else (packed2, cursor, page)
    if indexed28 is not None:
        selected += (('indexed28', indexed28['width'], indexed28['height']),)
    if window51 is not None:
        selected += ((window51['protocol'], window51['width'], window51['height'], window51['x_origin'], window51['y_origin']),)
    if indexed44 is not None:
        selected += (('indexed44', indexed44['width'], indexed44['height'],
                      indexed44['x_origin'], indexed44['y_origin']),)
    if indexed1c is not None:
        selected += (('indexed1c', indexed1c['width'], indexed1c['height']),)
    if raster is not None:
        selected += (('cursor-raster', raster['width'], raster['height']),)
    if pair is not None:
        selected += (('packed-pair', pair['width'], pair['height']),)
    locations = (tuple(sorted({span[0] for item in indexed44['evidence']
                  for span in (item['span'], *item.get('extra_spans', ()))}))
                 if indexed44 is not None else
                 tuple(sorted({span[0] for item in indexed1c['evidence']
                   for span in (item['span'], *item.get('extra_spans', ()))}))
                 if indexed1c is not None else (0, evidence_end))
    if byte_dcs:
        locations = tuple(start for start, _ in byte_dcs)
    evidence = Evidence('display-writer', selected, locations, 'linkage')
    ports = {
        'paired': ((0x02000000, 2), (0x02000002, 2)),
        'byte-paired': ((0x02000000, 1), (0x02000002, 1)),
        'mono': ((0x02000000, 1), (0x02200002, 1)),
        'offset-mono': ((0x02000000, 1), (0x02000002, 1)),
        'cursor-mono': ((0x02000000, 1), (0x02000002, 1)),
        'row565': ((0x02000000, 1), (0x02000002, 1)),
        'binary': ((0x02000004, 1), (0x02000006, 1)),
        'reverse565': ((0x02000000, 1), (0x02000004, 1)),
        'packed12': ((0x02000040, 1), (0x02000042, 1)),
        'padded-gray': ((0x02800010, 2),),
        'register-window': ((0x02000000, 2), (0x02000002, 2)),
    }
    selected = list(ports.get(page, ()))
    if indexed28 is not None:
        selected.extend(((indexed28['command_port'], 2),
                         (indexed28['data_port'],
                          32 if indexed28['command_port'] == 0x20000000 else 2)))
    if indexed44 is not None:
        selected.extend(((indexed44['command_port'], 2), (indexed44['data_port'], 2)))
    if indexed1c is not None:
        # The native adapter normalizes the physical 1C command/data pair to
        # the canonical observer aperture consumed by the runtime model.
        selected.extend(((0x02000000, 2), (0x02000004, 2)))
    if window51 is not None:
        if window51['protocol'] in ('byte-window43', 'selector-window43', 'byte-window43-byte-pixels', 'byte-register'):
            pixel = (0x1c000004, 1) if window51['protocol'] == 'byte-window43-byte-pixels' else (0x1c000002, 2)
            selected.extend(((0x1c000000, 2 if window51['protocol'] == 'selector-window43' else 1), pixel))
        elif window51['protocol'] == 'linear-window43':
            selected.extend(((0x02800000, 2), (0x02800004, 2)))
        else:
            selected.extend(((0x02000000, 2), (0x02000002, 2)))
            if window51['protocol'] == 'mode-window':
                selected.append((0x02000004, 2))
    if byte_dcs:
        selected.extend(((0x40000000, 1), (0x401e0004, 1)))
    if packed2:
        selected.extend(((0x02000000, 1), (0x02000004, 1)))
    if cursor:
        selected.extend(((0x02000000, 2), (0x02000002, 2)))
    if raster is not None:
        selected.extend(((0x02000000, 2), (0x02000002, 2)))
    if pair is not None:
        selected.extend(((0x1c000000, 1), (0x1c000002, 1)))
    ranges = []
    for address, width in sorted(selected):
        end = address + width
        if ranges and address <= ranges[-1][1]:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((address, end))
    parameters = (('packed2', packed2), ('cursor', cursor), ('page', page))
    if page == 'register-window':
        parameters += (('register_window', register_geometry),)
    if raster is not None:
        parameters += (('cursor_raster', (raster['width'], raster['height'])),)
    if page == 'padded-gray':
        parameters += (('padded_gray', padded_dimensions),)
    properties = (('byte-dcs-lcd', True),) if byte_dcs else ()
    if pair is not None:
        parameters += (('packed_pair', (pair['width'], pair['height'])),)
        properties = (('external-lcd-1c-trace-addresses', True),)
    if byte_dcs:
        parameters += (('byte_dcs', (128, 128)),)
    if indexed44 is not None:
        parameters += (('indexed44', tuple(indexed44[key] for key in (
            'width', 'height', 'x_origin', 'y_origin', 'command_port', 'data_port'))),)
        if indexed44['command_port'] == 0x18000000:
            properties = (('external-lcd-18', True), ('external-lcd-18-register-offset',
                           indexed44['data_port'] - indexed44['command_port']))
    if indexed28 is not None:
        geometry = (indexed28['width'], indexed28['height'])
        if ((indexed28['command_port'], indexed28['data_port']) != (0x28000000, 0x28000100)
                or indexed28.get('x_origin', 0) or indexed28.get('y_origin', 0)):
            aperture = 32 if indexed28['command_port'] == 0x20000000 else 2
            geometry += (indexed28['command_port'], indexed28['data_port'],
                         indexed28.get('x_origin', 0), indexed28.get('y_origin', 0), aperture)
        parameters += (('indexed28', geometry),)
    if indexed1c is not None:
        parameters += (('indexed1c', (indexed1c['width'], indexed1c['height'])),)
    if window51 is not None and window51['protocol'] == 'mode-window':
        parameters += (('mode_window', (window51['width'], window51['height'], *window51['secondary'])),)
    elif window51 is not None:
        key = ('dcs_window' if window51['protocol'] == 'dcs' else
               'byte_register' if window51['protocol'] == 'byte-register' else 'window51')
        geometry = (window51['width'], window51['height'])
        if key != 'byte_register':
            geometry += (window51['x_origin'], window51['y_origin'])
        if window51['protocol'] in ('byte-window43', 'selector-window43', 'byte-window43-byte-pixels', 'linear-window43'):
            mode = ('selector' if window51['protocol'] == 'selector-window43' else
                    'linear' if window51['protocol'] == 'linear-window43' else
                    'byte-pixels' if window51['protocol'] == 'byte-window43-byte-pixels' else True)
            geometry += (mode,)
        if window51['protocol'] in ('byte-window43', 'selector-window43', 'byte-window43-byte-pixels', 'byte-register'):
            properties = (('external-lcd-1c-trace-addresses', True),)
        parameters += ((key, geometry),)
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=parameters, properties=properties,
        claims=tuple(ResourceClaim('address', 'source-display-writer', start, end,
                         shared_resource=('indexed44-stream' if indexed44 is not None else
                             'indexed1c-stream' if indexed1c is not None else
                             'indexed28-stream' if indexed28 is not None else None),
                         semantics='native-write-observer' if indexed28 is not None or indexed44 is not None or indexed1c is not None else None)
                     for start, end in ranges))

_RULES = CapabilityRegistry()
_RULES.register(CapabilityPredicate('source-display-writer', (), _decision))

def machine_plan(original, loaded, config):
    return _RULES.resolve(SimpleNamespace(original=original, loaded=loaded, config=config)).plan


def machine_properties(plan):
    """Serialize the native indexed-register view from an admitted plan."""
    choices = [item for item in plan.capabilities if item.name == 'source-display-writer']
    if not choices:
        return ''
    if len(choices) != 1:
        raise ValueError('ambiguous source display plan')
    choice = choices[0]
    if dict(choice.parameters).get('byte_dcs') is not None:
        if (dict(choice.parameters)['byte_dcs'] != (128, 128)
                or choice.properties != (('byte-dcs-lcd', True),)
                or choice.claims != tuple(ResourceClaim('address', 'source-display-writer',
                    port, port + 1) for port in (0x40000000, 0x401e0004))):
            raise ValueError('unsupported byte DCS display contract')
        return ',byte-dcs-lcd=on'
    if dict(choice.parameters).keys() & {'companion', 'companion_window', 'paired_window'}:
        (name, value), = choice.properties
        return f',{name}={value}'
    panel = dict(choice.parameters).get('indexed44')
    if panel is None:
        packed_ranges = (((0x02000000, 0x02000001), (0x02000004, 0x02000005))
                         if dict(choice.parameters).get('packed2') else ())
        pair = dict(choice.parameters).get('packed_pair')
        if pair is not None:
            if (len(pair) != 2 or any(type(v) is not int for v in pair)
                    or not 1 < pair[0] <= 320 or pair[0] % 2 or not 1 < pair[1] <= 255
                    or choice.properties != (('external-lcd-1c-trace-addresses', True),)
                    or choice.claims != tuple(ResourceClaim('address', 'source-display-writer', start, end)
                                              for start, end in ((0x1c000000, 0x1c000001),
                                                                 (0x1c000002, 0x1c000003)))):
                raise ValueError('unsupported packed pair display contract')
            return ',external-lcd-1c-trace-addresses=on'
        byte_register = dict(choice.parameters).get('byte_register')
        if byte_register is not None:
            if (len(byte_register) != 2 or any(type(v) is not int or not 1 < v <= 255 for v in byte_register)
                    or choice.properties != (('external-lcd-1c-trace-addresses', True),)
                    or choice.claims != tuple(ResourceClaim('address', 'source-display-writer', start, end)
                                              for start, end in packed_ranges + ((0x1c000000, 0x1c000001),
                                                                                (0x1c000002, 0x1c000004)))):
                raise ValueError('unsupported byte register display contract')
            return ',external-lcd-1c-trace-addresses=on'
        window = dict(choice.parameters).get('window51')
        if window is not None and len(window) == 5 and window[4] == 'linear':
            if (any(type(v) is not int for v in window[:4])
                    or choice.properties
                    or choice.claims != tuple(ResourceClaim('address', 'source-display-writer', start, end)
                                              for start, end in packed_ranges + ((0x02800000, 0x02800002),
                                                                                (0x02800004, 0x02800006)))):
                raise ValueError('unsupported linear window display contract')
            return ''
        if window is not None and len(window) == 5:
            if (not (window[4] is True or window[4] in ('selector', 'byte-pixels'))
                    or any(type(v) is not int for v in window[:4])
                    or not 1 < window[0] <= 255 or not 1 < window[1] <= 255
                    or not 0 <= window[2] <= 256 - window[0]
                    or not 0 <= window[3] <= 256 - window[1]
                    or choice.properties != (('external-lcd-1c-trace-addresses', True),)
                    or choice.claims != tuple(ResourceClaim('address', 'source-display-writer', start, end)
                                              for start, end in packed_ranges + (((0x1c000000, 0x1c000004),)
                                                                 if window[4] == 'selector' else
                                                                 ((0x1c000000, 0x1c000001),
                                                                  (0x1c000004, 0x1c000005))
                                                                 if window[4] == 'byte-pixels' else
                                                                 ((0x1c000000, 0x1c000001),
                                                                  (0x1c000002, 0x1c000004))))):
                raise ValueError('unsupported byte window display contract')
            return ',external-lcd-1c-trace-addresses=on'
        if choice.properties:
            raise ValueError('unsupported source display properties')
        return ''
    if (len(panel) != 6 or any(type(value) is not int for value in panel)
            or not 1 < panel[0] <= 256 or not 1 < panel[1] <= 256
            or not 0 <= panel[2] <= 256 - panel[0]
            or not 0 <= panel[3] <= 256 - panel[1]
            or panel[4:] not in ((0x18000000, 0x18000010), (0x28000000, 0x28000100), (0x30000000, 0x30040000))
            or choice.claims != tuple(ResourceClaim('address', 'source-display-writer',
                port, port + 2, shared_resource='indexed44-stream',
                semantics='native-write-observer') for port in panel[4:])
            or choice.properties != ((('external-lcd-18', True),
                                      ('external-lcd-18-register-offset', 16))
                                     if panel[4] == 0x18000000 else ())):
        raise ValueError('unsupported indexed display contract')
    return (',external-lcd-18=on,external-lcd-18-register-offset=16'
            if panel[4] == 0x18000000 else '')
