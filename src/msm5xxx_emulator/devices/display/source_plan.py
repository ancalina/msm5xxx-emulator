"""Instantiate display consumers selected by a machine plan."""
from ...core.config import BoardDisplay
from ...detection.registry import device_domain
from .b0_page import CursorMonoPage, MonoPage, OffsetMonoPage, PairedPage
from .binary_window import BinaryWindow
from .packed_window2 import PackedWindow2
from .reverse565 import Reverse565
from .row565 import Row565
from .source_cursor import SourcePackedCursor
from .source_packed12 import SourcePacked12
from .window51 import FifoWindows, Window51
from .inline_window43 import InlineWindow43
from .dcs_window import DcsWindow
from .mode_window import ModeWindow
from .mode_page_window import ModePageWindow
from .byte_dcs_window import ByteDcsWindow
from .indexed28 import Indexed28
from .indexed44 import Indexed44
from .indexed1c import Indexed1C
from .padded_gray import PaddedGray
from .register_window import RegisterWindow
from .companion_indexed import CompanionIndexed
from .gram_window import GramWindow
from .companion_window import CompanionWindow
from .format_window import FormatWindow
from .paired_window import PairedWindow
from .byte_register import ByteRegisterPanel
from .cursor_raster import CursorRaster
from .packed_pair import PackedPair

from .split_window import SplitWindow
from .videocore_panels import VideocorePanels

from .page_clock import PageClock
from .linear_gram import LinearGram, PIXEL as GRAM_PIXEL
from .index_window import IndexWindow



def apply_source_plan(decoder, plan):
    choices = {}
    for capability in plan.capabilities:
        if capability.name == 'source-display-writer':
            choices = dict(capability.parameters)
    factories = {'paired': PairedPage, 'byte-paired': lambda: PairedPage(width=120, access_width=1),
                 'mono': MonoPage, 'offset-mono': OffsetMonoPage, 'cursor-mono': CursorMonoPage, 'row565': Row565,
                 'binary': BinaryWindow, 'reverse565': Reverse565, 'packed12': SourcePacked12,
                 'padded-gray': lambda: PaddedGray(*choices['padded_gray']),
                 'register-window': lambda: RegisterWindow(*choices['register_window'])}
    decoder._lcd_packed_window2 = PackedWindow2() if choices.get('packed2') else False
    decoder._lcd_source_packed_cursor = SourcePackedCursor() if choices.get('cursor') else False
    factory = factories.get(choices.get('page'))
    decoder._lcd_b0_source_page = factory() if factory else False
    if choices.get('indexed44'):
        width, height, x, y, command, data = choices['indexed44']
        decoder._lcd_b0_source_page = Indexed44(width, height,
            x_origin=x, y_origin=y, command_port=command, data_port=data)
    elif choices.get('indexed1c'):
        width, height = choices['indexed1c']
        decoder._lcd_b0_source_page = Indexed1C(width, height)
    elif choices.get('indexed28'):
        values = choices['indexed28']
        dimensions, options = values[:2], values[2:]
        names = ('command_port', 'data_port', 'x_origin', 'y_origin', 'data_aperture')
        decoder._lcd_b0_source_page = Indexed28(*dimensions, **dict(zip(names, options)))
    elif choices.get('fifo_windows'):
        geometry = choices['fifo_windows']
        displays = device_domain('display.window_fifo').fifo_displays(geometry)
        decoder._lcd_b0_source_page = FifoWindows(displays, *geometry[-2:])
    elif choices.get('inline_window43'):
        decoder._lcd_b0_source_page = InlineWindow43(*choices['inline_window43'])
    elif choices.get('window51'):
        decoder._lcd_b0_source_page = Window51(*choices['window51'])
    elif choices.get('dcs_window'):
        decoder._lcd_b0_source_page = DcsWindow(*choices['dcs_window'])
    elif choices.get('mode_window'):
        decoder._lcd_b0_source_page = ModeWindow(*choices['mode_window'])
    elif choices.get('mode_page_window'):
        decoder._lcd_b0_source_page = ModePageWindow(*choices['mode_page_window'])
    elif choices.get('byte_dcs'):
        decoder._lcd_b0_source_page = ByteDcsWindow(*choices['byte_dcs'])
    elif choices.get('gram_window'):
        decoder._lcd_b0_source_page = GramWindow(*choices['gram_window'])
    elif choices.get('companion'):
        decoder._lcd_b0_source_page = CompanionIndexed(*choices['companion'])
    elif choices.get('companion_window'):
        decoder._lcd_b0_source_page = CompanionWindow(*choices['companion_window'])
    elif choices.get('videocore'):
        decoder._lcd_b0_source_page = VideocorePanels(*choices['videocore'])
    elif choices.get('format_window'):
        decoder._lcd_b0_source_page = FormatWindow(*choices['format_window'])
    elif choices.get('paired_window'):
        decoder._lcd_b0_source_page = PairedWindow(*choices['paired_window'])
    elif choices.get('byte_register'):
        decoder._lcd_b0_source_page = ByteRegisterPanel(*choices['byte_register'])
    elif choices.get('cursor_raster'):
        decoder._lcd_b0_source_page = CursorRaster(*choices['cursor_raster'])
    elif choices.get('packed_pair'):
        decoder._lcd_b0_source_page = PackedPair(*choices['packed_pair'])

    elif choices.get('split_window'):
        decoder._lcd_b0_source_page = SplitWindow(*choices['split_window'])

    elif choices.get('page_clock'):
        decoder._lcd_b0_source_page = PageClock(*choices['page_clock'])

    elif choices.get('linear_gram'):
        decoder._lcd_b0_source_page = LinearGram(*choices['linear_gram'])

    elif choices.get('index_window'):
        decoder._lcd_b0_source_page = IndexWindow(*choices['index_window'])

    if hasattr(getattr(decoder, 'config', None), 'displays'):
        decoder.config.displays = _board_displays(decoder)


def _board_displays(decoder):
    """Describe only the loaded controllers selected by the writer and port owners."""
    panel = decoder._lcd_b0_source_page
    if isinstance(panel, FifoWindows):
        return list(panel.displays)
    if isinstance(panel, PairedWindow):
        return [BoardDisplay('packed-window-rgb565', panel.width, panel.height, panel.port + 16, panel.port + 20),
                BoardDisplay('window43-rgb565', panel.sub.width, panel.sub.height,
                             panel.sub_port + 16, panel.sub_port + 20, *panel.origin)]
    if isinstance(panel, ModeWindow):
        return [BoardDisplay(panel.protocol, p.width, p.height, panel.port, panel.port + offset)
                for p, offset in ((panel.main, 2), (panel.secondary, 4))]
    if isinstance(panel, ModePageWindow):
        return [BoardDisplay(panel.protocol, panel.width, panel.height, panel.port, panel.main_port),
                BoardDisplay('mono-page', panel.columns, panel.pages * 8,
                             panel.port, panel.secondary_port, panel.column_origin)]
    if isinstance(panel, IndexWindow):
        return [BoardDisplay(panel.protocol, panel.width, panel.height, panel.port, panel.port + 2),
                BoardDisplay('mono-page', panel.columns, panel.pages * 8,
                             panel.secondary_port, panel.secondary_port + 2)]
    if isinstance(panel, (CompanionWindow, SplitWindow, PageClock)):
        if isinstance(panel, PageClock):
            outside = BoardDisplay('mono-page', panel.pages * 8, panel.columns,
                                   panel.secondary_port, panel.secondary_port + 2, panel.column_origin)
        else:
            size = (panel.secondary_size if isinstance(panel, SplitWindow)
                    else (panel.secondary.width, panel.secondary.height))
            outside = BoardDisplay('split-rgb444' if isinstance(panel, SplitWindow) else 'window43-rgb444',
                                   *size, panel.secondary_port, panel.secondary_port + 2, *panel.origin)
        origin = panel.origin if isinstance(panel, PageClock) else (0, 0)
        return [BoardDisplay(panel.protocol, panel.width, panel.height, panel.port, panel.port + 2, *origin),
                outside]
    if panel:
        command = getattr(panel, 'command_port', None)
        data = getattr(panel, 'data_port', None)
        if isinstance(panel, ByteDcsWindow):
            command, data = 0x40000000, 0x401e0004
        elif isinstance(panel, LinearGram):
            data = panel.port + GRAM_PIXEL
        elif data == 0x1c000002 and getattr(panel, 'selector', None) is None:
            data = 0x1c002000
        main = BoardDisplay(getattr(panel, 'protocol', 'page'), panel.width, panel.height, command, data,
                            getattr(panel, 'x_origin', 0), getattr(panel, 'y_origin', 0))
    else:
        main = BoardDisplay('auto', decoder.config.width, decoder.config.height)
    secondary = getattr(decoder, '_lcd_secondary_panel', None) or getattr(decoder, '_lcd_indexed_byte_panel', None)
    if secondary is None:
        return [main]
    return [main, BoardDisplay(secondary.controller, secondary.width, secondary.height,
                               secondary.port, secondary.port + secondary.data_offset,
                               getattr(secondary, 'left', 0))]
