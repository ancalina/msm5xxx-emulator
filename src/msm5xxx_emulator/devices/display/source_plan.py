"""Instantiate display consumers selected by a machine plan."""
from .b0_page import CursorMonoPage, MonoPage, OffsetMonoPage, PairedPage
from .binary_window import BinaryWindow
from .packed_window2 import PackedWindow2
from .reverse565 import Reverse565
from .row565 import Row565
from .source_cursor import SourcePackedCursor
from .source_packed12 import SourcePacked12
from .window51 import Window51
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
from .linear_gram import LinearGram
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
