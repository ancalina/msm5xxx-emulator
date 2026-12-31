"""Source-bound inline command-lane variant of the RGB565 window controller."""
from .window51 import Window51

class InlineWindow43(Window51):
    geometry_source='runtime:inline-window43'
    protocol='inline-window43-rgb565'
    disable_fast=True
    def __init__(self,width,height,x_origin,y_origin,command_port,data_port,command_size):
        if command_port!=0x02000000 or data_port not in (0x02000002,0x02000004) or command_size not in (1,2):
            raise ValueError('unsupported source-bound window lane')
        super().__init__(width,height,x_origin,y_origin)
        self.command_port=command_port;self.data_port=data_port;self.command_size=command_size
        self.disable_fast=True
        self.coverage=bytearray(width*height)
        self.dirty=False

    def write(self,address,size,value):
        # Once every pixel is initialized, a new command may end a partial
        # GRAM update. Such writes are visible even if the programmed window
        # was not filled completely (for example a 14-row glyph in15 rows).
        pending=None
        if address==self.command_port:
            # Source proof binds the command access width. An invalid bus
            # access is never a publication boundary, even if physical GRAM
            # already contains dirty pixels from earlier valid writes.
            limit=0xff if self.command_size==1 else 0xffff
            if size!=self.command_size or not 0<=value<=limit:
                self.pending=None
                self.window=None
                return True,None
            if self.dirty and self.owns_primary:
                pending=bytes(self.rgb)
                self.dirty=False
        had_window=self.window is not None
        consumed,frame=super().write(address,size,value)
        if address==self.data_port and size==2 and 0<=value<=0xffff and had_window:
            self.dirty=frame is None
            # Coverage is global across windows. The last previously unknown
            # pixel is a valid ownership boundary even if the current window
            # has not wrapped. Do not synthesize a frame event: the next valid
            # command or ordinary window completion publishes the update.
            if self.covered == self.width * self.height:
                self.owns_primary=True
        if frame is not None:self.dirty=False
        return consumed,frame if frame is not None else pending

    def scanout_snapshot(self):
        # A read of initialized GRAM, not an invented firmware frame event.
        return bytes(self.rgb) if self.owns_primary else None
