"""Independent scanout for the descriptor-bound 96x64 page-panel class."""
from __future__ import annotations


# Each translation expands a page byte into one scanline's monochrome shade.
_PAGE_BITS = tuple(bytes(255 if value & (1 << bit) else 0
                         for value in range(256)) for bit in range(8))


class PagePanel:
    controller = "mono-page"
    width, height = 96, 64
    data_offset = 4

    def __init__(self, port: int, *, data_offset: int | None = None,
                 await_setup: bool = False, independent_ports: bool = False) -> None:
        self.port = port
        self.await_setup = await_setup
        self.independent_ports = independent_ports
        if data_offset is not None:
            if data_offset not in (2, 4):
                raise ValueError("unsupported page data offset")
            self.data_offset = data_offset
        self.sequence = 0
        self.ram = bytearray(8 * 256)
        self.page = -1
        self.high: int | None = None
        self.column: int | None = None
        self.start = 0
        self.count = 0
        self.last_row: tuple[int, int] | None = None
        self.bias: int | None = None
        self.committed = False
        self.enabled: bool | None = None
        self.argument = False
        self.dirty = False
        self.frame = bytes(96 * 64 * 3)
        self._native_frame = None
        self.rejection: str | None = None
        self.pending: list[tuple[int, int, int]] = []

    def _finish_row(self) -> None:
        if self.count:
            if self.count == 96 and self.start <= 160:
                if self.last_row == (self.page - 1, self.start):
                    if self.bias is None:
                        self.bias = self.start
                        self.dirty = True
                self.last_row = (self.page, self.start)
            elif self.bias is None:
                self.last_row = None
        self.flush()
        self.count = 0

    def write(self, address: int, size: int, value: int) -> bool:
        """False means unsupported grammar; caller restores its native fallback."""
        if size not in (1, 2) or not 0 <= value <= 255:
            self.rejection = "non-byte page transfer"
            return False
        if address == self.port + self.data_offset:
            if self.column is None or self.page < 0 or self.column >= 256:
                self.rejection = "data without bounded page/column"
                return False
            self._native_frame = None
            self.ram[self.page * 256 + self.column] = value
            self.column += 1
            self.count += 1
            self.dirty = True
            return True
        if address != self.port:
            self.rejection = "unbound port"
            return False
        self._finish_row()
        if self.argument:
            self.argument = False  # Contrast argument is not a column command.
            return True
        if 0xB0 <= value <= 0xB7:
            self.page = value - 0xB0
            self.high = None
            self.column = None
        elif 0x10 <= value <= 0x1F:
            self.high = value & 15
            self.column = None
        elif value <= 15:
            # Low-column setup is valid before the first high-column command,
            # including aperture initialization and controller reinitialization.
            if self.high is None:
                self.high = 0
            self.column = self.start = self.high * 16 + value
        else:
            self.high = None
            self.column = None
            if value in (0xAE, 0xAF):
                self.enabled = value == 0xAF
            elif value == 0x81:
                self.argument = True
            elif (0x20 <= value <= 0x27 or 0x2C <= value <= 0x2F
                  or 0x40 <= value <= 0x7F
                  or value in (0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                               0xA6, 0xA7, 0xC0, 0xC8, 0xE3)):
                pass
            else:
                self.rejection = f"unsupported page command {value:#04x}"
                return False
        return True

    def flush(self) -> None:
        if self.bias is None or not self.dirty:
            return
        native = self._native_frame
        self._native_frame = None
        if native is not None and native[0] == self.bias and native[1] == self.ram:
            self.frame = native[2]
            self.sequence += 1
            self.dirty = False
            return
        # Experimental raw page-RAM view: orientation/optical polarity still
        # require panel evidence. Power state is exposed separately, never
        # inferred from nonzero pixels or a host fold request.
        frame = bytearray(96 * 64 * 3)
        for page in range(8):
            columns = self.ram[page * 256 + self.bias:page * 256 + self.bias + 96]
            for bit, table in enumerate(_PAGE_BITS):
                shades = columns.translate(table)
                offset = (page * 8 + bit) * 96 * 3
                end = offset + 96 * 3
                frame[offset:end:3] = shades
                frame[offset + 1:end:3] = shades
                frame[offset + 2:end:3] = shades
        self.frame = bytes(frame)
        self.sequence += 1
        self.dirty = False
