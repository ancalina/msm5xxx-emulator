"""Temporary statically bound split16+2 LCD observer."""
from __future__ import annotations
from msm5xxx_emulator.detection.registry import device_domain
find_split18_port = device_domain("display.split18").find_split18_port
find_split18_color_port = device_domain("display.split18").find_split18_color_port

class Split18Panel:
    """Retain exact complete windows; native writes remain independently owned."""

    def __init__(self, port: int = 0x02000000, color: bool = False) -> None:
        if port != 0x02000000:
            raise ValueError('unproved split18 bus')
        self.port = port
        self.color = color
        self.width, self.height = 128, 160
        self.enabled = None
        self.reset()

    def reset(self) -> None:
        self.frame = b''
        self.sequence = 0
        self.qualified = False
        self.rejection: str | None = None
        self.observation = 'awaiting-full-raster'
        self._registers: dict[int, int] = {}
        self._words: list[int] = []
        self._single = False
        self._window: tuple[int, int, int, int] | None = None
        self._ram = bytearray(self.width * self.height * 3)

    def _reject(self, reason: str) -> None:
        self.rejection = reason
        self.observation = reason
        self.qualified = False
        self._registers.clear()
        self._words.clear()
        self._single = False
        self._window = None

    def flush(self) -> None:
        """A boundary commits an exact window; a trailing extra word rejects it."""
        if not self._words or self.rejection:
            return
        assert self._window is not None
        x0, y0, x1, y1 = self._window
        step = 1 if self._single else 2
        expected = step * (x1-x0+1) * (y1-y0+1)
        if len(self._words) != expected:
            return
        for index in range(0, expected, step):
            y, x = divmod(index // step, x1-x0+1)
            offset = ((y+y0)*self.width+x+x0)*3
            self._ram[offset:offset+3] = self._pixel(index)
        self.frame = bytes(self._ram)
        self.sequence += 1
        self.qualified = True
        self.observation = 'complete-color-window' if self.color else 'complete-monochrome-window'
        self._words.clear()
        self._single = False
        self._window = None
        self._registers.clear()

    def _pixel(self, index: int) -> bytes:
        word = self._words[index]
        if not self.color:
            return b'\xff\xff\xff' if word else bytes(3)
        if self._single:
            red, green, blue = (word >> 11) * 255 // 31, (word >> 5 & 63) * 255 // 63, (word & 31) * 255 // 31
        else:
            value = word << 2 | self._words[index+1]
            red, green, blue = ((value >> shift & 63) * 255 // 63 for shift in (12, 6, 0))
        return bytes((red, green, blue))

    def collecting(self) -> bool:
        """True while a qualified color panel waits for more words of its window."""
        return self.color and self.qualified and self.rejection is None and self._window is not None

    def write(self, address: int, size: int, value: int) -> None:
        if self.rejection:
            return
        if address not in (self.port, self.port+2):
            return
        if size != 2 or not 0 <= value <= 0xffff:
            self._reject('invalid-halfword-transfer')
            return
        if address == self.port:
            if self.color and self._window is not None:
                x0, y0, x1, y1 = self._window
                # Boot code fills the same window with one RGB565 word per pixel.
                if len(self._words) == (x1-x0+1)*(y1-y0+1):
                    self._single = True
            self.flush()
            if self._words:
                self._reject('incomplete-window')
                return
            register, argument = value >> 8, value & 255
            if register in (6, 7, 8, 9, 10, 11):
                self._registers[register] = argument
            else:
                self._registers.clear()
            return
        if self._window is None:
            r = self._registers
            if not all(key in r for key in (6, 7, 8, 9, 10, 11)):
                self._reject('missing-window-or-cursor')
                return
            x0, y0, x1, y1 = r[8], r[10], r[9], r[11]
            if x0 > x1 or y0 > y1:
                self._reject('reversed-window')
                return
            if x1 >= self.width or y1 >= self.height:
                self._reject('window-outside-viewport')
                return
            if (r[6], r[7]) != (x0, y0):
                self._reject('cursor-window-mismatch')
                return
            if not self.qualified and (x0, y0, x1, y1) != (0, 0, 127, 159):
                self._reject('missing-full-raster')
                return
            self._window = x0, y0, x1, y1
        x0, y0, x1, y1 = self._window
        pixels = (x1-x0+1)*(y1-y0+1)
        if len(self._words) >= (pixels if self._single else 2*pixels):
            self._reject('window-overflow')
            return
        if self.color:
            # A second word above two bits can only be a one-word-per-pixel fill.
            if value > 3 and len(self._words) % 2 and not self._single:
                if len(self._words) >= pixels:
                    self._reject('mixed-pixel-width')
                    return
                self._single = True
            self._words.append(value)
            return
        # shortcut: monochrome witnesses only for writers without channel proof.
        valid = (value in (0, 0xffff) if len(self._words) % 2 == 0
                 else value == (3 if self._words[-1] else 0))
        if not valid:
            self._reject('unproved-color-packing')
            return
        self._words.append(value)

    def snapshot(self) -> dict[str, object]:
        return {"width": self.width, "height": self.height, "frame": self.frame,
                "qualified": self.qualified, "enabled": self.enabled, "port": self.port,
                "rejection": self.rejection, "observation": self.observation,
                "sequence": self.sequence}
