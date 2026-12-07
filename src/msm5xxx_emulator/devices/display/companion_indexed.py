"""Four-bit colour frames that a companion processor receives between framed commands."""

# shortcut: the palette is inside the companion processor, so these colours are matched by eye to video
# of a handset; replace them once the processor's own table is read. The order is black, blue, red,
# magenta, green, cyan, yellow, white for 1-8, then a second shade of the first seven for 9-15.
_PALETTE = tuple(bytes.fromhex(colour) for colour in (
    '000000', '000000', '0070c0', 'd04050', 'c070b8', '40905c', '38c0b0', 'd8a048',
    'ffffff', '303c68', '3c88d0', 'e06878', 'b880c8', '60b884', '60dccc', 'f8d8a8'))


class CompanionIndexed:
    geometry_source = 'runtime:companion-indexed4'
    protocol = 'companion-indexed4'
    disable_fast = True

    def __init__(self, width, height, base, command_port, data_port, backdrop):
        self.width, self.height = width, height
        self.port, self.command_port, self.data_port = base, command_port, data_port
        # Halfword write to the register whose colour shows through index 0, up to the value.
        self.backdrop_write = b'000509' + backdrop.to_bytes(4, 'little').hex().upper().encode()
        self.backdrop = 0
        self.command = None
        self.pixels = None
        self.shown = None

    def write(self, address, size, value):
        if address == self.command_port:
            return True, self._command(value >> 8 if size == 2 else 0)
        if address != self.data_port:
            return self.port <= address < self.port + 0x40, None
        if self.pixels is None or size != 2:
            return True, None
        self.pixels.append(value & 255)
        if len(self.pixels) * 2 < self.width * self.height:
            return True, None
        self.shown, self.pixels = self.pixels, None
        return True, self._render()

    def _render(self):
        colours = (_PALETTE[self.backdrop], *_PALETTE[1:])
        return b''.join(colours[byte & 15] + colours[byte >> 4] for byte in self.shown)

    def _command(self, value):
        """Collect one STX, hex, ETX frame; 01 02 .. 01 opens a full-screen transfer."""
        if value == 2:
            self.command = bytearray()
        elif value == 3 and self.command is not None:
            command, self.command = self.command, None
            if command[:4] == b'0102':
                self.pixels = bytearray() if command[6:8] == b'01' else None
            elif command.startswith(self.backdrop_write) and len(command) == 18:
                backdrop = b'0123456789ABCDEF'.find(command[15:16])
                if backdrop >= 0 and backdrop != self.backdrop:
                    self.backdrop = backdrop
                    return self._render() if self.shown else None
        elif self.command is not None and len(self.command) < 512:
            self.command.append(value)
        return None
