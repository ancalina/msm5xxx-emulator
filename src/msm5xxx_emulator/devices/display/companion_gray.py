"""Four-bit frames that a companion processor receives between framed commands."""


class CompanionGray:
    geometry_source = 'runtime:companion-gray4'
    protocol = 'companion-gray4'
    disable_fast = True

    def __init__(self, width, height, base, command_port, data_port):
        self.width, self.height = width, height
        self.port, self.command_port, self.data_port = base, command_port, data_port
        self.command = None
        self.pixels = None

    def write(self, address, size, value):
        if address == self.command_port:
            self._command(value >> 8 if size == 2 else 0)
            return True, None
        if address != self.data_port:
            return self.port <= address < self.port + 0x40, None
        if self.pixels is None or size != 2:
            return True, None
        self.pixels.append(value & 255)
        if len(self.pixels) * 2 < self.width * self.height:
            return True, None
        pixels, self.pixels = self.pixels, None
        # shortcut: neutral linear greys, 0 is light; use the panel's curve once measured.
        return True, b''.join(bytes((255 - (byte & 15) * 17,)) * 3 + bytes((255 - (byte >> 4) * 17,)) * 3
                              for byte in pixels)

    def _command(self, value):
        """Collect one STX, hex, ETX frame; 01 02 .. 01 opens a full-screen transfer."""
        if value == 2:
            self.command = bytearray()
        elif value == 3 and self.command is not None:
            command, self.command = self.command, None
            if command[:4] == b'0102':
                self.pixels = bytearray() if command[6:8] == b'01' else None
        elif self.command is not None and len(self.command) < 512:
            self.command.append(value)
