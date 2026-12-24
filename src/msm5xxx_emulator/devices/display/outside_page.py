"""Monochrome page memory of the small panel on the outside of a handset."""


class OutsidePage:
    def __init__(self, port, columns, pages, column_origin=0):
        if (any(type(value) is not int for value in (columns, pages, column_origin)) or column_origin < 0
                or not (0 < pages <= 8 and 0 < columns <= 132 - column_origin)):
            raise ValueError('invalid page panel dimensions')
        self.port, self.columns, self.pages, self.column_origin = port, columns, pages, column_origin
        self.memory = bytearray(columns * pages)
        self.page = self.column = 0
        self.dirty, self.sequence = False, 0

    def write(self, address, value):
        if address != self.port:
            column = self.column - self.column_origin
            if self.page < self.pages and 0 <= column < self.columns:
                self.memory[self.page * self.columns + column] = value
                self.dirty = True
            self.column = min(self.column + 1, 131)
        elif value & 0xf0 == 0xb0:
            self.page = value & 15
        elif value & 0xf0 == 0x10:
            self.column = self.column & 15 | (value & 15) << 4
        elif value & 0xf0 == 0:
            self.column = self.column & 0xf0 | value

    def snapshot(self, width, height, cell, detection):
        """Describe the upright picture; cell(x, y) names the column and the dot row of a pixel."""
        if self.dirty:
            self.dirty = False
            self.sequence += 1
        cells = (cell(x, y) for y in range(height) for x in range(width))
        frame = b''.join(b'\0\0\0' if self.memory[row // 8 * self.columns + column] >> row % 8 & 1 else b'\xff\xff\xff'
                         for column, row in cells)
        return {'width': width, 'height': height, 'frame': frame,
                'qualified': bool(self.sequence), 'enabled': None, 'column_offset': None,
                'rejection': None, 'port': self.port, 'sequence': self.sequence, 'detection': detection}
