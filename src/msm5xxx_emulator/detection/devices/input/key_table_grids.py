"""Data-only keypad grid candidates; these are never runtime evidence."""
from dataclasses import dataclass, replace
from functools import lru_cache


def dmss_key_name(code):
    """Name standard DMSS event codes without inferring vendor meanings."""
    if type(code) is not int or not 0 <= code <= 0xffff:
        raise ValueError('key code must be a 16-bit unsigned integer')
    if ord('0') <= code <= ord('9'):
        return chr(code)
    names = {0x2a: '*', 0x23: '#', 0x50: 'send', 0x51: 'end', 0x52: 'clear',
             0x54: 'up', 0x55: 'down', 0x5b: 'menu', 0x65: 'left', 0x66: 'right'}
    return names.get(code, f'vendor-0x{code:02x}' if code <= 0xff else f'vendor-0x{code:04x}')


@dataclass(frozen=True)
class GridCandidate:
    address: int
    rows: int
    columns: int
    width: int
    stride: int
    column_major: bool
    codes: tuple[int, ...]
    runtime_address: int | None = None
    geometry_source: str = 'grid'
    isa: str | None = None
    encoding: str = 'unverified'

    @property
    def names(self):
        if self.encoding == 'dmss-ascii':
            return tuple(dmss_key_name(code) for code in self.codes)
        return tuple(f'vendor-0x{code:0{self.width * 2}x}' for code in self.codes)


@lru_cache(maxsize=2)
def _grid_shapes(width):
    shapes = []
    for rows in range(4, 9):
        for columns in range(3, 9):
            for column_major in (False, True):
                outer, inner = ((columns, rows) if column_major else (rows, columns))
                # shortcut: padding is at most eight cells; widen for a proved larger stride.
                for stride in range(inner * width, (inner + 8) * width + 1):
                    offsets = tuple(o * stride + i * width for o in range(outer) for i in range(inner))
                    shapes.append((rows, columns, column_major, stride, offsets,
                                   sum(1 << offset for offset in offsets), offsets[-1] + width))
    return tuple(shapes)


def _grid_addresses(image, wanted, width):
    words = tuple(code.to_bytes(width, 'little') for code in sorted(wanted))
    seen = bytearray(len(image))
    at = image.find(words[0])
    while at >= 0:
        lo, hi = max(0, at - 128 * width), min(len(image), at + 129 * width)
        bitsets = []
        for word in words:
            position, bits = image.find(word, lo, hi), 0
            while position >= 0:
                bits |= 1 << (position - lo)
                position = image.find(word, position + 1, hi)
            if not bits:
                break
            bitsets.append(bits)
        if len(bitsets) == 10:
            for rows, columns, column_major, stride, offsets, mask, size in _grid_shapes(width):
                for offset in offsets:
                    start = at - offset
                    if start < lo or start + size > len(image) or seen[start]:
                        continue
                    grid_mask = mask << (start - lo)
                    if not all(grid_mask & bits for bits in bitsets):
                        continue
                    values = tuple(int.from_bytes(image[start + offset:start + offset + width], 'little')
                                   for offset in offsets)
                    codes = (values if column_major else
                             tuple(values[r * columns + c] for c in range(columns) for r in range(rows)))
                    seen[start] = 1
                    encoding = 'dmss-ascii' if wanted == frozenset(range(0x30, 0x3a)) else 'unverified'
                    yield GridCandidate(start, rows, columns, width, stride, column_major, codes, encoding=encoding)
        at = image.find(words[0], at + 1)


def find_grids(image, digits, width=1, *, addresses_only=False):
    """Find bounded grids containing every supplied digit code.

    The caller supplies an independently established encoding. Results can
    overlap, may repeat and are not evidence that any shape is used by code.
    Cells are returned column by column, regardless of storage order. When
    addresses_only is true, yield only the first candidate at each address.
    """
    if (not isinstance(image, bytes) or type(width) is not int or width not in (1, 2)
            or not isinstance(digits, (tuple, list, set, frozenset))
            or any(type(code) is not int or not 0 <= code < 1 << (8 * width)
                   for code in digits) or len(set(digits)) != 10):
        return
    wanted = frozenset(digits)
    if addresses_only:
        yield from _grid_addresses(image, wanted, width)
        return
    digit_bits = {code: 1 << index for index, code in enumerate(wanted)}
    anchor = min(wanted).to_bytes(width, 'little')
    at = image.find(anchor)
    while at >= 0:
        # No supported shape spans more than 128 cells in either direction.
        lo, hi = max(0, at - 128 * width), min(len(image), at + 129 * width)
        if any(image.find(code.to_bytes(width, 'little'), lo, hi) < 0 for code in wanted):
            at = image.find(anchor, at + 1)
            continue
        for rows in range(4, 9):
            for columns in range(3, 9):
                for column_major in (False, True):
                    outer, inner = ((columns, rows) if column_major else (rows, columns))
                    # shortcut: padding is at most eight cells; widen when a
                    # source-proved table uses a larger stride.
                    for stride in range(inner * width, (inner + 8) * width + 1):
                        for index in range(outer * inner):
                            start = at - (index // inner * stride + index % inner * width)
                            end = start + (outer - 1) * stride + inner * width
                            if start < 0 or end > len(image):
                                continue
                            mask = 0
                            for o in range(outer):
                                for i in range(inner):
                                    position = start + o * stride + i * width
                                    code = image[position] if width == 1 else image[position] | image[position + 1] << 8
                                    mask |= digit_bits.get(code, 0)
                            if mask != 0x3ff:
                                continue
                            values = tuple(image[start + o * stride + i * width] if width == 1 else
                                           image[start + o * stride + i * width] |
                                           image[start + o * stride + i * width + 1] << 8
                                           for o in range(outer) for i in range(inner))
                            codes = (values if column_major else
                                     tuple(values[r * columns + c] for c in range(columns) for r in range(rows)))
                            encoding = 'dmss-ascii' if wanted == frozenset(range(0x30, 0x3a)) else 'unverified'
                            yield GridCandidate(start, rows, columns, width, stride, column_major, codes, encoding=encoding)
        at = image.find(anchor, at + 1)


def find_consecutive_halfword_grids(image, *, addresses_only=False):
    """Find data-only halfword grids with a non-ASCII consecutive alphabet."""
    if not isinstance(image, bytes):
        return
    seen = bytearray(len(image)) if addresses_only else None
    # Adjacent windows overlap by the largest supported grid span; each start
    # belongs to one 128-byte window, including unaligned halfwords.
    for start in range(0, len(image), 128):
        block = image[start:min(len(image), start + 384)]
        values = {block[i] | block[i + 1] << 8 for i in range(len(block) - 1)}
        for first in values:
            if first == ord('0') or first > 0xffff - 9:
                continue
            if not all(first + i in values for i in range(1, 10)):
                continue
            for grid in find_grids(block, tuple(range(first, first + 10)), 2,
                                   addresses_only=addresses_only):
                address = start + grid.address
                if grid.address >= 128 or (seen is not None and seen[address]):
                    continue
                if seen is not None:
                    seen[address] = 1
                yield replace(grid, address=address, encoding='consecutive-halfword-unverified')
