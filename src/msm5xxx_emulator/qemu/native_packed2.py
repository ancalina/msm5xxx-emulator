"""Optional C11 Packed2 observer and exact Python/native state handoff.

This is an observer backend, not permission to omit the other LCD consumers.
The caller selects it only after the existing source admission has succeeded.
Set MSM5XXX_DISPLAY_PACKED2_LIB to a prebuilt library or pass its path explicitly;
there is no runtime compilation and importing this module does not load a DLL.
"""
from __future__ import annotations

import ctypes as C
from functools import lru_cache
import os
import struct
import weakref

from ..devices.display.packed2_panel import Packed2Panel

PORT = 0x02000000
RGB_BYTES = 128 * 160 * 3
STATE_BYTES = 336 + RGB_BYTES * 2
_HEADER = struct.Struct('<4sIQ15I')
_STATUS = struct.Struct('<QIIIiII')
_RECORD = struct.Struct('<BB2xIII')
_BLACK = bytes(RGB_BYTES)
_REJECTIONS = ('', 'unsupported-transfer', 'malformed-packet',
               'unsupported-initialization', 'unsupported-display-control',
               'invalid-packed-address', 'unqualified-page-sequence',
               'data-without-address', 'packed-row-overflow',
               'unsupported-command', 'incomplete-full-page')
_OBSERVATIONS = ('awaiting-initialization', 'awaiting-ordered-full-pages',
                 'complete-packed2-update')


def python_state(panel: Packed2Panel) -> bytes:
    """Encode every retained Python field, including a split packet/page."""
    optional = lambda value: 0xffffffff if value is None else int(value)
    header = _HEADER.pack(
        b'P2S1', 1, panel.sequence, panel.port, panel.qualified,
        _REJECTIONS.index(panel.rejection), _OBSERVATIONS.index(panel.observation),
        len(panel._packet), sum(1 << item for item in panel._init),
        optional(panel._sleeping), optional(panel._display_enabled),
        panel._write_mask, panel._preamble, panel._next_page,
        optional(panel._page), optional(panel._x), len(panel._words),
        panel._committed,
    )
    packet = bytes(panel._packet).ljust(4, b'\0')
    words = struct.pack('<128H', *(panel._words + [0] * (128 - len(panel._words))))
    if len(panel._base) != RGB_BYTES or len(panel.frame) != RGB_BYTES:
        raise ValueError('packed2 state has inconsistent frame size')
    return header + packet + words + bytes(panel._base) + panel.frame


def _restore_python(panel: Packed2Panel, state: bytes) -> None:
    # Called only with a state already validated/exported by the native core.
    (_, _, sequence, port, qualified, rejection, observation, packet_count,
     init_mask, sleeping, enabled, mask, preamble, next_page, page, x,
     word_count, committed) = _HEADER.unpack_from(state)
    optional = lambda value: None if value == 0xffffffff else bool(value)
    panel.sequence, panel.port = sequence, port
    panel.qualified = bool(qualified)
    panel.rejection = _REJECTIONS[rejection]
    panel.observation = _OBSERVATIONS[observation]
    panel._packet = list(state[76:76 + packet_count])
    panel._init = {bit for bit in (3, 13, 14) if init_mask & (1 << bit)}
    panel._sleeping, panel._display_enabled = optional(sleeping), optional(enabled)
    panel._write_mask, panel._preamble, panel._next_page = mask, preamble, next_page
    panel._page = None if page == 0xffffffff else page
    panel._x = None if x == 0xffffffff else x
    panel._words = list(struct.unpack_from(f'<{word_count}H', state, 80))
    panel._committed = committed
    panel._base = bytearray(state[336:336 + RGB_BYTES])
    panel.frame = state[336 + RGB_BYTES:]


@lru_cache(maxsize=4)
def _library(path: str):
    lib = C.CDLL(path)
    specs = {
        'new': ([C.c_uint32], C.c_void_p),
        'free': ([C.c_void_p], None),
        'reset': ([C.c_void_p], None),
        'write': ([C.c_void_p, C.c_uint32, C.c_uint, C.c_uint32], C.c_bool),
        'flush': ([C.c_void_p], None),
        'status': ([C.c_void_p, C.c_void_p], None),
        'frame': ([C.c_void_p], C.c_void_p),
        'export': ([C.c_void_p, C.c_void_p, C.c_size_t], C.c_bool),
        'import': ([C.c_void_p, C.c_void_p, C.c_size_t], C.c_bool),
        'observe': ([C.c_void_p, C.c_void_p, C.c_size_t], None),
        'consume': ([C.c_void_p, C.c_void_p, C.c_size_t], C.c_size_t),
    }
    for name, (args, result) in specs.items():
        function = getattr(lib, 'msm5xxx_packed2_' + name)
        function.argtypes, function.restype = args, result
    return lib


class NativeDisplayMismatch(AssertionError):
    """First mismatch from the optional per-operation Python shadow."""


class NativePacked2Panel:
    width, height = 128, 160

    def __init__(self, port: int, library: str | os.PathLike | None = None,
                 *, verify: bool = False):
        if port != PORT:
            raise ValueError('unsupported packed2 port')
        path = library or os.environ.get('MSM5XXX_DISPLAY_PACKED2_LIB')
        if not path:
            raise OSError('MSM5XXX_DISPLAY_PACKED2_LIB is not configured')
        self._lib = _library(os.fspath(path))
        self._state = self._lib.msm5xxx_packed2_new(port)
        if not self._state:
            raise MemoryError('cannot allocate native packed2 state')
        self._finalizer = weakref.finalize(self, self._lib.msm5xxx_packed2_free,
                                          self._state)
        self.port = port
        self._status_buffer = C.create_string_buffer(32)
        self._cached_info = None
        self._frame_sequence = -1
        self._cached_frame = b''
        self._shadow = Packed2Panel(port) if verify else None
        self._operation = 0

    def close(self) -> None:
        self._finalizer()
        self._state = None

    def _pointer(self):
        if self._state is None:
            raise RuntimeError('native packed2 panel is closed')
        return self._state

    def _info(self):
        self._pointer()
        if self._cached_info is None:
            self._lib.msm5xxx_packed2_status(self._pointer(), self._status_buffer)
            self._cached_info = _STATUS.unpack(self._status_buffer.raw)
        return self._cached_info

    sequence = property(lambda self: self._info()[0])
    qualified = property(lambda self: bool(self._info()[1]))
    rejection = property(lambda self: _REJECTIONS[self._info()[2]])
    observation = property(lambda self: _OBSERVATIONS[self._info()[3]])

    @property
    def frame(self) -> bytes:
        sequence = self.sequence
        if sequence != self._frame_sequence:
            self._cached_frame = C.string_at(
                self._lib.msm5xxx_packed2_frame(self._pointer()), RGB_BYTES)
            self._frame_sequence = sequence
        return self._cached_frame

    def _changed(self, operation: str) -> None:
        self._cached_info = None
        self._operation += 1
        if self._shadow is not None:
            expected, actual = self._shadow.snapshot(), self.snapshot()
            for key in expected:
                if expected[key] == actual[key]:
                    continue
                detail = f'{key}: {expected[key]!r} != {actual[key]!r}'
                if key == 'frame':
                    index = next(i for i, pair in enumerate(zip(expected[key], actual[key]))
                                 if pair[0] != pair[1])
                    detail = (f'RGB byte {index} (x={(index // 3) % 128}, '
                              f'y={index // 384}, channel={index % 3}): '
                              f'{expected[key][index]} != {actual[key][index]}')
                raise NativeDisplayMismatch(
                    f'packed2 operation {self._operation} {operation}: {detail}')

    def write(self, address: int, size: int, value: int) -> None:
        # Python accepts arbitrary integers; native trace records contain u32.
        # Preserve rejection/foreign-address behavior before the ctypes cast.
        if 0 <= address <= 0xffffffff:
            self._lib.msm5xxx_packed2_write(
                self._pointer(), address, 1 if size == 1 else 0,
                value if 0 <= value <= 255 else 256)
        if self._shadow is not None:
            self._shadow.write(address, size, value)
        self._changed(f'write({address:#x}, {size}, {value:#x})')

    def flush(self) -> None:
        self._lib.msm5xxx_packed2_flush(self._pointer())
        if self._shadow is not None:
            self._shadow.flush()
        self._changed('flush')

    def reset(self) -> None:
        self._lib.msm5xxx_packed2_reset(self._pointer())
        if self._shadow is not None:
            self._shadow.reset()
        self._changed('reset')

    def snapshot(self) -> dict:
        seq, qualified, rejection, observation, enabled, port, _ = self._info()
        return dict(width=128, height=160,
                    frame=_BLACK if enabled == 0 else self.frame,
                    qualified=bool(qualified),
                    enabled=None if enabled == -1 else bool(enabled), port=port,
                    rejection=_REJECTIONS[rejection],
                    observation=_OBSERVATIONS[observation], sequence=seq)

    def observe_records(self, records: bytes | bytearray | memoryview) -> None:
        """Observe complete trace records, preserving TELEMETRY flush points."""
        if len(records) % 16:
            raise ValueError('packed2 input contains a partial record')
        if self._shadow is not None:
            for kind, size, address, value, _ in _RECORD.iter_unpack(records):
                if kind == 1:
                    self.write(address, size, value)
                elif kind == 2:
                    self.flush()
        else:
            data = bytes(records)
            self._lib.msm5xxx_packed2_observe(self._pointer(), data, len(data))
            self._changed('observe_records')

    def export_state(self) -> bytes:
        buffer = C.create_string_buffer(STATE_BYTES)
        if not self._lib.msm5xxx_packed2_export(self._pointer(), buffer, STATE_BYTES):
            raise RuntimeError('native packed2 export failed')
        return buffer.raw

    def import_state(self, state: bytes) -> None:
        state = bytes(state)
        if not self._lib.msm5xxx_packed2_import(self._pointer(), state, len(state)):
            raise ValueError('invalid native packed2 state')
        self._frame_sequence = -1
        if self._shadow is not None:
            _restore_python(self._shadow, self.export_state())
        self._changed('import_state')

    @classmethod
    def from_python(cls, panel: Packed2Panel, library=None, *, verify=False):
        result = cls(panel.port, library, verify=verify)
        try:
            result.import_state(python_state(panel))
        except BaseException:
            result.close()
            raise
        return result

    def to_python(self, panel: Packed2Panel | None = None) -> Packed2Panel:
        """Return ownership with packet, GRAM, counters and rejection intact."""
        if panel is None:
            panel = Packed2Panel(self.port)
        _restore_python(panel, self.export_state())
        return panel
