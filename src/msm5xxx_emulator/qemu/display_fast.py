"""Explicit state handoff for already-admitted native pixel runs.

The pure C core also runs inside QEMU. Loading a shared library here is for
offline differential replay; live mode uses the same seed/result wire ABI.
Neither mode guesses a protocol or changes source admission.
"""
from __future__ import annotations

import ctypes
import copy
import os
import struct
import zlib

from ..devices.display.page_panel import PagePanel

_SEED = struct.Struct('<24I')
_RESULT = struct.Struct('<32I')
MAX_MESSAGE = 4 * 1024 * 1024
CHECKPOINT, RESULT = 0xE0, 0xE1


def seed_for(decoder):
    """Only the existing router can authorize a run. None means Python owns it."""
    fast = getattr(decoder, '_lcd_fast_write', None)
    if fast is None:
        return None
    port, size, write = fast
    name = getattr(write, '__name__', '')
    if getattr(write, '__self__', None) is not decoder:
        return None
    audio = getattr(decoder, 'audio_transport', None)
    if (audio is not None and audio.static_status == 'accepted' and size == 1
            and audio.base <= port <= audio.base + audio.data_offset):
        return None
    # Existing source-specific coordinate/probe bookkeeping remains in Python.
    if getattr(decoder, '_lcd_source_packed_cursor', False):
        return None
    width, height = ((96, 64) if name == '_lcd_fast_secondary_data' else
                     (decoder.config.width, decoder.config.height))
    if not (0 < width <= 1024 and 0 < height <= 1024
            and width * height <= 262144):
        return None
    f = [0x3144354D, 1, 0, port, size, width, height] + [0] * 17
    body = b''
    if name == '_lcd_page_feed_data':
        bpp, page = decoder._lcd_page_bits_per_pixel, decoder._lcd_page_current
        if (not decoder._lcd_page_qualified
                or not decoder._lcd_page_column_ready
                or not decoder._lcd_page_geometry_rendered
                or decoder._lcd_page_source_profile
                or bpp not in (1, 2) or width * bpp > 256 or height % 8
                or not 0 <= page < min(16, height // 8)
                or (width, height) != (decoder._lcd_page_width, decoder._lcd_page_height)
                or not 0 <= decoder._lcd_page_column < 0x7FFFFFFF
                or not 0 <= decoder._lcd_page_data_count < 0x7FFFFFFF):
            return None
        f[2] = 1
        f[7:11] = [page, decoder._lcd_page_column,
                   decoder._lcd_page_data_count, int(decoder._lcd_page_dirty)]
        f[20] = bpp
        start = page * width * 24
        body = (bytes(decoder._lcd_page_ram[page * 256:(page + 1) * 256])
                + bytes(decoder.framebuffer[start:start + width * 24]))
    elif name == '_lcd_fast_secondary_data':
        panel = decoder._lcd_secondary_panel
        if (type(panel) is not PagePanel or not panel.committed
                or panel.rejection is not None or getattr(panel, 'source_profile', None) is not None
                or getattr(panel.write, '__func__', None) is not PagePanel.write
                or getattr(panel.flush, '__func__', None) is not PagePanel.flush
                or size not in (1, 2) or port != panel.port + panel.data_offset
                or panel.bias is None or not 0 <= panel.bias <= 160
                or not 0 <= panel.page < 8
                or panel.column is None or not 0 <= panel.column < 256
                or not 0 <= panel.count < 0x7FFFFFFF
                or len(panel.ram) != 2048 or len(panel.frame) != 96 * 64 * 3):
            return None
        f[2] = 4
        f[7:11] = [panel.page, panel.column, panel.count, int(panel.dirty)]
        f[16], f[20] = panel.bias, 1
        # flush() renders every page, including pending writes on another page.
        # shortcut: full secondary state costs more for short runs; use deltas
        # when live measurements justify preserving all dirty pages that way.
        body = bytes(panel.ram) + panel.frame
    elif name == '_lcd_fast_parallel_data':
        if (decoder._lcd_protocol != 'parallel-2' or size != 2
                or port != 0x02800002
                or decoder.config.display_geometry_source == 'runtime:shifted-pair-fifo-rgb565'):
            return None
        f[7:11] = [*decoder._lcd_x, *decoder._lcd_y]
        if not all(0 <= n <= 255 for n in f[7:11]):
            return None
        if f[7] > f[8] or f[9] > f[10]:
            return None
        if decoder._lcd_command == 0x22 and decoder._lcd_gram_addressed:
            f[2] = 2
            f[11:13] = decoder._lcd_gram_cursor
            f[13] = int(decoder._lcd_entry_column_major)
            f[22] = int(decoder._lcd_gram_dirty)
        elif decoder._lcd_command in (0x22, 0x2C, 0x3C, 0x5C) and decoder._lcd_expected:
            f[2] = 3
            f[11:13] = decoder._lcd_direct_cursor
            f[13] = int(decoder._lcd_direct_column_major or decoder._lcd_entry_column_major)
            f[14:16] = decoder._lcd_direct_window
            f[16:18] = decoder._lcd_direct_origin
            f[18:21] = [decoder._lcd_expected, decoder._lcd_streamed, decoder._lcd_command]
            shift = decoder._lcd_direct_rgb444_shift
            f[21] = 0xFFFFFFFF if shift is None else shift
        else:
            return None
    else:
        return None
    if not all(isinstance(v, int) and 0 <= v <= 0xFFFFFFFF for v in f):
        return None
    return _SEED.pack(*f) + body


def apply_result(decoder, payload, seed):
    """Validate the entire packet before changing counters or mutable pixels."""
    if len(payload) < _RESULT.size or len(payload) > MAX_MESSAGE:
        raise ValueError('native display result length')
    f = _RESULT.unpack_from(payload)
    original = _SEED.unpack_from(seed)
    if (f[0] != 0x3152354D or f[1] != 1 or f[25] or f[26] & ~3
            or any(f[29:32]) or f[23] or len(payload) != 128 + f[28]
            or not 0 < f[24] <= 0x7FFFFFFF):
        raise ValueError('native display result header')
    mutable = {0, 8, 9, 10} if f[2] in (1, 4) else {0, 11, 12, 18, 19, 22}
    if any(f[i] != original[i] for i in range(24) if i not in mutable):
        raise ValueError('native display state ownership')
    if f[2] != 4 and (decoder.config.width, decoder.config.height) != (f[5], f[6]):
        raise ValueError('native display geometry changed')
    patches = []
    if f[2] == 1:
        if (f[27] or f[26] & 1 or f[28] != 256 + f[5] * 24
                or f[8] != original[8] + f[24]
                or f[9] != original[9] + f[24] or f[10] > 1
                or (original[10] and not f[10])):
            raise ValueError('native display page result')
    elif f[2] == 4:
        panel = decoder._lcd_secondary_panel
        if (type(panel) is not PagePanel or not panel.committed
                or panel.rejection is not None or getattr(panel, 'source_profile', None) is not None
                or panel.port + panel.data_offset != f[3] or panel.bias != f[16]
                or panel.page != f[7] or panel.column != original[8]
                or panel.count != original[9] or panel.dirty != bool(original[10])
                or (f[5], f[6], f[20]) != (96, 64, 1)
                or f[27] or f[26] & 1 or f[28] != 2048 + 96 * 64 * 3
                or f[8] != original[8] + f[24] or f[8] > 256
                or f[9] != original[9] + f[24] or f[10] != 1):
            raise ValueError('native display secondary result')
    elif f[2] in (2, 3):
        if f[26] & 2 or f[22] > 1 or f[11] > 0x7FFFFFFF or f[12] > 0x7FFFFFFF:
            raise ValueError('native display cursor result')
        if f[2] == 2 and (f[26] or f[18:20] != original[18:20] or not f[22]):
            raise ValueError('native display GRAM result')
        if f[2] == 3:
            if (f[19] != original[19] + f[24]
                    or f[19] > original[18]
                    or bool(f[26] & 1) != (f[19] == original[18])
                    or f[18] != (0 if f[26] & 1 else original[18])):
                raise ValueError('native display publication result')
        pos, end = 128, 0
        for _ in range(f[27]):
            if pos + 8 > len(payload):
                raise ValueError('native display span header')
            first, count = struct.unpack_from('<II', payload, pos)
            pos += 8
            if (not count or first < end or first + count > f[5] * f[6]
                    or pos + count * 3 > len(payload)):
                raise ValueError('native display span bounds')
            patches.append((first * 3, payload[pos:pos + count * 3]))
            pos += count * 3
            end = first + count
        if pos != len(payload) or not patches:
            raise ValueError('native display span length')
    else:
        raise ValueError('native display mode')
    decoder.lcd_writes += f[24]
    decoder.lcd_port_writes[(f[3], f[4])] += f[24]
    if f[2] == 1:
        page = f[7]
        decoder._lcd_page_ram[page * 256:(page + 1) * 256] = payload[128:384]
        decoder._lcd_page_column, decoder._lcd_page_data_count = f[8:10]
        decoder._lcd_page_dirty = bool(f[10])
        # A page is published by the original command/telemetry flush, never
        # by packet receipt. A following raw write invalidates this render.
        decoder._lcd_native_page_row = (
            page, f[5], f[6], f[9], payload[384:], bool(f[26] & 2))
    elif f[2] == 4:
        with decoder._display_lock:
            panel.ram[:] = payload[128:2176]
            panel.column, panel.count, panel.dirty = f[8], f[9], True
            # Keep publication, power and counters with the existing flush.
            # Exact RAM comparison also protects against external RAM edits.
            panel._native_frame = (panel.bias, payload[128:2176], payload[2176:])
    else:
        for offset, pixels in patches:
            decoder.framebuffer[offset:offset + len(pixels)] = pixels
        if f[2] == 2:
            decoder._lcd_gram_cursor[:] = f[11:13]
            decoder._lcd_gram_dirty = bool(f[22])
        else:
            decoder._lcd_direct_cursor = list(f[11:13])
            decoder._lcd_expected, decoder._lcd_streamed = f[18:20]
            if f[26] & 1:
                decoder._publish_frame()
    return f[24]


class LocalDisplayFast:
    """Offline execution of the QEMU C core, in one FFI call per pixel run."""
    def __init__(self, path=None, *, verify=None):
        self.lib = ctypes.CDLL(path or os.environ['MSM5XXX_DISPLAY_FAST_LIB'])
        self.lib.msm5xxx_display_fast_new.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.lib.msm5xxx_display_fast_new.restype = ctypes.c_void_p
        self.lib.msm5xxx_display_fast_consume.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        self.lib.msm5xxx_display_fast_consume.restype = ctypes.c_size_t
        self.lib.msm5xxx_display_fast_result.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        self.lib.msm5xxx_display_fast_result.restype = ctypes.c_size_t
        self.lib.msm5xxx_display_fast_free.argtypes = [ctypes.c_void_p]
        self.lib.msm5xxx_display_fast_free.restype = None
        self.records = self.runs = self.seed_bytes = self.result_bytes = 0
        self.verify = (os.environ.get('MSM5XXX_DISPLAY_FAST_VERIFY') == '1'
                       if verify is None else verify)
        self.logical_records = 0

    @staticmethod
    def shadow(decoder):
        clone = copy.copy(decoder)
        for name in ('framebuffer', '_lcd_page_ram', '_lcd_gram_cursor',
                     '_lcd_direct_cursor', 'lcd_port_writes'):
            setattr(clone, name, copy.copy(getattr(decoder, name)))
        panel = getattr(decoder, '_lcd_secondary_panel', None)
        if type(panel) is PagePanel:
            clone._lcd_secondary_panel = copy.copy(panel)
            clone._lcd_secondary_panel.ram = panel.ram.copy()
            clone._lcd_secondary_panel.pending = panel.pending.copy()
        port, size, write = decoder._lcd_fast_write
        clone._lcd_fast_write = (port, size, getattr(clone, write.__name__))
        return clone

    def check(self, reference, candidate, end_record):
        for name in ('frame_sequence', 'firmware_frame_sequence', 'lcd_writes',
                     'lcd_port_writes', 'display_frame', 'framebuffer',
                     '_lcd_protocol', '_lcd_frame_protocol', '_lcd_page_ram',
                     '_lcd_page_column', '_lcd_page_data_count', '_lcd_page_dirty',
                     '_lcd_gram_cursor', '_lcd_gram_dirty', '_lcd_direct_cursor',
                     '_lcd_expected', '_lcd_streamed'):
            a, b = getattr(reference, name), getattr(candidate, name)
            if a != b:
                detail = ''
                if isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray)):
                    index = next((i for i, (x,y) in enumerate(zip(a,b)) if x != y), min(len(a),len(b)))
                    detail = f', first differing byte {index}'
                raise RuntimeError(f'native display mismatch at logical record {end_record}: {name}{detail}')
        if reference.display_snapshot() != candidate.display_snapshot():
            raise RuntimeError(f'native display snapshot mismatch at logical record {end_record}')
        a, b = getattr(reference, '_lcd_secondary_panel', None), getattr(candidate, '_lcd_secondary_panel', None)
        if type(a) is PagePanel and type(b) is PagePanel:
            for name in ('ram', 'page', 'high', 'column', 'start', 'count', 'last_row',
                         'bias', 'committed', 'enabled', 'argument', 'dirty', 'frame',
                         'rejection', 'sequence', 'pending'):
                if getattr(a, name) != getattr(b, name):
                    raise RuntimeError(f'native display mismatch at logical record {end_record}: secondary.{name}')
            if reference.secondary_display_snapshot() != candidate.secondary_display_snapshot():
                raise RuntimeError(f'native secondary snapshot mismatch at logical record {end_record}')

    def consume(self, decoder, records):
        seed = seed_for(decoder)
        if seed is None:
            return 0
        state = self.lib.msm5xxx_display_fast_new(seed, len(seed))
        if not state:
            return 0
        try:
            data = bytes(records)
            used = self.lib.msm5xxx_display_fast_consume(state, data, len(data))
            if not used:
                return 0
            length = self.lib.msm5xxx_display_fast_result(state, None, 0)
            if length > MAX_MESSAGE:
                raise ValueError('native display result exceeds cap')
            result = ctypes.create_string_buffer(length)
            if self.lib.msm5xxx_display_fast_result(state, result, length) != length:
                raise ValueError('native display result serialization')
            reference = self.shadow(decoder) if self.verify else None
            if reference is not None:
                for _kind, size, _reserved, address, value, _tail in struct.iter_unpack('<BBHIII', data[:used]):
                    reference._lcd_write(reference.uc, 0, address, size, value, None)
            apply_result(decoder, result.raw, seed)
            if reference is not None:
                self.check(reference, decoder, self.logical_records + used // 16)
            self.records += used // 16
            self.runs += 1
            self.seed_bytes += len(seed)
            self.result_bytes += length
            return used
        finally:
            self.lib.msm5xxx_display_fast_free(state)

    def replay(self, transport, records):
        offset = 0
        decoder = transport.decoder
        write, uc = decoder._lcd_write, decoder.uc
        while offset < len(records):
            # Keep the original iter_unpack fast path for unowned traffic.
            # Restart its C iterator only when a native run consumed a prefix.
            for kind, size, _reserved, address, value, _tail in struct.iter_unpack('<BBHIII', records[offset:]):
                if kind == 1:
                    fast = getattr(decoder, '_lcd_fast_write', None)
                    if fast is not None and fast[0] == address and fast[1] == size:
                        used = self.consume(decoder, records[offset:])
                        if used:
                            offset += used
                            self.logical_records += used // 16
                            break
                    write(uc, 0, address, size, value, None)
                else:
                    transport._replay_record(bytes(records[offset:offset + 16]))
                offset += 16
                self.logical_records += 1
            else:
                return


class NativeDisplayWire:
    """Incremental LCD stream framing; other channels keep the legacy format."""
    def __init__(self, transport):
        self.transport = transport
        self.seeds = {}
        self.results = self.records = 0
        self.seed_wire_bytes = self.result_wire_bytes = 0
        self.seed_decoded_bytes = self.result_decoded_bytes = 0

    def feed(self, pending):
        used = 0
        while len(pending) - used >= 16:
            kind = pending[used]
            if kind == RESULT:
                kind, version, reserved, length, anchor, padding = struct.unpack_from('<BBHIII', pending, used)
                if (version not in (1, 2) or reserved or not 1 <= length <= MAX_MESSAGE
                        or (version == 1 and (padding or length < 128))
                        or (version == 2 and not 128 <= padding <= MAX_MESSAGE)):
                    raise ValueError('native display envelope')
                total = 16 + ((length + 15) & ~15)
                if len(pending) - used < total:
                    break
                seed = self.seeds.pop(anchor, None)
                if seed is None or any(pending[used + 16 + length:used + total]):
                    raise ValueError('native display stale result or padding')
                payload = bytes(pending[used + 16:used + 16 + length])
                if version == 2:
                    decoder = zlib.decompressobj()
                    payload = decoder.decompress(payload, padding + 1)
                    if (len(payload) != padding or not decoder.eof
                            or decoder.unconsumed_tail or decoder.unused_data):
                        raise ValueError('native display compressed length or trailing data')
                self.records += apply_result(self.transport.decoder, payload, seed)
                self.results += 1
                self.result_wire_bytes += total
                self.result_decoded_bytes += len(payload)
                used += total
            elif kind == CHECKPOINT:
                kind, version, reserved, anchor, a, b = struct.unpack_from('<BBHIII', pending, used)
                if version != 1 or reserved or a & ~1 or b:
                    raise ValueError('native display checkpoint')
                self.seeds.clear()
                seed = seed_for(self.transport.decoder)
                if seed is not None:
                    self.seeds[anchor] = seed
                    packed = zlib.compress(seed, 1) if a & 1 else seed
                    if len(packed) + 64 < len(seed):
                        message = struct.pack('<4sIII', b'M5Z1', len(packed), anchor, len(seed)) + packed
                    else:
                        message = struct.pack('<4sIII', b'M5H1', len(seed), anchor, 0) + seed
                    self.transport.lcd_socket.sendall(message)
                    self.seed_wire_bytes += len(message)
                    self.seed_decoded_bytes += len(seed)
                used += 16
            else:
                end = used + 16
                while len(pending) - end >= 16 and pending[end] not in (RESULT, CHECKPOINT):
                    end += 16
                # Retain the transport's bounded GIL ownership and yield checks.
                records = pending[used:end]
                self.transport._replay_batch(records, len(records))
                used = end
        if used:
            del pending[:used]
        if len(pending) > MAX_MESSAGE + 32:
            raise ValueError('native display receive limit')
