"""Offline sharded key-grid audit over an inventory and prior input selection."""
from __future__ import annotations

import argparse
import ctypes
import gc
import heapq
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from msm5xxx_emulator.detection import detect
from msm5xxx_emulator.detection.fact_cache import _cache, _cache_lock
from msm5xxx_emulator.detection.facts import CodeAddress, bind_facts, fact_scope, facts_for
from msm5xxx_emulator.detection.firmware_image import load_firmware_image
from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.detection.devices.input.byte_rows import _PORTS
from msm5xxx_emulator.detection.devices.input.generic_table import _ring_queue, extract_key_table
from msm5xxx_emulator.detection.devices.input.key_table_index import (
    discover_scanner_entries, indexed_grid_candidates, indexed_table_references,
    input_path_evidence, scanner_grid_candidates,
)
from msm5xxx_emulator.detection.devices.input.key_table_finder import select_scanner_key_table
from msm5xxx_emulator.detection.devices.input.rules import detect_input_profile
from msm5xxx_emulator.detection.devices import ready_poll
from msm5xxx_emulator.qemu.transport import _source_class_limit, detector_firmware_image


REFERENCE_FIELDS = ('address', 'rows', 'columns', 'width', 'stride', 'column_major', 'geometry_source')


def parse_shard(value):
    try:
        index_text, count_text = value.split('/', 1)
        index, count = int(index_text), int(count_text)
    except (ValueError, TypeError):
        raise argparse.ArgumentTypeError('shard must be I/N') from None
    if count < 1 or index < 0 or index >= count:
        raise argparse.ArgumentTypeError('shard must satisfy 0 <= I < N')
    return index, count


def file_sha256(path):
    # Resume bookkeeping only; the digest is never passed into firmware detection.
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def compact_row(row, index, digest):
    """Keep only confidence, grouping, and ambiguity fields in audit JSONL."""
    compact = {
        'index': index,
        'path': row['path'],
        'sha256': digest,
        'references': [{key: reference[key] for key in REFERENCE_FIELDS}
                       for reference in row.get('references', ())],
        'profile': row.get('profile'),
        'selected_matrix': bool(row.get('selected_matrix')),
        'firmware_mapping': bool(row.get('firmware_mapping')),
        'proven': bool(row.get('proven')),
        'data_candidates': row.get('data_candidates',
                                   sum(end - start + 1 for start, end in row.get('data_ranges', ()))),
    }
    if row.get('selection_error'):
        compact['selection_error'] = row['selection_error']
    if row.get('detector_fallback'):
        compact['detector_fallback'] = row['detector_fallback']
    if row.get('error'):
        compact['error'] = row['error']
    return compact


def completed_entries(path, hash_legacy=True):
    if not path.exists():
        return set(), set()
    completed = set()
    completed_paths = set()
    with path.open() as source:
        for line in source:
            row = json.loads(line)
            if row.get('error'):
                continue
            if row.get('path'):
                completed_paths.add(row['path'])
            digest = row.get('sha256')
            if digest is None and hash_legacy and row.get('path'):
                digest = file_sha256(row['path'])
            if digest:
                completed.add(digest)
    return completed, completed_paths


def completed_hashes(path):
    return completed_entries(path)[0]


def failed_memory_paths(paths):
    failed = set()
    for path in paths:
        if not path.exists():
            continue
        with path.open() as source:
            for line in source:
                row = json.loads(line)
                if row.get('path') and str(row.get('error', '')).startswith('MemoryError:'):
                    failed.add(row['path'])
    return failed


def _discard_fact_cache():
    """Release completed image analysis before the selector reloads the image."""
    with _cache_lock:
        _cache.clear()
    gc.collect()


def record_memory_error(row):
    row['references'] = []
    row['data_candidates'] = 0
    row['firmware_mapping'] = False
    row['error'] = 'MemoryError: per-image analysis reached the 3 GiB address-space limit'
    return row


def detect_for_audit(path, *, retry_memory_error=False):
    """Retry a recorded OOM without ready-poll analysis."""
    if not retry_memory_error:
        config = detect(path)
        _discard_fact_cache()
        return config, None
    # shortcut: retry skips only ready-poll capture; widen after a measured
    # non-ready-poll audit failure.
    original = ready_poll.capture_profile
    ready_poll.capture_profile = lambda *_args, **_kwargs: (None, [])
    try:
        config = detect(path)
    finally:
        ready_poll.capture_profile = original
    _discard_fact_cache()
    return config, 'ready-poll skipped after previous detector MemoryError'


def owner_note_changed(path, initial_mtime_ns):
    try:
        current_mtime_ns = Path(path).stat().st_mtime_ns
    except FileNotFoundError:
        return False
    return initial_mtime_ns is None or current_mtime_ns > initial_mtime_ns


def ranges_from_bitmap(bitmap, base=0):
    """Compress exactly the set bits into inclusive address intervals."""
    return list(iter_ranges_from_bitmap(bitmap, base))


def iter_ranges_from_bitmap(bitmap, base=0):
    """Yield inclusive intervals without retaining every match in a window."""
    if isinstance(bitmap, memoryview):
        # The native scanner writes only 0/1; bytes.find skips zero runs in C.
        bitmap = bitmap.tobytes()
        at = 0
        while at < len(bitmap):
            start = bitmap.find(b'\x01', at)
            if start < 0:
                break
            end = bitmap.find(b'\x00', start)
            if end < 0:
                end = len(bitmap)
            yield base + start, base + end - 1
            at = end + 1
        return
    start = None
    for index, value in enumerate(bitmap):
        if value and start is None:
            start = base + index
        elif not value and start is not None:
            yield start, base + index - 1
            start = None
    if start is not None:
        yield start, base + len(bitmap) - 1


def select_input_profiles(path, config, state):
    """Run the existing input selector without full emulator initialization."""
    state.mkdir(parents=True, exist_ok=True)
    config.flash_state = str(state / 'primary.json')
    config.secondary_flash_state = str(state / 'secondary.json')
    if config.upper_flash_state is not None:
        config.upper_flash_state = str(state / 'upper.json')
    with fact_scope():
        loaded = load_firmware_image(path)
        image = detector_firmware_image(loaded.image, config.image_offset,
                                        supplied=loaded.image_view)
        decoder_image = (image if len(image) == config.flash_size
                         else image[:config.flash_size] if len(image) > config.flash_size
                         else image + b'\xff' * (config.flash_size - len(image)))
        decoder = SimpleNamespace(
            config=config,
            image=decoder_image,
        )
        input_selection = device_domain('input.selection')
        decoder._direct_matrix_positions = input_selection.direct_matrix_positions
        decoder._validated_direct_sideband_producers = (
            lambda: input_selection.validated_direct_sideband_producers(decoder))
        input_selection.init_input_state(decoder, config)
        host = SimpleNamespace(
            config=config, decoder=decoder, matrix_input_profile=None,
            matrix_input_sideband_producer=None, ram_seed_loader_args=[],
        )
        host.boot_format_nor_profile = device_domain('storage.boot_format_nor').find_boot_format_nor(
            image, config.ram_base, config.ram_size)
        source_limit = _source_class_limit(image, config)
        device_domain('rex.selection').select_controller(host, image, False, source_limit)
        legacy_keypad = device_domain('input.legacy_keypad').find_legacy_six_row_keypad(image)
        device_domain('input.machine').select_inputs(
            host, image, legacy_keypad, 'msm5xxx-poc', True, False, False, False, None, state)
        return {
            'selected_profile': host.matrix_input_profile,
            'direct_profile': decoder.direct_input_profile,
            'input_profile': decoder.input_profile,
        }


def scan_data(view, native, chunk_size=8 * 1024 * 1024):
    """Stream the union of window matches; overlap protects grids at chunk edges."""
    if chunk_size < 1 or chunk_size % 128:
        raise ValueError('chunk size must be a positive multiple of 128')
    # shortcut: 512 bytes covers the 384-byte halfword window and 240-byte max grid;
    # widen if the supported grid span or native search window grows.
    overlap = 512
    candidate_count = 0
    last_candidate = None
    for start, end in view.contiguous_ranges(phase='reset', bank='primary'):
        core_start = start
        while core_start < end:
            core_end = min(core_start + chunk_size, end)
            scan_start = max(start, core_start - overlap)
            scan_end = min(end, core_end + overlap)
            data = view.read(scan_start, scan_end - scan_start, phase='reset', bank='primary')
            if data:
                streams = []
                for mode in range(3):
                    bitmap = ctypes.create_string_buffer(len(data))
                    if native(data, len(data), mode, bitmap) != 0:
                        raise ValueError('native grid scan failed')
                    streams.append(iter_ranges_from_bitmap(
                        memoryview(bitmap).cast('B'), scan_start))
                for low, high in heapq.merge(*streams):
                    low, high = max(low, core_start), min(high, core_end - 1)
                    if low > high:
                        continue
                    if last_candidate is None or low > last_candidate + 1:
                        candidate_count += high - low + 1
                    elif high > last_candidate:
                        candidate_count += high - last_candidate
                    if last_candidate is None or high > last_candidate:
                        last_candidate = high
            data = None
            core_start = core_end
    return candidate_count


def grid_record(grid):
    return {'address': grid.address, 'rows': grid.rows, 'columns': grid.columns, 'width': grid.width,
            'stride': grid.stride, 'column_major': grid.column_major,
            'geometry_source': grid.geometry_source}


def independent_references(image, config):
    """Close direct GPIO loops or calls into a verified input queue."""
    if config is None:
        return []
    base = config.load_address
    targets = ()
    profile = detect_input_profile(image, base)
    if profile is not None:
        target = profile[1] - base
        # shortcut: only the closed byte-ring consumer is supported;
        # add other consumers when their argument path is proved.
        if _ring_queue(image, target, config):
            targets = (target,)
    dimensions = tuple((rows, columns) for rows in range(4, 9) for columns in range(3, 9))
    found = []
    facts = facts_for(image)
    for isa in ('thumb', 'arm'):
        for entry in discover_scanner_entries(image, isa, base):
            with fact_scope(isolated=True):
                with _cache_lock:
                    _cache.clear()
                bind_facts(image, facts.view)
                function = facts_for(image).function(CodeAddress(entry, isa), budget=2048)
                reads = any(access.operation == 'read' and access.address in (0x03000694, 0x0300066c, 0x0300072c)
                            for access in function.accesses)
                writes = any(access.operation == 'write' and access.address in _PORTS
                             for access in function.accesses)
                calls = any(target.isa == 'thumb' and target.address in targets for _, target in function.calls)
                if not (calls or (function.back_edges and reads and writes)):
                    continue
                refs = indexed_table_references(image, entry, isa, runtime_base=base)
                proof = input_path_evidence(image, entry, refs, targets, isa)
                if not any(proof.values()):
                    continue
                for site, grid in indexed_grid_candidates(image, entry, dimensions, config, isa):
                    evidence = proof.get((site, grid.runtime_address), ())
                    if evidence:
                        found.append(grid_record(grid))
    return found


def main():
    import resource

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('grid_library', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--shard', type=parse_shard, default=(0, 1), metavar='I/N')
    parser.add_argument('--resume', type=Path, action='append', default=[])
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (3 * 1024 * 1024 * 1024, 3 * 1024 * 1024 * 1024))
    native = ctypes.CDLL(str(args.grid_library.resolve())).key_grid_addresses
    native.argtypes = (ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_void_p)
    native.restype = ctypes.c_int
    entries = json.loads(args.inventory.read_text())['unique']
    shard_index, shard_count = args.shard
    completed, completed_paths = completed_entries(args.output)
    failed_paths = failed_memory_paths([args.output, *args.resume])
    for resume_path in args.resume:
        resume_hashes, resume_paths = completed_entries(resume_path, hash_legacy=False)
        completed.update(resume_hashes)
        completed_paths.update(resume_paths)
    owner_note = Path(__file__).resolve().parents[2] / 'OWNER-NOTE.md'
    owner_note_mtime = owner_note.stat().st_mtime_ns if owner_note.is_file() else None
    with args.output.open('a') as output:
        for index, entry in enumerate(entries):
            if owner_note_changed(owner_note, owner_note_mtime):
                print('OWNER-NOTE changed; output is resumable', flush=True)
                break
            number = index + 1
            if index % shard_count != shard_index:
                continue
            path = next((Path(path) for path in entry['paths'] if Path(path).is_file()), None)
            if path is None:
                row = {'path': entry['paths'][0], 'error': 'FileNotFoundError: no inventory path exists'}
                output.write(json.dumps(compact_row(row, index, '')) + '\n')
                output.flush()
                continue
            path_key = str(path)
            if path_key in completed_paths:
                print(f'{number}/{len(entries)} skipped path-complete', flush=True)
                continue
            row = {'path': path_key, 'references': [], 'data_candidates': 0}
            try:
                digest = file_sha256(path)
            except MemoryError:
                record_memory_error(row)
                output.write(json.dumps(compact_row(row, index, '')) + '\n')
                output.flush()
                continue
            if digest in completed:
                print(f'{number}/{len(entries)} skipped sha256-complete', flush=True)
                continue
            image = loaded = view = config = None
            selection = scanner = strict = None
            try:
                try:
                    selection_state = args.output.parent / 'audit-state' / str(number)
                    config, row['detector_fallback'] = detect_for_audit(
                        path, retry_memory_error=path_key in failed_paths)
                    selection = select_input_profiles(path, config, selection_state)
                except ValueError as exc:
                    if str(exc) != ('input has no ARM exception vector table; it appears to be '
                                    'EFS/data rather than executable firmware'):
                        raise
                    row['selection_error'] = f'ValueError: {exc}'
                    config = None
                    selection = {}
                scanner = selection.get('selected_profile') or selection.get('direct_profile')
                row['profile'] = scanner.get('grammar') if isinstance(scanner, dict) else None
                row['selected_matrix'] = isinstance(selection.get('selected_profile'), dict)
                _discard_fact_cache()
                loaded = load_firmware_image(path)
                with fact_scope():
                    if config is None:
                        image = loaded.image
                        bind_facts(image, loaded.image_view)
                    else:
                        image = detector_firmware_image(loaded.image, config.image_offset,
                                                        supplied=loaded.image_view)
                    view = facts_for(image).view
                    if isinstance(scanner, dict):
                        row['references'].extend(grid_record(grid) for _, grid in
                                                 scanner_grid_candidates(image, scanner, config))
                        row['firmware_mapping'] = (
                            select_scanner_key_table(image, scanner, config) is not None)
                    row['references'].extend(independent_references(image, config))
                    strict = extract_key_table(image, scanner, config) if scanner is not None and config is not None else None
                    row['proven'] = strict is not None
                    row['data_candidates'] = scan_data(loaded.image_view, native)
            except MemoryError:
                record_memory_error(row)
            except Exception as exc:
                row['error'] = f'{type(exc).__name__}: {exc}'
            image = loaded = view = config = selection = scanner = strict = None
            _discard_fact_cache()
            try:
                encoded = json.dumps(compact_row(row, index, digest), separators=(',', ':')) + '\n'
            except MemoryError:
                record_memory_error(row)
                encoded = json.dumps(compact_row(row, index, digest), separators=(',', ':')) + '\n'
            output.write(encoded)
            output.flush()
            if 'error' not in row:
                completed.add(digest)
                completed_paths.add(path_key)
            print(f'{number}/{len(entries)} refs={len(row["references"])} '
                  f'error={"error" in row} maxrss={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}', flush=True)


if __name__ == '__main__':
    main()
