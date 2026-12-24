"""Combine offline keypad-grid evidence into confidence tiers."""
from dataclasses import dataclass, replace

from .key_table_grids import GridCandidate, find_consecutive_halfword_grids, find_grids
from .key_table_index import (discover_scanner_entries, indexed_grid_candidates, indexed_table_references,
                              input_path_evidence, scanner_grid_candidates)


@dataclass(frozen=True)
class TableFinding:
    tier: str
    grid: GridCandidate
    load_site: int | None
    evidence: tuple = ()
    isa: str = 'thumb'


def find_scanner_key_tables(image, scanner, config):
    """Yield table findings linked to one independently selected scanner."""
    if not isinstance(image, bytes):
        return
    from msm5xxx_emulator.detection.facts import facts_for

    view = facts_for(image).view
    seen = set()
    strict = None
    if scanner is not None and config is not None:
        from .generic_table import extract_key_table
        strict = extract_key_table(image, scanner, config)
    if strict is not None:
        base = getattr(config, 'load_address', 0)
        offset = strict.address - base
        size = strict.rows * strict.columns * strict.width
        raw = view.read(offset, size, phase='reset', bank='primary') if 0 <= offset <= len(image) - size else None
        if raw is not None:
            codes = tuple(int.from_bytes(raw[n * strict.width:(n + 1) * strict.width], 'little')
                          for n in range(strict.rows * strict.columns))
            encoding = 'dmss-ascii' if set(range(0x30, 0x3a)) <= set(codes) else 'unverified'
            grid = GridCandidate(offset, strict.rows, strict.columns, strict.width,
                                 strict.rows * strict.width, True, codes, strict.address, 'index', 'thumb', encoding)
            seen.add((grid.address, grid.rows, grid.columns, grid.width, grid.stride, grid.column_major))
            yield TableFinding('proven', grid, strict.load_site, (strict.queue_call, strict.queue_entry))
    if scanner is not None:
        for site, grid in scanner_grid_candidates(image, scanner, config):
            key = (grid.address, grid.rows, grid.columns, grid.width, grid.stride, grid.column_major)
            if key not in seen:
                seen.add(key)
                yield TableFinding('code-referenced', grid, site, (('scanner', scanner.get('sense_site')),),
                                   grid.isa or 'thumb')


def select_scanner_key_table(image, scanner, config):
    """Return one unambiguous code-linked table matching the selected matrix."""
    if not isinstance(scanner, dict):
        return None
    rows, columns = scanner.get('rows'), scanner.get('columns')
    if type(rows) is not int or type(columns) is not int or rows < 1 or columns < 1:
        return None
    candidates = {}
    for finding in find_scanner_key_tables(image, scanner, config):
        grid = finding.grid
        if (finding.tier not in ('proven', 'code-referenced') or grid.rows != rows
                or grid.columns != columns or len(grid.codes) != rows * columns
                or any(type(code) is not int or not 0 <= code < 1 << (8 * grid.width)
                       for code in grid.codes)):
            continue
        key = (grid.address, grid.rows, grid.columns, grid.width, grid.stride,
               grid.column_major, grid.codes)
        candidates.setdefault(key, (finding.tier, grid))
    if len(candidates) != 1:
        return None
    tier, grid = next(iter(candidates.values()))
    return {'tier': tier, 'rows': rows, 'columns': columns, 'width': grid.width,
            'codes': list(grid.codes)}


def _data_key_findings(view, seen, chunk_size=8 * 1024 * 1024):
    if type(chunk_size) is not int or chunk_size < 1:
        raise ValueError('data scan chunk size must be a positive integer')
    digits = tuple(range(ord('0'), ord('9') + 1))
    # shortcut: 512-byte overlap covers the largest supported 16-bit grid;
    # widen when the supported grid span exceeds 512 bytes.
    overlap = 512
    for start, end in view.contiguous_ranges(phase='reset', bank='primary'):
        core_start = start
        while core_start < end:
            core_end = min(core_start + chunk_size, end)
            read_start = max(start, core_start - overlap)
            read_end = min(end, core_end + overlap)
            data = view.read(read_start, read_end - read_start,
                             phase='reset', bank='primary')
            if data is not None:
                emitted = set()
                for width in (1, 2):
                    for item in find_grids(data, digits, width):
                        address = read_start + item.address
                        if not core_start <= address < core_end:
                            continue
                        grid = replace(item, address=address)
                        key = (grid.address, grid.rows, grid.columns, grid.width,
                               grid.stride, grid.column_major)
                        if key not in seen and key not in emitted:
                            emitted.add(key)
                            yield TableFinding('data-only', grid, None)
                for item in find_consecutive_halfword_grids(data):
                    address = read_start + item.address
                    if not core_start <= address < core_end:
                        continue
                    grid = replace(item, address=address)
                    key = (grid.address, grid.rows, grid.columns, grid.width,
                           grid.stride, grid.column_major)
                    if key not in seen and key not in emitted:
                        emitted.add(key)
                        yield TableFinding('data-only', grid, None)
            data = None
            core_start = core_end


def find_key_tables(image, scanner=None, config=None):
    """Yield offline code-linked and data-only grid findings.

    A scanner argument must be an independently selected input profile. A
    data-only finding is never an admission to runtime configuration.
    """
    if not isinstance(image, bytes):
        return
    from msm5xxx_emulator.detection.facts import facts_for

    view = facts_for(image).view
    seen = set()
    for finding in find_scanner_key_tables(image, scanner, config):
        key = (finding.grid.address, finding.grid.rows, finding.grid.columns,
               finding.grid.width, finding.grid.stride, finding.grid.column_major)
        seen.add(key)
        yield finding
    targets = ()
    base = getattr(config, 'load_address', 0) if config is not None else 0
    if type(base) is not int or not 0 <= base < 2**32:
        return
    if config is not None:
        from .generic_table import _ring_queue
        from .rules import detect_input_profile
        profile = detect_input_profile(image, base)
        if profile is not None:
            target = profile[1] - base
            # shortcut: only the closed byte-ring consumer is supported;
            # add other consumers when their argument path is proved.
            if _ring_queue(image, target, config):
                targets = (target,)
    dimensions = tuple((rows, columns) for rows in range(4, 9) for columns in range(3, 9))
    for isa in ('thumb', 'arm'):
        for entry in discover_scanner_entries(image, isa, base):
            refs = indexed_table_references(image, entry, isa, runtime_base=base)
            proof = input_path_evidence(image, entry, refs, targets, isa)
            if not any(proof.values()):
                continue
            for site, grid in indexed_grid_candidates(image, entry, dimensions, config, isa):
                evidence = proof.get((site, grid.runtime_address), ())
                key = (grid.address, grid.rows, grid.columns, grid.width, grid.stride, grid.column_major)
                if evidence and key not in seen:
                    seen.add(key)
                    yield TableFinding('code-referenced', grid, site, evidence, isa)
    yield from _data_key_findings(view, seen)
