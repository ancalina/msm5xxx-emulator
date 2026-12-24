"""Write coverage and ambiguity records from the offline key-grid audit."""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path


TIERS = ('proven', 'code-referenced', 'data-only', 'not-found', 'error')


def tier(row):
    if row.get('error'):
        return 'error'
    if row.get('proven'):
        return 'proven'
    if row.get('references'):
        return 'code-referenced'
    if row.get('data_candidates', data_count(row)):
        return 'data-only'
    return 'not-found'


def group(row):
    if row.get('selection_error'):
        return 'vector rejected'
    profile = row.get('profile')
    if row.get('selected_matrix'):
        return profile or 'selected matrix, unknown profile'
    return 'no selected matrix / ' + (profile or 'no direct profile')


def unique_references(row):
    keys = ('address', 'rows', 'columns', 'width', 'stride', 'column_major')
    found = {}
    for reference in row.get('references', ()):
        key = tuple(reference[k] for k in keys)
        found[key] = reference
    return tuple(found[key] for key in sorted(found))


def data_count(row):
    if 'data_candidates' in row:
        return row['data_candidates']
    return sum(end - start + 1 for start, end in row.get('data_ranges', ()))


def records(path):
    with path.open() as source:
        for line in source:
            yield json.loads(line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('spots', type=Path)
    parser.add_argument('coverage', type=Path)
    args = parser.parse_args()
    totals = collections.Counter()
    profiles = collections.defaultdict(collections.Counter)
    selected = selected_code = no_matrix = no_matrix_code = errors = firmware_mapped = 0
    for row in records(args.results):
        category = tier(row)
        totals[category] += 1
        profiles[group(row)][category] += 1
        code = bool(row.get('proven') or row.get('references'))
        if row.get('selected_matrix'):
            selected += 1
            selected_code += code
        elif not row.get('selection_error'):
            no_matrix += 1
            no_matrix_code += code
        errors += bool(row.get('error'))
        firmware_mapped += bool(row.get('selected_matrix') and row.get('firmware_mapping'))
    spots = json.loads(args.spots.read_text())
    with args.coverage.open('x') as out:
        out.write('# Offline key-table coverage\n\n')
        out.write(f"Images: {sum(totals.values())}; errors: {errors}. ")
        out.write('; '.join(f'{name}: {totals[name]}' for name in TIERS) + '.\n\n')
        out.write(f'Selected matrix with code-referenced or proven table: {selected_code}/{selected}. ')
        out.write(f'No selected matrix with code-referenced or proven table: {no_matrix_code}/{no_matrix}.\n\n')
        images = sum(totals.values())
        out.write(f'Finder-derived runtime mappings: 0/{images} before, '
                   f'{firmware_mapped}/{images} after; code tiers only.\n\n')
        out.write('Tier is the strongest evidence per image. Data-only grids never select runtime behavior. ')
        out.write('Consecutive halfword alphabets are unverified patterns, not key-name assignments. ')
        out.write('Image addresses and normalized scanner addresses are reported in their respective views. ')
        out.write('Data-only matches are retained as per-image counts; addresses are listed for ambiguous code-referenced candidates.\n\n')
        out.write('| Input profile | Proven | Code-referenced | Data-only | Not found | Error |\n')
        out.write('|---|---:|---:|---:|---:|---:|\n')
        for name in sorted(profiles):
            values = profiles[name]
            out.write('| ' + name + ' | ' + ' | '.join(str(values[t]) for t in TIERS) + ' |\n')
        out.write('\n## IDA spot checks\n\n')
        hits = sum(item.get('pull_hits', int(item.get('pull_hit', False))) for item in spots)
        pulls = sum(item.get('pull_attempts', 1) for item in spots)
        out.write(f'{len(spots)} new scanner checks; {hits} Lumina hits / {pulls} pulls; 0 pushes.\n\n')
        for item in spots:
            out.write(f"- `{item['path']}`: {item['result']}; load `0x{item['load']:x}`, "
                      f"table `0x{item['address']:x}`, {item['rows']} x {item['columns']}, "
                      f"{item['width'] * 8}-bit.\n")
        out.write('\n## Ambiguous code-referenced candidates\n\n')
        for row in records(args.results):
            refs = unique_references(row)
            if len(refs) <= 1:
                continue
            by_address = collections.defaultdict(list)
            for reference in refs:
                by_address[reference['address']].append(reference)
            descriptions = []
            for address, candidates in sorted(by_address.items()):
                shapes = [f"{r['rows']}x{r['columns']}, {r['width'] * 8}-bit, "
                          f"stride {r['stride']}, "
                          f"{'column' if r['column_major'] else 'row'}-major, "
                          f"{r['geometry_source']}" for r in candidates]
                descriptions.append(f"0x{address:x} (" + '; '.join(shapes) + ')')
            out.write(f"- `{row['path']}`: " + '; '.join(descriptions) + '\n')
        if errors:
            out.write('\n## Errors\n\n')
            for row in records(args.results):
                if row.get('error'):
                    out.write(f"- `{row['path']}`: {row['error']}\n")


if __name__ == '__main__':
    main()
