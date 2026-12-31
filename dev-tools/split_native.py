#!/usr/bin/env python3
"""Split an MSM5xxx monolith in place, or into --output DIR.

Names select owners, so inserting definitions on a feature branch does not shift
boundaries. Function bodies and initializers are copied verbatim. Only linkage
and the declarations needed by separate translation units are changed.
"""
import argparse
import ast
import json
import hashlib
from collections import defaultdict
from pathlib import Path
import re


def mask_c(text):
    """Hide comments/literals without changing offsets or newlines."""
    pattern = r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    return re.sub(pattern, lambda m: re.sub(r'[^\n]', ' ', m[0]), text, flags=re.S)


def _canonical_c(text):
    """Ignore comments and spacing while preserving string and character literals."""
    pattern = r'/\*.*?\*/|//[^\n]*|("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\s+)'

    def keep(match):
        value = match.group(1)
        if value is None:
            return ''
        return value if value[:1] in ('"', "'") else ' '

    return re.sub(pattern, keep, text, flags=re.S).strip()


def definitions(text):
    masked = mask_c(text)
    start = pos = 0
    while pos < len(text):
        if masked[pos].isspace():
            pos += 1
            continue
        if masked[pos] == '#':
            end = text.find('\n', pos)
            while end > 0 and text[end - 1] == '\\':
                end = text.find('\n', end + 1)
            end = len(text) if end < 0 else end + 1
            yield 'header', text[start:end]
            start = pos = end
            continue
        begin = pos
        brace = paren = bracket = 0
        function = False
        while pos < len(text):
            ch = masked[pos]
            if ch == '(':
                paren += 1
            elif ch == ')':
                paren -= 1
            elif ch == '[':
                bracket += 1
            elif ch == ']':
                bracket -= 1
            elif ch == '{':
                if brace == 0:
                    prefix = masked[begin:pos].strip()
                    function = prefix.endswith(')') and '=' not in prefix and not prefix.startswith(('typedef ', 'struct ', 'enum '))
                brace += 1
            elif ch == '}':
                brace -= 1
                if brace == 0 and function:
                    pos += 1
                    break
            elif ch == ';' and brace == paren == bracket == 0:
                pos += 1
                break
            # QEMU's declaration/registration macros have no semicolon.
            elif ch == '\n' and brace == paren == bracket == 0:
                prefix = masked[begin:pos].strip()
                if prefix.startswith(('OBJECT_DECLARE_', 'type_init(')) or re.fullmatch(r'[A-Z][A-Z0-9_]*\s*\(.*\)', prefix, re.S):
                    pos += 1
                    break
            pos += 1
        if brace or paren or bracket:
            raise ValueError(f'unbalanced definition at {begin}')
        yield ('function' if function else 'declaration'), text[start:pos]
        start = pos
    if text[start:]:
        yield 'header', text[start:]


def owner(name):
    name = name.removeprefix('msm5xxx_poc_').removeprefix('msm5xxx_')
    if name in ('addr_in_lcd_port', 'lcd_claimed_by_small_nand'):
        return 'flash'
    # Accessors stay beside their device; generic configuration lives in machine.
    accessor = bool(re.match(r'(get|set)_', name))
    name = re.sub(r'^(get|set)_', '', name)
    if name == 'chip_layout_class_init':
        return 'properties'
    groups = (
        ('dsp-port', r'dsp_port|mdsp'),
        ('qdsp', r'qdsp|dsp_audio_port'),
        ('chip-layout', r'chip_layout'),
        ('open-bus', r'open_bus'),
        ('serial-bus', r'chip_i2c'),
        ('companion', r'companion'),
        ('input', r'^gpio_(accessory|status_edge_irq|input_edge_irq)'),
        ('gpio-eeprom', r'24lcxx|eeprom|gpio|board_status|board_revision'),
        ('input', r'matrix|input|encoded|contact|keysense|halfword|low5|row734|loop_|kp_'),
        ('uart', r'uart'),
        ('display', r'lcd|display|dmd|dc0|rgb|pixel|framebuffer|indexed_18'),
        ('flash', r'nor|nand|flash|boot_storage|boot_control|ram_reserved|memory_profile|spi_nv|protected|whole_primary|intel_adjacent|sharp_primary|amd_'),
        ('audio', r'audio|ma[2357]|ma_hw|pcm|tone|synth'),
        ('sbi-pmic', r'sbi|pmic|board_adc'),
        ('timers-irq', r'timer|irq|watchdog|ready_|pause|combiner|rex_|legacy_gate'),
        ('radio-dsp', r'search|finger|decoder|encoder|legacy_|cdma|traffic|tx_|access_|virtual_service|rf_|pn_|mdsp|paging|private_|class_literal|thumb_literal'),
    )
    for group, pattern in groups:
        if re.search(pattern, name):
            return group
    if accessor or name == 'machine_class_init':
        return 'properties'
    if name in ('read', 'write') or re.search(r'backing|guest_u32|arm_b_target|experimental_status|byte_timer_arm', name):
        return 'bus'
    return 'machine'


def shared_linkage(raw):
    """Remove a declaration's storage class without touching its body."""
    masked = mask_c(raw)
    prefix = re.split(r'[{=]', masked, maxsplit=1)[0]
    match = re.search(r'\bstatic\s+', prefix)
    if match is None:
        return raw, ''
    return raw[:match.start()] + raw[match.end():], raw[match.start():match.end()]


def split(text):
    # shortcut: known declaration macros only; add an explicit rule before splitting new macros.
    originals = list(definitions(text))
    unique = []
    function_bodies = {}
    for kind, raw in originals:
        if kind != 'function':
            unique.append((kind, raw))
            continue
        masked = mask_c(raw)
        signature = masked[:masked.index('{')]
        match = re.search(r'\b(\w+)\s*\(', signature)
        if not match:
            raise ValueError(signature)
        name = match[1]
        body = re.sub(r'^static\s+', '', _canonical_c(raw), count=1)
        previous = function_bodies.get(name)
        if previous is not None:
            if previous != body:
                raise ValueError(f'conflicting duplicate function: {name}')
            continue
        function_bodies[name] = body
        unique.append((kind, raw))
    originals = unique
    layout_macro = next((item for item in originals
                         if item[0] == 'header' and re.match(
                             r'\s*#\s*define\s+CHIP_LAYOUT_BLOCK_PROP\b',
                             mask_c(item[1]))), None)
    if layout_macro:
        originals.remove(layout_macro)
        first_use = next((i for i, (kind, raw) in enumerate(originals)
                          if kind == 'declaration' and
                          mask_c(raw).strip().startswith('CHIP_LAYOUT_BLOCK_PROP(')),
                         None)
        if first_use is not None:
            originals.insert(first_use, layout_macro)
    for kind, raw in originals:
        if kind == 'header' and re.search(r'^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b', mask_c(raw), re.M):
            raise ValueError('conditional top-level preprocessing requires an explicit owner rule')
    units = []
    header = []
    macro_header = []
    external_declarations = []
    early_definitions = set()
    for kind, raw in originals:
        clean = mask_c(raw).strip()
        if not clean:
            header.append(raw)
            continue
        if kind == 'header' and re.match(r'#\s*(define|undef)\s+(EXTERNAL_U32_PROPERTY|EXTERNAL_BOOL_PROPERTY|MA_HW_PATH_PROPERTY|CHIP_LAYOUT_BLOCK_PROP)\b', clean):
            units.append(['properties', '', raw, '', False])
            continue
        if kind == 'header' and re.match(r'#\s*define\b', clean):
            macro_header.append(raw)
            continue
        if kind == 'header' and re.match(r'#\s*undef\b', clean):
            raise ValueError('unsupported top-level undef: ' + clean)
        if kind == 'header' or clean.startswith(('typedef ', 'struct ', 'enum ', 'OBJECT_DECLARE_')):
            header.append(raw)
            continue
        if kind == 'function':
            signature = raw[:mask_c(raw).index('{')].strip()
            match = re.search(r'\b(\w+)\s*\(', mask_c(signature))
            if not match:
                raise ValueError(signature)
            name = match[1]
            units.append([owner(name), name, raw, signature, True])
        elif clean.startswith(('EXTERNAL_U32_PROPERTY(', 'EXTERNAL_BOOL_PROPERTY(', 'MA_HW_PATH_PROPERTY(', 'CHIP_LAYOUT_BLOCK_PROP(')):
            units.append(['properties', '', raw, '', False])
        elif clean.startswith('type_init('):
            units.append(['machine', '', raw, '', False])
        elif clean.startswith('MSM5XXX_POC_BLOCK('):
            match = re.fullmatch(r'MSM5XXX_POC_BLOCK\s*\(\s*(\w+)\s*\)', clean)
            if not match:
                raise ValueError('unrecognized block registration: ' + clean)
            units.append([owner(match[1]), '', raw, '', False])
        elif '(' in clean and '=' not in clean and clean.endswith(';'):
            # Old forward declarations are generated below with final linkage.
            match = re.search(r'\b(msm5xxx_poc_\w+)\s*\(', mask_c(clean))
            if match:
                external_declarations.append((match[1], raw))
            continue
        elif clean.endswith(';') and '(' not in clean and '=' not in clean:
            match = re.search(r'\b(\w+)\s*(?:\[[^]]*\]\s*)?;\s*$', clean)
            if not match:
                raise ValueError(f'unrecognized top-level declaration: {clean[:100]}')
            name = match[1]
            group = owner(name)
            early_definitions.add((group, name))
            units.append([group, name, raw, '', False])
        else:
            match = re.search(r'\b(\w+)\s*(?:\[[^]]*\]\s*)?=', clean)
            if not match:
                raise ValueError(f'unrecognized top-level declaration: {clean[:100]}')
            name = match[1]
            group = owner(name)
            units.append([group, name, raw, '', False])
    defined_names = {name for _, name, _, _, function in units if function and name}
    function_static = {name: bool(re.match(r'\s*static\b', mask_c(raw)))
                       for _, name, raw, _, function in units if function and name}
    by_owner = defaultdict(str)
    for group, name, raw, signature, function in units:
        by_owner[group] += mask_c(raw)
    references = {group: set(re.findall(r'\b\w+\b', code)) for group, code in by_owner.items()}
    prior_references = defaultdict(set)
    forward_required = set()
    for group, name, raw, signature, function in units:
        if function and name and name in prior_references[group]:
            forward_required.add((group, name))
        prior_references[group].update(re.findall(r'\b\w+\b', mask_c(raw)))
    prototypes = []
    files = defaultdict(list)
    early = defaultdict(list)
    forwards = defaultdict(list)
    for group, name, raw, signature, function in units:
        external = name and any(name in names for other, names in references.items() if other != group)
        if external:
            # Delete only the storage-class token, preserving body/initializer.
            raw, _ = shared_linkage(raw)
        if function:
            # Remove leading comments from the signature.
            masked = mask_c(signature)
            first = next(i for i, c in enumerate(masked) if not c.isspace())
            declaration = signature[first:]
            if external:
                declaration = re.sub(r'\bstatic\s+', '', declaration, count=1)
                prototypes.append(declaration + ';\n')
            elif (group, name) in forward_required:
                forwards[group].append(declaration + ';\n')
        elif external:
            masked = mask_c(raw)
            first = next(i for i, c in enumerate(masked) if not c.isspace())
            stop = masked.index('=') if '=' in masked else len(masked)
            declaration = raw[first:stop].strip().rstrip(';').rstrip()
            # An incomplete extern array is valid; the original initializer stays.
            prototypes.append('extern ' + declaration + ';\n')
        if (group, name) in early_definitions:
            early[group].append(raw)
        else:
            files[group].append(raw)
    prototype_names = {match.group(1) for raw in prototypes
                       if (match := re.search(r'\b(msm5xxx_poc_\w+)\s*\(', mask_c(raw)))}
    for name, raw in external_declarations:
        public = name.startswith('msm5xxx_poc_') and not re.match(
            r'\s*static\b', mask_c(raw)) and not function_static.get(name, False)
        if (name not in defined_names or public) and name not in prototype_names:
            if (name in defined_names and public and
                    '/* standalone block API */' not in raw):
                header.append('/* standalone block API */\n')
            header.append(raw if raw.endswith('\n') else raw + '\n')
            prototype_names.add(name)
    includes = [raw for raw in header if mask_c(raw).strip().startswith('#include')]
    other_header = [raw for raw in header if not mask_c(raw).strip().startswith('#include')]
    forward_types = []
    other_types = []
    for raw in other_header:
        clean = mask_c(raw).strip()
        if re.fullmatch(r'typedef\s+(?:struct|union|enum)\s+\w+\s+\w+\s*;', clean):
            forward_types.append(raw)
        else:
            other_types.append(raw)
    header_text = ''.join(includes + macro_header + forward_types + other_types)
    result = {'msm5xxx-poc-internal.h': '#ifndef MSM5XXX_POC_INTERNAL_H\n#define MSM5XXX_POC_INTERNAL_H\n' + header_text + '\n/* Shared declarations. */\n' + ''.join(prototypes) + '\n#endif\n'}
    files['machine']
    for group, chunks in sorted(files.items()):
        filename = 'msm5xxx-poc.c' if group == 'machine' else f'msm5xxx-poc-{group}.c'
        # Prototypes precede all definitions, including mutually recursive ones.
        result[filename] = ('#include "msm5xxx-poc-internal.h"\n\n' +
                            ''.join(forwards[group]) + ''.join(early[group]) +
                            ''.join(chunks) + '\n')
    # Record source regions, not body copies: harnesses can recover original declaration
    # order/linkage while reading the actual generated translation units.
    spans = []
    occupied = defaultdict(list)
    for kind, raw in originals:
        if not raw.strip():
            spans.append(raw)
            continue
        candidate, restore = raw, ''
        if raw not in ''.join(result.values()):
            candidate, restore = shared_linkage(raw)
        found = None
        for filename, content in result.items():
            at = content.find(candidate)
            while at >= 0:
                end = at + len(candidate)
                if all(end <= start or at >= stop for start, stop in occupied[filename]):
                    found = [filename, at, len(candidate), restore]
                    occupied[filename].append((at, end))
                    break
                at = content.find(candidate, at + 1)
            if found is not None:
                break
        if found is None:
            # Original forward declarations are metadata, never definitions.
            if kind != 'declaration' or '(' not in mask_c(raw) or '=' in mask_c(raw) or not mask_c(raw).rstrip().endswith(';'):
                raise ValueError('definition lost: ' + raw[:100])
            spans.append(raw)
        else:
            spans.append(found)
    marked = defaultdict(list)
    mapping = []
    for span in spans:
        if isinstance(span, str):
            mapping.append(span)
            continue
        filename, start, length, restore = span
        number = hashlib.sha256(result[filename][start:start + length].encode('utf-8')).hexdigest()[:16]
        marked[filename].append((start, length, number))
        mapping.append([filename, number, restore])
    for filename, regions in marked.items():
        last = len(result[filename])
        for start, length, number in sorted(regions, reverse=True):
            if start + length > last:
                raise ValueError('overlapping source regions in ' + filename)
            last = start
            content = result[filename]
            result[filename] = (content[:start] + f'/* split-source: {number} */\n' +
                                content[start:start + length] +
                                f'\n/* split-source-end: {number} */\n' + content[start + length:])
    result['msm5xxx-poc-source-map.json'] = json.dumps(mapping, indent=2) + '\n'
    for filename in result:
        if filename.endswith('.c'):
            result[filename] = result[filename].rstrip('\n') + '\n'
    return result


def harness_updates(tests):
    """Move branch-added monolith readers to the common source-region reader."""
    # shortcut: direct read_text calls and simple path assignments only; extend when a harness uses another reader.
    updates = {}
    for path in sorted(tests.rglob('*.py')):
        text = path.read_text(encoding='utf-8')
        if 'msm5xxx-poc.c' not in text:
            continue
        tree = ast.parse(text)
        starts = [0]
        for line in text.splitlines(keepends=True):
            starts.append(starts[-1] + len(line.encode('utf-8')))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and 'msm5xxx-poc.c' in ast.get_source_segment(text, node.value):
                if not (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute)
                        and node.value.func.attr == 'read_text'):
                    names.update(target.id for target in node.targets if isinstance(target, ast.Name))
        edits = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'read_text'):
                continue
            expression = ast.get_source_segment(text, node.func.value)
            if 'msm5xxx-poc.c' not in expression and expression not in names:
                continue
            arguments = [ast.get_source_segment(text, arg) for arg in node.args + node.keywords]
            replacement = 'read_native_source(' + expression
            if arguments:
                replacement += ', ' + ', '.join(arguments)
            replacement += ')'
            edits.append((starts[node.lineno - 1] + node.col_offset,
                          starts[node.end_lineno - 1] + node.end_col_offset, replacement))
        if not edits:
            continue
        encoded = text.encode('utf-8')
        for start, end, replacement in sorted(edits, reverse=True):
            encoded = encoded[:start] + replacement.encode('utf-8') + encoded[end:]
        text = encoded.decode('utf-8')
        if 'from native_source import read_native_source' not in text:
            tree = ast.parse(text)
            after = 0
            for node in tree.body:
                if ((isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                     and isinstance(node.value.value, str))
                        or (isinstance(node, ast.ImportFrom) and node.module == '__future__')):
                    after = node.end_lineno
                else:
                    break
            lines = text.splitlines(keepends=True)
            lines.insert(after, 'from native_source import read_native_source\n')
            text = ''.join(lines)
        ast.parse(text)
        updates[path] = text
    return updates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    text = args.source.read_bytes().decode('utf-8')
    output = args.output or args.source.parent
    if text.startswith('#include "msm5xxx-poc-internal.h"'):
        mapping = args.source.with_name('msm5xxx-poc-source-map.json')
        names = {entry[0] for entry in json.loads(mapping.read_text(encoding='utf-8')) if isinstance(entry, list)}
        for name in names:
            if not args.source.with_name(name).is_file():
                raise ValueError('missing split input: ' + name)
        print('already split')
        return
    result = split(text)
    updates = {}
    if not args.output and args.source.parent.name == 'qemu' and args.source.parent.parent.name == 'native':
        tests = args.source.parent.parent.parent / 'tests'
        updates = harness_updates(tests)
        if updates and not (tests / 'native_source.py').is_file():
            raise ValueError('apply the preparation commit with tests/native_source.py first')
    output.mkdir(parents=True, exist_ok=True)
    for name, content in result.items():
        (output / name).write_bytes(content.encode('utf-8'))
    for path, content in updates.items():
        path.write_bytes(content.encode('utf-8'))
    print(f'{sum(n.endswith(".c") for n in result)} C files; {sum(c.count(chr(10)) for c in result.values())} lines')


if __name__ == '__main__':
    main()
