"""Read native definitions in their original order from either source layout."""
import json
import re
from pathlib import Path


def read_native_source(path, **kwargs):
    path = Path(path)
    mapping = path.with_name('msm5xxx-poc-source-map.json')
    if not mapping.exists():
        return path.read_text(**kwargs)
    files = {}
    chunks = []
    for span in json.loads(mapping.read_text()):
        if isinstance(span, str):
            chunks.append(span)
            continue
        name, number, restore = span
        if name not in files:
            files[name] = path.with_name(name).read_text(**kwargs)
        content = files[name]
        begin = f'/* split-source: {number} */\n'
        end = f'\n/* split-source-end: {number} */\n'
        start = content.index(begin) + len(begin)
        # Nested regions have their own entries in the source map.
        raw = _REGION.sub("", content[start:content.index(end, start)])
        if restore:
            # Linkage precedes the first code token, after any leading comments.
            prefix = re.match(r'(?:\s|/\*.*?\*/|//[^\n]*\n)*', raw, re.S).end()
            if prefix < len(raw) and not re.match(r'static\b', raw[prefix:]):
                raw = raw[:prefix] + restore + raw[prefix:]
        chunks.append(raw)
    source = ''.join(chunks)
    types, definitions = [], []
    defined_functions = set()
    for match in _DEFINITION.finditer(source):
        raw = match.group(0)
        if '{' not in raw:
            continue
        name = re.search(r'\b(msm5xxx_poc_\w+)\s*\(', raw[:raw.index('{')])
        if name:
            defined_functions.add(name.group(1))
    # Definitions added after the split live outside source regions.
    for name in sorted({p.name for p in path.parent.glob('msm5xxx-poc*.c')} | {'msm5xxx-poc-internal.h'}):
        content = files.get(name) or path.with_name(name).read_text(**kwargs)
        outside = _REGION.sub('', content)
        candidates = list(_DEFINITION.finditer(outside))
        if name == 'msm5xxx-poc-internal.h':
            candidates.extend(_DECLARATION.finditer(outside))
        for match in candidates:
            raw = match.group(0)
            if raw in source:
                continue
            declared = _DECLARATION.match(raw)
            if declared and declared.group(1) in defined_functions:
                continue
            type_name = _type_name(raw)
            (types if type_name else definitions).append((type_name, raw))
    insertions = {}
    for order, (name, raw) in enumerate(types):
        if name is None:
            definitions.append((None, raw))
            continue
        reference = re.search(r'\b' + re.escape(name) + r'\b', source)
        if reference is None:
            definitions.append((None, raw))
        else:
            container = next((match for match in _DEFINITION.finditer(source)
                              if match.start() <= reference.start() < match.end()), None)
            position = reference.start() if container is None else container.start()
            insertions.setdefault(position, []).append((order, raw))
    if insertions:
        pieces, cursor = [], 0
        for position, entries in sorted(insertions.items()):
            pieces.append(source[cursor:position])
            pieces.extend('\n' + raw + '\n' for _, raw in sorted(entries))
            cursor = position
        pieces.append(source[cursor:])
        source = ''.join(pieces)
    return source + ''.join('\n' + raw + '\n' for _, raw in definitions)


_REGION = re.compile(r'/\* split-source: (\w+) \*/\n.*?\n/\* split-source-end: \1 \*/\n', re.S)


def _type_name(raw):
    match = re.match(r'^(?:typedef\s+)?(?:struct|enum|union)\s+(\w+)\b', raw)
    if match:
        return match.group(1)
    if raw.startswith('typedef '):
        match = re.search(r'}\s*(\w+)\s*;', raw)
        if match:
            return match.group(1)
    return None


# A function or initializer body, or a struct/enum/union type, starting in column 0.
_DEFINITION = re.compile(
    r'^[A-Za-z_][^\n;{}]*?\([^;{}]*\)\s*\{[^{}]*\}[ \t]*$'
    r'|^[A-Za-z_][^\n;{}]*?(?:\)|=)\s*\{.*?^\};?[ \t]*$'
    r'|^(?:typedef )?(?:struct|enum|union)\b[^\n;{]*\{.*?^\}[^\n]*;[ \t]*$', re.S | re.M)
_DECLARATION = re.compile(
    r'^[ \t]*[A-Za-z_][A-Za-z0-9_ \t*]*\b(msm5xxx_poc_\w+)\s*\([^;{}]*\)\s*;[ \t]*$',
    re.S | re.M)
