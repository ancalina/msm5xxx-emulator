"""Read native definitions in their original order from either source layout."""
import json
import re
from pathlib import Path


def read_native_source(path, **kwargs):
    path = Path(path)
    source, files = _mapped_source(path, kwargs)
    types, definitions = [], []
    external_defines, block_registrations = [], []
    defined_functions = set()
    for raw in _native_definitions(source):
        if '{' not in raw:
            continue
        name = re.search(r'\b(msm5xxx_poc_\w+)\s*\(', raw[:raw.index('{')])
        if name:
            defined_functions.add(name.group(1))
    # Definitions added after the split live outside source regions.
    for name in sorted({p.name for p in path.parent.glob('msm5xxx-poc*.c')} | {'msm5xxx-poc-internal.h'}):
        content = files.get(name) or path.with_name(name).read_text(**kwargs)
        outside = _REGION.sub('', content)
        if name.endswith('.c'):
            for raw in _EXTERNAL_DEFINE.findall(outside):
                if raw not in source and raw not in external_defines:
                    external_defines.append(raw)
            for raw in _BLOCK_REGISTRATION.findall(outside):
                if raw not in source and raw not in block_registrations:
                    block_registrations.append(raw)
        candidates = list(_native_definitions(outside))
        if name == 'msm5xxx-poc-internal.h':
            candidates.extend(match.group(0) for match in _DECLARATION.finditer(outside))
        for raw in candidates:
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
    return (''.join(external_defines) + source +
            ''.join('\n' + raw + '\n' for _, raw in definitions) +
            ''.join(block_registrations))


def read_mapped_native_source(path, **kwargs):
    """Read only source-map regions, leaving later standalone blocks in their files."""
    return _mapped_source(Path(path), kwargs)[0]


def _mapped_source(path, kwargs):
    mapping = path.with_name('msm5xxx-poc-source-map.json')
    if not mapping.exists():
        return path.read_text(**kwargs), {}
    files, chunks = {}, []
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
        raw = _REGION.sub("", content[start:content.index(end, start)])
        if restore:
            prefix = re.match(r'(?:\s|/\*.*?\*/|//[^\n]*\n)*', raw, re.S).end()
            if prefix < len(raw) and not re.match(r'static\b', raw[prefix:]):
                raw = raw[:prefix] + restore + raw[prefix:]
        chunks.append(raw)
    return ''.join(chunks), files


_REGION = re.compile(r'/\* split-source: (\w+) \*/\n.*?\n/\* split-source-end: \1 \*/\n', re.S)
_EXTERNAL_DEFINE = re.compile(r'(?m)^#define\b[^\n]*(?:\\\n[^\n]*)*\n')
_BLOCK_REGISTRATION = re.compile(
    r'(?m)^[ \t]*MSM5XXX_POC_BLOCK\([ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*\)[ \t]*\n')


def _native_definitions(text):
    """Yield top-level function, initializer and type definitions, including nested bodies."""
    masked = re.sub(
        r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
        lambda match: re.sub(r'[^\n]', ' ', match.group(0)), text, flags=re.S)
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
            start = pos = end
            continue
        begin = pos
        brace = paren = bracket = 0
        function = False
        while pos < len(text):
            char = masked[pos]
            if char == '(':
                paren += 1
            elif char == ')':
                paren -= 1
            elif char == '[':
                bracket += 1
            elif char == ']':
                bracket -= 1
            elif char == '{':
                if brace == 0:
                    prefix = masked[begin:pos].strip()
                    function = (prefix.endswith(')') and '=' not in prefix and
                                not prefix.startswith(('typedef ', 'struct ', 'enum ')))
                brace += 1
            elif char == '}':
                brace -= 1
                if brace == 0 and function:
                    pos += 1
                    break
            elif char == ';' and brace == paren == bracket == 0:
                pos += 1
                break
            elif char == '\n' and brace == paren == bracket == 0:
                prefix = masked[begin:pos].strip()
                if re.fullmatch(r'[A-Z][A-Z0-9_]*\s*\(.*\)', prefix, re.S):
                    pos += 1
                    break
            pos += 1
        if brace or paren or bracket:
            raise ValueError(f'unbalanced native definition at {begin}')
        raw = text[start:pos]
        if function or ('{' in masked[begin:pos] and ';' in masked[begin:pos]):
            yield raw
        start = pos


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
