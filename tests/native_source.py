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
            if prefix < len(raw):
                raw = raw[:prefix] + restore + raw[prefix:]
        chunks.append(raw)
    # Definitions added after the split live outside source regions; append them.
    for name in sorted({p.name for p in path.parent.glob('msm5xxx-poc*.c')} | {'msm5xxx-poc-internal.h'}):
        content = files.get(name) or path.with_name(name).read_text(**kwargs)
        outside = _REGION.sub('', content)
        chunks.extend('\n' + match.group(0) + '\n' for match in _DEFINITION.finditer(outside))
    return ''.join(chunks)


_REGION = re.compile(r'/\* split-source: (\w+) \*/\n.*?\n/\* split-source-end: \1 \*/\n', re.S)
# A function or initializer body, or a struct/enum/union type, starting in column 0.
_DEFINITION = re.compile(
    r'^[A-Za-z_][^\n;{}]*?(?:\)|=)\s*\{.*?^\};?[ \t]*$'
    r'|^(?:typedef )?(?:struct|enum|union)\b[^\n;{]*\{.*?^\}[^\n]*;[ \t]*$', re.S | re.M)
