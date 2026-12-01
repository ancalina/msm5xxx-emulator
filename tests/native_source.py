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
        raw = content[start:content.index(end, start)]
        if restore:
            # Linkage precedes the first code token, after any leading comments.
            prefix = re.match(r'(?:\s|/\*.*?\*/|//[^\n]*\n)*', raw, re.S).end()
            raw = raw[:prefix] + restore + raw[prefix:]
        chunks.append(raw)
    return ''.join(chunks)
