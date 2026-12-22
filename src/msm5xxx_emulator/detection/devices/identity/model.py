"""Firmware model identity detection."""
from __future__ import annotations
from pathlib import Path
import functools
import re
from msm5xxx_emulator.detection.arm import thumb_bl_target, thumb_literal_value
from msm5xxx_emulator.detection.devices.identity.chipset import detect_chipset

MODEL_RE = re.compile(rb"(?:" rb"(?:SCH|SPH)-[A-Z]\d{3,4}|LG-[A-Z]{1,3}\d{3,4}|SCP-?\d{3,4}|" rb"IM-\d{4}|(?:PG|PH|PT)-[A-Z]\d{3,4}[A-Z]?|C-\d{3,4}|"
    rb"CX-\d{3,4}[A-Z]?|KTFT-[A-Z]\d{3,4}" rb")(?![A-Z0-9])")
_MODEL_FIELD_RE = re.compile(rb"(?<![A-Z0-9])(?:MODEL(?:[ _-]?(?:NAME|ID|NUMBER|NO))?|PRODUCT[ _-]?NAME|DEVICE[ _-]?(?:NAME|MODEL))"
    rb"(?:(?:[ \t]*[:=][ \t]*\x00{0,4})|(?:\x00{1,4}))([A-Z][A-Z0-9._/-]{2,23})(?![A-Z0-9])", re.I)
# shortcut: ASCII-labelled IDs with two or more digits only; add binary records when corpus evidence requires it.
_NUMERIC_MODEL_LABEL_RE = re.compile(rb"(?<![A-Z0-9])(?:MODEL(?:[ _.-]*(?:ID|NO\.?|NUMBER))?|"
    rb"(?:ID|NO\.?|NUMBER)[ _.-]*MODEL)(?![A-Z0-9])", re.I)
_NUMERIC_MODEL_VALUE_RE = re.compile(rb"(0x[0-9A-F]{2,8}|[0-9]{2,8})(?![A-Z0-9])", re.I)
# Populated only by unique same-image pairs of a labelled ID and a verified code name.
_NUMERIC_MODEL_NAMES: dict[int, str] = {
    1: "SCH-A562", 3: "SCH-V122", 19: "SK-5400", 20: "LG-SD1020", 22: "SCP-7200", 25: "SCH-X150", 26: "SCH-X250",
    27: "SCH-X460", 29: "SCH-X290", 30: "SCH-X430", 31: "SCH-X570", 32: "SCH-X590", 36: "SCH-X600", 38: "SCH-X700",
    40: "SCH-E100", 41: "SCH-V300", 43: "SCH-X730", 45: "SCH-A612", 47: "SCH-E110", 48: "SCH-E120", 49: "SCH-E130",
    52: "SCH-E200", 53: "SCH-V310", 55: "SCH-X820", 56: "SCH-X800", 57: "SCH-E140", 58: "SCH-E160", 59: "SCH-E170",
    61: "SCH-E250", 63: "SCH-E300", 64: "SCH-E370", 68: "SCH-V330", 69: "SCH-V420", 75: "SCH-V450", 85: "SCH-V540",
    90: "SCH-V490", 97: "SCH-E580", 125: "SPH-A840", 237: "SCP-7500", 310: "SPH-A640", 2400: "SCP-2400",
    6600: "SCP-6600", 7007: "SPH-W6300",
}
_CDM_RECORD_RE = re.compile(rb"(?<![A-Z0-9])CDM-?(\d{4})\x00UTSTARCOM INCORPORATED\x00", re.I)
_APPEAL_RECORD_RE = re.compile(rb"APPEAL TELELCOM\x00(V[0-9]{3,4})\x00", re.I)
_USER_AGENT_MODEL_RE = re.compile(rb";\s*([A-Z][A-Z0-9-]{2,23});\s*CELLPHONE\)", re.I)
_BREW_DEVICE_RECORD_RE = re.compile(rb"DeviceID\x00{1,4}([A-Z0-9._-]{3,32})\x00{1,4}Name\x00{1,4}"
    rb"([A-Z0-9._/-]{3,32})\x00{1,4}Manufacturer\x00{1,4}([A-Z][A-Z0-9 .,&'-]{2,40})"
    rb"\x00{1,4}Status\x00{1,4}Version(?:\x00|$)", re.I)
PRODUCT_TUPLE_RE = re.compile(rb"(?<![A-Z0-9])([A-Z][A-Z0-9]{1,7})\x00{1,4}" rb"([A-Z]\d{3,4})\x00{1,5}(MSM\d{4})\x00")
MOBILE_TYPE_RE = re.compile(rb"m_MobileType:\s*([A-Z][A-Z0-9]{1,7})-([A-Z]{1,3}\d{3,4});" rb"([A-Z0-9]+)")

def canonical_model(token: bytes | str) -> str:
    if isinstance(token, bytes):
        token = token.decode("ascii")
    value = re.sub(r"[_ ]+", "-", token.upper()).rstrip("/")
    return re.sub(r"^SCP(?=\d)", "SCP-", value)

def embedded_model_scores(image: bytes) -> dict[str, int]:
    """Score coherent product records, not inherited model-name literals."""
    upper = image.upper()
    occurrences: dict[str, list[int]] = {}
    for match in MODEL_RE.finditer(upper):
        candidate = canonical_model(match.group())
        occurrences.setdefault(candidate,[]).append(match.start())
    scores: dict[str, int] = {}
    for candidate, offsets in occurrences.items():
        score = 2 if len({offset // 0x1000 for offset in offsets}) >= 2 else 0
        context_score = 0
        company_bound = False
        for offset in offsets:
            near = upper[max(0, offset - 64):offset + 96]
            wide = upper[max(0, offset - 512):offset + 512]
            if b"S/W VER" in near or b"MODEL =" in near:
                context_score = max(context_score, 4)
            if b"COMPATIBLE;" in wide and b"CELLPHONE" in wide:
                context_score = max(context_score, 3)
            if any(marker in near for marker in (b"CORPORATION", b"INCORPORATED", b"CO. LTD", b"ELECTRONICS")):
                company_bound = True
        if company_bound:
            context_score = context_score + 2 if context_score else 6
        score += context_score
        if len(offsets) == 1 and any(marker in upper[max(0, offsets[0] - 1024):offsets[0] + 1024] for marker in (b"+CIS707", b"NO CARRIER", b"NO DIALTONE")):
            score -= 4
        scores[candidate] = score
    return scores

def _score_verified_model(scores: dict[str, int]) -> str | None:
    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    if not ranked or ranked[0][1] < 6:
        return None
    second_score = ranked[1][1] if len(ranked) > 1 else -1
    return ranked[0][0] if ranked[0][1] - second_score >= 3 else None

def verified_embedded_model(image: bytes, scores: dict[str, int] | None = None) -> str | None:
    scored = _score_verified_model(scores if scores is not None else embedded_model_scores(image))
    if scored is not None:
        return scored
    code_references = _model_code_reference_offsets(image)
    if len(code_references) == 1:
        return next(iter(code_references))
    if code_references:
        return None
    numeric_models = _numeric_model_id_records(image)
    return next(iter(numeric_models)) if len(numeric_models) == 1 else None

def structured_mobiletype_model(image: bytes, chipset: str | None = None, *, evidence_offsets: list[int] | None = None) -> str | None:
    """Return one product label closed by tuple and labelled MobileType data."""
    tuples = []
    start = 0
    while (position := image.find(b"MSM", start)) >= 0:
        for match in PRODUCT_TUPLE_RE.finditer(image, max(0, position - 24), min(len(image), position + 9)):
            if match.start(3) == position:
                tuples.append((match.group(2), match.group(3), match.start()))
        start = position + 3
    if len(tuples) != 1:
        return None
    product, tuple_chipset, tuple_at = tuples[0]
    if (chipset or detect_chipset(image, "")) != tuple_chipset.decode("ascii"):
        return None
    matches = []
    start = 0
    while (position := image.find(b"m_MobileType:", start)) >= 0:
        match = MOBILE_TYPE_RE.match(image, position, min(len(image), position + 64))
        if match is not None and match.group(2) == product:
            matches.append((match.group(1), match.group(2), match.start()))
        start = position + 1
    if len(matches) != 1:
        return None
    brand, mobile_product, mobile_at = matches[0]
    if evidence_offsets is not None:
        evidence_offsets.extend((tuple_at, mobile_at))
    return canonical_model(brand + b"-" + mobile_product)

# shortcut: one complete self-description compiler class; widen only with a peer.
_PRODUCT_CONSTRUCTOR = bytes.fromhex("90b5742000f0cefa2ba101602ca141602ba181600124846104730221071c79733422"
    "ba733221f9733321397430237b740021b974f97436213a757975bb753c77022000f0" "affa24a13862098801802349f81d1930f9860471786a230298435900084349000843"
    "0f23db029843490108434b00984389000843490008434b00984349030843c90a0843" "07235b0598430901084303235b069843c9000843490008431b019843011c7962"
    "b86a010a0902b962381c90bc08bc1847")
_PRODUCT_ALLOCATOR = bytes.fromhex("80b40c4f021c9108386849000b1801219207920f002a00dc0021490059180122d203" "8a188a42396001d23860002080bc7047")
_AT_PRODUCT_RE = re.compile(rb"([A-Za-z][A-Za-z .,&-]{1,63})\x00(" + MODEL_RE.pattern + rb") *\x00{1,3}OK\x00CONNECT\x00RING\x00NO CARRIER\x00")
_AT_SWVER_RE = re.compile(rb"([A-Za-z][A-Za-z .,&'-]{1,63})\x00(" + MODEL_RE.pattern + rb")\x00S/W VER:[^\x00]{0,24}\x00OK\x00CONNECT\x00RING\x00NO CARRIER\x00")
_AT_SWVER_COMPANY = (b"ELECTRONICS", b"CORPORATION", b"INCORPORATED", b"CO. LTD", b"CO.,LTD")

@functools.lru_cache(maxsize=1)
def _upper(image: bytes) -> bytes:
    return image.upper()

def _anchored_matches(pattern: re.Pattern, image: bytes, word: bytes, back: int = 0, span: int = 0):
    """Case-insensitive matches of pattern, tried only around occurrences of a word every match contains."""
    upper = _upper(image)
    seen = set()
    at = upper.find(word)
    while at >= 0:
        matches = pattern.finditer(image, max(0, at - back), at + len(word) + span) if back else (pattern.match(image, at),)
        for match in matches:
            if match is not None and match.start() not in seen:
                seen.add(match.start())
                yield match
        at = upper.find(word, at + 1)

@functools.lru_cache(maxsize=1)
def _model_field_records(image: bytes) -> dict[str, tuple[int, ...]]:
    records: dict[str, set[int]] = {}
    for match in (match for word in (b"MODEL", b"PRODUCT", b"DEVICE") for match in _anchored_matches(_MODEL_FIELD_RE, image, word)):
        value = match.group(1)
        if sum(48 <= byte <= 57 for byte in value) < 2:
            continue
        model = canonical_model(value)
        records.setdefault(model, set()).update((match.start(), match.start(1)))
    return {model: tuple(sorted(offsets)) for model, offsets in records.items()}

# shortcut: accept these typed text records only; add a parser when IDA finds another referenced field layout.
@functools.lru_cache(maxsize=1)
def _usb_descriptor_model_records(image: bytes) -> dict[str, tuple[int, ...]]:
    records: dict[str, set[int]] = {}
    position = image.find(b"\x03", 1)
    while position >= 1:
        start = position - 1
        length = image[start]
        position = image.find(b"\x03", position + 1)
        if length < 8 or length > 96 or length & 1 or start + length > len(image):
            continue
        raw = image[start + 2:start + length]
        if any(raw[index] for index in range(1, len(raw), 2)):
            continue
        text = raw[::2].upper()
        for match in MODEL_RE.finditer(text):
            model = canonical_model(match.group())
            records.setdefault(model, set()).update((start, start + 2 + 2 * match.start()))
    return {model: tuple(sorted(offsets)) for model, offsets in records.items()}

@functools.lru_cache(maxsize=1)
def _brew_device_model_records(image: bytes) -> dict[str, tuple[int, ...]]:
    records: dict[str, set[int]] = {}
    for match in _anchored_matches(_BREW_DEVICE_RECORD_RE, image, b"DEVICEID"):
        value = match.group(2)
        if sum(48 <= byte <= 57 for byte in value) < 2:
            continue
        model = canonical_model(value)
        records.setdefault(model, set()).update((match.start(), match.start(2)))
    return {model: tuple(sorted(offsets)) for model, offsets in records.items()}

# shortcut: labels with at most 32 bytes between ID/NO/NUMBER and MODEL; widen the window if a firmware needs it.
def _numeric_model_id_records(image: bytes) -> dict[str, tuple[int, ...]]:
    records: dict[str, set[int]] = {}
    for label in _anchored_matches(_NUMERIC_MODEL_LABEL_RE, image, b"MODEL", 32, 32):
        raw_suffix = image[label.end():label.end() + 64]
        suffix = raw_suffix.lstrip(b"\x00 \t:=#")
        value = _NUMERIC_MODEL_VALUE_RE.match(suffix)
        if value is None:
            continue
        token = value.group(1).decode("ascii")
        number = int(token, 16) if token.lower().startswith("0x") else int(token, 10)
        model = _NUMERIC_MODEL_NAMES.get(number)
        if model is None:
            continue
        value_at = label.end() + len(raw_suffix) - len(suffix) + value.start()
        records.setdefault(model, set()).update((label.start(), value_at))
    return {model: tuple(sorted(offsets)) for model, offsets in records.items()}

# shortcut: Thumb PC-relative references and literal pointers only; add indexed-table tracing if IDA finds a table-only identity.
def _model_code_reference_offsets(image: bytes) -> dict[str, tuple[int, ...]]:
    """Find names reached by Thumb PC-relative code references or literal pointers."""
    candidates: dict[str, set[int]] = {}

    def add(value: bytes, offset: int) -> None:
        model = canonical_model(value)
        candidates.setdefault(model, set()).add(offset)

    upper = image.upper()
    for match in MODEL_RE.finditer(upper):
        add(match.group(), match.start())
    for match in (_USER_AGENT_MODEL_RE.finditer(upper) if b"CELLPHONE)" in upper else ()):
        if sum(48 <= byte <= 57 for byte in match.group(1)) >= 2:
            add(match.group(1), match.start(1))
    for match in MOBILE_TYPE_RE.finditer(image):
        add(match.group(1) + b"-" + match.group(2), match.start(1))
    for model, offsets in _model_field_records(image).items():
        candidates.setdefault(model, set()).update(offsets)
    for parsed in (_usb_descriptor_model_records(image), _brew_device_model_records(image)):
        for model, offsets in parsed.items():
            candidates.setdefault(model, set()).update(offsets)
    for match in (_CDM_RECORD_RE.finditer(upper) if b"UTSTARCOM INCORPORATED\x00" in upper else ()):
        add(b"CDM-" + match.group(1), match.start())
    for match in _APPEAL_RECORD_RE.finditer(upper):
        add(match.group(1), match.start(1))

    def string_start(offset: int) -> int:
        start = offset
        while start > 0 and offset - start < 256 and 0x20 <= image[start - 1] <= 0x7e:
            start -= 1
        return start

    target_records: dict[int, set[tuple[str, int]]] = {}
    pointer_records: dict[int, set[tuple[str, int]]] = {}
    for model, offsets in candidates.items():
        for offset in offsets:
            record = (model, offset)
            for target in {offset, string_start(offset)}:
                target_records.setdefault(target, set()).add(record)
                pointer_records.setdefault(target, set()).add(record)
                pointer_records.setdefault(target | 1, set()).add(record)

    def referenced(target: int, opcode: int) -> bool:
        """True when a Thumb ADR (0xa0) or LDR literal (0x48) at some halfword reaches target."""
        if target & 3:
            return False
        for imm in range(256):
            base = target - imm * 4
            for pc in (base - 4, base - 2):
                if 0 <= pc < len(image) - 1 and image[pc] == imm and image[pc + 1] & 0xf8 == opcode:
                    return True
        return False

    # Search backwards from the few candidate strings instead of decoding every halfword.
    reached: dict[str, set[int]] = {}
    for target, records in target_records.items():
        if referenced(target, 0xa0):
            for model, offset in records:
                reached.setdefault(model, set()).add(offset)
    for value, records in pointer_records.items():
        needle = value.to_bytes(4, "little") if 0 <= value < 1 << 32 else None
        cell = image.find(needle) if needle else -1
        while cell >= 0:
            if cell & 3 == 0 and referenced(cell, 0x48):
                for model, offset in records:
                    reached.setdefault(model, set()).add(offset)
                break
            cell = image.find(needle, cell + 1)

    references = {model: tuple(sorted(offsets)) for model, offsets in reached.items()}
    return references

def _company_key(value: str) -> tuple[str, ...]:
    return tuple(word for word in re.findall(r"[A-Z0-9]+", value.upper()) if word not in {"CO", "LTD", "INC", "CORPORATION", "INCORPORATED"})

def _product_constructor_model(image: bytes, *, evidence_offsets: list[int] | None = None) -> tuple[str | None, str]:
    """Bind a full typed self-description producer to an independent AT record."""
    def text(at: int, limit: int = 64) -> str | None:
        if not 0 <= at < len(image):
            return None
        end = image.find(b"\0", at, min(len(image), at + limit + 1))
        if end < 0 or end == at:
            return None
        raw = image[at:end]
        return raw.decode("ascii") if all(32 <= b < 127 for b in raw) else None
    def adr(at: int) -> int | None:
        if not 0 <= at <= len(image) - 2:
            return None
        word = int.from_bytes(image[at:at + 2], "little")
        return ((at + 4) & ~3) + (word & 255) * 4 if word & 0xFF00 == 0xA100 else None
    variable = set(range(4, 8)) | set(range(0x42, 0x46))
    variable |= {8, 9, 12, 13, 16, 17, 0x46, 0x47, 0x4E, 0x4F}
    constructors = []
    start = 0
    while (at := image.find(_PRODUCT_CONSTRUCTOR[:4], start)) >= 0:
        start = at + 1
        if at & 1 or at + len(_PRODUCT_CONSTRUCTOR) > len(image):
            continue
        if any(image[at + i] != byte for i, byte in enumerate(_PRODUCT_CONSTRUCTOR) if i not in variable):
            continue
        allocator = thumb_bl_target(image, at + 4)
        if (allocator is None or not 0 <= allocator <= len(image) - 2 or thumb_bl_target(image, at + 0x42) != allocator or allocator + len(_PRODUCT_ALLOCATOR) >
            len(image) or any(image[allocator + i] != byte for i, byte in enumerate(_PRODUCT_ALLOCATOR) if i != 2) or image[allocator + 3] != 0x4F or
            thumb_literal_value(image, allocator + 2, 7) is None):
            continue
        model_at, company_at, repeated = (adr(at + offset) for offset in (8, 12, 16))
        locale_at = adr(at + 0x46)
        if (None in (model_at, company_at, repeated, locale_at) or company_at != repeated or min(model_at, company_at, locale_at) < at + len(_PRODUCT_CONSTRUCTOR)
            or locale_at > len(image) - 2 or thumb_literal_value(image, at + 0x4E, 1) is None):
            continue
        product, company = text(model_at), text(company_at)
        if (product is None or re.fullmatch(r"[A-Z]{1,3}[0-9]{3,4}[A-Z]?", product) is None or company is None or not _company_key(company)):
            continue
        constructors.append((product, _company_key(company), at))
    if not constructors:
        return None, "product-constructor-none"
    if len(constructors) != 1:
        return None, "product-constructor-ambiguous"
    product, company, constructor = constructors[0]
    matches = []
    for match in _AT_PRODUCT_RE.finditer(image):
        model = canonical_model(match.group(2))
        if (not constructor <= match.start() < constructor + len(_PRODUCT_CONSTRUCTOR) and _company_key(match.group(1).decode("ascii")) == company):
            matches.append((model, match.start()))
    if len(matches) != 1:
        return None, "product-constructor-at-ambiguous" if matches else "product-constructor-at-unclosed"
    if matches[0][0] != company[0] + "-" + product:
        return None, "product-constructor-at-mismatch"
    if evidence_offsets is not None:
        evidence_offsets.extend((constructor, matches[0][1]))
    return matches[0][0], "provisional-product-constructor-at"

# shortcut: one linked browser self-description compiler class, provisional only.
_BROWSER_BODIES = {'producer': ('b0b5051c141c2022402189b06846f9f733f900a12c396846f9f7b9f9c5f7f6fa002802d000a1343901e000a130396846f9f7adf916a16846f9f7a9f9a1f780fb011c6846f9f7a3f912a16846f9f79ff96846f9f71ffa6846f9f75df9071cb0f749f9381cb0f7a8f8021c201c0aa1caf7fefc381cb0f700fa381cb0f70dfa074800f001fe288009b0b0bc08bc01201847',
    (14, 24, 28, 48, 56, 60, 68, 76, 82, 88, 94, 100, 110, 116, 122, 128)), 'append': ('90b50f1c041c081caff79bfb021c391c201cfff7ddff90bc08bc1847', (8, 18)),
    'span': ('b0b5071c0d1c141c111cfff770ff391d03c9221c4018291c32f0b5fdb8680019b860b969814200d2b861b0bc08bc1847', (10, 24)), 'init': ('b0b5071c0c1c151c242132f0fffd201cb6f76efe38803888b7f730f83888b6f78fff78601c3730c7b0bc08bc1847',
    (10, 16, 24, 30)), 'strlen': ('90b4471c810708d001780130002902d1c01b90bc70478107f6d10b4ad40102c88b1a8b432340fad0c01b0a0601d10338efe70a0a120601d10238eae7090c0906e7d10138e5e70000',
    ())}
_BROWSER_RECORD = re.compile(rb"model\x00{1,4}([A-Z][A-Z0-9]{1,7}-[A-Z0-9]{2,12}/[A-Z0-9][A-Z0-9._-]{0,15})"
    rb"\x00{1,4}oem\x00([A-Z][A-Z0-9 .&-]{1,31})\x00psa.version\x00version.software\x00")

def _browser_shape(image: bytes, at: int, kind: str, bodies: dict) -> dict[int, int] | None:
    encoded, offsets = bodies[kind]
    body = bytes.fromhex(encoded)
    if at & 1 or not 0 <= at <= len(image) - len(body):
        return None
    variable = {i for offset in offsets for i in range(offset, offset + 4)}
    if any(image[at + i] != value for i, value in enumerate(body) if i not in variable):
        return None
    calls = {}
    for offset in offsets:
        target = thumb_bl_target(image, at + offset)
        if (target is None or not 0 <= target <= len(image) - 4 or image[target:target + 4] in (b"\0" * 4, b"\xff" * 4)):
            return None
        calls[offset] = target
    return calls

def _browser_literal_product_model(image: bytes) -> tuple[str | None, str]:
    """Return a linked software product label, never a physical model identity."""
    def shape(at: int, kind: str) -> dict[int, int] | None:
        return _browser_shape(image, at, kind, _BROWSER_BODIES)
    products = []
    start = 0
    prefix = bytes.fromhex(_BROWSER_BODIES['producer'][0])[:14]
    while (at := image.find(prefix, start)) >= 0:
        start = at + 1
        calls = shape(at, 'producer')
        if calls is None or at & 3 or at < 0x18 or at + 0xa0 > len(image):
            continue
        version = image[at - 0x18:at - 0xc].split(b'\0', 1)[0]
        if (re.fullmatch(rb'[0-9]+(?:\.[0-9]+){1,3}[a-z]?', version) is None or image[at - 0xc:at] != b' WEAK\0\0\0 \0\0\0'):
            continue
        # The same append receiver consumes static fragments and the getter result.
        append = calls[0x18]
        if any(calls[offset] != append for offset in (0x30, 0x38, 0x44, 0x4c)):
            continue
        linked = shape(append, 'append')
        init = shape(calls[0xe], 'init')
        if linked is None or init is None:
            continue
        if (shape(linked[8], 'strlen') is None or thumb_literal_value(image, linked[8] + 0x1a, 2) != 0x01010101 or shape(linked[0x12], 'span') is None):
            continue
        getter = calls[0x3c]
        if getter & 3 or image[getter:getter + 4] != bytes.fromhex('00487047'):
            continue
        model_at = thumb_literal_value(image, getter, 0)
        if model_at is None:
            continue
        records = [match for match in _BROWSER_RECORD.finditer(image, max(0, model_at - 9), min(len(image), model_at + 128)) if match.start(1) == model_at]
        if len(records) != 1:
            continue
        # PC-relative fragments are the literal opening/closing model delimiters.
        if image[at + 0x90:at + 0x98] != b" (\0\0)\0\0\0":
            continue
        # A second independent typed caller retains this getter's returned pointer.
        found = False
        position = 0
        while (position := image.find(bytes.fromhex('1190'), position)) >= 0:
            pc = position - 4
            position += 1
            if (pc >= 0 and not pc & 1 and thumb_bl_target(image, pc) == getter and thumb_bl_target(image, pc + 6) == linked[8] and image[pc + 10:pc + 12] ==
                bytes.fromhex('061c')):
                found = True
                break
        if found:
            products.append(records[0].group(1).decode('ascii'))
    if len(products) != 1:
        return None, 'browser-product-ambiguous' if products else 'browser-product-none'
    return products[0], 'provisional-browser-product-constructor'

_BROWSER_ADR_BODIES = { 'producer': ('f0b589b0051c141c20224021684616f087ff1f49684617f05df831f0d7fc002805d000a130396846'
    '17f054f804e000a13439684617f04ef816a1684617f04af8d3f7cafe011c684617f044f812a16846'
    '17f040f8684617f0cbf8684616f0d9ff071c3a1c0da1201c05f056f8381cf5f7c1fa0b4a0ba1201c' '05f030f80a4801f08ffd2880012009b0f0bc08bc1847', (14, 22, 26, 40, 52, 60,
    64, 72, 80, 86, 92, 104, 110, 120, 126)), 'append': ('90b5041c0f1c381cd9f73af8021c391c201cfff7daff90bc08bc1847', (8, 18)), 'span': ('b0b5071c0d1c141c211c381cfff713ff3a1d06ca8818221c291c42f094f9b8680019b860b869b968'
    '884201d2b868b861b0bc08bc1847', (12, 26)), 'init': ('b0b5071c0c1c151c2421381c43f070fe201cdef741f838803888def775fa3888def7aaf97860fc61' '3d62b0bc08bc1847', (12,
    18, 26, 32)), 'strlen': _BROWSER_BODIES['strlen'], }
_BROWSER_LENGTH_FRAME = bytes.fromhex('f7b595b00020149000240026149f179a002a00d0a4e0')

def _browser_adr_product_model(image: bytes) -> tuple[str | None, str]:
    """Close the separate inline-getter software-description compiler class."""
    def text(at: int | None, limit: int) -> bytes | None:
        if type(at) is not int or not 0 <= at < len(image):
            return None
        end = image.find(b"\0", at, min(len(image), at + limit + 1))
        if end <= at:
            return None
        value = image[at:end]
        return value if all(32 <= byte < 127 for byte in value) else None
    products = []
    start = 0
    prefix = bytes.fromhex(_BROWSER_ADR_BODIES['producer'][0])[:14]
    while (at := image.find(prefix, start)) >= 0:
        start = at + 1
        calls = _browser_shape(image, at, 'producer', _BROWSER_ADR_BODIES)
        if calls is None or at & 3 or at + 0xac > len(image):
            continue
        append = calls[0x16]
        if any(calls[offset] != append for offset in (0x28, 0x34, 0x3c, 0x48, 0x50)):
            continue
        linked = _browser_shape(image, append, 'append', _BROWSER_ADR_BODIES)
        if (linked is None or _browser_shape(image, calls[0xe], 'init', _BROWSER_ADR_BODIES) is None or _browser_shape(image, linked[0x12], 'span',
            _BROWSER_ADR_BODIES) is None or _browser_shape(image, linked[8], 'strlen', _BROWSER_ADR_BODIES) is None or thumb_literal_value(image, linked[8] +
            0x1a, 2) != 0x01010101):
            continue
        getter = calls[0x40]
        if getter & 3 or image[getter:getter + 4] != bytes.fromhex('00a07047'):
            continue
        product = text(getter + 4, 64)
        records = [match for match in _BROWSER_RECORD.finditer(image) if match.group(1) == product]
        if len(records) != 1:
            continue
        version = text(thumb_literal_value(image, at + 0x12, 1), 64)
        build = text(thumb_literal_value(image, at + 0x72, 2), 512)
        if (version is None or re.fullmatch(rb'[0-9]+(?:\.[0-9]+){1,3}(?: \([A-Za-z0-9 -]{1,16}\))?', version) is None or build is None or not build.startswith(b'Built on ')
            or thumb_literal_value(image, at + 0x7c, 0) != 0x500c or image[at + 0x94:at + 0xa0] != b' (\0\0)\0\0\0v\0\0\0' or image[at + 0xa4:at + 0xa8] !=
            b'i\0\0\0'):
            continue
        consumers = []
        position = 0
        while (position := image.find(bytes.fromhex('11901198'), position)) >= 0:
            pc = position - 4
            position += 1
            frame = pc - 0x160
            if (frame >= 0 and not pc & 1 and image[frame:frame + len(_BROWSER_LENGTH_FRAME)] == _BROWSER_LENGTH_FRAME and thumb_bl_target(image, pc) == getter
                and thumb_bl_target(image, pc + 8) == linked[8] and image[pc + 12:pc + 16] == bytes.fromhex('05042d14')):
                consumers.append(pc)
        if len(consumers) == 1:
            products.append(product.decode('ascii'))
    if len(products) != 1:
        return None, 'browser-product-ambiguous' if products else 'browser-product-none'
    return products[0], 'provisional-browser-product-adr-constructor'

def _browser_product_model(image: bytes) -> tuple[str | None, str]:
    candidates = [_browser_literal_product_model(image), _browser_adr_product_model(image)]
    complete = [candidate for candidate in candidates if candidate[0] is not None]
    if len(complete) > 1 or any(reason == 'browser-product-ambiguous' for _, reason in candidates):
        return None, 'browser-product-ambiguous'
    return complete[0] if complete else (None, 'browser-product-none')

def _model_evidence(image: bytes, scores: dict[str, int], chipset: str | None,
                    code_references: dict[str, tuple[int, ...]] | None = None) -> list[tuple[str, str, int, tuple[int, ...]]]:
    """Collect independent identity observations and their firmware offsets."""
    observations = []
    upper = image.upper()
    offsets: dict[str, list[int]] = {}
    for match in MODEL_RE.finditer(upper):
        offsets.setdefault(canonical_model(match.group()),[]).append(match.start())
    for model, score in scores.items():
        # Context-bound repeated literals are useful, but inherited strings are common.
        if score >= 5:
            observations.append((model, "embedded", score, tuple(offsets.get(model, ()))))
    for model, field_offsets in _model_field_records(image).items():
        observations.append((model, "model-field", 5, field_offsets))
    for model, field_offsets in _brew_device_model_records(image).items():
        observations.append((model, "brew-device-name", 5, field_offsets))
    for model, field_offsets in _usb_descriptor_model_records(image).items():
        observations.append((model, "usb-descriptor", 5, field_offsets))
    for match in (_USER_AGENT_MODEL_RE.finditer(upper) if b"CELLPHONE)" in upper else ()):
        value = match.group(1)
        if sum(48 <= byte <= 57 for byte in value) >= 2:
            observations.append((canonical_model(value), "user-agent-model", 5, (match.start(1),)))
    for match in MOBILE_TYPE_RE.finditer(image):
        model = canonical_model(match.group(1) + b"-" + match.group(2))
        observations.append((model, "mobiletype-record", 5, (match.start(1),)))
    for model, reference_offsets in (code_references or {}).items():
        observations.append((model, "code-reference", 8, reference_offsets))
    for model, field_offsets in _numeric_model_id_records(image).items():
        observations.append((model, "numeric-model-id", 8, field_offsets))
    swver_records = []
    for match in _AT_SWVER_RE.finditer(image):
        company = match.group(1).upper()
        if any(marker in company for marker in _AT_SWVER_COMPANY):
            swver_records.append((canonical_model(match.group(2)), match.start()))
    swver_models = {model for model, _ in swver_records}
    if len(swver_models) == 1:
        model = next(iter(swver_models))
        observations.append((model, "at-revision-identity", 6, tuple(offset for _, offset in swver_records)))
    # Manufacturer-bound CDM labels are corroborated by a distinct version record.
    cdm_records = list(_CDM_RECORD_RE.finditer(upper))
    if len(cdm_records) == 1:
        record = cdm_records[0]
        version = upper.find(b"UTSTARCOM INCORPORATED\x00S/W VER:")
        if version >= 0 and version // 0x1000 != record.start() // 0x1000:
            observations.append(("CDM-" + record.group(1).decode("ascii"), "manufacturer-cdm", 6, (record.start(), version)))
    appeal_records = list(_APPEAL_RECORD_RE.finditer(upper))
    if len(appeal_records) == 1:
        record = appeal_records[0]
        token = record.group(1)
        browser = upper.find(b"; " + token + b"; CELLPHONE)")
        version = upper.find(b"1.0\x00" + token + b"\x00")
        if browser >= 0 and version >= 0 and len({record.start() // 0x1000, browser // 0x1000, version // 0x1000 }) == 3:
            # Three distinct product, handset and version records corroborate the label.
            observations.append((token.decode("ascii"), "appeal-product", 6, (record.start(1), browser + 2, version + 4)))
    mobile_records = list(MOBILE_TYPE_RE.finditer(image))
    mobile_models = {canonical_model(match.group(1) + b"-" + match.group(2)) for match in mobile_records}
    if len(mobile_models) == 1:
        mobile = next(iter(mobile_models))
        locations = offsets.get(mobile,[])
        if len({offset // 0x1000 for offset in locations}) >= 2:
            # A unique labelled mobile type corroborated elsewhere is a candidate.
            observations.append((mobile, "mobiletype-repeated", 5, tuple(match.start() for match in mobile_records) + tuple(locations)))
    product_offsets: list[int] = []
    product, reason = _product_constructor_model(image, evidence_offsets=product_offsets)
    if product:
        # A typed constructor and an independent AT record identify a product.
        observations.append((product, reason, 9, tuple(product_offsets)))
    structured_offsets: list[int] = []
    structured = structured_mobiletype_model(image, chipset, evidence_offsets=structured_offsets)
    if structured:
        # The mobile type is tied to a unique product/chipset tuple.
        observations.append((structured, "structured-mobiletype", 8, tuple(structured_offsets)))
    browser, reason = _browser_product_model(image)
    if browser:
        # Browser labels can identify software rather than the physical handset.
        positions = tuple(match.start(1) for match in _BROWSER_RECORD.finditer(image) if match.group(1).decode("ascii") == browser)
        observations.append((browser, reason, 4, positions))
    return observations

def detect_model(image: bytes, path: Path, scores: dict[str, int] | None = None, chipset: str | None = None, *, notes: list[str] | None = None) -> str | None:
    """Aggregate firmware observations, preserving verified embedded identities."""
    scores = scores if scores is not None else embedded_model_scores(image)
    verified = _score_verified_model(scores)
    code_references = {} if verified is not None else _model_code_reference_offsets(image)
    if verified is None and len(code_references) == 1:
        verified = next(iter(code_references))
    if verified is None and not code_references:
        numeric_models = _numeric_model_id_records(image)
        if len(numeric_models) == 1:
            verified = next(iter(numeric_models))
    observations = _model_evidence(image, scores, chipset, code_references)
    families: dict[tuple[str, str], int] = {}
    for model, kind, weight, _ in observations:
        # Mobile type and embedded literals overlap; count their family once.
        family = "strings" if kind in {"embedded", "mobiletype-repeated", "structured-mobiletype"} else kind
        key = (model, family)
        families[key] = max(families.get(key, 0), weight)
    totals: dict[str, int] = {}
    for (model, _), weight in families.items():
        totals[model] = totals.get(model, 0) + weight
    adjusted = {model: total - max((other for candidate, other in totals.items() if candidate != model), default =0) // 2 for model, total in totals.items()}
    ranked = sorted(adjusted, key=lambda model: (-adjusted[model], model))
    # A verified identity cannot be displaced by a provisional observation.
    winner = verified or (ranked[0] if ranked and adjusted[ranked[0]] >= 4 and (len(ranked) == 1 or totals[ranked[0]] - totals[ranked[1]] >= 3) else None)
    if notes is not None:
        for model, kind, weight, offsets in observations:
            locations = ",".join(f"0x{offset:X}" for offset in offsets) or "unavailable"
            notes.append(f"model-evidence {kind} {model} score={weight} offsets={locations}")
        if winner:
            notes.append(f"model-evidence winner={winner} tier={'verified' if verified else 'candidate'}")
        if len(totals) > 1:
            notes.append("model-evidence conflict")
    return winner
