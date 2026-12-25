"""RGB565 window panel and mono page panel behind one command/pixel mode port."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

# MOVS r,#1; LSLS r,r,#25 is chip select 0x02000000: mode 0 or 1 there, then the value at a panel's own offset.
MODE_PORT, MAIN_PORT, SUB_PORT = 0x02000000, 0x02000004, 0x0200000C
_BL = rb".[\xf0-\xf7].[\xf8-\xff]"
# Command writer: bit 7 of every byte is display off, taken from a RAM flag.
_COMMAND = re.compile(rb"\x00\x21\x01\x22\x52\x06\x11\x80.\x49\xc9\x78\x00\x29\x01\xd1\x80\x21\x08\x43\x90\x80\x70\x47", re.S)
_PIXEL = bytes.fromhex("01214a06118090807047")
_SUB_COMMAND = bytes.fromhex("0021012252061170" "10737047")
_SUB_DATA = bytes.fromhex("01214a061170" "10737047")
# window(x, y, width, height): x1 wraps at 128 and y1 at the MOVS value; then 4D 4E 50 4F and cursor 20.
_WINDOW = re.compile(
    rb"\xf0\xb5\x04\x1c\x80\x18\x0f\x1c\x01\x38\x04\xd5\x40\x42\x40\x06\x40\x0e\x40\x42\x01\xe0\x40\x06\x40\x0e"
    rb"\x05\x04\x2d\x0c\xf9\x18\x01\x39(?P<height>.)\x20" + _BL + rb"\x0e\x04\x36\x0c"
    + b"".join(re.escape(bytes.fromhex(setup)) + b"(" + _BL + b")" for setup in
               ("4d20", "201c", "4e20", "381c", "5020", "301c", "4f20", "281c", "2020", "201c", "381c")), re.S)
# clear(colour): cursor 20 0 0, then one pixel per count.
_CLEAR = re.compile(
    rb"\x90\xb5\x04\x1c\x20\x20(" + _BL + rb")\x00\x20(" + _BL + rb")\x00\x20(" + _BL + rb")\x00\x27\x20\x1c(" + _BL
    + rb")\x01\x37\x3f\x04\x3f\x0c(?P<count>.)\x23(?P<shift>.\x03)\x9f\x42\xf5\xdb", re.S)
WIDTH = 128
# column(x): 10 | x' >> 4, then x' & 15, where x' is x plus the controller's first wired column.
_COLUMN = re.compile(rb"\xc0\x00(?P<origin>.)\x30\x80\xb5\x07\x06\x3f\x0e\x38\x09\x10\x30(" + _BL
                     + rb")\x38\x07\x00\x0f(" + _BL + rb")\x80\xbc\x08\xbc\x18\x47", re.S)
# page(n) sends B7 - n for eight pages.
_PAGE = re.compile(rb"\x00\xb5\x08\x28.\xd2.\xa3\x1b\x5c\x5b\x00\x9f\x44\x00\x00.{8}\xb7\x20.\xe0\xb6\x20.\xe0\xb5\x20.\xe0"
                   rb"\xb4\x20.\xe0\xb3\x20.\xe0\xb2\x20.\xe0\xb1\x20.\xe0\xb0\x20(" + _BL + rb")", re.S)
# refresh: column setter once a page, data byte, column count, page count.
_REFRESH = re.compile(rb"\x79\x7a\x00\x29\x03\xd0(" + _BL + rb")\x00\x20\x78\x72\x20\x78(" + _BL
                      + rb")\x20\x78\x01\x34\x28\x70\x38\x7a\x01\x35\x01\x30\x38\x72\x38\x7a(?P<columns>.)\x28.\xdb"
                      rb"\xf8\x79\x01\x30\xf8\x71\xf8\x79(?P<pages>.)\x28.\xdb", re.S)


def find_mode_page_window(image: bytes) -> dict | None:
    """Return both panels, or None unless each writer, setter and size agree."""
    if not isinstance(image, bytes):
        return None
    facts = facts_for(image)

    def only(pattern, *writers):
        """The only aligned match whose captured calls reach these writers in order."""
        calls = [group for group in range(1, pattern.groups + 1) if group not in pattern.groupindex.values()]
        found = [match for match in pattern.finditer(image) if not match.start() & 1
                 and all(facts.thumb_call_target(match.start(group)) in writer
                         for group, writer in zip(calls, writers, strict=True))]
        return found[0] if len(found) == 1 else None

    def starts(code):
        return {match.start() for match in re.finditer(re.escape(code), image) if not match.start() & 1}

    commands = {match.start() for match in _COMMAND.finditer(image) if not match.start() & 1}
    window = only(_WINDOW, *[commands] * 11)
    clear = only(_CLEAR, *[commands] * 3, starts(_PIXEL))
    setters = {match.start() for match in _COLUMN.finditer(image) if not match.start() & 1}
    refresh = only(_REFRESH, setters, starts(_SUB_DATA))
    if None in (window, clear, refresh):
        return None
    # The boot loader has its own copy of the page panel's setters; use the pair that refresh calls.
    column = _COLUMN.match(image, facts.thumb_call_target(refresh.start(1)))
    writers = {facts.thumb_call_target(column.start(group)) for group in (2, 3)}
    page = only(_PAGE, writers) if len(writers) == 1 and writers <= starts(_SUB_COMMAND) else None
    height, shift = window["height"][0], int.from_bytes(clear["shift"], "little")
    if (page is None or shift >> 11 or shift & 63 != 0x1B
            or clear["count"][0] << (shift >> 6) != WIDTH * height):
        return None
    columns, pages, origin = refresh["columns"][0], refresh["pages"][0], column["origin"][0]
    if pages != 8 or not 0 < columns <= 132 - origin:
        return None
    return {"width": WIDTH, "height": height, "secondary": (columns, pages, origin),
            "spans": [(match.start(), match.end() - match.start()) for match in (window, clear, column, page, refresh)]}
