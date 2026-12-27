"""RGB565 window panel and mono page panel, each on its own chip select."""
from __future__ import annotations

import re

MAIN_PORT, SUB_PORT = 0x02000000, 0x02C00000


def _bytes(text):
    return re.escape(bytes.fromhex(text))


# frame(): r7 = width << 18 is the port; 42=60, window 4D 4E 4F 50 = 0 0 x1 y1, cursor 20 = 0 0,
# then width halfwords for each of height lines to port + 2, and 42=0.
_FRAME = re.compile(
    _bytes("f0b4") + rb"(?P<right>.)\x26(?P<bottom>.)\x25(?P<width>.)\x21(?P<height>.)\x22.\x48"
    + _bytes("42238f04") + rb"[\x00\x40\x80\xc0][\x68-\x6f]"
    + _bytes("3b7060233b704d233b7000243c704e233b703c704f233b703e7050233b703d7020233b703c703c70"
             "0023") + rb".\xe0" + _bytes("0025") + rb".\xe0"
    + _bytes("6e00865b7e8001358d42") + rb".\xdb" + _bytes("ff300130" "01339342") + rb".\xdb"
    + _bytes("42233b703c70f0bc7047"), re.S)
# clear(): cursor 40=0, 41=0, then count << shift white pixels after command 20.
_CLEAR = re.compile(
    _bytes("4020c104087000220a70412008700a7020200870") + rb".\x4a" + _bytes("00204a800130")
    + rb"(?P<count>.)\x23(?P<shift>.\x03)" + _bytes("9842f9db7047"), re.S)
# refresh(source): port = 0B << 22; each page n sends B0 | last - n, column 0 and its bytes to port + 2.
_REFRESH = re.compile(
    _bytes("f0b4") + rb"(?P<last>.)\x27" + _bytes("002400220b25ad05b91ab02319432970102129702c700021")
    + rb"(?P<stride>.)\x26" + _bytes("56437318c35cab7001310906090e") + rb"(?P<columns>.)\x29.\xdb"
    + _bytes("01321206120e") + rb"(?P<pages>.)\x2a.\xdb" + _bytes("f0bc7047"), re.S)


def find_port_page_window(image: bytes) -> dict | None:
    """Return both panels, or None unless every writer and size agrees."""
    if not isinstance(image, bytes):
        return None
    found = [[match for match in pattern.finditer(image) if not match.start() & 1]
             for pattern in (_FRAME, _CLEAR, _REFRESH)]
    if any(len(matches) != 1 for matches in found):
        return None
    (frame,), (clear,), (refresh,) = found
    width, height = frame["width"][0], frame["height"][0]
    shift = int.from_bytes(clear["shift"], "little")
    columns, pages = refresh["columns"][0], refresh["pages"][0]
    # The source advances 256 bytes a line, so only a full line of 128 pixels is a frame.
    if (width << 18 != MAIN_PORT or (frame["right"][0], frame["bottom"][0]) != (width - 1, height - 1)
            or shift >> 11 or shift & 63 != 0x1B or clear["count"][0] << (shift >> 6) != width * height
            or not 0 < pages <= 8 or refresh["last"][0] != pages - 1
            or refresh["stride"][0] != columns or not 1 < columns <= 132):
        return None
    return {"width": width, "height": height, "outside": (columns, pages, 0),
            "spans": [(match.start(), len(match[0])) for match in (frame, clear, refresh)]}
