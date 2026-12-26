"""Local test-card settings and the binary file shared with the UART peer."""
from __future__ import annotations

from pathlib import Path
import re
import struct

from ..state_io import atomic_write_bytes

DEFAULTS = {
    'uim_mdn': '0000000000', 'uim_imsi': '000000000000000', 'uim_min': '0000000000',
    'uim_sid': 0, 'uim_nid': 0, 'uim_pin': '', 'uim_phonebook': '', 'uim_sms': '',
}
_RECORDS = 16
_ADN_LENGTH = 32
_SMS_LENGTH = 255


def _digits(value, length):
    return type(value) is str and len(value) == length and value.isascii() and value.isdigit()


def _bcd(number):
    return bytes(int(pair[1] + pair[0], 16) for pair in
                 re.findall('..', number + 'f'))


def _records(profile):
    contacts = profile['uim_phonebook'].splitlines()
    messages = profile['uim_sms'].splitlines()
    if max(len(contacts), len(messages)) > _RECORDS:
        raise ValueError('At most 16 phonebook and 16 SMS records')
    for line in contacts:
        name, _, number = line.partition('|')
        if (not re.fullmatch('[ -~]{1,18}', name) or
                not re.fullmatch('[0-9]{1,20}', number)):
            raise ValueError('Use Name|number with 1–18 ASCII characters and 1–20 digits')
        digits = _bcd(number)
        yield (name.encode('ascii').ljust(18, b'\xff') +
               bytes([len(digits) + 1, 0x81]) + digits.ljust(12, b'\xff'))
    yield b'\xff' * (_ADN_LENGTH * (_RECORDS - len(contacts)))
    for line in messages:
        if not re.fullmatch('(?:[0-9a-fA-F]{2}){1,255}', line):
            raise ValueError('Use one SMS record per line, 1–255 hexadecimal bytes')
        yield bytes.fromhex(line).ljust(_SMS_LENGTH, b'\xff')
    yield (b'\0' + b'\xff' * (_SMS_LENGTH - 1)) * (_RECORDS - len(messages))


def validate_profile(mapping):
    if not isinstance(mapping, dict) or mapping.keys() - DEFAULTS.keys():
        raise ValueError('Invalid UIM settings')
    values = {**DEFAULTS, **mapping}
    for key, default in DEFAULTS.items():
        if type(values[key]) is not type(default):
            raise ValueError(f'Invalid {key}')
    for key in ('uim_mdn', 'uim_min', 'uim_imsi'):
        if not _digits(values[key], len(DEFAULTS[key])):
            raise ValueError(f'{key} requires {len(DEFAULTS[key])} digits')
    if not (0 <= values['uim_sid'] <= 32767 and 0 <= values['uim_nid'] <= 65535):
        raise ValueError('Home SID must be 0–32767 and NID 0–65535')
    if values['uim_pin'] and not re.fullmatch('[0-9]{4,8}', values['uim_pin']):
        raise ValueError('UIM PIN requires 4–8 digits or an empty field')
    tuple(_records(values))
    return values


def _imsi(digits):
    # C.S0023 IMSI_T and IMSI_M share a packed, decimal-biased MIN layout.
    if not int(digits):
        return bytes(10)  # Unprogrammed, including the provisioned flag.

    def group(s):
        return int(''.join(str((int(d) - 1) % 10) for d in s))

    low = group(digits[8:11]) << 14 | (int(digits[11]) or 10) << 10 | group(digits[12:])
    return (struct.pack('<BH', 0, group(digits[5:8])) + low.to_bytes(3, 'little') +
            struct.pack('<BBH', group(digits[3:5]), 0x80, group(digits[:3])))


def prepare_card(directory: Path, profile: dict) -> Path:
    """Seed records independently. A changed seed edits only its own slots."""
    values = validate_profile(profile)
    pin = values['uim_pin'].encode('ascii').ljust(8, b'\xff')
    imsi = values['uim_imsi']
    header = (b'UIM1' + pin + b'\x03' + _imsi(imsi[:5] + values['uim_min']) +
              _imsi(imsi) + b'\x0a' + _bcd(values['uim_mdn']).ljust(10, b'\xff') +
              struct.pack('<HHB', values['uim_sid'], values['uim_nid'], 0))
    seed = b''.join(_records(values))
    live = bytearray(seed)
    path = directory / 'uim.card'
    # A different PIN selects a different removable card. Keep locked cards
    # intact and keep PIN values out of the path passed to QEMU.
    slot = 1
    while path.exists():
        with path.open('rb') as stream:
            old = stream.read(len(header) + 2 * len(seed) + 1)
        if (len(old) != len(header) + 2 * len(seed) or old[:4] != header[:4] or
                old[12] > 3):
            raise ValueError('Invalid UIM card state')
        if old[4:12] != pin:
            slot += 1
            path = directory / f'uim-{slot}.card'
            continue
        header = header[:12] + old[12:13] + header[13:]
        previous = old[len(header) + len(seed):]
        start = 0
        for width in (_ADN_LENGTH, _SMS_LENGTH):
            for _ in range(_RECORDS):
                end = start + width
                if previous[start:end] == seed[start:end]:
                    live[start:end] = old[len(header) + start:len(header) + end]
                start = end
        break
    atomic_write_bytes(path, header + live + seed)
    return path
