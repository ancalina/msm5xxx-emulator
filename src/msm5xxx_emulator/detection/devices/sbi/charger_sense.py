"""Charger and battery channels of the power-on check behind the mux ADC reader."""
from __future__ import annotations

import re

from msm5xxx_emulator.core.board_inputs import BoardStatusInput
from msm5xxx_emulator.detection.facts import facts_for
from .mux_battery import _READER_BODY, adc_gates, channel_mux

_READER = re.compile(rb'\xff\xb5' + _READER_BODY, re.S)
# four reads of one channel; above the first limit return 2, above the second 1, else 3
_CHARGER = re.compile(rb'\x00\xb5(.)\x20.{4}(?:\1\x20.{4}){3}(.)\x28\x02\xdd\x02\x20\x08\xbc\x18\x47'
                      rb'(.)\x28\x01\xdd\x01\x20\xf9\xe7\x03\x20\xf7\xe7', re.S)
# three settling reads, then the eight-sample loop of the battery average
_BATTERY = re.compile(rb'\xf8\xb5\x08\x20\x00\x90\x00\x25\x00\x24(.)\x20.{4}(?:\1\x20.{4}){2}'
                      rb'\x00\x26\x00\x27\x0e\xe0\1\x20.{4}\x00\x2f', re.S)


def _channel_check(image, pattern, first, count, gates):
    """The only aligned match whose ``movs r0, #channel; bl`` pairs all reach a gate."""
    facts = facts_for(image)
    found = [match for match in pattern.finditer(image) if not match.start() & 1 and
             all(facts.thumb_call_target(match.start() + first + 6 * index) in gates
                 for index in range(count))]
    return found[0] if len(found) == 1 else None


def find_charger_sense(image: bytes) -> tuple[BoardStatusInput, int] | None:
    """Return the idle charger input and battery mux on the same converter."""
    linked = adc_gates(image, _READER)
    if linked is None:
        return None
    table, gates = linked
    charger = _channel_check(image, _CHARGER, 4, 4, gates)
    battery = _channel_check(image, _BATTERY, 12, 3, gates)
    if (charger is None or battery is None or charger[1] == battery[1] or
            charger[2][0] <= charger[3][0] or
            facts_for(image).thumb_call_target(battery.start() + 36) not in gates):
        return None
    sense = channel_mux(image, table, charger[1][0])
    mux = channel_mux(image, table, battery[1][0])
    if sense is None or mux is None or sense == mux:
        return None
    # The lower comparison admits the disconnected band, including its limit.
    pin = BoardStatusInput(sense, 0xff, charger[3][0] // 2, "charger",
                           "four-sample classifier and battery average")
    return pin, mux
