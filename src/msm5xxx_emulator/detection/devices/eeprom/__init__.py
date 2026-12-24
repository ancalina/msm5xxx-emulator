"""EEPROM source evidence and its captured driver parameters."""
from __future__ import annotations
from dataclasses import dataclass
from .catalog import (EEPROM_24LCXX_WRITE_PREFIX, EEPROM_24LCXX_READ_SIGNATURE, EEPROM_24LC64_CLASS_A_WRITE_PREFIX, EEPROM_24LC64_CLASS_A_READ_PREFIX,
    EEPROM_24LC64_CLASS_A_SENTINEL, EEPROM_24LC64_CLASS_B_WRITE_PREFIX, EEPROM_24LC64_CLASS_B_READ_PREFIX, EEPROM_24LC64_CLASS_B_BOUND,
    EEPROM_24LCXX_SPLIT_BANK_WRITE_PREFIX, EEPROM_24LCXX_SPLIT_BANK_READ_PREFIX, EEPROM_24LCXX_NESTED_BYTE_WRITE_PREFIX,
    EEPROM_24LCXX_NESTED_BYTE_READ_PREFIX, EEPROM_24LCXX_INIT_SIGNATURE, EEPROM_24LCXX_SHARED_BYTE_WRITE_PREFIX,
    EEPROM_24LCXX_DESCRIPTOR_BYTE_WRITE_PREFIX, EEPROM_24LCXX_DESCRIPTOR_BYTE_READ_PREFIX, EEPROM_24LCXX_HALFWORD_READ_PREFIX)
from .drivers import (eeprom_24lcxx_write_at, eeprom_24lc64_class_a_write_at, find_24lc64_class_a_driver, find_24lc64_class_b_driver,
    _eeprom_geometry_literal_at, _paired_eeprom_driver, find_24lcxx_split_bank_driver, find_24lcxx_nested_byte_driver, find_24lcxx_shared_byte_driver,
    find_24lcxx_descriptor_byte_driver, find_24lcxx_shadow_byte_driver, find_24lcxx_descriptor_halfword_driver, find_24lcxx_driver)
from .latched import find_latched_driver
from .guarded import find_24lcxx_guarded_driver
from .projection import (eeprom_gpio_plan, eeprom_gpio_profile, eeprom_gpio_property, eeprom_gpio_window, eeprom_gpio_capacity,)

@dataclass(frozen=True, slots=True)
class DriverEntries:
    read: int | None = None
    write: int | None = None
    geometry: int | None = None
    capacity: int | None = None
    notes: tuple[str, ...] = ()

def capture_entries(image: bytes) -> DriverEntries:
    driver = find_24lcxx_driver(image)
    notes = []
    read = write = geometry = capacity = None
    if driver is not None:
        read, write, geometry = driver
        notes.append("24LCxx EEPROM read/write driver and geometry descriptor detected")
    else:
        static = find_24lc64_class_b_driver(image)
        if static is not None:
            read, write, capacity = static
            notes.append("24LC64 EEPROM read/write driver and static 0x2000-byte " "capacity guards detected")
        elif (latched := find_latched_driver(image)) is not None:
            read, write, geometry = latched[:3]
            notes.append("24LCxx EEPROM driver on a GPIO latch table detected")
        elif (guarded := find_24lcxx_guarded_driver(image)) is not None:
            read, write, capacity = guarded
            notes.append("24LCxx EEPROM read/write driver with a 0x8000-byte offset guard detected")
        elif (EEPROM_24LC64_CLASS_B_READ_PREFIX[:6] in image or EEPROM_24LC64_CLASS_B_WRITE_PREFIX[:4] in image):
            notes.append("24LC64 static-capacity EEPROM candidate rejected: " "marker, read/write pair, or bound guards are incomplete")
    if (driver is None and EEPROM_24LCXX_HALFWORD_READ_PREFIX in image and EEPROM_24LCXX_SPLIT_BANK_WRITE_PREFIX in image):
        notes.append("24LCxx halfword EEPROM candidate rejected: missing or ambiguous " "paired read/write entries or initialized geometry")
    return DriverEntries(read, write, geometry, capacity, tuple(notes))

from .configuration import configuration_fields
