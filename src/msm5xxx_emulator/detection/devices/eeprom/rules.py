"""EEPROM GPIO roles derived from the detected driver and its callees."""
from __future__ import annotations
from ...facts import CodeAddress, facts_for
from .catalog import EEPROM_24LCXX_DESCRIPTOR_HALFWORD_ADDRESS_SHAPE
from .drivers import find_24lc64_class_a_driver, find_24lcxx_descriptor_halfword_driver, find_24lcxx_driver
from .guarded import CAPACITY as GUARDED_CAPACITY, find_24lcxx_guarded_driver
from .gpio_facts import _code_shapes_match
from .wire_rules import _descriptor_gpio_profiles, _direct_byte_gpio_profiles

def _select_eeprom_gpio_profile(image: bytes, config: object) -> tuple[tuple[int, int, int, int, int, int, int] | None, str | None]:
    """Return one 24LCxx GPIO descriptor from the read/write code tree."""
    read = getattr(config, 'eeprom_read_address', None)
    write = getattr(config, 'eeprom_write_address', None)
    geometry = getattr(config, 'eeprom_geometry_address', None)
    load = getattr(config, 'load_address', 0)
    guarded = geometry is None and getattr(config, 'eeprom_static_capacity', None) == GUARDED_CAPACITY
    if guarded:
        geometry = GUARDED_CAPACITY
    if not all(type(value) is int for value in (read, write, geometry, load)):
        return None, None
    read -= load
    write -= load
    if not (0 <= read < len(image) and 0 <= write < len(image)):
        return None, 'transport-entry-outside-firmware'
    expected = read, write, geometry
    driver = find_24lcxx_guarded_driver(image) if guarded else find_24lcxx_driver(image)
    if find_24lc64_class_a_driver(image) == expected or driver != expected:
        return None, 'transport-entry-signature-mismatch'
    # Keep the halfword caller's device-address setup closed; GPIO roles below
    # still come from its read/write call trees.
    # shortcut: retain the caller-shape gate; upgrade after the oracle
    # permits its two shifted forms.
    if find_24lcxx_descriptor_halfword_driver(image) == expected and not _code_shapes_match(
            image, ((write + 0x74, EEPROM_24LCXX_DESCRIPTOR_HALFWORD_ADDRESS_SHAPE),)):
        return None, 'gpio-line-shape-mismatch'
    entries = (CodeAddress(write, 'thumb'), CodeAddress(read, 'thumb'))
    facts = facts_for(image)
    direct = _direct_byte_gpio_profiles(facts, entries, 0x8000)
    if len(direct) == 1:
        return next(iter(direct)), None
    if len(direct) > 1:
        return None, 'gpio-line-shape-mismatch'
    linked = _descriptor_gpio_profiles(image, entries, linker=getattr(config, 'linker', None), load=load, capacity=0x8000)
    if len(linked) == 1:
        return next(iter(linked)), None
    return None, 'gpio-line-shape-mismatch'
