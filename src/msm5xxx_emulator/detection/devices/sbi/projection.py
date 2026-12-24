"""SBI capability requirements, resource ownership and native projection."""
from types import SimpleNamespace
from ...facts import source_prefix
from ...capabilities import (Capability, CapabilityPredicate,
                             CapabilityRegistry, Decision, Evidence,
                             ResourceClaim)
from .protocol import BASE, APERTURE


def bootstrap_property(config, *, original=None, loaded=None):
    """Project the legacy controller only when the firmware has an SBI ADC reader."""
    from .adc import board_adc_reader_at, board_adc_reader_read_offset_at
    reader = getattr(config, 'board_adc_reader_address', None)
    # The stack-checked reader predates the MSM5000 name strings; its code binds it.
    if reader is None or (getattr(config, 'chipset', None) != 'MSM5000' and not (
            type(reader) is int and isinstance(original, bytes) and
            board_adc_reader_read_offset_at(original, reader) == 0x98)):
        return None, None
    bind_source = original is not None or loaded is not None
    if not bind_source:
        return 'sbi=on', None
    size = getattr(config, 'flash_size', None)
    if (type(size) is not int or size <= 0 or
            not isinstance(original, bytes) or not isinstance(loaded, bytes)):
        return None, 'sbi-source-unavailable'
    entry = config.board_adc_reader_address
    images = (source_prefix(original, size), source_prefix(loaded, size))
    if (type(entry) is int and entry >= 0 and not entry & 1 and
            all(board_adc_reader_at(image, entry) for image in images)):
        return 'sbi=on', None
    return None, 'sbi-adc-source-unclosed'


def _sbi_decision(context):
    selected, reason = bootstrap_property(
        context.config, original=context.original, loaded=context.loaded)
    if selected is None:
        return Decision('missing', reason=reason)
    entry = context.config.board_adc_reader_address
    evidence = Evidence('sbi-source-adc-reader', ('board-adc-reader', BASE),
                        (entry,))
    capability = Capability(
        'sbi', (evidence.name,), (evidence,),
        properties=(('sbi', 'on'),),
        claims=(ResourceClaim('address', 'sbi', *APERTURE),))
    return Decision('accepted', capability=capability)


def _sbi_a00_decision(context):
    from .a00 import find_a00_bridge
    config = context.config
    size = getattr(config, 'flash_size', None)
    if (getattr(config, 'load_address', None) != 0 or
            type(size) is not int or size <= 0):
        return Decision('missing', reason='a00-source-unavailable')
    original = source_prefix(context.original, size)
    loaded = source_prefix(context.loaded, size)
    entry = find_a00_bridge(original)
    if entry is None or find_a00_bridge(loaded) != entry:
        return Decision('missing', reason='a00-transfer-source-unclosed')
    evidence = Evidence('sbi-a00-queued-transfer', 0x03000a00, (entry,))
    capability = Capability(
        'sbi-a00', (evidence.name,), (evidence,),
        properties=(('sbi-a00', 'on'),),
        claims=(ResourceClaim('address', 'sbi-a00', 0x03000a00, 0x03000a18),
                ResourceClaim('address', 'sbi-a00', 0x03000a80, 0x03000a84)))
    return Decision('accepted', capability=capability)


_SBI_REGISTRY = CapabilityRegistry()
_SBI_REGISTRY.register(CapabilityPredicate('sbi', (), _sbi_decision))
_SBI_REGISTRY.register(CapabilityPredicate('sbi-a00', (), _sbi_a00_decision))


def sbi_plan(original, loaded, config):
    """Resolve source-bound SBI mode, parameters and native aperture ownership."""
    return _SBI_REGISTRY.resolve(
        SimpleNamespace(original=original, loaded=loaded, config=config))


def runtime_properties(original, loaded, config):
    resolution = sbi_plan(original, loaded, config)
    properties = dict(resolution.plan.properties)
    reason = (resolution.decisions[0].reason
              if not properties.get('sbi-a00') else None)
    selected = ','.join(f'{name}={value}'
                        for name, value in properties.items()) or None
    return selected, reason


def adc_properties(config):
    values = []
    value = config.board_adc_value
    if type(value) is int and 0 <= value <= 0xff:
        values.append(f'board-adc-value={value}')
    profile = config.dc0_board_adc_profile
    raw = (profile.get('response_raw')
           if isinstance(profile, dict) and profile.get('accepted') is True
           else value)
    if type(raw) is int and 0 <= raw <= 0xff:
        values.append(f'dc0-board-adc-value={raw}')
    return ','.join(values)


def runtime_fragment(original, loaded, config):
    selected, reason = runtime_properties(original, loaded, config)
    fragment = ',' + selected if selected is not None else ''
    external = config.external_bus or {}
    legacy_serial = external.get('machine_properties', {}).get(
        'experimental-contract-gpio-pmic-serial') is True
    control = None if legacy_serial else control_property(original, loaded)
    if control is not None:
        fragment += ',' + control
    notes = (() if reason is None else
             (f'QEMU SBI bridge rejected: {reason}; native fallback retained',))
    return fragment, notes


REQUIRES = {'control_property': ('external_bus.pmic_control', 'control_property')}
