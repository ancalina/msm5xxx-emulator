"""SBI capability requirements, resource ownership and native projection."""
from types import SimpleNamespace
from msm5xxx_emulator.core.board_inputs import board_properties
from .charger_sense import find_charger_sense
from .mux_battery import find_mux_battery_selector
from ...facts import source_prefix
from ...capabilities import (Capability, CapabilityPredicate,
                             CapabilityRegistry, Decision, Evidence,
                             ResourceClaim)
from .protocol import BASE, APERTURE


def bootstrap_property(config, *, original=None, loaded=None):
    """Project the legacy controller only when the firmware has an SBI ADC reader."""
    from .adc import board_adc_reader_at
    reader = getattr(config, 'board_adc_reader_address', None)
    if type(reader) is not int or (original is None and loaded is None):
        return None, None
    size = getattr(config, 'flash_size', None)
    if (type(size) is not int or size <= 0 or
            not isinstance(original, bytes) or not isinstance(loaded, bytes)):
        return None, 'sbi-source-unavailable'
    if not board_adc_reader_at(source_prefix(original, size), reader):
        return None, None
    if board_adc_reader_at(source_prefix(loaded, size), reader):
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


def adc_properties(config, image):
    """Route an ADC input only to the mux proven by the channel consumer."""
    from . import DEFAULT_ADC_VALUE

    value = config.board_adc_value
    if type(value) is not int or not 0 <= value <= 0xff:
        return ''
    board = f'board-adc-value={value}'
    profile = config.dc0_board_adc_profile
    calibrated = isinstance(profile, dict) and profile.get('accepted') is True
    dc0 = f'dc0-board-adc-value={value}'
    if calibrated or value == DEFAULT_ADC_VALUE:
        mux = find_mux_battery_selector(image)
        if mux is not None:
            if calibrated:
                # The live battery setting updates dc0-board-adc-value via QMP.
                raw = profile.get('response_raw')
                if type(raw) is not int or not 0 <= raw <= 0xff:
                    return board
                return f'{board},dc0-board-adc-value={raw},dc0-board-adc-mux={mux}'
            return f'{board},{dc0},dc0-battery-mux={mux}'
        if profile is None and getattr(config, 'board_adc_reader_address', None) is None:
            sense = find_charger_sense(image)
            if sense is not None:
                pin, battery = sense
                return ','.join([board, *board_properties([pin]), f'dc0-battery-mux={battery}'])
    return f'{board},{dc0}'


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
