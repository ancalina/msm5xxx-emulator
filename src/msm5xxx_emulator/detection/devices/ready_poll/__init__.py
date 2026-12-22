"""Closed firmware recognizers for UART polling paths."""
from .helpers import _THUMB_BL, _UART_RX_EMPTY_READ
from .semantic import _called_mmio_candidates, _find_control_ready_poll_profile
from .uart_profiles import _find_control_uart_rx_empty_profile
from .display import find_ready_poll_profile, find_arm_tx_empty_ready_poll_profile

def capture_profile(image: bytes, *, unresolved_startup_mapping=False):
    profile = find_ready_poll_profile(image)
    if profile is not None and unresolved_startup_mapping:
        return None, ("pulse-ready profile unverified for reset-linked SDRAM class; " "native device behavior retained",)
    return profile, (("exact firmware ready-poll class detected",) if profile is not None else ())

from .configuration import configuration_fields
