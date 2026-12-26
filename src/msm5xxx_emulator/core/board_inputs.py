"""Ordered electrical inputs and their native machine-property encoding."""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class BoardStatusInput:
    """A port and its masked idle value. Active level is 0/1 or unknown.

    Evidence describes the proving code path. Ambiguity and ownership checks
    compare electrical settings alone, even when two readers prove one pin.
    """
    address: int
    mask: int
    default: int
    kind: str = field(default="status", compare=False)
    evidence: str = field(default="", compare=False)
    active_level: int | None = field(default=None, compare=False)


def board_settings(inputs: Iterable[BoardStatusInput], *, peer: bool = False) -> Iterator[tuple[str, str]]:
    """Project admitted inputs in place, preserving the native slot order."""
    slots = iter(("board-status-input-peer",) if peer else
                 ("board-status-input", "board-status-input-peer"))
    for pin in inputs:
        kind = getattr(pin, "kind", "status")
        if kind == "charger":
            # DC0 selects the battery by mux and returns the idle sample elsewhere.
            yield "dc0-board-adc-value", str(pin.default)
            yield "dc0-battery-mux", str(pin.address)
        elif kind == "uim":
            yield "uim-card", "on" if pin.default else "off"
        elif kind == "power-key":
            yield "boot-power-key", "on"
        elif kind == "wake":
            yield "boot-wake-input", str(pin.mask)
        else:
            name = {"dte": "sio-dte-idle", "pad": "gpio-pad-input",
                    "matrix": "matrix-contact-input"}.get(kind)
            if name is None:
                name = next(slots, None)
                if name is None:
                    raise ValueError("no free board status input")
            yield name, f"{pin.address:x}:{pin.mask:x}:{pin.default:x}"


def board_properties(inputs: Iterable[BoardStatusInput], *, peer: bool = False) -> list[str]:
    return [f"{key}={value}" for key, value in board_settings(inputs, peer=peer)]
