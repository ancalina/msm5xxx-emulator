"""QDSP vocoder mailbox: reset release and command acknowledgement.

The ARM loads the vocoder image into the QDSP, releases the DSP from reset
through the control halfword at ``base + regs`` and then polls a DSP state
variable. Commands are copied into a DSP buffer, the command code is stored in
a flag variable and the DSP is interrupted through ``regs + 2``; the DSP clears
the flag when it has taken the command. Variable addresses come from the
firmware's own variable table (index -> DSP address), read at run time.

The DSP program itself is not executed. The model answers the three states the
vocoder state machine waits for after the commands that lead to them.
"""

from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

_IRQ = "??4a01205168126989184880 7047"
_READ = "??4a9168814207d9516880000858??4b984201d0008870470020 7047"
_WRITE = "??4b9a68824206d95a6880001058??4b984200d001807047"
_STATE = "00b5??48????????0004001408bc1847"
_RESET = "00b54a6809695118002802d0012804d100e00020088008bc1847"
_SEND = ("f0b5041c??480021????????071c????????05042d0c20880234261c082801dc022805da0127002d20d1????????1de00138041c??480130????????"
         "002803d00127002df1d011e03188b01c03e0028802303a800237013cf9d1??480130????????????????0027002dded0381cf0bc08bc1847")
_CONFIG = ("8fb5071c0120002f18d03989??48????????082000ab1880??48??385880388898807888d880b8881881f8885881002098817889d8816846????????"
           "04b080bc08bc1847")
_MODE = "0cb500ab03211980??21598098806846????????02b008bc1847"
_IDLE = "??4808b50068??4900900020887148 71ca1d0e21115401300006000e0828f9db6846????????01b008bc1847"
_POLL_RESET = "90b5??????????4ce71d2937431c07d0"
_POLL_CONFIG = "f8b5??????????4def1d2937??2807d0"
_POLL_MODE = "90b5??????????49??24cf1d2937??2807d0"
# A later vocstate counts its polls in the state block, and starts the codec
# (command 0x100) and stops it with commands of their own.
_LATER_POLL_RESET = "90b5????????0e4ce71d3937431c0bd0"
_LATER_POLL_CONFIG = "f8b5????????274def1d3937??2808d0"
_LATER_POLL_CONFIG_SPLIT = "f8b5????????1d4d0d24ef1d2937??2807d0"
_LATER_POLL_MODE = "90b5????????13490d24cf1d3937??2808d0"
_START = "8cb5071c032000ab1880ff20013058809f806846????????002808d1"
_ENTER = "00b5042803d0082809d1422000e04120????????002807d0022008bc1847"
_LEAVE = "00b5????????032801d005280cd10020????????????????002805d1????????002801d108bc1847"
_STOP = "??4808b5006800906846????????01b008bc1847"
# The same later vocstate from a compiler that builds the buffer index with a
# shift and copies the constant commands through a helper.
_SHIFTED_SEND = ("f0b5041c0021??208000????????071c????????05042d0c20880234261c082801dc022805da0127002d1ed1????????1be00138041c??48????????"
                 "002803d00127002df2d010e03188b01c03e0028802303a800237013cf9d1??48????????????????0027002de0d0381cf0bc08bc1847")
_SHIFTED_POLL_RESET = "90b5????????0c4ce71d3937431c07d0"
_SHIFTED_POLL_CONFIG = "f8b5????????1d4d0d24ef1d3937??2807d0"
_SHIFTED_POLL_MODE = "f0b5????????1b4e0d25f71d3937??2807d0"
_SHIFTED_ENTER = "00b5042803d0082809d1422000e04120????????002808d0022008bc1847"
_SHIFTED_IDLE = "08b5??48????????6946??????????49002088714871ca1d0e21115401300006000e0828f9db6846????????01b008bc1847"
_SHIFTED_STOP = "08b5??48????????6946????????6846????????01b008bc1847"
# The same hold and release for every DSP, whose descriptor the caller passes.
_SHARED_RESET = "98b5071c4868096900244018002f06d0012f06d10121018098bc08bc18470480fae7"
_MSM = (0x03000000, 0x04000000)


def _find(image: bytes, mask: str) -> list[int]:
    tokens = [mask.replace(" ", "")[i:i + 2] for i in range(0, len(mask.replace(" ", "")), 2)]
    code = b"".join(b"." if token == "??" else re.escape(bytes.fromhex(token)) for token in tokens)
    return [match.start() for match in re.finditer(b"(?=" + code + b")", image, re.S) if not match.start() & 1]


def _unique(image: bytes, mask: str) -> int | None:
    found = _find(image, mask)
    return found[0] if len(found) == 1 else None


def _unique_form(image: bytes, *masks: str) -> int | None:
    found = [at for mask in masks for at in _find(image, mask)]
    return found[0] if len(found) == 1 else None


def _later_layout(image: bytes) -> dict[str, int | None]:
    """Sites of the later vocstate; the stop command is the one its leave step calls."""
    sites = {name: _unique_form(image, *masks) for name, *masks in (
        ("reset", _RESET, _SHARED_RESET), ("poll_reset", _LATER_POLL_RESET, _POLL_RESET),
        ("poll_config", _LATER_POLL_CONFIG, _LATER_POLL_CONFIG_SPLIT), ("poll_mode", _LATER_POLL_MODE, _POLL_MODE),
        ("start", _START), ("enter", _ENTER), ("leave", _LEAVE))}
    stop = None if sites["leave"] is None else facts_for(image).thumb_call_target(sites["leave"] + 0x1C)
    sites["stop"] = stop if stop in _find(image, _STOP) else None
    return sites


def _shifted_layout(image: bytes) -> dict[str, int | None]:
    """Sites of the shifted-index build; the stop command is the one its leave step calls."""
    sites = {name: _unique(image, mask) for name, mask in (
        ("poll_reset", _SHIFTED_POLL_RESET), ("poll_config", _SHIFTED_POLL_CONFIG), ("poll_mode", _SHIFTED_POLL_MODE),
        ("idle", _SHIFTED_IDLE), ("start", _START), ("enter", _SHIFTED_ENTER), ("leave", _LEAVE))}
    stop = None if sites["leave"] is None else facts_for(image).thumb_call_target(sites["leave"] + 0x1C)
    sites["stop"] = stop if stop in _find(image, _SHIFTED_STOP) else None
    return sites


def find_qdsp_vocoder(image: bytes) -> dict[str, object] | None:
    """Return the mailbox contract, or None unless every link closes."""
    if not isinstance(image, bytes):
        return None
    sites = {name: _unique(image, mask) for name, mask in (
        ("state", _STATE), ("reset", _RESET), ("send", _SEND), ("config", _CONFIG), ("mode", _MODE), ("idle", _IDLE),
        ("poll_reset", _POLL_RESET), ("poll_config", _POLL_CONFIG), ("poll_mode", _POLL_MODE))}
    shifted = sites["send"] is None
    later = shifted or None in (sites["poll_reset"], sites["reset"])
    if shifted:
        sites["send"] = _unique(image, _SHIFTED_SEND)
        sites.update(_shifted_layout(image))
    elif later:
        sites.update(_later_layout(image))
    if any(site is None for site in sites.values()):
        return None
    facts = facts_for(image)
    call = facts.thumb_call_target
    literal = facts.thumb_literal_value
    # Other DSPs reuse the accessor shapes; follow the vocoder's own calls.
    send_write, send_irq = (0x5C, 0x60) if shifted else (0x5E, 0x62)
    stop_send, idle_send = (0x10, 0x28) if shifted else (0xA, 0x22)
    for name, caller, offset, mask in (("irq", "send", send_irq, _IRQ), ("read", "state", 4, _READ), ("write", "send", send_write, _WRITE)):
        target = call(sites[caller] + offset)
        if target is None or target not in _find(image, mask):
            return None
        sites[name] = target
    links = (("state", 4, "read"), ("send", 0x38, "read"), ("send", send_write, "write"), ("send", send_irq, "irq"),
             ("config", 0xE, "write"), ("config", 0x38, "send"), ("mode", 0x10, "send"), ("idle", idle_send, "send"),
             ("poll_reset", 2, "state"), ("poll_config", 2, "state"), ("poll_mode", 2, "state"))
    if later:
        links += (("start", 0x14, "send"), ("enter", 0x10, "start"), ("leave", 2, "state"), ("stop", stop_send, "send"))
    if any(call(sites[left] + offset) != sites[right] for left, offset, right in links):
        return None
    descriptor = literal(sites["irq"], 2)
    table = literal(sites["read"], 2)
    if (descriptor is None or table is None or literal(sites["write"], 3) != table
            or literal(sites["read"] + 0xE, 3) != 0xFFFFF or literal(sites["write"] + 0xE, 3) != 0xFFFFF):
        return None
    words = facts.view
    try:
        base = int.from_bytes(image[descriptor + 4:descriptor + 8], "little")
        regs = int.from_bytes(image[descriptor + 0x10:descriptor + 0x14], "little")
        limit = int.from_bytes(image[descriptor + 0x14:descriptor + 0x18], "little")
        descriptor_table = int.from_bytes(image[descriptor + 0x1C:descriptor + 0x20], "little")
    except (IndexError, ValueError):
        return None
    if not words.covers(descriptor, 0x20) or descriptor_table != table:
        return None
    control = base + regs
    if not (_MSM[0] <= base < control < limit <= _MSM[1]) or control & 7:
        return None
    state_index = literal(sites["state"] + 2, 0)
    if shifted:
        flag_index = (image[sites["send"] + 6] << 2) + 1
        if literal(sites["send"] + 0x36, 0) != flag_index or literal(sites["send"] + 0x5A, 0) != flag_index:
            return None
    else:
        buffer_index = literal(sites["send"] + 4, 0)
        if (buffer_index is None or literal(sites["send"] + 0x34, 0) != buffer_index
                or literal(sites["send"] + 0x5A, 0) != buffer_index):
            return None
        flag_index = buffer_index + 1
    if state_index is None:
        return None
    config_literal = literal(sites["config"] + 0x18, 0)
    if config_literal is None:
        return None
    config_code = config_literal - image[sites["config"] + 0x1A]
    mode_code = image[sites["mode"] + 8]
    constants = {}
    for name in ("idle", "stop") if later else ("idle",):
        at = literal(sites[name] + (2 if shifted else 0), 0)
        if at is None or not words.covers(at, 4):
            return None
        constants[name] = int.from_bytes(image[at + 2:at + 4], "little")
    # CMP r0, #state: one form loads another constant before it.
    config_state = image[sites["poll_config"] + (0xC if image[sites["poll_config"] + 0xD] == 0x28 else 0xE)]
    mode_state = image[sites["poll_mode"] + 0xE]
    commands = [(config_code, config_state), (0x100 if later else mode_code, mode_state), (constants["idle"], 0xFFFF)]
    if later:
        commands.append((constants["stop"], config_state))
    codes = [code for code, _ in commands]
    if len(set(codes)) != len(codes) or not all(0 < code < 0x10000 for code in codes) or config_state == mode_state:
        return None
    # shortcut: pairs follow the vocstate order (config -> poll 1, mode -> poll 3,
    # idle -> reset wait); derive them from the dispatcher for another layout.
    return {
        "signature": "qdsp-vocoder-mailbox-v1",
        "control": control,
        "table": table,
        "state_index": state_index,
        "flag_index": flag_index,
        "reset_state": 0xFFFF,
        "commands": tuple(commands),
    }


def qdsp_vocoder_property(image: bytes) -> str | None:
    profile = find_qdsp_vocoder(image)
    if profile is None:
        return None
    commands = ";".join(f"{code:x}={state:x}" for code, state in profile["commands"])
    return (f"qdsp-vocoder={profile['control']:x}:{profile['table']:x}:{profile['state_index']:x}:"
            f"{profile['flag_index']:x}:{profile['reset_state']:x}:{commands}")
