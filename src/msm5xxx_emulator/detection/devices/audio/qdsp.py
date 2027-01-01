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
_LATER_POLL_MODE = "90b5????????13490d24cf1d3937??2808d0"
_START = "8cb5071c032000ab1880ff20013058809f806846????????002808d1"
_ENTER = "00b5042803d0082809d1422000e04120????????002807d0022008bc1847"
_LEAVE = "00b5????????032801d005280cd10020????????????????002805d1????????002801d108bc1847"
_STOP = "??4808b5006800906846????????01b008bc1847"
# Another later vocstate copies its constant commands to the stack with a
# helper, and holds the DSP through a function of its own.
_COPIED_RESET = "00b5??49????????022802d1002008bc18470120fbe7"
_COPIED_POLL_CONFIG = "f8b5??????????4d0d24ef1d2937??2807d0"
_COPIED_IDLE = "08b5??48????????6946??????????4800218170??4a4170002003320e21115401300006000e0828f9db6846????????01b008bc1847"
_COPIED_STOP = "08b5??48????????6946????????6846????????01b008bc1847"
# Plays a tone pair for a while: two tones, length, two gains.
_DTMF = "0fb500ab07211980??495980018899804188d98081881981c1885981008998816846????????04b008bc1847"
_MSM = (0x03000000, 0x04000000)


def _find(image: bytes, mask: str) -> list[int]:
    tokens = re.findall("..", mask.replace(" ", ""))
    body = b"".join(b"." if token == "??" else re.escape(bytes.fromhex(token)) for token in tokens)
    # The lookahead keeps overlapping matches.
    return [match.start() for match in re.finditer(b"(?=" + body + b")", image, re.DOTALL) if not match.start() & 1]


def _unique(image: bytes, mask: str) -> int | None:
    found = _find(image, mask)
    return found[0] if len(found) == 1 else None


def _later_layout(image: bytes) -> dict[str, int | None]:
    """Sites of the later vocstate; the stop command is the one its leave step calls."""
    sites = {name: _unique(image, mask) for name, mask in (
        ("poll_reset", _LATER_POLL_RESET), ("poll_config", _LATER_POLL_CONFIG), ("poll_mode", _LATER_POLL_MODE),
        ("start", _START), ("enter", _ENTER), ("leave", _LEAVE))}
    stop = None if sites["leave"] is None else facts_for(image).thumb_call_target(sites["leave"] + 0x1C)
    sites["stop"] = stop if stop in _find(image, _STOP) else None
    return sites


def _copied_layout(image: bytes, send: int) -> dict[str, int | None]:
    """Sites that differ when constant commands go through the copy helper."""
    facts = facts_for(image)
    sites = {name: _unique(image, mask) for name, mask in (
        ("poll_config", _COPIED_POLL_CONFIG), ("idle", _COPIED_IDLE),
        ("start", _START), ("enter", _ENTER), ("leave", _LEAVE))}
    stop = None if sites["leave"] is None else facts.thumb_call_target(sites["leave"] + 0x1C)
    sites["stop"] = stop if stop in _find(image, _COPIED_STOP) else None
    # A second DSP has the same reset function; take the one for this mailbox's descriptor.
    irq = facts.thumb_call_target(send + 0x62)
    descriptor = None if irq is None else facts.thumb_literal_value(irq, 2)
    resets = [site for site in _find(image, _COPIED_RESET)
              if descriptor is not None and facts.thumb_literal_value(site + 2, 1) == descriptor]
    sites["reset"] = resets[0] if len(resets) == 1 else None
    return sites


def find_qdsp_vocoder(image: bytes) -> dict[str, object] | None:
    """Return the mailbox contract, or None unless every link closes."""
    if not isinstance(image, bytes):
        return None
    sites = {name: _unique(image, mask) for name, mask in (
        ("state", _STATE), ("reset", _RESET), ("send", _SEND), ("config", _CONFIG), ("mode", _MODE), ("idle", _IDLE),
        ("poll_reset", _POLL_RESET), ("poll_config", _POLL_CONFIG), ("poll_mode", _POLL_MODE))}
    later = sites["poll_reset"] is None
    copied = not later and sites["idle"] is None and all(sites[name] is not None for name in ("send", "config", "mode", "poll_mode"))
    if later:
        sites.update(_later_layout(image))
    elif copied:
        sites.update(_copied_layout(image, sites["send"]))
    if any(site is None for site in sites.values()):
        return None
    facts = facts_for(image)
    call = facts.thumb_call_target
    literal = facts.thumb_literal_value
    # Other DSPs reuse the accessor shapes; follow the vocoder's own calls.
    for name, caller, offset, mask in (("irq", "send", 0x62, _IRQ), ("read", "state", 4, _READ), ("write", "send", 0x5E, _WRITE)):
        target = call(sites[caller] + offset)
        if target is None or target not in _find(image, mask):
            return None
        sites[name] = target
    links = (("state", 4, "read"), ("send", 0x38, "read"), ("send", 0x5E, "write"), ("send", 0x62, "irq"),
             ("config", 0xE, "write"), ("config", 0x38, "send"), ("mode", 0x10, "send"), ("idle", 0x2C if copied else 0x22, "send"),
             ("poll_reset", 2, "state"), ("poll_config", 2, "state"), ("poll_mode", 2, "state"))
    coded_start = later or copied
    if coded_start:
        links += (("start", 0x14, "send"), ("enter", 0x10, "start"), ("leave", 2, "state"), ("stop", 0x10 if copied else 0xA, "send"))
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
    buffer_index = literal(sites["send"] + 4, 0)
    if (state_index is None or buffer_index is None or literal(sites["send"] + 0x34, 0) != buffer_index
            or literal(sites["send"] + 0x5A, 0) != buffer_index):
        return None
    flag_index = buffer_index + 1
    config_literal = literal(sites["config"] + 0x18, 0)
    if config_literal is None:
        return None
    config_code = config_literal - image[sites["config"] + 0x1A]
    mode_code = image[sites["mode"] + 8]
    constants = {}
    for name in ("idle", "stop") if coded_start else ("idle",):
        at = literal(sites[name] + (2 if copied else 0), 0)
        if at is None or not words.covers(at, 4):
            return None
        constants[name] = int.from_bytes(image[at + 2:at + 4], "little")
    config_state = image[sites["poll_config"] + (0xE if copied else 0xC)]
    mode_state = image[sites["poll_mode"] + 0xE]
    commands = [(config_code, config_state), (0x100 if coded_start else mode_code, mode_state), (constants["idle"], 0xFFFF)]
    if coded_start:
        commands.append((constants["stop"], config_state))
    codes = [code for code, _ in commands]
    if len(set(codes)) != len(codes) or not all(0 < code < 0x10000 for code in codes) or config_state == mode_state:
        return None
    dtmf = _unique(image, _DTMF)
    dtmf_code = None if dtmf is None or call(dtmf + 0x22) != sites["send"] else literal(dtmf + 8, 1)
    if dtmf_code in codes or dtmf_code is not None and not 0 < dtmf_code < 0x10000:
        dtmf_code = None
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
        "dtmf_command": dtmf_code,
    }


def qdsp_vocoder_property(image: bytes) -> str | None:
    profile = find_qdsp_vocoder(image)
    if profile is None:
        return None
    commands = ";".join(f"{code:x}={state:x}" for code, state in profile["commands"])
    text = (f"qdsp-vocoder={profile['control']:x}:{profile['table']:x}:{profile['state_index']:x}:"
            f"{profile['flag_index']:x}:{profile['reset_state']:x}:{commands}")
    return text if profile["dtmf_command"] is None else f"{text},qdsp-dtmf={profile['dtmf_command']:#x}"
