"""Select UART layouts from Thumb literal loads and register accesses."""

def _thumb_status_access(image, status):
    # A literal may name SR itself, MR1, or MR2; require a nearby access to SR.
    # shortcut: only adjacent literal loads and reads, upgrade with dataflow proof.
    for literal in (status, status - 8, status - 4):
        data = literal.to_bytes(4, 'little')
        at = image.find(data)
        while at >= 0:
            if not at & 3:
                for pc in range(max(0, at - 1024) & ~1, at, 2):
                    op = int.from_bytes(image[pc:pc + 2], 'little')
                    if op & 0xf800 != 0x4800 or ((pc + 4) & ~3) + 4 * (op & 0xff) != at:
                        continue
                    reg = (op >> 8) & 7
                    insn = int.from_bytes(image[pc + 2:pc + 4], 'little')
                    width = {0x6800: 4, 0x7800: 1, 0x8800: 2}.get(insn & 0xf800)
                    if width and (insn >> 3) & 7 == reg and literal + ((insn >> 6) & 31) * width == status:
                        return True
            at = image.find(data, at + 1)
    return False


def layouts(image, config):
    mask = 0
    # Detection already scanned the primary image; rescanning the whole dump costs gigabytes on large images.
    profile = (config.ready_poll if hasattr(config, 'ready_poll')
               else _required_find_ready_poll_profile(image))
    wire = _required_ready_poll_property(profile)[0] if isinstance(profile, dict) else None
    if isinstance(profile, dict):
        if wire and wire.startswith(('ready-poll=', 'ready-poll-sites=', 'ready-poll-control=')):
            status = int(wire.split('=', 1)[1].split(':', 1)[0], 16)
            mask |= {0x030007b4: 1, 0x03000f14: 2}.get(status, 0)
    for status, bit in ((0x030007b4, 1), (0x03000f14, 2)):
        if not mask & bit and _thumb_status_access(image, status):
            mask |= bit
    return mask


def machine_properties(image, config):
    mask = layouts(image, config)
    return [f'uart-block={mask}'] if mask else []


REQUIRES = {
    '_required_find_ready_poll_profile': ('ready_poll', 'find_ready_poll_profile'),
    '_required_ready_poll_property': ('ready_poll', 'ready_poll_property'),
}
