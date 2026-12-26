"""Monitor control for live machine inputs."""
import json
import re
import socket
import threading
import time

from .virtual_cell import _crc30, host_sync_message_hex


def replace_sync_time(message, timestamp=None, ltm_off=None):
    """Preserve the configured network fields while replacing the clock fields."""
    source = bytes.fromhex(message)
    if len(source) != 26 or source[0] != 26 or source[1] != 1:
        raise ValueError("invalid sync message")
    current = int.from_bytes(source, "big")
    fresh = int(host_sync_message_hex(timestamp, ltm_off), 16)
    for start, width in ((72, 42), (114, 36), (150, 8), (158, 6), (164, 1)):
        shift = 208 - start - width
        mask = ((1 << width) - 1) << shift
        current = (current & ~mask) | (fresh & mask)
    prefix = current >> 30
    return ((prefix << 30) | _crc30(prefix, 178)).to_bytes(26, "big").hex()


class MachineMonitor:
    def __init__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(30)
        self.socket = self.reader = None
        self.lock = threading.Lock()
        self.sequence = 0
        self.pause_sequence = 0
        self.events = []

    def arguments(self):
        host, port = self.listener.getsockname()
        return ["-chardev", f"socket,id=networkqmp,host={host},port={port},server=off,nodelay=on",
                "-mon", "chardev=networkqmp,mode=control"]

    def connect(self):
        self.socket, _ = self.listener.accept()
        self.listener.close()
        self.listener = None
        self.socket.settimeout(3)
        self.reader = self.socket.makefile("rb")
        if "QMP" not in self._receive():
            raise RuntimeError("network monitor greeting missing")
        self._command("qmp_capabilities")

    def _receive(self):
        line = self.reader.readline(65537)
        if not line or len(line) > 65536 or not line.endswith(b"\n"):
            raise RuntimeError("invalid network monitor response")
        reply = json.loads(line)
        if not isinstance(reply, dict):
            raise RuntimeError("invalid network monitor response")
        return reply

    def _command(self, name, arguments=None):
        self.sequence += 1
        request = {"execute": name, "id": self.sequence}
        if arguments is not None:
            request["arguments"] = arguments
        self.socket.sendall((json.dumps(request) + "\n").encode())
        for _ in range(64):
            reply = self._receive()
            if reply.get('event') == 'STOP':
                self.events[:] = ['STOP']
            if reply.get("id") == self.sequence:
                if "error" in reply or "return" not in reply:
                    raise RuntimeError("network monitor: " + str(reply.get("error")))
                return reply["return"]
        raise RuntimeError("network monitor response limit")

    def virtual_time_ns(self):
        with self.lock:
            value = self._command('qom-get', {
                'path': '/machine', 'property': 'virtual-time-ns'})
        if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
            raise RuntimeError('invalid virtual clock response')
        return int(value)

    def verification_summary(self):
        with self.lock:
            drops = self._command('qom-get', {'path': '/machine',
                                  'property': 'verification-stream-drops'})
            accesses = self._command('qom-get', {'path': '/machine',
                                     'property': 'verification-accesses'})
        fields = accesses.split(':') if isinstance(accesses, str) else []
        if (not isinstance(drops, str) or not drops.isascii() or not drops.isdecimal()
                or len(fields) != 12 or any(not x.isascii() or not x.isdecimal() for x in fields)):
            raise RuntimeError('invalid verification summary')
        return {'stream_drops': int(drops), 'accesses': list(map(int, fields))}

    def board_status_peer(self):
        with self.lock:
            value = self._command('qom-get', {'path': '/machine',
                                  'property': 'board-status-input-peer'})
        if value == '':
            return None
        if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{1,8}:[0-9a-f]{1,2}:[0-9a-f]{1,2}', value):
            raise RuntimeError('invalid peer input response')
        address, mask, level = (int(field, 16) for field in value.split(':'))
        if not mask or level & ~mask:
            raise RuntimeError('invalid peer input response')
        return address, mask, level

    def arm_virtual_pause(self, deadline_ns):
        if type(deadline_ns) is not int or not 0 < deadline_ns <= 2**63 - 65:
            raise ValueError('invalid virtual pause deadline')
        with self.lock:
            self.events.clear()
            self._command('qom-set', {'path': '/machine',
                          'property': 'pause-at-virtual-ns', 'value': str(deadline_ns)})

    def wait_virtual_pause(self, process):
        while process.poll() is None:
            with self.lock:
                running = self._command('query-status')['running']
                if not running and 'STOP' in self.events:
                    self.events.remove('STOP')
                    return
            time.sleep(0.01)
        raise RuntimeError('QEMU exited before virtual pause')

    def flush_virtual_lcd(self):
        with self.lock:
            value = self._command('qom-get', {'path': '/machine',
                                  'property': 'verification-lcd-pending'})
        if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
            raise RuntimeError('invalid virtual LCD pending response')
        return int(value)

    def resume_virtual(self):
        with self.lock:
            self._command('cont')

    def read_stopped(self, inspect, directory, readonly_registers=()):
        """Inspect physical RAM atomically and preserve the guest run state."""
        with self.lock:
            running = self._command("query-status")["running"]
            memory = directory / "rex-memory.bin"
            ram = []
            def read(address, size):
                if size <= 0 or not (any(base <= address and address + size <= end for base, end in ram)
                                    or (address, size) in readonly_registers):
                    raise ValueError(f"REX pointer outside RAM: {address:#x}")
                self._command("pmemsave", {"val": address, "size": size, "filename": str(memory)})
                try:
                    return memory.read_bytes()
                finally:
                    memory.unlink(missing_ok=True)
            try:
                if running:
                    self.pause_sequence += 1
                    self._command("stop")
                tree = self._command("human-monitor-command", {"command-line": "info mtree -f"})
                if not isinstance(tree, str):
                    raise ValueError("REX physical RAM map unavailable")
                views = [view for view in tree.split("FlatView #")
                         if re.search(r'^\s*AS "memory",', view, re.M)]
                if len(views) != 1:
                    raise ValueError("REX physical RAM view ambiguous")
                ram = [(int(start, 16), int(end, 16) + 1) for start, end in re.findall(
                    r'^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+) \(prio -?\d+, ram\):', views[0], re.M)]
                if not ram:
                    raise ValueError("REX physical RAM map empty")
                return inspect(read)
            finally:
                if running:
                    self._command("cont")

    def update(self, timestamp=None, refresh=False, ltm_off=None, *, legacy=False):
        with self.lock:
            args = {"path": "/machine", "property": "legacy-decoder" if legacy else "decoder-sync-source"}
            source = self._command("qom-get", args)
            if not isinstance(source, str) or source.count(":") != (5 if legacy else 3):
                raise RuntimeError("network time update unavailable")
            fields = source.split(":")
            index = 1 if legacy else 3
            fields[index] = replace_sync_time(fields[index], timestamp, ltm_off)
            if legacy:
                # The legacy clock advances SYS_TIME from the supplied epoch.
                epoch = (int(fields[index], 16) >> (26 * 8 - 114 - 36)) & ((1 << 36) - 1)
                fields[0] = format(epoch, "x")
            self._command("qom-set", {**args, "value": ":".join(fields)})
            if refresh:
                service = {"path": "/machine", "property": "virtual-service"}
                self._command("qom-set", {**service, "value": "off"})
                try:
                    time.sleep(3)
                finally:
                    self._command("qom-set", {**service, "value": "on"})

    def set_battery_input(self, selector, raw, bus='legacy'):
        if (type(selector) is not int or
                (not 0 <= selector <= 0x7e or selector & 1 if bus == 'a00' else
                 selector not in ((2,) if bus == 'dc0' else (0x20, 0x40, 0x60))) or
                bus not in ('legacy', 'dc0', 'a00') or bus == 'dc0' and raw is None or
                raw is not None and (type(raw) is not int or not 0 <= raw <= 255)):
            raise ValueError("invalid battery ADC value")
        value = raw if bus == 'dc0' else '' if raw is None else ('a00:' if bus == 'a00' else '') + f'{selector:02x}:{raw:02x}'
        with self.lock:
            args = {"path": "/machine", "property": "dc0-board-adc-value" if bus == 'dc0' else "sbi-battery-input"}
            self._command("qom-set", {**args, "value": value})
            actual = self._command("qom-get", args)
            if type(actual) is not type(value) or actual != value:
                raise RuntimeError("battery ADC readback mismatch")

    def battery_curve(self, profile):
        if profile.get('bus') in ('dc0', 'a00'):
            fields = (('minimum', 2), ('span', 2)) + (
                (('kind', 1), ('channel', 1), ('mode', 1)) if profile['bus'] == 'a00' else
                (('enabled', 1), ('correction_active', 1), ('correction', 2)))
            addresses = profile
            if 'table' in profile:
                addresses = dict(profile)
                for i in range(30):
                    addresses[f'table_{i}'] = profile['table'] + i
                fields = tuple((key, 1) for key in (
                    'kind', 'channel', 'mode', 'ready', 'load', 'activity', 'activity_mode',
                    'activity_state', 'increment_blocked', *(f'table_{i}' for i in range(30))))
                fields += (('increment_flags', 2),)
            with self.lock:
                values = {}
                for key, width in fields:
                    address = addresses[key]
                    if type(address) is not int or not 0 <= address <= 0x100000000 - width:
                        raise ValueError("invalid battery calibration address")
                    reply = self._command('human-monitor-command', {
                        'command-line': f'xp /1{"h" if width == 2 else "b"}x {address:#x}'})
                    match = re.fullmatch(r'([0-9a-fA-F]+):\s+0x([0-9a-fA-F]{' + str(width * 2) + '})',
                                         reply.strip()) if isinstance(reply, str) else None
                    if match is None or int(match[1], 16) != address:
                        raise RuntimeError("battery calibration read failed")
                    values[key] = int(match[2], 16)
                if profile['bus'] == 'a00':
                    if values['kind'] != 0 or values['channel'] == 255:
                        if 'table' in profile:
                            raise ValueError('battery channel is not ready')
                        return 0, 0, 0
                    selector = (values['channel'] << 1 & 0x0e) | (values['mode'] << 4 & 0x70)
                    if 'table' in profile:
                        return (tuple(values[f'table_{i}'] for i in range(30)),
                                *(values[key] for key in ('ready', 'load', 'activity', 'activity_mode',
                                  'activity_state', 'increment_blocked', 'increment_flags')),
                                profile['band_cuts'], selector)
                    return values['minimum'], values['span'], selector
                if not values['enabled']:
                    return 0, 0, 0
                return values['minimum'], values['span'], values['correction'] if values['correction_active'] else 0
        values = []
        with self.lock:
            for key in ('empty', 'bar1', 'bar2'):
                address = profile[key]
                if type(address) is not int or not 0 <= address <= 0xffffffff:
                    raise ValueError("invalid battery calibration address")
                reply = self._command('human-monitor-command', {
                    'command-line': f'xp /1bx {address:#x}'})
                match = re.fullmatch(r'([0-9a-fA-F]+):\s+0x([0-9a-fA-F]{2})', reply.strip()) if isinstance(reply, str) else None
                if match is None or int(match[1], 16) != address:
                    raise RuntimeError("battery calibration read failed")
                values.append(int(match[2], 16))
            correction = 0
            if 'correction' in profile:
                address = profile['correction']
                maximum = profile.get('correction_limit')
                if type(address) is not int or not 0 <= address <= 0xfffffff8:
                    raise ValueError("invalid battery correction address")
                if type(maximum) is not int or not 0 <= maximum <= 255:
                    raise ValueError("invalid battery correction bound")
                reply = self._command('human-monitor-command', {
                    'command-line': f'xp /2wx {address:#x}'})
                match = re.fullmatch(r'([0-9a-fA-F]+):\s+0x([0-9a-fA-F]{8})\s+0x([0-9a-fA-F]{8})',
                                     reply.strip()) if isinstance(reply, str) else None
                if match is None or int(match[1], 16) != address:
                    raise RuntimeError("battery correction read failed")
                corrected, raw = int(match[2], 16), int(match[3], 16)
                # shortcut: clipped samples wait for an unclipped conversion,
                # extend when a proven producer needs saturation inversion.
                if not 0 < raw <= corrected < 255 or corrected - raw > maximum:
                    return 0, 0, 0
                correction = corrected - raw
            margin = None
            if 'source_bias' in profile:
                flags = profile['source_bias']
                if not isinstance(flags, (tuple, list)) or len(flags) != 6:
                    raise ValueError("invalid battery source bias")
                fields = tuple(zip(flags, (1, 1, 1, 1, 1, 2)))
                fields += ((profile['margin_address'], 1),)
                source = []
                for address, width in fields:
                    if type(address) is not int or not 0 <= address <= 0x100000000 - width:
                        raise ValueError("invalid battery source address")
                    reply = self._command('human-monitor-command', {
                        'command-line': f'xp /1{"h" if width == 2 else "b"}x {address:#x}'})
                    match = re.fullmatch(r'([0-9a-fA-F]+):\s+0x([0-9a-fA-F]{' + str(width * 2) + '})',
                                         reply.strip()) if isinstance(reply, str) else None
                    if match is None or int(match[1], 16) != address:
                        raise RuntimeError("battery source read failed")
                    source.append(int(match[2], 16))
                bias2, gate, mode, inhibit, bias5, query18, margin = source
                if margin not in (8, 13) or not 1 <= values[0] <= values[1] <= values[2] < 255 - margin:
                    return 0, 0, 0, 0
                correction = (2 if bias2 else 0) + ((2 if mode else 4) if gate and not inhibit else 0)
                correction += (5 if bias5 else 0) + ((2 if 86 <= query18 <= 95 else 4 if query18 >= 96 else 0) if mode else 0)
        adjustment = profile.get('bar_adjustment', 0)
        curve = (values[0] - correction, values[1] + adjustment - correction,
                 values[2] + adjustment - correction)
        return curve + (margin,) if margin is not None else curve

    def close(self):
        for channel in (self.reader, self.socket, self.listener):
            if channel is not None:
                channel.close()
        self.reader = self.socket = self.listener = None
