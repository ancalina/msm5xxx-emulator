"""Measure key events in an isolated QEMU guest by closing matrix contacts."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import threading

from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.qemu.key_calibration import save_calibration
from msm5xxx_emulator.qemu.transport import Transport, qemu_state_directory


DEFAULT_STATE_ROOT = device_domain("storage.configuration").DEFAULT_STATE_ROOT
observation_point = device_domain("input.key_observation").observation_point


class CalibrationGuest(Transport):
    """Run to each virtual deadline under GDB, observing only the driver post."""

    def _start_cpu(self, remote):
        # The replay thread must be running before the first continue.
        self.remote = remote
        self.registers = remote.register_map()

    def _resume_virtual(self):
        self.events = []
        while True:
            reply = self.remote.continue_execution()
            if reply.startswith(("T02", "S02")):
                return  # virtual_pause also checks QMP STOP and the actual clock
            if (not reply.startswith(("T05", "S05")) or self.point is None
                    or self._uis_idle_pc(self.remote, self.registers) != self.point[0]):
                raise RuntimeError(f"unexpected debugger stop {reply}")
            address, register = self.point
            value = bytes.fromhex(self.remote.command(f"p{self.registers[f'r{register}']:x}"))
            if len(value) != 4:
                raise RuntimeError("invalid keypad event register")
            self.events.append(value[0])
            self.remote.breakpoint(address, False)
            self.remote.step()
            self.remote.breakpoint(address, True)

    def advance(self, stop, ms, inputs=()):
        deadline = self._virtual_deadline + ms * 1_000_000
        self.virtual_continue(deadline)
        self.virtual_pause(deadline, stop, inputs)
        return self.events

    def boot(self, stop):
        point = observation_point(self.decoder.image, self.matrix_input_profile, self.config)
        if point is None:
            raise ValueError("no code-verified scanner event post")
        self.point = None
        self._resume_virtual()
        self.virtual_pause(self._virtual_deadline, stop)
        self.point = point
        self.remote.breakpoint(point[0], True)
        if event_byte(self.advance(stop, 500)):
            raise ValueError("keypad posted an event without a contact")

    def close(self):
        self.remote.sock.close()
        super().close()


def event_byte(events):
    # The key queue uses 0xff for release. An unused switch may post nothing.
    pressed = set(events) - {0, 0xff}
    if len(pressed) > 1:
        raise ValueError("conflicting keypad events")
    return next(iter(pressed), 0)


def measure(guest, stop, row, column):
    events, rejected = guest.input_host_events, guest.input_rejections
    if not guest.set_matrix_contact(row, column, True):
        raise RuntimeError(guest.decoder.input_error or "matrix press rejected")
    try:
        down = guest.advance(stop, 250)
    finally:
        if guest._virtual_paused and not guest.set_matrix_contact(row, column, False):
            raise RuntimeError(guest.decoder.input_error or "matrix release rejected")
    up = guest.advance(stop, 250)
    if guest.input_host_events != events + 2 or guest.input_rejections != rejected:
        raise RuntimeError("matrix transitions were not both acknowledged")
    code = event_byte(down)
    # Multi-key drivers post the released key plus 0x80. Other drivers
    # use a shared release marker or a separate callsite.
    if set(up) - {0, 0xff, 0x80, (code + 0x80) & 0xff}:
        raise ValueError(f"unexpected event after release at {row},{column}")
    return code


def sweep(guest, stop, check):
    profile = guest.matrix_input_profile
    grid = guest.matrix_grid()
    if grid is None:
        raise ValueError("no rectangular keypad matrix")
    table = profile.get("firmware_key_table")
    if check != (table is not None):
        raise ValueError("check requires a static table, calibration requires its absence")
    guest.boot(stop)
    cells = [(r, c) for c in range(grid["columns"]) for r in range(grid["rows"])]
    codes = [measure(guest, stop, *cell) for cell in cells]
    if check:
        if codes != table["codes"]:
            raise ValueError(f"static comparison failed, measured {codes}")
    else:
        # Reverse order to reject events delayed into the following switch.
        for cell, code in reversed(list(zip(cells, codes))):
            if measure(guest, stop, *cell) != code:
                raise ValueError(f"unstable keypad event at {cell}")
    return codes


def verify_end(guest, stop, codes):
    # A dedicated End contact can post to the same firmware queue. Never
    # substitute a guessed matrix location when the contact is unavailable.
    if guest._status_key(7) is not None or guest._sideband_input_producer(7, None) is not None:
        if not guest.can_set_key(7):
            return False
        # Scheduled keys wait for acknowledgement on the actual input
        # channel, including a dedicated board status pin.
        idle = guest.advance(stop, 250, ((7, True),))
        down = guest.advance(stop, 250, ((7, False),))
        up = guest.advance(stop, 250)
        return (not event_byte(idle) and event_byte(down) == 0x51
                and not set(up) - {0, 0xff, 0x80, 0xd1})
    return codes.count(0x51) == 1


def calibrate(native, firmware, check):
    # A probe may navigate menus. Never load or save the user's writable media.
    guest = CalibrationGuest(native, firmware, virtual_time=True, virtual_first_ns=120_000_000_000,
                             audio_pcm=False)
    stop = threading.Event()
    replay_thread = threading.Thread(target=guest.replay, args=(stop,), daemon=True)
    replay_thread.start()
    try:
        codes = sweep(guest, stop, check)
        end = verify_end(guest, stop, codes)
        digits = all(codes.count(k) == 1 for k in b"0123456789")
        send = codes.count(0x50) == 1
        cached = not check and digits and send and end
        if cached:
            state = qemu_state_directory(DEFAULT_STATE_ROOT / "qemu-state", guest.config)
            save_calibration(state, guest.matrix_input_profile, codes)
        return dict(sha256=guest.config.firmware_sha256, static_match=check, codes=codes,
                    digits=digits, send=send, end=end, cached=cached)
    finally:
        stop.set()
        replay_thread.join()
        guest.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="compare against a static table without caching")
    parser.add_argument("firmware", type=Path)
    args = parser.parse_args()
    print(json.dumps(calibrate(args.native, args.firmware, args.check)))
