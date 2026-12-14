"""Experimental QEMU matrix input packet checks."""
from __future__ import annotations
from native_source import read_native_source
import msm5xxx_emulator.detection.plan as boot_plan

import importlib.util
import io
import os
from pathlib import Path
import queue
import shutil
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from corpus import firmware_path, snippet
from unittest import mock

from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.detection.fact_context import FirmwareFacts

from msm5xxx_emulator.detection.devices.dmd import (DMD_DOWNLOAD_5500_LITERALS)
from msm5xxx_emulator.detection.registry import device_domain
PRIMARY_FLASH_PROBE_SIGNATURE = device_domain('storage.boot_rules').PRIMARY_FLASH_PROBE_SIGNATURE


NATIVE = Path(__file__).parents[1] / "native/qemu"
TRANSPORT_SOURCE = Path(__file__).parents[1] / "src/msm5xxx_emulator/qemu/transport.py"
MODULE = importlib.import_module("msm5xxx_emulator.qemu.live_display")
EEPROM = device_domain("eeprom")
INPUT_PROJECTION = device_domain("input.transport_projection")


def _thumb_bl_bytes(source: int, target: int) -> bytes:
    displacement = (target - source - 4) & 0x7FFFFF
    return struct.pack("<2H", 0xF000 | (displacement >> 12 & 0x7FF),
                       0xF800 | (displacement >> 1 & 0x7FF))


def _complete_byte_gpio_fixture(image: bytearray, writer: int, reader: int,
                                ack: int, *, reader_calls_ack: bool = True) -> None:
    """Emit complete, relocatable Thumb owners for the byte GPIO contract."""
    helper_a, helper_b = 0x180, 0x190
    image[helper_a:helper_a + 2] = struct.pack("<H", 0x4770)
    image[helper_b:helper_b + 2] = struct.pack("<H", 0x4770)

    def emit(entry: int, *, role: str) -> None:
        words: list[int] = []
        calls: list[tuple[int, int]] = []
        literals: list[tuple[int, int, int]] = []

        def call(target: int) -> None:
            calls.append((entry + len(words) * 2, target))
            words.extend((0xF000, 0xF800))

        def ldr_port(reg: int, address: int) -> None:
            literals.append((len(words), reg, address))
            words.append(0x4800 | reg << 8)

        def port_write(reg: int, mask: int, *, set_bits: bool) -> None:
            words.extend((0x7800 | reg << 3, 0x2100 | mask,
                          (0x4308 if set_bits else 0x4388),
                          0x7000 | reg << 3))

        words.append(0xB5F0)  # push {r4-r7, lr}
        if role == "ack":
            for _ in range(4):
                call(helper_a)
                call(helper_b)
            ldr_port(4, 0x03000678)
            port_write(4, 1, set_bits=False)  # release SDA direction
            ldr_port(5, 0x03000660)
            port_write(5, 0x20, set_bits=True)  # raise SCL
            ldr_port(6, 0x03000664)
            words.extend((0x7830, 0x2101, 0x4008, 0xD100, 0x46C0))
            # Both branch outcomes reconverge before the SCL-low transition.
            words.extend((0x7800 | 5 << 3, 0x2120, 0x4388, 0x7000 | 5 << 3))
            ldr_port(4, 0x03000678)
            port_write(4, 1, set_bits=True)
        else:
            words.append(0x2708)  # movs r7, #8
            loop_call = len(words)
            call(helper_a)
            call(helper_b)
            ldr_port(4, 0x03000664)
            port_write(4, 1, set_bits=True)
            port_write(4, 1, set_bits=False)
            ldr_port(5, 0x03000660)
            port_write(5, 0x20, set_bits=True)
            port_write(5, 0x20, set_bits=False)
            ldr_port(6, 0x03000678)
            port_write(6, 1, set_bits=True)
            if role != "reader" or reader_calls_ack:
                call(ack)
            words.append(0x3F01)  # subs r7, #1; the loop has a real exit
            branch = len(words)
            words.append(0xD100)  # bne loop_call; both paths remain represented
            delta = loop_call * 2 - (branch * 2 + 4)
            if delta & 1 or not -256 <= delta // 2 <= 255:
                raise AssertionError("synthetic loop is outside Thumb branch range")
            words[-1] |= delta // 2 & 0xFF

        words.append(0xBDF0)  # pop {r4-r7, pc}
        while (entry + len(words) * 2) & 3:
            words.append(0x46C0)
        pool = entry + len(words) * 2
        code = bytearray(struct.pack("<" + "H" * len(words), *words))
        for index, reg, value in literals:
            pc = entry + index * 2
            displacement = pool - ((pc + 4) & ~3)
            if displacement < 0 or displacement & 3 or displacement > 0x3FC:
                raise AssertionError("synthetic literal is out of range")
            struct.pack_into("<H", code, index * 2,
                             0x4800 | reg << 8 | displacement // 4)
            code.extend(struct.pack("<I", value))
            pool += 4
        image[entry:entry + len(code)] = code
        for source, target in calls:
            image[source:source + 4] = _thumb_bl_bytes(source, target)

    emit(ack, role="ack")
    emit(writer, role="writer")
    emit(reader, role="reader")


def _assert_byte_gpio_owners_return(testcase, image: bytes,
                                    entries: tuple[int, ...]) -> None:
    from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

    facts = facts_for(image)
    for entry in entries:
        function = facts.function(CodeAddress(entry, "thumb"), budget=512,
                                  symbolic_registers={})
        testcase.assertTrue(function.complete)
        frame = facts.stack_frame(function)
        testcase.assertIsNotNone(frame)
        testcase.assertTrue(frame.complete)
        testcase.assertTrue(frame.balanced)
    for entry in entries[:2]:
        function = facts.function(CodeAddress(entry, "thumb"), budget=512,
                                  symbolic_registers={})
        branches = [(source, target) for source, target in function.back_edges]
        testcase.assertEqual(len(branches), 1)
        branch, loop = branches[0]
        testcase.assertEqual(loop, entry + 4)  # push, then movs r7, #8
        branch_ins = facts.decode(CodeAddress(branch, "thumb"))
        setup_ins = facts.decode(CodeAddress(entry + 2, "thumb"))
        decrement_ins = facts.decode(CodeAddress(branch - 2, "thumb"))
        testcase.assertEqual((setup_ins.mnemonic, setup_ins.op_str),
                             ("movs", "r7, #8"))
        testcase.assertEqual((decrement_ins.mnemonic, decrement_ins.op_str),
                             ("subs", "r7, #1"))
        testcase.assertEqual(branch_ins.mnemonic, "bne")



def user_event_cell(transport, event):
    """A user-entered event byte is accepted exactly when it has one ROM key-table cell."""
    from msm5xxx_emulator.detection.devices.input.event_projection import _manual_event_position
    return _manual_event_position(transport.matrix_input_profile, event) is not None

class InputProfile:
    PROFILE = {
        "rows": 6,
        "no_key": 0x0F,
        "single_key_column_sense": (0x0E, 0x0D, 0x0B, 0x07),
    }
