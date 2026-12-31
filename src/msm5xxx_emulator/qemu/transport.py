"""GUI-free QEMU MSM5xxx transport shared by desktop and Android."""
from __future__ import annotations
from msm5xxx_emulator.core.board_inputs import board_properties, board_settings

import os
import hashlib
import json
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import asdict

from .gdb_remote import Remote
from .key_calibration import load_calibration
from .ma_hw import ma_hw_machine_properties
from msm5xxx_emulator.core import FirmwareConfig
from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.registry import block_machine_properties, device_domain
find_seven_row_input_profile = device_domain('input.distributed7').find_seven_row_input_profile
from .decoder import QemuDecoder
from ..core.initial_state import REGISTER_NAMES, initial_register_state
from msm5xxx_emulator.core.constants import STABLE_MSM_MMIO
from msm5xxx_emulator.detection import detect
from msm5xxx_emulator.detection.startup_sdram import reset_copy_ram_profile


def _handoff_signal_memory(handoff_page, copy):
    ranges = []
    if handoff_page is not None:
        ranges.append(f'{handoff_page:x}:1000')
    if copy is not None:
        source, target, _ = copy
        ranges.extend((f'{source & ~0xfff:x}:1000', f'{target & ~0xfff:x}:1000'))
    return ':'.join(ranges)


def _boot_cpu(detector_image, irq_page, high_stack_boot, context_boot,
              boot_events_500, handoff_page, copy, reset_blx):
    requires_armv5 = (irq_page is not None or high_stack_boot or context_boot or
                      boot_events_500 or handoff_page is not None or copy is not None or
                      reset_blx or device_domain("memory.irq_boot").requires_armv5(detector_image))
    return "arm926" if requires_armv5 else "ti925t"
find_boot_format_nor = device_domain('storage.boot_format_nor').find_boot_format_nor
find_high_fs_nor = device_domain('storage.high_fs_nor').find_high_fs_nor
find_high_intel_fs_nor = device_domain('storage.high_fs_nor').find_high_intel_fs_nor
find_unaligned_word_reader = device_domain('memory.unaligned_word').find_unaligned_word_reader
find_seven_row_scanners = device_domain('input.seven_row').find_seven_row_scanners
find_seven_row_board_status = device_domain('input.seven_row').find_seven_row_board_status
find_boot_keysense_release = device_domain('input.boot_keysense').find_boot_keysense_release
find_spi_nv_profile = device_domain('storage.spi_nv').find_spi_nv_profile
EXTERNAL_BUS_BOOLEAN_PROPERTIES = device_domain('external_bus.projection').EXTERNAL_BUS_BOOLEAN_PROPERTIES
EXTERNAL_BUS_INTEGER_PROPERTIES = device_domain('external_bus.projection').EXTERNAL_BUS_INTEGER_PROPERTIES
qemu_external_bus_property = device_domain('external_bus.projection').external_bus_property
from msm5xxx_emulator.detection.contracts import (
    loaded_source_matches as _loaded_source_matches,
    source_class_limit as _firmware_source_class_limit,
)
eeprom_gpio_profile = device_domain('eeprom').eeprom_gpio_profile
qemu_watchdog_property = device_domain('watchdog.rules').watchdog_property
small_page_nand_profile = device_domain('storage.small_page_nand').small_page_nand_profile
find_middle_nand_profile = device_domain('storage.middle_nand').find_middle_nand_profile
find_static_middle_nand_profile = device_domain('storage.static_middle_nand').find_static_middle_nand_profile
find_low_port_nand_driver = device_domain('storage.low_port_nand').find_low_port_nand_driver
find_table7_matrix = device_domain('input.table7').find_table7_matrix
find_guarded_middle_nand_profile = device_domain('storage.guarded_middle_nand').find_guarded_middle_nand_profile
from . import nand_state as native_nand_state
resolve_indirect_matrix_input = device_domain('input.halfword').resolve_indirect_matrix_input
resolve_indirect_board_status = device_domain('input.halfword_status').resolve_indirect_board_status
_descriptor_mmio_provenance = device_domain('input.descriptor')._descriptor_mmio_provenance
find_legacy_descriptor_low5_matrix_scanner = device_domain('input.legacy_descriptor_low5').find_legacy_descriptor_low5_matrix_scanner
find_split_port_low5_matrix_scanner = device_domain('input.split_port_low5').find_split_port_low5_matrix_scanner
sv130_keypad_source = device_domain('input.sv130').sv130_keypad_source
board_gpio_status_irq_source = device_domain('input.board_gpio_status').board_gpio_status_irq_source
board_gpio_status_profile = device_domain('input.board_gpio_status').board_gpio_status_profile
ASCII_KEY_EVENTS = device_domain('input.matrix').ASCII_KEY_EVENTS
_samsung_sideband_51_family_metadata = device_domain('input.matrix')._samsung_sideband_51_family_metadata
resolve_distributed_matrix_input = device_domain('input.matrix').resolve_distributed_matrix_input
from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.arm import (
    _thumb_path_preserves_register,
    thumb_bl_target,
    thumb_literal_value,
)
DMD_DOWNLOAD_SIGNATURE = device_domain('dmd.boot_rules').DMD_DOWNLOAD_SIGNATURE
find_ma2_silent_boot_wait = device_domain('audio.boot_rules').find_ma2_silent_boot_wait
from msm5xxx_emulator.detection.firmware_image import load_firmware_image
from msm5xxx_emulator.detection.facts import bind_facts, source_prefix, with_fact_scope
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.detection.layout_queries import restore_sparse_nor_gap
_KP6200_MA3_SITES = device_domain('audio.rules')._KP6200_MA3_SITES
_SV130_MA3_SITES = device_domain('audio.rules')._SV130_MA3_SITES
find_audio_transport = device_domain('audio.rules').find_audio_transport
find_ma5_readback_candidate = device_domain('audio.rules').find_ma5_readback_candidate
find_ma5_gpio_irq_candidate = device_domain('audio.ma5_gpio_irq').find_ma5_gpio_irq_candidate
find_ma3_gpio_irq_candidate = device_domain('audio.ma3_gpio_irq').find_ma3_gpio_irq_candidate
find_stack_w1c_irq_profile = device_domain('rex.stack_w1c').find_stack_w1c_irq_profile
legacy_nv_tuple = device_domain('storage.nv_nor').legacy_nv_tuple
select_legacy_nv_nor = device_domain('storage.nv_nor').select_legacy_nv_nor
UIS_IDLE_BODY_DELTAS = device_domain('rex.rules').UIS_IDLE_BODY_DELTAS
find_rex_static_controller_callback_candidate = device_domain('rex.rules').find_rex_static_controller_callback_candidate
find_rex_legacy_row0_profile = device_domain('rex.rules').find_rex_legacy_row0_profile
direct_amd_x16_nor_profile = device_domain('storage.rules').direct_amd_x16_nor_profile
direct_intel_x16_nor_profile = device_domain('storage.rules').direct_intel_x16_nor_profile
flash_id_for_size = device_domain('storage.rules').flash_id_for_size
fujitsu_x16_flash_ids = device_domain('storage.rules').fujitsu_x16_flash_ids
find_adjacent_amd_x16_nor = device_domain('storage.rules').find_adjacent_amd_x16_nor
find_adjacent_fujitsu_x16_nor = device_domain('storage.rules').find_adjacent_fujitsu_x16_nor
find_catalog_amd_x16_nor = device_domain('storage.rules').find_catalog_amd_x16_nor
find_embedded_fujitsu_x16_nor = device_domain('storage.rules').find_embedded_fujitsu_x16_nor
find_primary_fsd_amd_x16_nor = device_domain('storage.rules').find_primary_fsd_amd_x16_nor
find_record_amd_x16_nor = device_domain('storage.rules').find_record_amd_x16_nor
mapped_primary_intel_x16_nor_profile = device_domain('storage.rules').mapped_primary_intel_x16_nor_profile
primary_probe_x16_nor_profile = device_domain('storage.rules').primary_probe_x16_nor_profile
seeded_amd_x16_nor_profile = device_domain('storage.rules').seeded_amd_x16_nor_profile
UPPER_FLASH_SIZE = device_domain('storage.upper_nor').UPPER_FLASH_SIZE
find_upper_amd_x16_nor = device_domain('storage.upper_nor').find_upper_amd_x16_nor
from msm5xxx_emulator.devices.storage.nor import NORFlash
from msm5xxx_emulator.state_io import (
    atomic_write_bytes,
    atomic_write_text,
    exclusive_path_lock,
    lock_path,
)


class IOSLauncher:
    """Launch through the app's built-in module, never through subprocess.

    The host owns one QEMU thread and must guard QEMU's exit paths. Its
    start(argv), poll(), terminate(), kill(), wait(timeout) methods form the
    process contract; wait raises TimeoutError on timeout. No POSIX signals or
    thread cancellation may be used by the host. stdout/stderr go to app logs.
    """

    supports_pass_fds = False

    def __init__(self, host=None):
        if host is None:
            import _msm5xxx_ios_host as host
        self.host = host

    def __call__(self, argv, **options):
        if options.get("pass_fds"):
            raise ValueError("iOS launcher requires TCP audio chardevs")
        arguments = list(argv)
        if not arguments or any(not isinstance(arg, str) or "\0" in arg
                                for arg in arguments):
            raise ValueError("invalid in-process QEMU arguments")
        self.host.start(arguments)
        return _IOSProcess(self.host, arguments)


class _IOSProcess:
    def __init__(self, host, args):
        self.host = host
        self.args = args

    def poll(self):
        return self.host.poll()

    def terminate(self):
        self.host.terminate()

    def kill(self):
        self.host.kill()

    def wait(self, timeout=None):
        try:
            return self.host.wait(timeout)
        except TimeoutError as error:
            raise subprocess.TimeoutExpired(self.args, timeout) from error


def launch_qemu(argv, *, launcher=None, **options):
    """Keep subprocess as the desktop/Android default; hosts opt in explicitly."""
    return (subprocess.Popen if launcher is None else launcher)(argv, **options)


RECORD_SIZE = 16
_LCD_RECORD = struct.Struct("<BB2xIII")
LCD_WRITE = 1
TELEMETRY = 2
DEVICE_TELEMETRY = 3
INPUT_TELEMETRY = 4
AUDIO_WRITE = 5
AUDIO_STATUS = 6
AUDIO_PCM_TELEMETRY = 7
AUDIO_TIMING_TELEMETRY = 8
AUDIO_REJECT_TELEMETRY = 9
BOARD_STATUS_TELEMETRY = 10
AUDIO_DROP_TELEMETRY = 11
AUDIO_STATUS_OVERFLOW = 1
AUDIO_STATUS_RESET = 2
AUDIO_STATUS_REJECTED = 3
AUDIO_STATUS_NATIVE = 4
AUDIO_PACKET_BYTES = 1796
AUDIO_SOCKET_SEND_BUFFER = 1048576
HOST_INPUT = 0x80
HOST_BOARD_STATUS = 0x81
# 32768 pages of 512+16 bytes, matching MSM5XXX_MDOCPLUS_RAW_BYTES.
MDOCPLUS_RAW_BYTES = 32768 * 528
PERSISTENT_STATE_FILES = (
    "primary-writable.raw", "secondary.raw", "upper.raw", "upper-x16.raw",
    "eeprom.raw", "spi-nv.raw", "protected-nor.raw", "boot-status-nor.raw", "nand-main.raw", "intel-x16.raw", "amd-x16.raw",
    "record-x16.raw", "catalog-x16.raw", "mapped-primary-x16.raw",
    "mapped-primary-x16-upper.raw", "banked-nor-0.raw", "banked-nor-1.raw", "banked-nor-2.raw",
    "native-nand.json", "mdocplus.raw",
)
LEGACY_STATE_OWNER = ".firmware-sha256"
AUDIO_SITE_LIMIT = device_domain("audio.transport_projection").AUDIO_SITE_LIMIT
RAW_NAND_STATUS_SIGNATURE = device_domain("storage.transport_projection").RAW_NAND_STATUS_SIGNATURE
RAW_NAND_RESET_SIGNATURE = device_domain("storage.transport_projection").RAW_NAND_RESET_SIGNATURE
RAW_NAND_PAGE_SIGNATURE = device_domain("storage.transport_projection").RAW_NAND_PAGE_SIGNATURE
RAW_NAND_BLOCK_PREFIX = device_domain("storage.transport_projection").RAW_NAND_BLOCK_PREFIX
RAW_NAND_BLOCK_SUFFIX = device_domain("storage.transport_projection").RAW_NAND_BLOCK_SUFFIX
RAW_NAND_X16_PREFIX = device_domain("storage.transport_projection").RAW_NAND_X16_PREFIX
RAW_NAND_X16_TRANSFER = device_domain("storage.transport_projection").RAW_NAND_X16_TRANSFER

qemu_legacy_keypad_status_available = device_domain('input.transport_projection').qemu_legacy_keypad_status_available


qemu_legacy_keypad_source_matches = device_domain('input.transport_projection').qemu_legacy_keypad_source_matches


qemu_legacy_board_revision_property = device_domain('boot.transport_projection').qemu_legacy_board_revision_property


qemu_sharp_board_status_property = device_domain('storage.transport_projection').qemu_sharp_board_status_property


matrix_senses = device_domain('input.transport_projection').matrix_senses


qemu_split_port_matrix_property = device_domain('input.transport_projection').qemu_split_port_matrix_property


qemu_legacy_c80_matrix_irq_compatible = device_domain('input.transport_projection').qemu_legacy_c80_matrix_irq_compatible


qemu_descriptor_menu_highlight_contact = device_domain('input.transport_projection').qemu_descriptor_menu_highlight_contact


qemu_low5_matrix_property = device_domain('input.transport_projection').qemu_low5_matrix_property


qemu_descriptor_low5_contact_sites = device_domain('input.transport_projection').qemu_descriptor_low5_contact_sites


qemu_rotated_low5_contact_sites = device_domain('input.transport_projection').qemu_rotated_low5_contact_sites


qemu_numeric_matrix_profile = device_domain('input.transport_projection').qemu_numeric_matrix_profile


qemu_legacy_descriptor_low5_matrix_property = device_domain('input.transport_projection').qemu_legacy_descriptor_low5_matrix_property


qemu_descriptor_global_sense_matrix_property = device_domain('input.transport_projection').qemu_descriptor_global_sense_matrix_property


qemu_descriptor_scan_status_source = device_domain('input.transport_projection').qemu_descriptor_scan_status_source


qemu_lg_matrix_irq_property = device_domain('input.transport_projection').qemu_lg_matrix_irq_property


qemu_matching_c80_irq = device_domain('input.transport_projection').qemu_matching_c80_irq


qemu_descriptor_status_source = device_domain('input.transport_projection').qemu_descriptor_status_source


qemu_low5_rex_c80_property = device_domain('input.transport_projection').qemu_low5_rex_c80_property


qemu_sv130_initial_ram_seed = device_domain('input.transport_projection').qemu_sv130_initial_ram_seed


qemu_ram_argument = device_domain('memory.transport_projection').qemu_ram_argument


qemu_memory_profile = device_domain('memory.transport_projection').qemu_memory_profile


qemu_ram_reserved_property = device_domain('memory.transport_projection').qemu_ram_reserved_property


qemu_native_nand_profile = device_domain('storage.transport_projection').qemu_native_nand_profile


qemu_uis_idle_observer_addresses = device_domain('rex.transport_projection').qemu_uis_idle_observer_addresses


qemu_rex_idle_candidate_observer_address = device_domain('rex.transport_projection').qemu_rex_idle_candidate_observer_address


qemu_upper_nor_enabled = device_domain('storage.transport_projection').qemu_upper_nor_enabled


qemu_raw_nand_main_profile = device_domain('storage.transport_projection').qemu_raw_nand_main_profile


qemu_audio_irq_property = device_domain('audio.transport_projection').qemu_audio_irq_property


qemu_ma3_gpio_irq_property = device_domain('audio.transport_projection').qemu_ma3_gpio_irq_property


qemu_audio_packet_property = device_domain('audio.transport_projection').qemu_audio_packet_property


qemu_virtual_cell_property = device_domain('baseband.transport_projection').qemu_virtual_cell_property


qemu_ma5_readback_property = device_domain('audio.transport_projection').qemu_ma5_readback_property


qemu_ma5_temporary_auto_property = device_domain('audio.transport_projection').qemu_ma5_temporary_auto_property


qemu_ma5_gpio_irq_property = device_domain('audio.transport_projection').qemu_ma5_gpio_irq_property


qemu_audio_aperture = device_domain('audio.transport_projection').qemu_audio_aperture


qemu_mapped_scan_gate_property = device_domain('input.transport_projection').qemu_mapped_scan_gate_property


qemu_halfword_matrix_property = device_domain('input.transport_projection').qemu_halfword_matrix_property


qemu_distributed_sideband_producer = device_domain('input.transport_projection').qemu_distributed_sideband_producer


qemu_distributed_matrix_property = device_domain('input.transport_projection').qemu_distributed_matrix_property


qemu_seven_row_matrix_property = device_domain('input.transport_projection').qemu_seven_row_matrix_property


qemu_halfword_status_property = device_domain('input.transport_projection').qemu_halfword_status_property


from msm5xxx_emulator.detection.contracts import boot_storage_profile as _boot_storage_profile


qemu_boot_keysense_property = device_domain('input.transport_projection').qemu_boot_keysense_property


qemu_boot_contact_property = device_domain('external_bus.transport_projection').qemu_boot_contact_property


qemu_spi_nv_properties = device_domain('storage.transport_projection').qemu_spi_nv_properties


qemu_basic_row0_property = device_domain('rex.transport_projection').qemu_basic_row0_property


def prepare_spi_nv_state(path: Path, inputs: tuple[Path, ...]) -> Path:
    """Preserve an existing virtual image; never seed over an input or bad state."""
    if path.is_symlink():
        raise ValueError("serial NVM state must not be a symlink")
    for original in inputs:
        if path.resolve() == original.resolve():
            raise ValueError("serial NVM state collides with an input")
        if path.exists() and original.exists() and os.path.samefile(path, original):
            raise ValueError("serial NVM state aliases an input")
    with exclusive_path_lock(path):
        if path.exists():
            if not path.is_file() or path.stat().st_size != 0x4000:
                raise ValueError("persistent serial NVM size mismatch")
        else:
            atomic_write_bytes(path, b"\xff" * 0x4000)
    return path


def prepare_protected_nor_state(path: Path, seed: bytes, inputs: tuple[Path, ...]) -> Path:
    """Keep existing native state and seed only from provided NOR bytes."""
    if not isinstance(seed, bytes) or not seed or len(seed) > 32 * 1024 * 1024 or len(seed) % 256:
        raise ValueError("invalid protected NOR seed extent")
    if path.is_symlink():
        raise ValueError("protected NOR state must not be a symlink")
    for original in inputs:
        if path.resolve() == original.resolve():
            raise ValueError("protected NOR state collides with an input")
        if path.exists() and original.exists() and os.path.samefile(path, original):
            raise ValueError("protected NOR state aliases an input")
    with exclusive_path_lock(path):
        if path.exists():
            if not path.is_file() or path.stat().st_size != len(seed):
                raise ValueError("persistent protected NOR size mismatch")
        else:
            atomic_write_bytes(path, seed)
    return path


qemu_loaded_source_matches = _loaded_source_matches


_source_class_limit = _firmware_source_class_limit


qemu_amd_bank_profile = device_domain('storage.transport_projection').qemu_amd_bank_profile


qemu_row734_property = device_domain('input.transport_projection').qemu_row734_property


qemu_protected_nor_properties = device_domain('storage.transport_projection').qemu_protected_nor_properties


def qemu_uart_console_property(
        profile: object, image_size: int) -> tuple[str | None, str | None]:
    return device_domain("uart_console").qemu_uart_console_property(profile, image_size)


def qemu_loaded_uart_console_property(
        profile: dict, original: bytes, loaded: bytes, config: object,
        *, ram_claimed: bool = False,
        nor_overlay: tuple[int, int] | None = None,
) -> tuple[str | None, str | None]:
    return device_domain("uart_console").qemu_loaded_uart_console_property(
        profile, original, loaded, config, ram_claimed=ram_claimed,
        nor_overlay=nor_overlay)


qemu_board_revision_property = device_domain('boot.transport_projection').qemu_board_revision_property


adjacent_amd_x16_flash_ids = device_domain('storage.transport_projection').adjacent_amd_x16_flash_ids


qemu_dmd5100_property = device_domain('dmd.selection').qemu_dmd5100_property


def qemu_dmd5000_property(original: bytes, loaded: bytes, config: object, **options):
    return device_domain('dmd').qemu_dual_property(
        original, loaded, config,
        uart_windows=device_domain('uart_console').resource_windows(
            getattr(config, 'uart_console', None)), **options)


def qemu_dmd_5500_property(image: bytes, config: object, immutable_limit=None):
    return device_domain('dmd').qemu_5500_property(image, config, immutable_limit)


matrix_input_command = device_domain('input.transport_projection').matrix_input_command


sideband_input_command = device_domain('input.transport_projection').sideband_input_command


def loopback_listener() -> socket.socket:
    """Open a private TCP listener supported by every release platform."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
    except Exception:
        listener.close()
        raise
    return listener


def bounded_audio_socket_pair() -> tuple[socket.socket, socket.socket]:
    """Return host/QEMU endpoints with a bounded QEMU send queue."""
    host, qemu = socket.socketpair()
    try:
        qemu.setsockopt(
            socket.SOL_SOCKET, socket.SO_SNDBUF, AUDIO_SOCKET_SEND_BUFFER
        )
    except Exception:
        host.close()
        qemu.close()
        raise
    return host, qemu


def qemu_state_directory(root: Path | None,
                         config: FirmwareConfig) -> Path | None:
    """Keep writable QEMU devices isolated by detected firmware identity."""
    if root is None:
        return None
    identity = str(config.firmware_sha256).lower()
    if len(identity) != 64 or any(character not in "0123456789abcdef"
                                  for character in identity):
        raise ValueError("invalid firmware identity for QEMU state")
    marker = root / LEGACY_STATE_OWNER
    if (not marker.exists()
            and not any((root / name).exists()
                        for name in PERSISTENT_STATE_FILES)):
        return root / identity
    with exclusive_path_lock(marker):
        try:
            owner = marker.read_text(encoding="ascii").strip().lower()
        except FileNotFoundError:
            owner = identity
            atomic_write_text(marker, owner + "\n")
        if len(owner) != 64 or any(character not in "0123456789abcdef"
                                   for character in owner):
            raise ValueError("invalid legacy QEMU state owner")
    if owner == identity:
        return root
    return root / identity


def load_legacy_nor_state(
        seed: bytes, candidates: tuple[Path, ...]) -> tuple[bytes, bool]:
    """Read the first existing stable JSON state without modifying it."""
    for path in candidates:
        if path.is_file():
            return bytes(NORFlash(seed, path).data), True
    return seed, False


def load_legacy_raw_state(seed: bytes, path: Path) -> tuple[bytes, bool]:
    """Read one same-size stable raw state without modifying it."""
    if not path.is_file():
        return seed, False
    data = path.read_bytes()
    if len(data) != len(seed):
        raise ValueError(f"persistent state size mismatch: {path}")
    return data, True


def migrate_erased_raw_state(path: Path, old_size: int,
                             new_size: int, *, prepend: bool = False) -> bool:
    """Atomically preserve one old raw extent and add erased bytes."""
    if not 0 < old_size < new_size:
        raise ValueError("invalid persistent state extent migration")
    backup = path.with_name(f"{path.name}.pre-{old_size:08x}")
    with exclusive_path_lock(path):
        data = path.read_bytes()
        if len(data) == new_size:
            return False
        if len(data) != old_size:
            raise ValueError(f"persistent state size mismatch: {path}")
        if backup.exists():
            if backup.read_bytes() != data:
                raise ValueError(f"persistent state backup mismatch: {backup}")
        else:
            atomic_write_bytes(backup, data)
        erased = b"\xff" * (new_size - old_size)
        atomic_write_bytes(path, erased + data if prepend else data + erased)
    return True


def detector_firmware_image(image: bytes, image_offset: int, *,
                            supplied: ImageView | None = None) -> bytes:
    """Match the canonical detector's header and sparse-gap normalization."""
    if not 0 <= image_offset < len(image):
        raise ValueError("image offset outside firmware")
    normalized, gap = restore_sparse_nor_gap(image[image_offset:])
    if supplied is not None:
        bind_facts(normalized, supplied.normalized(
            image_offset, size=len(normalized), gap=gap))
    return normalized


select_primary_x16_nor_profile = device_domain('storage.transport_projection').select_primary_x16_nor_profile


def raw_loader_arguments(image: Path, max_size: int,
                         temporary: Path,
                         size: int | None = None,
                         exclude: tuple[int, int] | None = None) -> list[str]:
    """Split raw NOR around an excluded device and the loader size limit."""
    data = image.read_bytes()
    if size is not None:
        if not 0 <= size <= len(data):
            raise ValueError("raw loader size is outside the image")
        data = data[:size]
    ranges = [(0, len(data))]
    if exclude is not None:
        begin, end = exclude
        if not 0 <= begin < end <= len(data):
            raise ValueError("raw loader exclusion is outside the image")
        ranges = [(start, stop) for start, stop in (
            (0, begin), (end, len(data)),
        ) if start < stop]
    parts = [(image, 0)]
    if (ranges != [(0, image.stat().st_size)]
            or len(data) > max_size):
        parts = []
        for begin, end in ranges:
            for offset in range(begin, end, max_size):
                stop = min(offset + max_size, end)
                part = temporary / f"primary-{offset:08x}.raw"
                part.write_bytes(data[offset:stop])
                parts.append((part, offset))
    return [argument for part, offset in parts for argument in (
        "-device", f"loader,file={part},addr=0x{offset:x},force-raw=on",
    )]


legacy_dmd_loader_patch = device_domain('boot.transport_projection').legacy_dmd_loader_patch


ma2_silent_boot_loader_patch = device_domain('boot.transport_projection').ma2_silent_boot_loader_patch


c80_rex_irq_profile = device_domain('rex.transport_projection').c80_rex_irq_profile


_legacy_620_rex_irq_profile = device_domain('rex.transport_projection')._legacy_620_rex_irq_profile


w1c_rex_irq_profile = device_domain('rex.transport_projection').w1c_rex_irq_profile


qemu_stack_w1c_property = device_domain('rex.transport_projection').qemu_stack_w1c_property


qemu_legacy_nv_nor_profile = device_domain('storage.transport_projection').qemu_legacy_nv_nor_profile

_input_event_projection = device_domain('input.event_projection')


from .transport_diagnostics import TransportDiagnostics
from .transport_input import TransportInput
from .transport_storage import TransportStorage


class Transport(TransportDiagnostics, TransportInput, TransportStorage):
    _matrix_input_position = _input_event_projection._matrix_input_position
    _sideband_input_producer = _input_event_projection._sideband_input_producer

    @with_fact_scope(discard_cached=True)
    def __init__(self, qemu: Path, firmware: Path,
                 state_dir: Path | None = None,
                 experimental_c80: bool = False,
                 config: FirmwareConfig | None = None,
                 qemu_prefix: tuple[str, ...] = (),
                 audio_stream: bool = False,
                 audio_pcm: bool = True,
                 icount_shift: int = 6,
                 observe_uis_idle: bool = True,
                 observe_rex_idle_candidate: bool = False,
                 experimental_halfword: bool = False,
                 experimental_status_level: int | None = None,
                 experimental_audio_refill: bool = True,
                 experimental_low5: bool = False,
                 experimental_distributed: bool = True,
                 virtual_cell: dict | None = None,
                 experimental_ma5_byte_ns: int | None = None,
                 experimental_ma5_clki_hz: int | None = None,
                 experimental_ma5_target_rate_hz: int | None = None,
                 experimental_ma5_irq: bool = False,
                 experimental_ma5_pcm_output: bool = False,
                 launcher=None,
                 ma_hw_backend: dict[str, str] | None = None,
                 battery_level: int = -1,
                 virtual_time: bool = False,
                 virtual_first_ns: int = 5_000_000_000,
                 verification_cache: Path | None = None,
                 uim_card_present: bool = True,
                 uim_profile: dict | None = None) -> None:
        if type(uim_card_present) is not bool:
            raise ValueError("invalid UIM card setting")
        if (type(virtual_time) is not bool or type(virtual_first_ns) is not int or
                not 0 < virtual_first_ns <= 2**63 - 65):
            raise ValueError("invalid virtual verification settings")
        if virtual_time and (type(icount_shift) is not int or icount_shift != 6):
            raise ValueError("virtual verification requires icount shift 6")
        if virtual_time and observe_rex_idle_candidate:
            raise ValueError("virtual verification cannot use REX observers")
        if virtual_time and battery_level != -1:
            raise ValueError("virtual verification requires scheduled battery changes")
        if virtual_time and ma_hw_backend:
            raise ValueError("virtual verification cannot use host-timed audio hardware")
        if virtual_time:
            observe_uis_idle = False
            if not audio_stream:
                audio_pcm = False
        self._virtual_time = virtual_time
        self._virtual_deadline = virtual_first_ns if virtual_time else None
        self._virtual_paused = False
        self._virtual_activity = time.monotonic()
        self._virtual_busy = False
        self._virtual_audio_busy = False
        self._virtual_audio_error = None
        self._virtual_condition = threading.Condition()
        device_domain('sbi').validate_level(battery_level)
        if type(experimental_ma5_irq) is not bool:
            raise ValueError("invalid experimental MA5 IRQ setting")
        if type(experimental_ma5_pcm_output) is not bool:
            raise ValueError("invalid experimental MA5 PCM output setting")
        if experimental_ma5_pcm_output and (
                experimental_ma5_byte_ns is None or not audio_pcm):
            raise ValueError("experimental MA5 PCM output requires byte period and host PCM")
        if experimental_ma5_irq and (
                experimental_ma5_byte_ns is None or experimental_ma5_clki_hz is None):
            raise ValueError("experimental MA5 IRQ requires explicit byte period and CLKI")
        if experimental_ma5_clki_hz is not None and (
                type(experimental_ma5_clki_hz) is not int or
                not 1 <= experimental_ma5_clki_hz <= 1_000_000_000 or
                experimental_ma5_byte_ns is None):
            raise ValueError("invalid experimental MA5 CLKI or missing byte period")
        if experimental_ma5_target_rate_hz is not None and (
                experimental_ma5_clki_hz is not None or
                type(experimental_ma5_target_rate_hz) is not int or
                not 8000 <= experimental_ma5_target_rate_hz <= 96000 or
                experimental_ma5_byte_ns is None):
            raise ValueError("invalid experimental MA5 target rate or missing byte period")
        if (experimental_ma5_byte_ns is not None and
                (type(experimental_ma5_byte_ns) is not int or
                 not 1 <= experimental_ma5_byte_ns <= 1_000_000_000)):
            raise ValueError("invalid experimental MA5 byte service period")
        if type(experimental_audio_refill) is not bool:
            raise ValueError("invalid experimental audio refill setting")
        if not 0 <= icount_shift <= 10:
            raise ValueError("invalid QEMU icount shift")
        if type(observe_uis_idle) is not bool:
            raise ValueError("invalid UI-idle observer setting")
        if type(observe_rex_idle_candidate) is not bool:
            raise ValueError("invalid REX-idle observer setting")
        if type(experimental_halfword) is not bool:
            raise ValueError("invalid halfword matrix setting")
        if type(experimental_low5) is not bool:
            raise ValueError("invalid five-column matrix setting")
        if type(experimental_distributed) is not bool:
            raise ValueError("invalid distributed matrix setting")
        if (experimental_status_level is not None and
                (not experimental_halfword or type(experimental_status_level) is not int
                 or experimental_status_level not in (0, 4, 16))):
            raise ValueError("status level requires halfword opt-in and integer 0, 4 or 16")
        self.verification_cache_hit = False
        cache_context = None
        if verification_cache is not None:
            if (not virtual_time or config is None or qemu_prefix or audio_stream or
                    experimental_c80 or observe_rex_idle_candidate or
                    experimental_halfword or experimental_status_level is not None or
                    not experimental_audio_refill or experimental_low5 or not experimental_distributed or
                    virtual_cell is not None or experimental_ma5_byte_ns is not None or
                    experimental_ma5_clki_hz is not None or experimental_ma5_target_rate_hz is not None or
                    experimental_ma5_irq or experimental_ma5_pcm_output or launcher is not None or
                    ma_hw_backend or battery_level != -1 or not uim_card_present or uim_profile is not None):
                raise ValueError("verification cache requires a fresh default headless launch")
            if (state_dir is None or not all(Path(path).is_absolute() for path in
                    (verification_cache, firmware, qemu, state_dir))):
                raise ValueError("verification cache requires absolute paths")
            from . import verification_cache as cache
            if cache.fresh_inputs(config, state_dir):
                cache_context = (Path(verification_cache), cache.cache_key(firmware, qemu, config))
                resolved_state = qemu_state_directory(Path(state_dir), config)
                if self._load_verification_cache(cache_context, firmware, qemu, resolved_state, virtual_first_ns):
                    return
        self.config = config if config is not None else detect(firmware)
        self._network_monitor = None
        self._cpu_control_lock = threading.RLock()
        self._battery_profile = None
        self._battery_level = battery_level
        adc_value = self.config.board_adc_value
        self._battery_default_raw = adc_value if type(adc_value) is int and 0 <= adc_value <= 255 else None
        self._battery_raw = self._battery_default_raw
        self._battery_selector = None
        self._battery_pending = battery_level != -1
        self._battery_error = ""
        self._battery_lock = threading.Lock()
        self._battery_next_update = 0.0
        self._native_nand_lock = None
        self._native_nand_listener = None
        self._native_nand_socket = None
        self._native_nand_reader = None
        self._native_nand_id = 0
        self.native_nand_status = "disabled"
        state_dir = qemu_state_directory(state_dir, self.config)
        self.temporary = tempfile.TemporaryDirectory(prefix="msm5xxx-qemu-gui-")
        temporary = Path(self.temporary.name)
        if state_dir is not None:
            state_dir.mkdir(parents=True, exist_ok=True)
        loaded_firmware = load_firmware_image(firmware)
        firmware_image = loaded_firmware.image
        detector_image = detector_firmware_image(
            firmware_image, self.config.image_offset,
            supplied=getattr(loaded_firmware, 'image_view', None)
        )
        self._rex_tasks = device_domain('rex.tasks').find_task_profile(detector_image)
        from ..devices.storage.descriptor_state import load_truncated_nor_state
        original_flash_size = self.config.flash_size
        truncated_bank_profile = truncated_legacy_state = None
        extent_plan = device_domain('storage.descriptor_plan').early_plan(detector_image, self.config)
        if extent_plan.capabilities:
            extent_options = dict(extent_plan.capabilities[0].parameters)
            extent, profile = extent_options['extent'], extent_options['profile']
            state = load_truncated_nor_state(detector_image, original_flash_size, profile, Path(self.config.flash_state))
            if state is not None:
                self.config.flash_size = extent
                missing = extent - len(detector_image)
                self.config.dump_status = f"partial NOR; padded 0x{missing:X} erased bytes"
                self.config.detection_notes.append(
                    f"source-linked NOR extent 0x{extent:X}; 0x{missing:X} unprovided bytes are erased")
                truncated_bank_profile, truncated_legacy_state = profile, state
        self.boot_format_nor_profile = find_boot_format_nor(
            detector_image, self.config.ram_base, self.config.ram_size)
        self.high_fs_nor_profile = find_high_fs_nor(
            detector_image, self.config.ram_base, self.config.ram_size)
        high_intel_nor = find_high_intel_fs_nor(
            detector_image, self.config.ram_base, self.config.ram_size)
        find_row734_input_profile = device_domain('input.row734').find_row734_input_profile
        find_protected_nor_profile = device_domain('storage.protected_nor').find_protected_nor_profile
        self.row734_source_profile = self.protected_nor_source_profile = None
        self.amd_bank_source_profile = None
        self.amd_bank_reject_reason = None
        self.row734_reject_reason = self.protected_nor_reject_reason = None
        source_limit = _source_class_limit(detector_image, self.config)
        if source_limit is not None:
            source_image = detector_image[:source_limit]
            self.row734_source_profile, self.row734_reject_reason = find_row734_input_profile(
                source_image, self.config.ram_base, self.config.ram_size, 0)
            self.protected_nor_source_profile, self.protected_nor_reject_reason = find_protected_nor_profile(
                source_image, self.config.ram_base, self.config.ram_size, 0)
        if self.row734_source_profile is not None:
            self.row734_reject_reason = None
        if self.protected_nor_source_profile is not None:
            self.protected_nor_reject_reason = None
        for label, reason in (("row734", self.row734_reject_reason),
                              ("protected-nor", self.protected_nor_reject_reason)):
            if reason is not None and reason.endswith(("profiles-ambiguous", "candidates-unclosed")):
                self.config.detection_notes.append(
                    f"QEMU {label} source rejected: {reason}; native fallback retained")
        upper_x16_profile = find_upper_amd_x16_nor(detector_image)
        (controller,) = device_domain('rex.selection').select_controller(self, detector_image, experimental_c80, source_limit)
        cell_property, cell_reject = qemu_virtual_cell_property(
            detector_image, self.config, virtual_cell
        )
        upper_nor_enabled = qemu_upper_nor_enabled(self.config)
        if upper_nor_enabled and upper_x16_profile is not None:
            raise ValueError("conflicting upper NOR detector profiles")
        upper_nor_present = upper_nor_enabled or upper_x16_profile is not None
        legacy_primary_state = Path(self.config.flash_state)
        legacy_secondary_state = Path(self.config.secondary_flash_state)
        legacy_upper_state = (Path(self.config.upper_flash_state)
                              if upper_nor_enabled else None)
        legacy_eeprom_state = Path(str(self.config.flash_state) + ".eeprom.bin")
        if (legacy_upper_state is not None
                and legacy_upper_state.resolve() in {
                    legacy_primary_state.resolve(),
                    legacy_secondary_state.resolve(),
                }):
            raise ValueError("persistent upper NOR path collides")
        os.environ["MSM5XXX_STATE_DIR"] = str(temporary / "state")
        os.environ["MSM5XXX_LOG_DIR"] = str(temporary / "logs")
        self.instructions = 0
        self.pc = 0
        self.ready_status = 0
        self.ready_phase = 0
        self.ready_cycles = 0
        self.ready_reads = 0
        self.ready_responses = 0
        self.input_pressed = False
        self.input_row = 0
        self.input_sense = 0
        self.input_host_events = 0
        self.input_active_reads = 0
        self.input_rejections = 0
        self.input_send_started_ns = 0
        self.input_send_completed_ns = 0
        self.input_send_duration_ns = 0
        self.board_status_snapshot: dict[str, int] | None = None
        self.board_status_peer_snapshot: dict[str, int] | None = None
        self._board_status_peer_initializing = False
        self._uis_idle_addresses = (
            qemu_uis_idle_observer_addresses(self.config)
            if observe_uis_idle else None
        )
        self._uis_idle_lock = threading.Lock()
        self._uis_idle_stop = threading.Event()
        self._uis_idle_socket: socket.socket | None = None
        self._uis_idle_worker: threading.Thread | None = None
        self._uis_idle_status = (
            "pending" if self._uis_idle_addresses is not None
            else "not-detected"
        )
        self._uis_idle_entry_instructions: int | None = None
        self._uis_idle_body_instructions: int | None = None
        self._rex_idle_candidate_address = (
            qemu_rex_idle_candidate_observer_address(self.config)
            if observe_rex_idle_candidate and self._uis_idle_addresses is None
            else None
        )
        self._rex_idle_candidate_lock = threading.Lock()
        self._rex_idle_candidate_stop = threading.Event()
        self._rex_idle_candidate_socket: socket.socket | None = None
        self._rex_idle_candidate_worker: threading.Thread | None = None
        self._rex_idle_candidate_status = (
            "pending" if self._rex_idle_candidate_address is not None
            else "not-detected"
        )
        self._rex_idle_candidate_instructions: int | None = None
        self.audio_stream_enabled = False
        self.audio_stream_seen = False
        self.audio_stream_order = 0
        self.audio_stream_status = "disabled"
        self.audio_stream_reject_reason: str | None = None
        self.audio_stream_dropped = 0
        self.audio_wave_trace_dropped = 0
        self.audio_hardware_events_dropped = 0
        self.audio_hardware_horizons_coalesced = 0
        self.audio_pcm_underflow_frames = 0
        self.audio_pcm_overflow_frames = 0
        self.audio_pcm_epoch = 0
        self.audio_socket_send_buffer = 0
        self.audio_timing_late_events = 0
        self.audio_timing_collapsed_events = 0
        self.audio_timing_max_lateness_ns = 0
        self.audio_reject_witness: (
            tuple[int, int, int, int, int, int, int] | None
        ) = None
        self.audio_native = False
        self.audio_native_ma5_pcm = False
        self.audio_native_ma3_pcm = False
        self.audio_hw_status = "disabled"
        self.audio_hw_reject_reason: str | None = None
        self._audio_lock = threading.RLock()
        self._audio_ready = threading.Condition(self._audio_lock)
        self.native_audio_packets: deque[bytes] = deque(maxlen=4)
        self.native_audio_epoch = 0
        self.native_audio_sequence = 0
        self.native_audio_end_frame = 0
        self.native_audio_reset_epoch = 0
        self.matrix_input_profile: dict[str, object] | None = None
        self.matrix_input_sideband_producer: dict[str, object] | None = None
        self.matrix_held: dict[int | tuple[str, int, int], tuple[int, int, int]] = {}
        self.sideband_held: set[int] = set()
        self.state_imports: list[str] = []
        self.config.flash_state = str(temporary / "primary.flash.json")
        self.config.secondary_flash_state = str(temporary / "secondary.flash.json")
        if upper_nor_enabled:
            self.config.upper_flash_state = str(temporary / "upper.flash.json")
        decoder_options = {}
        if getattr(self.config, "native_nand_profile", None) is not None:
            decoder_options["native_nand"] = True
        self.decoder = QemuDecoder(self.config, **decoder_options)
        self.display_native = (not virtual_time and
                               os.environ.get("MSM5XXX_DISPLAY_NATIVE", "0") == "1")
        self._display_local = None
        if not virtual_time and os.environ.get("MSM5XXX_DISPLAY_FAST_LIB"):
            from .display_fast import LocalDisplayFast
            self._display_local = LocalDisplayFast()
        if self.display_native:
            from .display_fast import NativeDisplayWire
            self._display_wire = NativeDisplayWire(self)
        if self.config.load_address != 0:
            raise ValueError("QEMU PoC requires NOR=0")
        try:
            initial_state = initial_register_state(self.config)
            memory_profile = qemu_memory_profile(self.config, initial_state)
            ram_reserved = qemu_ram_reserved_property(
                detector_image, self.config, initial_state["sp"]
            )
        except Exception:
            self.decoder.close()
            self.temporary.cleanup()
            raise

        lcd_listener = loopback_listener()
        input_listener = None
        audio_listener = None
        audio_host_socket = None
        audio_qemu_socket = None
        desktop_audio_driver = None
        try:
            input_listener = loopback_listener()
            if audio_stream and audio_pcm:
                if (os.name == "posix"
                        and getattr(launcher, "supports_pass_fds", True)):
                    audio_host_socket, audio_qemu_socket = \
                        bounded_audio_socket_pair()
                    self.audio_socket_send_buffer = audio_qemu_socket.getsockopt(
                        socket.SOL_SOCKET, socket.SO_SNDBUF
                    )
                else:
                    audio_listener = loopback_listener()
            gdb_listener = loopback_listener()
        except Exception:
            lcd_listener.close()
            if input_listener is not None:
                input_listener.close()
            if audio_listener is not None:
                audio_listener.close()
            if audio_host_socket is not None:
                audio_host_socket.close()
            if audio_qemu_socket is not None:
                audio_qemu_socket.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise
        lcd_host, lcd_port = lcd_listener.getsockname()
        input_host, input_port = input_listener.getsockname()
        if audio_listener is not None:
            audio_host, audio_port = audio_listener.getsockname()
        gdb_host, gdb_port = gdb_listener.getsockname()
        machine = (
            "msm5xxx-poc,lcd-trace-chardev=lcd,input-chardev=input,"
            f"memory-profile={memory_profile}"
        )
        if virtual_time:
            machine += ",verification-lossless=on"
        if self.display_native:
            machine += ",display-native=on"
        secondary_gpio_property = device_domain('display.secondary_gpio_raster').loaded_property(
            detector_image, self.decoder.image, self.config, self.decoder._lcd_secondary_panel is not None)
        if secondary_gpio_property is not None:
            from msm5xxx_emulator.devices.display.secondary_gpio_raster import SecondaryGpioRaster
            self.decoder._lcd_secondary_panel = SecondaryGpioRaster()
            self.decoder._lcd_secondary_reason = "copied-gpio-raster-awaiting-complete-frame"
            machine += ',' + secondary_gpio_property
        if ram_reserved is not None:
            machine += "," + ram_reserved
        self.virtual_cell_status = "native"
        self._legacy_cell = bool(cell_property and "legacy-decoder=" in cell_property)
        self._network_ltm_off = virtual_cell.get("ltm_off") if virtual_cell is not None else None
        self.virtual_cell_reject_reason = None
        self.virtual_cell_limit_reason = None
        if cell_property is not None:
            machine += "," + cell_property
            self.virtual_cell_status = "configured"
            self.config.detection_notes.append(
                "QEMU virtual cell provisional: explicit ideal signal/clock/packets; SIP disabled"
            )
            if cell_reject is not None:
                self.virtual_cell_limit_reason = cell_reject
                self.config.detection_notes.append(
                    f"QEMU virtual cell limited: {cell_reject}; unavailable features retain native fallback"
                )
        elif cell_reject is not None:
            self.virtual_cell_status = "rejected"
            self.virtual_cell_reject_reason = cell_reject
            self.config.detection_notes.append(
                f"QEMU virtual cell rejected: {cell_reject}; native fallback retained"
            )
        adc_properties = device_domain('sbi').adc_properties(
            self.config, source_prefix(detector_image, self.config.flash_size))
        if adc_properties:
            machine += ',' + adc_properties
        # Keep the established property slot while admission waits for the
        # final persistent/loader bytes below.
        sbi_slot = len(machine)
        uart_property, uart_reject = qemu_uart_console_property(
            getattr(self.config, "uart_console", None), len(self.decoder.image)
        )
        uart_deferred = device_domain('uart_console').requires_loaded_source(
            getattr(self.config, 'uart_console', None))
        if uart_property is not None:
            if not uart_deferred:
                machine += f",{uart_property}"
        elif uart_reject is not None:
            self.config.detection_notes.append(
                f"QEMU UART console rejected: {uart_reject}; native fallback retained"
            )
        revision_property, revision_reject = qemu_board_revision_property(
            self.config
        )
        dual_revision_source = False
        find_legacy_six_row_keypad = device_domain('input.legacy_keypad').find_legacy_six_row_keypad
        legacy_keypad = find_legacy_six_row_keypad(detector_image)
        if revision_property is None and revision_reject is None:
            revision_property = qemu_legacy_board_revision_property(
                detector_image, self.config.flash_size, legacy_keypad)
            if revision_property is not None:
                dual_revision_source = True
                self.config.detection_notes.append("source-qualified board revision 0x60")
        if revision_property is not None:
            machine += f",{revision_property}"
        elif revision_reject is not None:
            self.config.detection_notes.append(
                f"QEMU board-revision bridge rejected: {revision_reject}; "
                "native fallback retained"
            )
        (machine, legacy_keypad, board_status, seven_row_status, status_property,) = device_domain('input.machine').select_inputs(self, detector_image, legacy_keypad, machine, experimental_distributed, experimental_halfword, experimental_low5, experimental_ma5_irq, experimental_status_level, temporary)
        audio = self.config.audio_transport
        audio_family = audio.get("family") if audio is not None else None
        audio_grammar = audio.get("grammar") if audio is not None else None
        tone_property = device_domain("audio.transport_projection").qemu_tone_property(detector_image, self.config)
        if tone_property is not None:
            machine += "," + tone_property
            if os.environ.get("MSM5XXX_TONE_LOG") == "1":
                machine += ",tone-log=on"
            self.config.detection_notes.append(
                "QEMU register-level two-channel tone block enabled from static firmware evidence")
            if not audio_pcm:
                machine += ",audio-pcm=off"
                self.audio_stream_status = "native"
            elif audio_listener is not None or audio_qemu_socket is not None:
                machine += ",audio-stream-chardev=audio"
                self.audio_stream_enabled = True
                self.audio_stream_status = "pending"
            else:
                desktop_audio_driver = (
                    "coreaudio" if sys.platform == "darwin" else
                    "dsound" if sys.platform == "win32" else "alsa"
                )
                machine += ",audiodev=msm5xxx"
                self.audio_native = True
        ma3_indexed_ram_profile = device_domain('audio.selection').indexed_ram_profile(audio, self.config)
        ma5_property = None
        ma5_auto_pcm = False
        ma5_auto_irq = False
        # A dump may continue into a RAM copy, whose addresses are not constants.
        ma5_image = source_prefix(detector_image, self.config.flash_size)
        audio_upper_nor = upper_nor_enabled or device_domain('storage.upper_nor').upper_x16_blocks(
            upper_x16_profile, None if audio is None else audio.get('base'))
        if experimental_ma5_byte_ns is not None:
            ma5_property, ma5_reason = qemu_ma5_readback_property(
                ma5_image, self.config, experimental_ma5_byte_ns,
                upper_nor_present=audio_upper_nor,
                clki_hz=experimental_ma5_clki_hz,
                target_rate_hz=experimental_ma5_target_rate_hz)
            if ma5_property is not None:
                self.config.detection_notes.append(
                    f"QEMU experimental MA5 cold readback: uncalibrated byte "
                    f"period {experimental_ma5_byte_ns} ns; "
                    "GPIO IRQ requires a separate explicit route")
                if experimental_ma5_clki_hz is not None:
                    self.config.detection_notes.append(
                        f"QEMU experimental MA5 CLKI {experimental_ma5_clki_hz} Hz: "
                        "START-driven empty-FIFO counter and cumulative delayed "
                        "deadlines/late-packet catchup are experimental")
                if experimental_ma5_target_rate_hz is not None:
                    self.config.detection_notes.append(
                        f"QEMU experimental MA5 target rate "
                        f"{experimental_ma5_target_rate_hz} Hz: PLL-derived CLKI "
                        "and timing are uncalibrated")
            else:
                self.config.detection_notes.append(
                    f"QEMU experimental MA5 rejected: {ma5_reason}; native fallback retained")
        elif experimental_ma5_clki_hz is None:
            ma5_property, ma5_reason = qemu_ma5_temporary_auto_property(
                ma5_image, self.config, audio_pcm=audio_pcm,
                upper_nor_present=audio_upper_nor)
            ma5_auto_pcm = ma5_property is not None and audio_pcm
            if ma5_property is not None:
                ma5_auto_irq = device_domain('audio.selection').automatic_irq(ma5_image)
                self.config.detection_notes.append(
                    "QEMU temporary MA5 class: matched static readback producer; "
                    "1000 ns byte period and 48 kHz target are provisional; CLKI is "
                    "derived at runtime from guest PLL bytes; no ready response; "
                    "unsupported protocol/PLL retains native fallback")
            elif ma5_reason is not None:
                self.config.detection_notes.append(
                    f"QEMU temporary MA5 class rejected: {ma5_reason}; native fallback retained")
        if ma5_property is not None:
            machine += "," + ma5_property
            if experimental_ma5_pcm_output or ma5_auto_pcm:
                machine += ",experimental-ma5-pcm-output=on"
                self.audio_native = True
                self.audio_native_ma5_pcm = True
                self.config.detection_notes.append(
                    "QEMU MA5 PCM: bounded uploaded WT subset; 48 kHz PC-model "
                    "converted to 44.1 kHz with linear interpolation; unsupported "
                    "voices skipped locally; sample clock is not silicon-calibrated")
                if audio_stream and (audio_listener is not None or audio_qemu_socket is not None):
                    self.audio_stream_enabled = True
                    self.audio_stream_status = "pending"
                    machine += ",audio-stream-chardev=audio"
                else:
                    desktop_audio_driver = (
                        "coreaudio" if sys.platform == "darwin" else
                        "dsound" if sys.platform == "win32" else "alsa"
                    )
                    machine += ",audiodev=msm5xxx"
            if experimental_ma5_irq or ma5_auto_irq:
                irq_property, irq_reject = qemu_ma5_gpio_irq_property(ma5_image, self.config)
                if irq_property is not None:
                    machine += "," + irq_property
                    if ma5_auto_irq:
                        self.config.detection_notes.append(
                            "QEMU temporary MA5 GPIO/parent route: same-image callback signature "
                            "matched; IRQ remains gated until guest PLL-derived CLKI and live "
                            "callback/exception state qualify")
                    else:
                        self.config.detection_notes.append(
                            "QEMU experimental MA5 GPIO/parent route candidate: auxiliary paths "
                            "remain unverified; native live callback/exception gates own admission")
                else:
                    label = "temporary" if ma5_auto_irq else "experimental"
                    self.config.detection_notes.append(
                        f"QEMU {label} MA5 IRQ rejected: {irq_reject}; native fallback retained")
        else:
            audio_selection = device_domain('audio.selection').boot_transport_selection(
                detector_image, audio, self.config,
                ma3_indexed_ram_profile=ma3_indexed_ram_profile,
                upper_nor_present=audio_upper_nor,
                experimental_audio_refill=experimental_audio_refill)
            for audio_property in audio_selection['properties']:
                machine += ',' + audio_property
            self.config.detection_notes.extend(audio_selection['notes'])
            if audio_selection['ma3_native']:
                self.audio_native = True
                self.audio_native_ma3_pcm = True
            if audio_selection['stream']:
                self.audio_stream_enabled = True
                self.audio_stream_status = "pending"
                if not audio_pcm:
                    machine += ",audio-pcm=off"
                elif (audio_listener is not None
                      or audio_qemu_socket is not None):
                    machine += ",audio-stream-chardev=audio"
                else:
                    desktop_audio_driver = (
                        "coreaudio" if sys.platform == "darwin" else
                        "dsound" if sys.platform == "win32" else "alsa"
                    )
                    machine += ",audiodev=msm5xxx"
        if ma_hw_backend is not None and ma_hw_backend != {}:
            try:
                hw_properties = ma_hw_machine_properties(ma_hw_backend, audio_family)
                if hw_properties:
                    if not audio_pcm or not (self.audio_native or self.audio_stream_enabled):
                        raise ValueError("MA hardware audio requires an enabled native PCM fallback")
                    machine += "," + hw_properties
                    self.audio_hw_status = "configured"
                    self.config.detection_notes.append(
                        "QEMU optional MA hardware audio configured; backend failures retain native PCM")
            except (OSError, ValueError) as error:
                self.audio_hw_status = "fallback"
                self.audio_hw_reject_reason = str(error)
                self.config.detection_notes.append(
                    f"QEMU MA hardware audio disabled: {error}; native PCM retained")
        if audio is not None and not self.audio_stream_enabled:
            static_status = audio.get("static_status")
            if static_status == "accepted":
                self.audio_stream_status = "rejected"
                self.audio_stream_reject_reason = (
                    "qemu-audio-adapter-unsupported"
                    if (audio_family, audio_grammar) !=
                    ("ma2", "ma2-command-v1") else
                    "qemu-audio-admission-rejected"
                )
            elif static_status == "rejected":
                self.audio_stream_status = "rejected"
                self.audio_stream_reject_reason = (
                    "qemu-audio-detector-" +
                    str(audio.get("reject_reason") or "rejected")
                )
        if ma5_property is not None:
            if experimental_ma5_pcm_output or ma5_auto_pcm:
                if not self.audio_stream_enabled:
                    self.audio_stream_status = "native"
                    self.audio_stream_reject_reason = None
            else:
                self.audio_stream_status = "unavailable"
                self.audio_stream_reject_reason = "experimental-ma5-cold-readback-no-renderer"
        if audio_listener is not None and not self.audio_stream_enabled:
            audio_listener.close()
            audio_listener = None
        if audio_host_socket is not None and not self.audio_stream_enabled:
            audio_host_socket.close()
            audio_host_socket = None
        if audio_qemu_socket is not None and not self.audio_stream_enabled:
            audio_qemu_socket.close()
            audio_qemu_socket = None
        machine, boot_property = device_domain('input.machine').project_boot_keys(self, machine, detector_image)
        machine = device_domain('rex.selection').project_controller(self, machine, detector_image)
        (amd_profile, amd_reject, direct_protocol_conflict, find_sharp_intel_profile, intel_profile, intel_reject, mapped_primary_profile, mapped_primary_reject, primary_profile, primary_regions, probe_profile, probe_reject, profile_reject, sharp_intel,) = device_domain('storage.selection').select_primary(self, detector_image)
        (record_profile, catalog_profile,) = device_domain('storage.selection').select_record(self, detector_image, primary_profile, intel_profile, amd_profile, profile_reject, probe_reject, intel_reject, amd_reject, mapped_primary_reject)
        primary_seed = bytes(self.decoder.flash.data)
        if truncated_bank_profile is not None:
            legacy_seed, primary_imported = truncated_legacy_state
            primary_seed = legacy_seed + primary_seed[original_flash_size:]
        else:
            primary_seed, primary_imported = load_legacy_nor_state(primary_seed, (legacy_primary_state,))
        bank_plan = device_domain('storage.descriptor_plan').bank_plan(
            detector_image, primary_seed, self.config,
            claimed=(primary_profile is not None or intel_profile is not None or amd_profile is not None
                     or mapped_primary_profile is not None or profile_reject is not None or direct_protocol_conflict),
            profile=truncated_bank_profile)
        if bank_plan.capabilities:
            primary_profile = dict(bank_plan.capabilities[0].parameters)['profile']
        eeprom_profile, eeprom_reject = eeprom_gpio_profile(detector_image, self.config)
        ma2_patch = ma2_silent_boot_loader_patch(
            primary_seed, self.config,
            primary_profile[0] if primary_profile is not None else None,
        )
        dmd5100_property, dmd5100_reject = qemu_dmd5100_property(
            detector_image, primary_seed, self.config,
            immutable_limit=primary_profile[0] if primary_profile is not None else None,
            input_profile=self.matrix_input_profile,
            eeprom_window=device_domain('eeprom').eeprom_gpio_window(eeprom_profile),
            allow_read_760=device_domain('input.machine').single_boot_contact(self.config),
            # The primary NOR model is bounded by immutable_limit above; the
            # upper x16 NOR decodes on its own chip select outside image and RAM.
            layout_claimed=ma2_patch is not None or any(value is not None for value in (
                ram_reserved, record_profile, mapped_primary_profile,
                intel_profile, amd_profile,
                self.config.upper_flash_address, self.config.secondary_flash_address,
                self.config.native_nand_profile, self.config.nand_image)),
        )
        dmd_source_family = '5100' if dmd5100_property is not None else None
        if dmd5100_property is None:
            dmd5100_property, dual_reject = qemu_dmd5000_property(
                detector_image, primary_seed, self.config,
                immutable_limit=(primary_profile[0] if primary_profile is not None else
                                 sharp_intel["geometry"][0] if sharp_intel is not None else None),
                input_profile=self.matrix_input_profile,
                eeprom_window=device_domain('eeprom').eeprom_gpio_window(eeprom_profile),
                layout_claimed=ma2_patch is not None or any(value is not None for value in (
                    ram_reserved, record_profile, mapped_primary_profile,
                    upper_x16_profile, intel_profile if sharp_intel is None else None, amd_profile,
                    self.config.upper_flash_address, self.config.secondary_flash_address,
                    self.config.native_nand_profile, self.config.nand_image)),
            )
            if dual_reject is not None:
                dmd5100_reject = dual_reject
            if dmd5100_property is not None:
                dmd_source_family = 'dual'
        self.dmd5100_program_property = dmd5100_property
        self.dmd5100_program_reject = dmd5100_reject
        if dmd5100_property is not None:
            machine += f",{dmd5100_property}"
            self.config.detection_notes.append(
                "temporary paired DMD program/readback class; actual guest words only; "
                "DSP execution, clocks and IRQ unqualified")
            dmd_patch = None
        else:
            if dmd5100_reject is not None:
                self.config.detection_notes.append(
                    f"DMD program detector rejected: {dmd5100_reject}; native fallback retained")
            dmd_patch = legacy_dmd_loader_patch(
                primary_seed, self.config,
                primary_profile[0] if primary_profile is not None else None,
            )
        if (dmd_patch is not None and ma2_patch is not None
                and max(dmd_patch[0], ma2_patch[0])
                < min(dmd_patch[0] + len(dmd_patch[1]),
                      ma2_patch[0] + len(ma2_patch[1]))):
            ma2_patch = None
        if dmd_patch is not None or ma2_patch is not None:
            patched = bytearray(primary_seed)
            for candidate in (dmd_patch, ma2_patch):
                if candidate is None:
                    continue
                offset, patch = candidate
                patched[offset:offset + len(patch)] = patch
            primary_seed = bytes(patched)
        sbi_fragment, sbi_notes = device_domain('sbi').runtime_fragment(
            detector_image, primary_seed, self.config)
        self.config.detection_notes.extend(sbi_notes)
        machine = machine[:sbi_slot] + sbi_fragment + machine[sbi_slot:]
        dmd_5500_property, dmd_5500_reject = qemu_dmd_5500_property(
            primary_seed, self.config,
            primary_profile[0] if primary_profile is not None else None,
        )
        if dmd_5500_property is not None:
            machine += f",{dmd_5500_property}"
        elif dmd_5500_reject is not None:
            self.config.detection_notes.append(
                f"QEMU DMD5500 bridge rejected: {dmd_5500_reject}; "
                "native fallback retained"
            )
        external_image = source_prefix(detector_image, self.config.flash_size)
        external_resolution, external_reject = device_domain('external_bus.projection').external_bus_plan(
            self.config.external_bus, external_image,
            self.config.ram_base, self.config.ram_size,
            primary_seed[:len(external_image)],
            ((self.config.ram_bootstrap_profile['reserved_base'],
              self.config.ram_bootstrap_profile['reserved_size'])
             if ram_reserved is not None else None),
        )
        external_property = ','.join(
            f"{name}={'on' if type(value) is bool else value}"
            for name, value in external_resolution.plan.properties) or None
        if external_property is not None:
            machine += "," + external_property
        elif external_reject is not None:
            for channel in (lcd_listener, input_listener, gdb_listener,
                            audio_listener, audio_host_socket, audio_qemu_socket):
                if channel is not None:
                    channel.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise ValueError(f"QEMU external bus plan rejected: {external_reject}")
        legacy_battery = (self._battery_default_raw is not None and
                          ',sbi=on' in sbi_fragment)
        a00_battery = self._battery_default_raw is not None and ',sbi-a00=on' in sbi_fragment
        dc0_battery = bool(getattr(self.config, 'dc0_board_adc_profile', None) and
                           self.config.dc0_board_adc_profile.get('accepted'))
        if legacy_battery or a00_battery or dc0_battery:
            ram_spans = [(self.config.ram_base, self.config.ram_size)]
            if external_property is not None:
                properties = self.config.external_bus['machine_properties']
                if properties.get('external-ram-size'):
                    ram_spans.append((properties['external-ram-base'], properties['external-ram-size']))
            for ram_base, ram_size in ram_spans:
                profile = device_domain('sbi').find_battery_profile(detector_image, ram_base, ram_size)
                if profile is None:
                    continue
                admitted = {'legacy': legacy_battery, 'a00': a00_battery, 'dc0': dc0_battery}
                if (admitted[profile.get('bus', 'legacy')] and
                        _loaded_source_matches(profile, detector_image, primary_seed)):
                    self._battery_profile = profile
                    self._battery_default_raw = profile.get('default_raw', self._battery_default_raw)
                    self._battery_raw = self._battery_default_raw
                    break
        if self._battery_profile is None:
            self._battery_pending = False
        watchdog_property, watchdog_reject = device_domain('watchdog.rules').loaded_property(
            primary_seed, self.config, self.boot_format_nor_profile)
        if watchdog_property is not None:
            machine += f",{watchdog_property}"
        elif watchdog_reject is not None:
            self.config.detection_notes.append(
                f"QEMU watchdog rejected: {watchdog_reject}")
        if len(primary_seed) != self.config.flash_size:
            raise ValueError("primary seed size does not match flash size")
        if not qemu_legacy_keypad_source_matches(
                primary_seed[:len(detector_image)], legacy_keypad):
            for channel in (lcd_listener, input_listener, gdb_listener,
                            audio_listener, audio_host_socket, audio_qemu_socket):
                if channel is not None:
                    channel.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise ValueError("loaded keypad source changed")
        if not device_domain('rex.selection').loaded_controller_matches(
                self, primary_seed, source_limit, controller):
            for channel in (lcd_listener, input_listener, gdb_listener,
                            audio_listener, audio_host_socket, audio_qemu_socket):
                if channel is not None:
                    channel.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise ValueError("loaded REX NOR veneer/copy source route changed")
        sharp_intel, intel_profile = device_domain('storage.selection').loaded_primary(
            self, primary_seed, len(detector_image), sharp_intel, intel_profile)
        device_domain('input.machine').validate_loaded_status(primary_seed, board_status, seven_row_status,
            matrix=self.matrix_input_profile, config=self.config)
        try:
            machine = device_domain('rex.selection').revalidate_loaded_stack(
                self, machine, detector_image, primary_seed)
        except ValueError:
            for channel in (lcd_listener, input_listener, gdb_listener,
                            audio_listener, audio_host_socket, audio_qemu_socket):
                if channel is not None:
                    channel.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise
        if revision_property is None and revision_reject is None:
            revision_domain = device_domain('boot.revision_plan')
            revision_plan = revision_domain.machine_plan(
                detector_image, primary_seed, self.config)
            cached_revision = revision_domain.project(revision_plan)
            if cached_revision is not None:
                machine += ',' + cached_revision
                self.config.detection_notes.append(
                    'source-linked cached halfword revision register enabled')
        bootstrap_plan = device_domain('storage.boot_nand').machine_plan(
            detector_image, firmware_image, self.config)
        bootstrap_binding = device_domain('storage.boot_nand_projection').project(bootstrap_plan)
        if bootstrap_binding is not None:
            machine += bootstrap_binding.machine
            self.config.detection_notes.append(
                "source-linked high-vector NAND bootstrap and private split-page media enabled")
        signal_domain = device_domain('external_bus.signal_memory_plan')
        signal_plan = signal_domain.machine_plan(
            detector_image, firmware_image if bootstrap_binding is not None else primary_seed,
            self.config, bootstrap_plan=bootstrap_plan,
            external_plan=external_resolution.plan)
        signal_property = signal_domain.project(signal_plan)
        if signal_property is not None:
            machine += ',' + signal_property
            self.config.detection_notes.append(
                'source-linked upload-table memory apertures enabled')
        machine += device_domain('baseband.rf_synth').machine_properties(
            detector_image, primary_seed)
        boot_rules = device_domain('dmd.boot_rules')
        mdsp_profile = boot_rules.find_mdsp_master_profile(
            detector_image, code_limit=self.config.flash_size)
        sbi_fifo = boot_rules.find_boot_sbi_fifo_profile(
            detector_image, code_limit=self.config.flash_size)
        rex_timer = boot_rules.find_boot_rex_timer_profile(
            detector_image, code_limit=self.config.flash_size)
        power_key = boot_rules.find_boot_power_key_profile(
            detector_image, code_limit=self.config.flash_size)
        wake_input = boot_rules.find_boot_wake_input_profile(
            detector_image, code_limit=self.config.flash_size)
        extensions = []
        if bootstrap_binding is not None:
            if (mdsp_profile is not None and boot_rules.find_mdsp_master_profile(
                    firmware_image, code_limit=self.config.flash_size) == mdsp_profile):
                extensions.append(('mdsp-master',
                    f"{mdsp_profile['mailbox']:x}:{mdsp_profile['response']:x}:"
                    f"{mdsp_profile['irq_mask']:x}"))
            if (sbi_fifo is not None and boot_rules.find_boot_sbi_fifo_profile(
                    firmware_image, code_limit=self.config.flash_size) == sbi_fifo):
                extensions.append(('boot-sbi-fifo', 'on'))
            if (rex_timer is not None and boot_rules.find_boot_rex_timer_profile(
                    firmware_image, code_limit=self.config.flash_size) == rex_timer):
                extensions.append(('boot-rex-timer', 'on'))
            boot_pins = []
            if (power_key is not None and boot_rules.find_boot_power_key_profile(
                    firmware_image, code_limit=self.config.flash_size) == power_key):
                boot_pins.append(BoardStatusInput(power_key["input"], power_key["mask"],
                    power_key["released"], "power-key", "boot key debounce", 0))
            if (wake_input is not None and boot_rules.find_boot_wake_input_profile(
                    firmware_image, code_limit=self.config.flash_size) == wake_input):
                boot_pins.append(BoardStatusInput(wake_input["input"], wake_input["mask"],
                    wake_input["inactive"], "wake", "boot reason classifier", 0))
            extensions.extend(board_settings(boot_pins))
        if extensions:
            # Keep older native binaries usable, with the missing model explicit.
            native_help = subprocess.run(
                [*qemu_prefix, str(qemu), '-machine', 'msm5xxx-poc,help'],
                capture_output=True, text=True, timeout=10)
            for name, value in extensions:
                if native_help.returncode == 0 and any(
                        line.lstrip().startswith(name + '=')
                        for line in native_help.stdout.splitlines()):
                    machine += f',{name}={value}'
                    self.config.detection_notes.append(
                        f'source-linked {name} device enabled')
                else:
                    self.config.detection_notes.append(
                        f'{name} source admitted; native model unavailable in this QEMU build')
        from ..devices.display.source_plan import apply_source_plan
        display_plan = device_domain("display.source_writers").machine_plan(
            detector_image, firmware_image if bootstrap_binding is not None else primary_seed,
            self.config)
        apply_source_plan(self.decoder, display_plan)
        machine += device_domain('display.source_writers').machine_properties(display_plan)
        # Keep every existing selected display owner intact.
        if not (self.decoder._lcd_b0_source_page
                or self.decoder._lcd_packed_window2
                or self.decoder._lcd_source_packed_cursor):
            indexed = device_domain('external_bus.indexed').find_indexed44_incrementing(
                detector_image)
            loaded_display = firmware_image if bootstrap_binding is not None else primary_seed
            layout = (self.config.image_kind == 'firmware'
                      and (self.config.load_address, self.config.image_offset,
                           self.config.entry) == (0, 0, 0)
                      and not self.config.missing_overlays
                      and self.config.ram_bootstrap_profile is None)
            spans = ([span for item in indexed['evidence']
                      for span in (item['span'], *item.get('extra_spans', ()))]
                     if indexed is not None else [])
            if (layout and indexed is not None and spans
                    and all(0 <= start < start + length <= min(len(detector_image), len(loaded_display))
                            and detector_image[start:start + length] == loaded_display[start:start + length]
                            for start, length in spans)
                    and (self.config.display_geometry_source == 'auto-default'
                         or (self.config.width, self.config.height)
                         == (indexed['width'], indexed['height']))):
                from ..devices.display.indexed44 import Indexed44
                self.decoder._lcd_b0_source_page = Indexed44(
                    indexed['width'], indexed['height'],
                    command_port=indexed['command_port'], data_port=indexed['data_port'],
                    x_origin=indexed['x_origin'], y_origin=indexed['y_origin'])
                machine += ',external-lcd-18=on,external-lcd-18-register-offset=16'
                self.config.detection_notes.append(
                    'source-linked incrementing clear and halfword LCD pixel writer enabled')
        gpio_lcd_property = device_domain('display.binding').bind_loaded_sources(
            self.decoder, detector_image, primary_seed, allowed_patch=dmd_patch,
            ram_claimed=any(value is not None for value in (
                ram_reserved, primary_profile, record_profile, mapped_primary_profile,
                upper_x16_profile, intel_profile, amd_profile,
                self.config.upper_flash_address, self.config.secondary_flash_address,
                self.config.native_nand_profile, self.config.nand_image)))
        if gpio_lcd_property is not None:
            machine += "," + gpio_lcd_property
        machine, boot_property = device_domain('input.machine').project_loaded_contact(self, machine, boot_property, detector_image, primary_seed, status_property, experimental_halfword, experimental_low5, experimental_status_level, eeprom_profile, ram_reserved, primary_profile, record_profile, mapped_primary_profile, upper_x16_profile, intel_profile, amd_profile)
        machine = device_domain('display.binding').project_legacy_panel(
            self.decoder, machine, detector_image, primary_seed,
            ram_reserved=ram_reserved, claimed=direct_protocol_conflict or any(
                value is not None for value in (
                    primary_profile, record_profile, mapped_primary_profile,
                    upper_x16_profile, intel_profile, amd_profile,
                    self.config.upper_flash_address, self.config.secondary_flash_address,
                    self.config.native_nand_profile, self.config.nand_image)))
        machine = device_domain('uart_console.selection').project_loaded_console(self, machine, detector_image, primary_seed, uart_property, uart_deferred, ram_reserved, mapped_primary_profile, upper_x16_profile, intel_profile, sharp_intel, amd_profile)
        if ram_reserved is not None:
            try:
                device_domain('memory.transport_projection').validate_loaded_reserved(
                    primary_seed, self.config, initial_state['sp'], ram_reserved,
                    (primary_profile, record_profile, mapped_primary_profile, intel_profile, amd_profile))
            except Exception:
                for channel in (lcd_listener, input_listener, gdb_listener,
                                audio_listener, audio_host_socket, audio_qemu_socket):
                    if channel is not None:
                        channel.close()
                self.decoder.close()
                self.temporary.cleanup()
                raise
        self.amd_bank_source_profile, self.amd_bank_reject_reason = qemu_amd_bank_profile(
            detector_image, primary_seed, self.config,
            nor_claimed=direct_protocol_conflict or any(value is not None for value in (
                profile_reject, primary_profile, probe_profile, record_profile, mapped_primary_profile,
                intel_profile, amd_profile, self.protected_nor_source_profile,
                ram_reserved, upper_x16_profile, self.config.secondary_flash_address,
                self.config.secondary_flash_image, self.config.upper_flash_address,
            )),
        )
        if (self.amd_bank_source_profile is not None and
                self.amd_bank_source_profile.get('signature') == 'copied-word-amd-x16-bank-v1'):
            families = (dmd_source_family,) if dmd_source_family is not None else ()
            # The legacy revision bridge additionally requires independent
            # bus/input evidence; the DMD upload witness alone cannot protect
            # those sources against a writable NOR partition.
            if dual_revision_source:
                self.amd_bank_source_profile = None
                self.amd_bank_reject_reason = 'amd-bank-legacy-revision-source-unclosed'
            elif families and not device_domain('dmd.coexistence').dmd_source_disjoint_from_nor(
                    detector_image, primary_seed, self.amd_bank_source_profile, families):
                # The DMD path has already been projected; keep it and decline
                # only the later writable bank when its immutable witness is unclosed.
                self.amd_bank_source_profile = None
                self.amd_bank_reject_reason = 'amd-bank-dmd-source-overlap-or-unclosed'
        (record_profile, amd_profile, legacy_nv_profile, legacy_nv_properties, native_ram_size,) = device_domain('storage.selection').select_overlay(self, detector_image, primary_seed, direct_protocol_conflict, upper_nor_present, profile_reject, primary_profile, probe_profile, record_profile, mapped_primary_profile, intel_profile, amd_profile, catalog_profile, ram_reserved, upper_x16_profile, dmd5100_property)
        loader = temporary / "primary.raw"
        loader.write_bytes(primary_seed)
        if primary_imported:
            self.state_imports.append("primary-nor-json")
        loader_size = None
        loader_exclude = None
        storage_args: list[str] = []
        high_nor = self.boot_format_nor_profile or self.high_fs_nor_profile
        if high_nor is not None:
            # CFI02's independent region properties survive the machine's
            # scalar capacity setup. Both AMD 8MiB devices share this geometry.
            for index, (count, length) in enumerate(high_nor["erase_regions"]):
                for prop, value in (("num-blocks", count), ("sector-length", length)):
                    storage_args.extend(("-global",
                        f"driver=cfi.pflash02,property={prop}{index},value={value}"))
        pflash_unit = 0
        if primary_profile is not None:
            base, size, sector_size, id0, id1 = primary_profile
            primary_state = ((state_dir / "primary-writable.raw")
                             if state_dir is not None else
                             (temporary / "primary-writable.raw"))
            primary_writable_seed = primary_seed[base:base + size]
            if primary_state.exists():
                if primary_state.stat().st_size != size:
                    raise ValueError("persistent primary NOR size mismatch")
            else:
                primary_state.write_bytes(primary_writable_seed)
            page = (primary_regions is not None and probe_profile is not None
                    and device_domain('storage.page_primary').find_page_primary_profile(
                        detector_image, self.config.flash_size) == probe_profile)
            machine += device_domain('storage.native_projection').primary_fragment(
                base, size, sector_size, id0, id1, primary_regions, page=page)
            storage_args.extend((
                "-drive",
                f"file={primary_state},if=pflash,format=raw,unit=0",
            ))
            if base + size == self.config.flash_size:
                loader_size = base
            else:
                loader_exclude = base, base + size
            pflash_unit += 1
            if primary_regions is None:
                self.config.detection_notes.append(
                    "primary x16 NOR writable tail selected from unique "
                    "fsd_amd descriptor/writer/ID linkage"
                )
            else:
                self.config.detection_notes.append(
                    "primary x16 NOR selected from unique "
                    "probe/table/descriptor/geometry linkage"
                )
        if record_profile is not None:
            base, size, sector_size = record_profile
            device_size = 1 << (size - 1).bit_length()
            record_state = ((state_dir / "record-x16.raw")
                            if state_dir is not None else
                            (temporary / "record-x16.raw"))
            record_seed = (primary_seed[base:base + size]
                           + b"\xff" * (device_size - size))
            if len(record_seed) != device_size:
                raise ValueError("Record x16 NOR seed size mismatch")
            if self.amd_bank_source_profile is not None:
                inputs = tuple(Path(path) for path in (
                    firmware, loader, legacy_primary_state, legacy_secondary_state,
                    legacy_upper_state, legacy_eeprom_state, self.config.nand_image,
                    self.config.secondary_flash_image,
                ) if path is not None)
                inputs += tuple(record_state.parent / name for name in PERSISTENT_STATE_FILES
                                if name != "record-x16.raw")
                try:
                    prepare_protected_nor_state(record_state, record_seed, inputs)
                except Exception:
                    for channel in (lcd_listener, input_listener, gdb_listener,
                                    audio_listener, audio_host_socket, audio_qemu_socket):
                        if channel is not None:
                            channel.close()
                    self.decoder.close()
                    self.temporary.cleanup()
                    raise
            elif record_state.exists():
                if record_state.stat().st_size != device_size:
                    if (record_state.stat().st_size == size
                            and migrate_erased_raw_state(
                                record_state, size, device_size
                            )):
                        self.state_imports.append(
                            "record-nor-erased-tail-extension"
                        )
                    elif (record_profile == (0xA80000, 0x380000, 0x10000)
                            and record_state.stat().st_size == 0x200000
                            and migrate_erased_raw_state(
                                record_state, 0x200000, device_size,
                                prepend=True
                            )):
                        self.state_imports.append(
                            "record-nor-erased-base-extension"
                        )
                    else:
                        raise ValueError(
                            "persistent Record x16 NOR size mismatch"
                        )
            else:
                record_state.write_bytes(record_seed)
            machine += device_domain('storage.native_projection').record_fragment(self, base, size, sector_size)
            storage_args.extend((
                "-drive",
                f"file={record_state},if=pflash,format=raw,unit={pflash_unit}",
            ))
            pflash_unit += 1
            if self.amd_bank_source_profile is not None:
                loader_exclude = base, base + size
                self.config.detection_notes.append(
                    "temporary source-bound AMD x16 bank enabled; logical window only, "
                    "source-derived IDs; physical part and timing unverified"
                )
            else:
                loader_size = base
                self.config.detection_notes.append(
                    "temporary Record x16 NOR selected from exact "
                    "descriptor/map/read-write linkage"
                )
        if mapped_primary_profile is not None:
            logical_base, base, size, sector_size = mapped_primary_profile
            mapped_state = ((state_dir / "mapped-primary-x16.raw")
                            if state_dir is not None else
                            (temporary / "mapped-primary-x16.raw"))
            mapped_upper_state = (
                (state_dir / "mapped-primary-x16-upper.raw")
                if state_dir is not None else
                (temporary / "mapped-primary-x16-upper.raw")
            )
            mapped_seed = primary_seed[logical_base:logical_base + size]
            if len(mapped_seed) != size:
                raise ValueError("mapped primary NOR seed size mismatch")
            if mapped_state.exists():
                if mapped_state.stat().st_size != size:
                    raise ValueError(
                        "persistent mapped primary NOR size mismatch"
                    )
            else:
                mapped_state.write_bytes(mapped_seed)
            if mapped_upper_state.exists():
                if mapped_upper_state.stat().st_size != size:
                    raise ValueError(
                        "persistent mapped primary upper NOR size mismatch"
                    )
            else:
                mapped_upper_state.write_bytes(b"\xff" * size)
            machine += device_domain('storage.native_projection').mapped_fragment(base, size, sector_size)
            storage_args.extend((
                "-drive",
                f"file={mapped_state},if=pflash,format=raw,"
                f"unit={pflash_unit}",
                "-drive",
                f"file={mapped_upper_state},if=pflash,format=raw,"
                f"unit={pflash_unit + 1}",
            ))
            pflash_unit += 2
            self.config.detection_notes.append(
                "temporary mapped primary Intel x16 NOR selected from "
                "exact code-signature/map/geometry linkage"
            )
        if intel_profile is not None:
            base, size, sector_size, id0, id1 = intel_profile
            intel_state = ((state_dir / "intel-x16.raw")
                           if state_dir is not None else
                           (temporary / "intel-x16.raw"))
            if intel_state.exists():
                if intel_state.stat().st_size != size:
                    raise ValueError("persistent Intel x16 NOR size mismatch")
            else:
                seed = primary_seed[base:base + size] if sharp_intel is not None else b""
                intel_state.write_bytes(seed + b"\xff" * (size - len(seed)))
            fragment, loader_exclude = device_domain('storage.native_projection').intel_fragment(base, size, sector_size, id0, id1, sharp_intel, loader_exclude)
            machine += fragment
            storage_args.extend((
                "-drive",
                f"file={intel_state},if=pflash,format=raw,unit={pflash_unit}",
            ))
            pflash_unit += 1
            self.config.detection_notes.append(
                "external direct Intel x16 NOR selected from unique "
                "probe/caller/ordered-descriptor linkage"
            )
        if amd_profile is not None:
            machine += device_domain('storage.native_projection').legacy_fragment(legacy_nv_profile, legacy_nv_properties)
            base, size, sector_size, id0, id1, options = amd_profile
            amd_state = ((state_dir / "amd-x16.raw")
                         if state_dir is not None else
                         (temporary / "amd-x16.raw"))
            if amd_state.exists():
                if legacy_nv_profile is not None and amd_state.stat().st_size == size // 2:
                    # Older saved states held only the file system half of the part.
                    migrate_erased_raw_state(amd_state, size // 2, size)
                if amd_state.stat().st_size != size:
                    raise ValueError("persistent AMD x16 NOR size mismatch")
            else:
                amd_state.write_bytes(b"\xff" * size)
            machine += device_domain('storage.native_projection').amd_fragment(base, size, sector_size, id0, id1, options, legacy_nv_properties)
            storage_args.extend((
                "-drive",
                f"file={amd_state},if=pflash,format=raw,unit={pflash_unit}",
            ))
            pflash_unit += 1
            self.config.detection_notes.append(
                "direct AMD x16 NOR selected from unique "
                "probe/caller/ordered-descriptor linkage"
            )
        if high_intel_nor is not None:
            if intel_profile is not None or amd_profile is not None:
                raise ValueError("NOR above RAM conflicts with an existing owner")
            base, size = high_intel_nor["base"], high_intel_nor["size"]
            high_state = (state_dir or temporary) / "high-intel-x16.raw"
            if high_state.exists():
                if high_state.stat().st_size != size:
                    raise ValueError("persistent Intel x16 NOR size mismatch")
            else:
                # A full dump stores this part after the primary NOR.
                start = self.config.image_offset + self.config.flash_size
                seed = bytes(firmware_image[start:start + size])
                high_state.write_bytes(seed + b"\xff" * (size - len(seed)))
            machine += (f",intel-x16-nor={base:x}:{size:x}:2000:"
                        f"{high_intel_nor['id0']:x}:{high_intel_nor['id1']:x}:boot-page")
            storage_args.extend((
                "-drive", f"file={high_state},if=pflash,format=raw,unit={pflash_unit}"))
            pflash_unit += 1
            self.config.detection_notes.append(
                f"filesystem driver: missing 0x{base:08x} Intel x16 NOR enabled with page programming")
        stacked = (device_domain('storage.stacked_part').find_stacked_intel_part(
                       detector_image[:self.config.flash_size], self.config.flash_size, self.config.ram_base)
                   if self.config.load_address == 0 and pflash_unit == 0 and high_intel_nor is None
                   and intel_profile is None and amd_profile is None
                   and self.config.secondary_flash_address is None else None)
        if stacked is not None:
            base, size, id0, id1, sram_base, sram_size = stacked
            stacked_state = (state_dir or temporary) / "stacked-intel.raw"
            if stacked_state.exists():
                if stacked_state.stat().st_size != size:
                    raise ValueError("persistent stacked flash size mismatch")
            else:
                # The dump holds only the primary NOR; the flash die starts erased.
                stacked_state.write_bytes(b"\xff" * size)
            machine += (f",intel-adjacent-nv={base:x}:{size:x}:10000:{id0:x}:{id1:x}"
                        f",stacked-sram={sram_base:x}:{sram_size:x}")
            storage_args.extend((
                "-drive", f"file={stacked_state},if=pflash,format=raw,unit={pflash_unit}"))
            pflash_unit += 1
            self.config.detection_notes.append(
                "filesystem driver: stacked x8-pair Intel flash after the primary NOR, SRAM die below RAM")
        unaligned_reader = find_unaligned_word_reader(detector_image)
        if unaligned_reader is not None:
            start, end = unaligned_reader
            machine += f",ldr-unaligned-range={start:x}:{end:x}"
            self.config.detection_notes.append(
                "packed table reader: unaligned LDR without ARM7 rotation")
        fragment, external_nv_args = device_domain('storage.external_intel').prepare(
            self.config, detector_image, primary_seed, state_dir, temporary, pflash_unit)
        machine += fragment
        storage_args.extend(external_nv_args)
        if external_nv_args:
            pflash_unit += 1
        banked_nor = device_domain('storage.banked_nor')
        fragment, banked_nor_args, banked_nor_data = banked_nor.prepare(
            self.config, detector_image, primary_seed, state_dir, temporary, pflash_unit)
        machine += fragment
        upper_x16_profile = banked_nor.standalone_upper(upper_x16_profile, banked_nor_data)
        storage_args.extend(banked_nor_args)
        pflash_unit += len(banked_nor_args) // 2
        if banked_nor_data is not None and banked_nor_data < self.config.flash_size:
            loader_size = banked_nor_data
        (secondary, secondary_base, secondary_size, catalog_secondary, legacy_nv_secondary, adjacent_amd, embedded_secondary, secondary_ids, secondary_boot_layout, loader_exclude,) = device_domain('storage.selection').select_secondary(self, detector_image, catalog_profile, primary_profile, legacy_nv_profile, loader_exclude)
        if secondary_base is not None and secondary_ids:
            secondary_device_size = (
                1 << (secondary_size - 1).bit_length()
                if catalog_secondary else secondary_size
            )
            secondary_name = (
                "catalog-x16.raw" if catalog_secondary else "secondary.raw"
            )
            secondary_state = ((state_dir / secondary_name)
                               if state_dir is not None else
                               (temporary / secondary_name))
            secondary_seed = (
                b"\xff" * secondary_device_size if catalog_secondary else
                bytes(secondary.data) if secondary is not None else
                primary_seed[secondary_base:secondary_base + secondary_size]
                if embedded_secondary is not None else
                b"\xff" * secondary_size
            )
            if secondary_state.exists():
                if secondary_state.stat().st_size != len(secondary_seed):
                    adjacent_matches = device_domain('storage.selection').secondary_extension_matches(
                        detector_image, self.config.flash_size, secondary_base, len(secondary_seed), secondary_ids)
                    if (catalog_secondary
                            and secondary_state.stat().st_size == secondary_size
                            and migrate_erased_raw_state(
                                secondary_state, secondary_size,
                                secondary_device_size
                            )):
                        self.state_imports.append(
                            "catalog-nor-erased-tail-extension"
                        )
                    elif (secondary_state.stat().st_size == 0x200000
                            and len(secondary_seed) == 0x400000
                            and embedded_secondary is None
                            and adjacent_matches):
                        if migrate_erased_raw_state(
                                secondary_state, 0x200000, 0x400000):
                            self.state_imports.append(
                                "secondary-nor-erased-tail-extension"
                            )
                    else:
                        raise ValueError(
                            "persistent secondary NOR size mismatch"
                        )
            else:
                if not catalog_secondary:
                    candidates = [legacy_secondary_state]
                    if self.config.secondary_flash_address is None:
                        candidates.insert(0, legacy_primary_state.with_name(
                            legacy_primary_state.stem +
                            f".lazy-secondary-{secondary_base:08x}-"
                            f"{len(secondary_seed):x}.json"
                        ))
                    secondary_seed, imported = load_legacy_nor_state(
                        secondary_seed, tuple(candidates)
                    )
                    if imported:
                        self.state_imports.append("secondary-nor-json")
                secondary_state.write_bytes(secondary_seed)
            machine += device_domain('storage.native_projection').secondary_fragment(
                self, legacy_nv_properties, legacy_nv_secondary, secondary_base,
                secondary_size, secondary_ids, secondary_boot_layout)
            storage_args.extend((
                "-drive",
                f"file={secondary_state},if=pflash,format=raw,unit={pflash_unit}",
            ))
            pflash_unit += 1
            if embedded_secondary is not None:
                self.config.detection_notes.append(
                    "embedded x16 NOR selected from unique "
                    "descriptor/writer/geometry linkage"
                )
            elif catalog_secondary:
                self.config.detection_notes.append(
                    "temporary descriptor-mapped catalog x16 NOR selected "
                    "from exact mapper/enumerator/read-write linkage"
                )
        if upper_nor_enabled:
            upper = self.decoder.upper_flash
            assert upper is not None and legacy_upper_state is not None
            upper_state = ((state_dir / "upper.raw")
                           if state_dir is not None else
                           (temporary / "upper.raw"))
            upper_seed = bytes(upper.data)
            if upper_state.exists():
                if upper_state.stat().st_size != len(upper_seed):
                    raise ValueError("persistent upper NOR size mismatch")
            else:
                upper_seed, imported = load_legacy_nor_state(
                    upper_seed, (legacy_upper_state,)
                )
                if imported:
                    self.state_imports.append("upper-nor-json")
                upper_state.write_bytes(upper_seed)
            machine += device_domain('storage.native_projection').upper_fragment(8)
            storage_args.extend((
                "-drive",
                f"file={upper_state},if=pflash,format=raw,unit={pflash_unit}",
            ))
        elif upper_x16_profile is not None:
            upper_base, upper_size, _ = upper_x16_profile
            upper_state = ((state_dir / "upper-x16.raw")
                           if state_dir is not None else
                           (temporary / "upper-x16.raw"))
            if upper_state.exists():
                if upper_state.stat().st_size != upper_size:
                    raise ValueError("persistent upper x16 NOR size mismatch")
            else:
                upper_state.write_bytes(b"\xff" * upper_size)
                self.state_imports.append("upper-x16-erased-virtual")
            self.config.detection_notes.append(
                "upper x16 NOR admitted by bound catalog/program/erase consumers; "
                "physical contents and ID remain unverified"
            )
            machine += device_domain('storage.native_projection').upper_fragment(16, upper_base)
            storage_args.extend((
                "-drive",
                f"file={upper_state},if=pflash,format=raw,unit={pflash_unit}",
            ))
            self.config.detection_notes.append(
                "QEMU mapped upper AMD x16 NOR selected from unique "
                "mapper/descriptor/writer/erase linkage"
            )
        try:
            boot_nor_args = []
            boot_nor = device_domain('storage.boot_status_nor')
            self.boot_status_nor_profile = boot_nor.find_boot_status_nor(
                detector_image, self.config.ram_base, self.config.ram_size,
                self.config.flash_size)
            if (self.boot_status_nor_profile is not None
                    and self.config.load_address == 0
                    and self.boot_status_nor_profile['address'] + self.boot_status_nor_profile['size']
                    <= self.config.flash_size and not self.config.nand_enabled
                    and not storage_args and not upper_nor_present
                    and secondary_base is None and not secondary_ids
                    and self.protected_nor_source_profile is None
                    and boot_nor.loaded_source_matches(
                        self.boot_status_nor_profile, detector_image, primary_seed)):
                profile = self.boot_status_nor_profile
                nor_state = ((state_dir / 'boot-status-nor.raw') if state_dir is not None
                             else temporary / 'boot-status-nor.raw')
                inputs = tuple(Path(path) for path in (
                    firmware, loader, legacy_primary_state, legacy_secondary_state,
                    legacy_upper_state, legacy_eeprom_state, self.config.nand_image,
                    self.config.secondary_flash_image) if path is not None)
                inputs += tuple(nor_state.parent / name for name in PERSISTENT_STATE_FILES
                                if name != 'boot-status-nor.raw')
                base, size = profile['address'], profile['size']
                prepare_protected_nor_state(nor_state, primary_seed[base:base + size], inputs)
                machine += f',boot-status-nor=on,boot-status-nor-base=0x{base:x}'
                if profile.get('index_mask') == 0x3f:
                    machine += ',boot-status-nor-six-bit=on'
                boot_nor_args = ['-drive',
                    f'file={nor_state},if=none,format=raw,id=msm5xxx-boot-status-nor-state']
                self.config.detection_notes.append(
                    'QEMU source-linked primary boot-sector x16 NOR enabled; private supplied media')
            for name in ("row734", "protected_nor"):
                profile = getattr(self, name + "_source_profile")
                if profile is not None and not qemu_loaded_source_matches(profile, detector_image, primary_seed):
                    setattr(self, name + "_source_profile", None)
                    setattr(self, name + "_reject_reason", name + "-loaded-source-mismatch")
                    self.config.detection_notes.append(
                        f"QEMU {name} rejected: loaded-source-mismatch; native fallback retained")
            nor_property, nor_reject = qemu_protected_nor_properties(
                detector_image, self.config, self.protected_nor_source_profile,
                nor_claimed=bool(storage_args) or upper_nor_present
                or secondary_base is not None or bool(secondary_ids))
            if nor_property is not None:
                profile = self.protected_nor_source_profile
                nor_state = ((state_dir / "protected-nor.raw") if state_dir is not None
                             else temporary / "protected-nor.raw")
                inputs = tuple(Path(path) for path in (
                    firmware, loader, legacy_primary_state, legacy_secondary_state,
                    legacy_upper_state, legacy_eeprom_state, self.config.nand_image,
                    self.config.secondary_flash_image,
                ) if path is not None)
                inputs += tuple(nor_state.parent / name for name in PERSISTENT_STATE_FILES
                                if name != "protected-nor.raw")
                prepare_protected_nor_state(
                    nor_state, primary_seed[profile["address"]:profile["address"] + profile["size"]], inputs)
                machine += "," + nor_property
                storage_args.extend(("-drive", f"file={nor_state},if=none,format=raw,id=msm5xxx-protected-nor-state"))
                self.config.detection_notes.append(
                    "QEMU source-bound protected NOR enabled; original loaded NV seed, "
                    "1ms virtual erase; physical ID and timing unverified")
            elif nor_reject is not None:
                self.protected_nor_reject_reason = nor_reject
                self.config.detection_notes.append(
                    f"QEMU protected NOR rejected: {nor_reject}; native fallback retained")
            secondary_domain = device_domain('storage.secondary_protected_plan')
            secondary_plan = secondary_domain.machine_plan(
                detector_image, primary_seed, self.config,
                claimed=bool(storage_args) or upper_nor_present
                or secondary_base is not None or bool(secondary_ids))
            secondary_binding = secondary_domain.project(secondary_plan)
            if secondary_binding is not None:
                from ..devices.storage.secondary_media import prepare_secondary_media
                storage_args.extend(prepare_secondary_media(
                    secondary_binding, temporary, source_image=primary_seed))
                machine += secondary_binding.machine
                self.config.detection_notes.append(
                    'source-linked secondary protected NOR with erased private media enabled'
                    if getattr(secondary_binding, 'source_offset', None) is None else
                    'source-linked secondary protected NOR initialized from supplied '
                    f'image offset 0x{secondary_binding.source_offset:x} in private media')
        except Exception:
            for channel in (lcd_listener, input_listener, gdb_listener,
                            audio_listener, audio_host_socket, audio_qemu_socket):
                if channel is not None:
                    channel.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise
        storage_args.extend(boot_nor_args)
        (middle_nand_ready, native_nand, raw_nand_profile,) = device_domain('storage.selection').select_nand(self, detector_image, eeprom_profile, primary_seed, upper_nor_present)
        if raw_nand_profile is not None:
            (data, address, command, data_size, page_size,
             pages_per_block, bus_width) = raw_nand_profile
            raw_nand_state = ((state_dir / "nand-main.raw")
                              if state_dir is not None else
                              (temporary / "nand-main.raw"))
            if raw_nand_state.exists():
                if raw_nand_state.stat().st_size != data_size:
                    raise ValueError("persistent raw NAND main size mismatch")
            else:
                raw_nand_state.write_bytes(b"\xff" * data_size)
            machine += device_domain('storage.native_projection').raw_nand_fragment(data, address, command, data_size, page_size, pages_per_block, bus_width, middle_nand_ready)
            storage_args.extend((
                "-drive",
                f"file={raw_nand_state},if=none,format=raw,"
                "id=msm5xxx-raw-nand-main",
            ))
            self.config.detection_notes.append(
                "QEMU main-area-only small-page x16 NAND bridge enabled"
            )
        mdocplus = device_domain('storage.mdocplus').mdocplus_profile(detector_image)
        if mdocplus is not None:
            mdocplus_state = ((state_dir / "mdocplus.raw") if state_dir is not None
                              else (temporary / "mdocplus.raw"))
            if mdocplus_state.exists():
                if mdocplus_state.stat().st_size != MDOCPLUS_RAW_BYTES:
                    raise ValueError("persistent DiskOnChip size mismatch")
            else:
                mdocplus_state.write_bytes(b"\xff" * MDOCPLUS_RAW_BYTES)
            machine += f",mdocplus={mdocplus['base']:x}"
            storage_args.extend((
                "-drive",
                f"file={mdocplus_state},if=none,format=raw,id=msm5xxx-mdocplus",
            ))
            self.config.detection_notes.append(
                "QEMU DiskOnChip Millennium Plus enabled from the TrueFFS probe window"
            )
        if eeprom_reject is not None:
            self.config.detection_notes.append(
                f"24LCxx GPIO bridge rejected: {eeprom_reject}"
            )
        if eeprom_profile is not None:
            capacity = device_domain('eeprom').eeprom_gpio_capacity(eeprom_profile)
            eeprom_state = ((state_dir / "eeprom.raw")
                            if state_dir is not None else
                            (temporary / "eeprom.raw"))
            if eeprom_state.exists():
                if eeprom_state.stat().st_size != capacity:
                    raise ValueError("persistent EEPROM size mismatch")
            else:
                eeprom_seed, imported = load_legacy_raw_state(
                    b"\xff" * capacity, legacy_eeprom_state
                )
                if imported:
                    self.state_imports.append("eeprom-raw")
                eeprom_state.write_bytes(eeprom_seed)
            machine += ',' + device_domain('eeprom').eeprom_gpio_property(eeprom_profile)
            storage_args.extend((
                "-drive", f"file={eeprom_state},if=mtd,format=raw,unit=0",
            ))
        try:
            machine = device_domain('input.machine').project_row734(self, machine, detector_image, boot_property, status_property, experimental_halfword, experimental_low5, experimental_status_level, eeprom_profile, loaded_image=primary_seed, timer_claimed=experimental_ma5_irq)
        except Exception:
            for channel in (lcd_listener, input_listener, gdb_listener,
                            audio_listener, audio_host_socket, audio_qemu_socket):
                if channel is not None:
                    channel.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise
        spi_property, spi_reject = qemu_spi_nv_properties(
            self.config, detector_image,
            input_claimed=(self.matrix_input_profile is not None
                           or self.decoder.direct_input_profile is not None),
            eeprom_claimed=eeprom_profile is not None,
        )
        if spi_property is not None:
            spi_state = ((state_dir / "spi-nv.raw") if state_dir is not None
                         else temporary / "spi-nv.raw")
            inputs = tuple(path for path in (
                firmware, legacy_primary_state, legacy_secondary_state,
                legacy_upper_state,
                Path(self.config.nand_image).expanduser()
                if self.config.nand_image else None,
                Path(self.config.secondary_flash_image).expanduser()
                if self.config.secondary_flash_image else None,
            ) if path is not None)
            try:
                prepare_spi_nv_state(spi_state, inputs)
            except Exception:
                for channel in (lcd_listener, input_listener, gdb_listener,
                                audio_listener, audio_host_socket, audio_qemu_socket):
                    if channel is not None:
                        channel.close()
                self.decoder.close()
                self.temporary.cleanup()
                raise
            machine += "," + spi_property
            storage_args.extend((
                "-drive", f"file={spi_state},if=none,format=raw,"
                "id=msm5xxx-spi-nv-state,cache=writeback",
            ))
            self.config.detection_notes.append(
                "QEMU source-bound virtual serial NVM enabled: 16KiB/page32, "
                "5ms virtual writes; original NV and physical timing unverified"
            )
        elif spi_reject is not None:
            self.config.detection_notes.append(
                f"QEMU serial NVM rejected: {spi_reject}; native fallback retained"
            )
        if sharp_intel is not None:
            sharp_status, sharp_status_reject = qemu_sharp_board_status_property(
                detector_image, primary_seed, self.config,
                claimed=(board_status is not None or
                         self.matrix_input_profile is not None or
                         self.decoder.direct_input_profile is not None or
                         boot_property is not None or status_property is not None or
                         eeprom_profile is not None or spi_property is not None or
                         experimental_status_level is not None),
            )
            if sharp_status is not None:
                machine += "," + sharp_status
                self.config.detection_notes.append(
                    "QEMU source-bound board status input enabled"
                )
            elif sharp_status_reject is not None:
                self.config.detection_notes.append(
                    f"QEMU Sharp board status rejected: {sharp_status_reject}"
                )
        self.stderr = tempfile.TemporaryFile(mode="w+t")
        try:
            bootstrap_loader_args = None
            if bootstrap_binding is not None:
                from ..devices.storage.boot_media import prepare_boot_media
                bootstrap_loader_args, bootstrap_drive_args = prepare_boot_media(
                    bootstrap_binding, firmware, temporary, source_image=firmware_image)
                storage_args.extend(bootstrap_drive_args)
            nand_monitor_args = []
            if native_nand is not None:
                if self.config.firmware_sha256 != loaded_firmware.source_sha256:
                    raise ValueError("timed NAND firmware identity mismatch")
                nand_monitor_args = self._prepare_native_nand(
                    native_nand, temporary, state_dir, legacy_primary_state,
                    firmware, legacy_secondary_state, legacy_upper_state,
                )
                machine += device_domain('storage.native_projection').nand_fragment(native_nand)
                storage_args.extend((
                    "-drive", f"file={self._native_nand_working},if=none,format=raw,"
                    "id=msm5xxx-small-page-nand,cache=writeback",
                ))
            network_monitor_args = []
            if virtual_time or self.virtual_cell_status == "configured" or self._rex_tasks is not None or self._battery_profile is not None:
                from .network_control import MachineMonitor
                self._network_monitor = MachineMonitor()
                network_monitor_args = self._network_monitor.arguments()
            popen_options = (
                {"pass_fds": (audio_qemu_socket.fileno(),)}
                if audio_qemu_socket is not None else {}
            )
            high_stack_ram = device_domain("memory.irq_boot").high_stack_irq_boot_ram(detector_image)
            boot_events_500 = (bootstrap_binding is None and
                device_domain('memory.boot_rules').has_boot_event_500_reset(detector_image))
            boot_input_rules = device_domain('external_bus.boot_config')
            boot_inputs = boot_input_rules.boot_config_inputs(detector_image)
            boot_input_shadow = bool(boot_inputs and
                boot_input_rules.config_boot_features(detector_image)[0])
            high_handoff = (bootstrap_binding is None and
                device_domain('memory.boot_rules').has_high_handoff(detector_image))
            callback_control = (device_domain('memory.boot_rules').callback_control_address(detector_image)
                                if bootstrap_binding is None else None)
            high_stack_boot = (bootstrap_binding is None and high_stack_ram is not None
                and not any(name in machine for name in
                            ("signal-memory=", "external-ram-base=", "external-ram-size=")))
            boot_dual_nor = (high_stack_boot and pflash_unit == 0 and loader_exclude is None
                and self.config.flash_size == 0x01000000 and len(primary_seed) == 0x01000000
                and not self.config.secondary_flash_image and not self.config.secondary_flash_address
                and not self.config.upper_flash_address and not self.config.nand_enabled
                and not legacy_secondary_state.exists()
                and (legacy_upper_state is None or not legacy_upper_state.exists())
                and device_domain('storage.boot_dual_nor').has_boot_dual_nor(detector_image)
                and device_domain('storage.boot_dual_nor').has_boot_dual_nor(primary_seed))
            boot_w18 = (high_stack_boot and pflash_unit == 0 and loader_exclude is None
                and self.config.flash_size == 0x800000 and len(self.decoder.flash.data) == 0x800000
                and not self.config.secondary_flash_image and not self.config.secondary_flash_address
                and not self.config.upper_flash_address and not self.config.nand_enabled
                and not legacy_secondary_state.exists()
                and (legacy_upper_state is None or not legacy_upper_state.exists())
                and device_domain('storage.boot_w18').has_boot_w18(detector_image)
                and device_domain('storage.boot_w18').has_boot_w18(primary_seed))
            shadow_rules = device_domain('memory.boot_shadow')
            context_boot = []
            reset_loaded = (primary_seed[:0x3000] == detector_image[:0x3000] and
                            not (loader_exclude and loader_exclude[0] < 0x3000))
            if (bootstrap_binding is None and not high_stack_boot and not boot_inputs and reset_loaded and
                    'memory-profile=' in machine and 'signal-memory=' not in machine and
                    'standalone-boot-events=' not in machine and
                    not shadow_rules.has_boot_shadow_reset(detector_image)):
                context_boot = shadow_rules.context_boot_properties(detector_image)
            context_inputs = []
            copy = (shadow_rules.handoff_copy(detector_image)
                    if bootstrap_binding is None and boot_input_shadow else None)
            if copy is not None and copy != shadow_rules.handoff_copy(primary_seed):
                copy = None
            handoff_page = 0xffffd000 if high_handoff else None
            if copy and not high_handoff and reset_loaded:
                handoff_page = shadow_rules.handoff_stack_page(detector_image)
            if high_stack_boot:
                if boot_w18:
                    base, size = high_stack_ram
                    w18_rules = device_domain('storage.boot_w18')
                    legacy_clock = (w18_rules.has_boot_legacy_clock(detector_image)
                                    and w18_rules.has_boot_legacy_clock(primary_seed))
                    legacy_size = w18_rules.boot_legacy_ram_size(detector_image) if legacy_clock else None
                    legacy_map = (base == 0x30000000 and legacy_size is not None
                                  and legacy_size == w18_rules.boot_legacy_ram_size(primary_seed))
                    if legacy_map:
                        size = legacy_size
                    machine += (f",signal-memory=ffff0000:2000,external-ram-base=0x{base:x},"
                                f"external-ram-size=0x{size:x},standalone-boot-events=on,boot-w18=on")
                    if legacy_clock:
                        machine += ',boot-legacy-clock=on'
                    if legacy_map:
                        machine += ',boot-legacy-map=on'
                        services = w18_rules.has_boot_legacy_services
                        if services(detector_image) and services(primary_seed):
                            machine += ',boot-legacy-services=on'
                    legacy_primary_state.parent.mkdir(parents=True, exist_ok=True)
                    with tempfile.NamedTemporaryFile(
                            prefix=legacy_primary_state.name + '.w18-working-', suffix='.raw',
                            dir=legacy_primary_state.parent, delete=False) as working:
                        self._w18_working = Path(working.name)
                        working.write(self.decoder.flash.data)
                    qemu_path = str(self._w18_working).replace(',', ',,')
                    storage_args.extend(('-drive', f'file={qemu_path},if=pflash,format=raw,unit=0'))
                    loader_exclude = (0, self.config.flash_size)
                    self.config.detection_notes.append('source-linked partitioned W18 boot NOR enabled')
                elif boot_dual_nor:
                    low_panel = device_domain("display.indexed44_writer").find_indexed44_low_boot
                    low_lcd = low_panel(detector_image) and low_panel(primary_seed)
                    if low_lcd:
                        machine += (",signal-memory=ffff0000:2000,"
                                    "external-ram-base=0x10000000,external-ram-size=0x1000000,"
                                    "standalone-boot-events=on,boot-dual-nor=on,boot-dual-nor-low-lcd=on,"
                                    "bootstrap-nand-control-windows=58000000:1000:60000000:1000")
                    else:
                        # shortcut: the second SDRAM bank has only its command and stack pages; upgrade when its full map is proven.
                        machine += (",signal-memory=ffff0000:2000:187f0000:10000:18122000:1000,"
                                    "external-ram-base=0x10000000,external-ram-size=0x800000,"
                                    "standalone-boot-events=on,boot-dual-nor=on,"
                                    "bootstrap-nand-control-windows=58000000:1000:60000000:1000")
                        wide_panel = device_domain("display.indexed28_boot").find_indexed28_boot
                        if wide_panel(detector_image) and wide_panel(primary_seed):
                            machine += ',boot-dual-nor-wide-lcd=on'
                    primary_nor = temporary / 'boot-nor-0.raw'
                    secondary_nor = temporary / 'boot-nor-1.raw'
                    primary_nor.write_bytes(primary_seed)
                    if low_lcd:
                        # shortcut: second NOR writes are session-local; upgrade when durable media state is supported.
                        secondary_nor.write_bytes(device_domain('storage.boot_dual_nor').low_boot_secondary_seed(detector_image))
                    else:
                        # shortcut: an unprovided second NOR is erased and read-only; upgrade when its contents and geometry are available.
                        secondary_nor.write_bytes(b'\xff' * 0x01000000)
                    for unit, path in enumerate((primary_nor, secondary_nor)):
                        qemu_path = str(path).replace(',', ',,')
                        readonly = '' if low_lcd and unit == 1 else ',readonly=on'
                        storage_args.extend(('-drive', f'file={qemu_path},if=pflash,format=raw,unit={unit}{readonly}'))
                    loader_exclude = (0, self.config.flash_size)
                    self.config.detection_notes.append(
                        'source-linked boot NORs use a session-local second bank' if low_lcd else
                        'source-linked boot NORs use read-only media; second NOR contents unprovided')
                else:
                    # shortcut: only the proven stack-bearing RAM window is mapped; upgrade when the full external memory map is proven.
                    base, size = high_stack_ram
                    machine += (f",signal-memory=ffff0000:2000,external-ram-base=0x{base:x},"
                                f"external-ram-size=0x{size:x},standalone-boot-events=on")
            elif context_boot:
                # Fold the context and bus input masks into one machine property.
                context_inputs = [p for p in context_boot if p.startswith('boot-inputs=')]
                machine += ',' + ','.join(p for p in context_boot if p not in context_inputs)
            elif (boot_events_500 and 'memory-profile=' in machine and
                  'signal-memory=' not in machine and 'standalone-boot-events=' not in machine):
                # shortcut: only the proven high stack and call window is mapped; upgrade when the SRAM extent is known.
                machine += ',standalone-boot-events=on,signal-memory=ffff0000:2000'
            elif (bootstrap_binding is None and 'memory-profile=' in machine and
                  'signal-memory=' not in machine and 'standalone-boot-events=' not in machine and
                  device_domain('memory.boot_rules').has_high_context_reset(detector_image)):
                # shortcut: only context and stack pages are mapped; upgrade when the SRAM extent is known.
                machine += ',standalone-boot-events=on'
                if not boot_input_shadow:
                    machine += ',signal-memory=ffff0000:3000'
            elif (bootstrap_binding is None and (handoff_page is not None or copy is not None) and
                  'memory-profile=' in machine and 'signal-memory=' not in machine):
                # shortcut: handoff SRAM power-on contents are unknown; upgrade when a retained image is supplied.
                signal_memory = _handoff_signal_memory(handoff_page, copy)
                if signal_memory:
                    machine += f',signal-memory={signal_memory}'
                if copy is not None:
                    source, target, size = copy
                    # Seed only the source. Guest stores initialize the destination.
                    part = temporary / 'boot-copy-source.raw'
                    offset = source & 0xffff
                    part.write_bytes(primary_seed[offset:offset + size])
                    escaped = str(part).replace(',', ',,')
                    storage_args.extend(('-device', f'loader,file={escaped},addr=0x{source:x},force-raw=on'))
            if (bootstrap_binding is None and boot_inputs and 'memory-profile=' in machine and
                    'standalone-boot-events=' not in machine):
                machine += ',standalone-boot-events=on'
            if (bootstrap_binding is None and 'memory-profile=' in machine and
                    device_domain('memory.boot_rules').has_boot_event_control_reset(detector_image)):
                if 'standalone-boot-events=' not in machine:
                    machine += ',standalone-boot-events=on'
                machine += ',boot-output-580=on'
                if device_domain('memory.boot_rules').has_boot_ebi_config_reset(detector_image):
                    machine += ',boot-ebi-config=on'
            elif (bootstrap_binding is None and 'memory-profile=' in machine and
                  device_domain('memory.boot_rules').has_boot_ebi_config_reset(detector_image)):
                if 'standalone-boot-events=' not in machine:
                    machine += ',standalone-boot-events=on'
                if 'boot-output-580=' not in machine:
                    machine += ',boot-output-580=on'
                if 'boot-ebi-config=' not in machine:
                    machine += ',boot-ebi-config=on'
            if callback_control == 0x80000320 and 'standalone-boot-events=' not in machine:
                machine += ',standalone-boot-events=on'
            elif callback_control == 0x60000240 and 'memory-profile=' in machine:
                machine += ',boot-output-600=on'
            if (bootstrap_binding is None and 'memory-profile=' in machine and
                    'standalone-boot-events=' not in machine and
                    (device_domain('memory.boot_rules').has_boot_output_table_reset(detector_image) or
                     device_domain('memory.boot_rules').has_boot_event_direct_reset(detector_image))):
                machine += ',standalone-boot-events=on'
            if (bootstrap_binding is None and 'standalone-boot-events=on' in machine and
                    device_domain('memory.boot_rules').has_boot_output_880(detector_image)):
                machine += ',boot-output-880=on'
            block_options = context_inputs + block_machine_properties(detector_image, self.config)
            reset_blx = False
            if (bootstrap_binding is None and not high_stack_boot and reset_loaded and
                    'memory-profile=' in machine and not self.config.nand_enabled and
                    native_nand is None and raw_nand_profile is None):
                reset_blx = device_domain('external_bus.reset_bus').add_reset_windows(
                    detector_image, block_options, machine)
            if (bootstrap_binding is None and 'memory-profile=' in machine and
                    'signal-memory=' not in machine and
                    not any(p.startswith('signal-memory=') for p in block_options)):
                stack_page = device_domain('memory.irq_boot').constructor_stack_page(detector_image)
                if (stack_page is not None and stack_page >= self.config.flash_size and
                        not (stack_page < self.config.ram_base + native_ram_size and
                             self.config.ram_base < stack_page + 0x1000)):
                    # shortcut: only the constructor stack page is known; upgrade when the SRAM extent is established.
                    machine += f',signal-memory={stack_page:x}:1000'
            irq_page = None
            if (bootstrap_binding is None and 'memory-profile=' in machine and
                    'signal-memory=' not in machine and self.config.load_address == 0 and
                    not any(p.startswith('signal-memory=') for p in block_options) and
                    not self.config.nand_enabled and not self.config.secondary_flash_address and
                    not upper_nor_present and not pflash_unit):
                irq_page = device_domain('memory.irq_boot').reset_irq_code_page(
                    detector_image, primary_seed, self.config.ram_base + native_ram_size)
                if irq_page is not None:
                    machine += f',signal-memory={irq_page:x}:1000'
                    part = temporary / 'boot-irq-page.raw'
                    part.write_bytes(detector_image[irq_page:irq_page + 0x1000])
                    escaped = str(part).replace(',', ',,')
                    storage_args.extend(('-device', f'loader,file={escaped},addr=0x{irq_page:x},force-raw=on'))
            if (bootstrap_binding is None and raw_nand_profile is None and native_nand is None and
                    not self.config.nand_enabled and
                    device_domain('external_bus.observations.lcd').has_lcd029_output(
                        detector_image, self.config.ram_base, self.config.ram_size)):
                machine += ',experimental-lcd029=1'
            uim = device_domain("input.uim").find_uim_input(
                detector_image, getattr(self.config, "chip_layout", None), uim_card_present)
            if uim is not None:
                machine += "," + board_properties([uim])[0]
                if uim_card_present:
                    from ..devices.uim import prepare_card
                    directory = (state_dir or temporary) / "uim"
                    directory.mkdir(mode=0o700, exist_ok=True)
                    lock = exclusive_path_lock(directory / "uim.card")
                    lock.__enter__()
                    self._uim_lock = lock
                    card = prepare_card(directory, {} if uim_profile is None else uim_profile)
                    machine += ",uim-storage=" + str(card.resolve()).replace(",", ",,")
                    cache_context = None
            sio_dte = device_domain("input.sio_dte")
            dte = (sio_dte.find_sio_dte_input(detector_image)
                   or sio_dte.find_latched_sio_dte_input(detector_image, self.config))
            status = getattr(self.config, "board_status_input", None)
            if (dte is not None and not (status is not None and
                    status.address == dte.address and status.mask & dte.mask)):
                machine += "," + board_properties([dte])[0]
            for block_property in block_options:
                if (block_property.startswith('boot-shadow=') and
                        (bootstrap_binding is not None or 'signal-memory=ffff0000:' in machine)):
                    continue
                if block_property.startswith('dinor-part='):
                    if ('experimental-protected-nor=' in machine or
                            'protected-nor-bank=' in machine or
                            any('id=msm5xxx-protected-nor-state' in arg for arg in storage_args)):
                        continue
                    from types import SimpleNamespace
                    from ..devices.storage.secondary_media import prepare_secondary_media
                    parts = [int(item, 16) for item in block_property.split('=', 1)[1].split(':')]
                    seed_profile = device_domain('storage.secondary_nor_seed').find_secondary_seed(
                        primary_seed, parts[0], parts[1], code_limit=len(detector_image))
                    if seed_profile is not None and 0 < parts[1] <= 0x800000 and parts[1] % 0x10000 == 0:
                        storage_args.extend(prepare_secondary_media(
                            SimpleNamespace(raw_size=parts[1],
                                            source_offset=seed_profile['source_offset'],
                                            firmware_size=len(primary_seed)),
                            temporary, source_image=primary_seed))
                machine += "," + block_property
            if virtual_time and not audio_pcm and ',audio-pcm=off' not in machine:
                machine += ',audio-pcm=off'
            qemu_argv = [
                    *qemu_prefix, str(qemu), "-M", machine, "-cpu",
                    bootstrap_binding.cpu if bootstrap_binding is not None else _boot_cpu(
                        detector_image, irq_page, high_stack_boot, context_boot,
                        boot_events_500, handoff_page, copy, reset_blx),
                    "-m", qemu_ram_argument(native_ram_size),
                    *(bootstrap_loader_args if bootstrap_binding is not None else (
                        *raw_loader_arguments(
                            loader, self.config.ram_size, temporary, loader_size,
                            loader_exclude,
                        ),
                        *getattr(self, "ram_seed_loader_args", ()),
                    )),
                    *storage_args,
                    *(
                        ("-audiodev",
                         ("coreaudio,id=msm5xxx"
                          if desktop_audio_driver == "coreaudio" else
                          f"{desktop_audio_driver},id=msm5xxx,"
                          + ("in.voices=0," if desktop_audio_driver == "dsound" else "")
                          + "out.buffer-length=40000"))
                        if desktop_audio_driver is not None else ()
                    ),
                    "-chardev",
                    f"socket,id=lcd,host={lcd_host},port={lcd_port},"
                    "server=off,nodelay=on",
                    "-chardev",
                    f"socket,id=input,host={input_host},port={input_port},"
                    "server=off,nodelay=on",
                    *(
                        ("-chardev",
                         f"socket,id=audio,fd={audio_qemu_socket.fileno()},"
                         "server=off")
                        if audio_qemu_socket is not None else
                        (("-chardev",
                          f"socket,id=audio,host={audio_host},port={audio_port},"
                          "server=off,nodelay=on")
                         if audio_listener is not None else ())
                    ),
                    "-chardev",
                    f"socket,id=gdb,host={gdb_host},port={gdb_port},"
                    "server=off,nodelay=on",
                    *nand_monitor_args, *network_monitor_args,
                    "-nographic", "-monitor", "none", "-serial", "none",
                    "-S", "-gdb", "chardev:gdb",
                    "-icount", (f"shift={icount_shift},align=off,sleep=off" if virtual_time
                                else f"shift={icount_shift},align=on,sleep=on"),
                    "-no-shutdown",
                ]
            if cache_context is not None and self._native_nand_listener is None and not getattr(self, "_w18_working", None):
                self._save_verification_cache(cache_context, qemu_argv, temporary, state_dir,
                                              firmware, qemu, lcd_port, input_port, gdb_port)
            self.process = launch_qemu(
                qemu_argv, launcher=launcher,
                stdout=subprocess.DEVNULL,
                stderr=self.stderr,
                text=True,
                **popen_options,
            )
            if audio_qemu_socket is not None:
                audio_qemu_socket.close()
                audio_qemu_socket = None
        except Exception:
            if self._network_monitor is not None:
                self._network_monitor.close()
            self._release_uim()
            self._discard_native_nand()
            lcd_listener.close()
            input_listener.close()
            if audio_listener is not None:
                audio_listener.close()
            if audio_host_socket is not None:
                audio_host_socket.close()
            if audio_qemu_socket is not None:
                audio_qemu_socket.close()
            gdb_listener.close()
            self.stderr.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise
        self.matrix_input_profile = load_calibration(state_dir, self.matrix_input_profile)
        self._connect_qemu(lcd_listener, input_listener, gdb_listener,
                           audio_listener, audio_host_socket, virtual_time, virtual_first_ns)

    def _save_verification_cache(self, context, argv, temporary, state_dir,
                                 firmware, qemu, lcd_port, input_port, gdb_port):
        from . import verification_cache as cache
        excluded = {'temporary', 'stderr', '_network_monitor', '_virtual_condition',
                    '_cpu_control_lock', '_battery_lock', '_uis_idle_lock',
                    '_uis_idle_stop', '_rex_idle_candidate_lock',
                    '_rex_idle_candidate_stop', '_audio_lock', '_audio_ready'}
        snapshot = {key: value for key, value in vars(self).items() if key not in excluded}
        ports = {'lcd': lcd_port, 'input': input_port, 'gdb': gdb_port,
                 'networkqmp': self._network_monitor.listener.getsockname()[1]}
        cache.save(*context, snapshot, argv, ports, temporary, state_dir, firmware, qemu)

    def _load_verification_cache(self, context, firmware, qemu, state_dir, first_ns):
        from . import verification_cache as cache
        from .network_control import MachineMonitor
        temporary = tempfile.TemporaryDirectory(prefix='msm5xxx-qemu-gui-')
        try:
            saved = cache.load(*context, temporary.name, state_dir, firmware, qemu)
        except BaseException:
            temporary.cleanup()
            raise
        if saved is None:
            temporary.cleanup()
            return False
        state, argv, ports = saved
        self.__dict__.update(state)
        self.verification_cache_hit = True
        Path(state_dir).mkdir(parents=True, exist_ok=True)
        self.temporary = temporary
        self.stderr = tempfile.TemporaryFile(mode='w+t')
        self._virtual_condition = threading.Condition()
        self._virtual_activity = time.monotonic()
        self._virtual_deadline = first_ns
        self._cpu_control_lock = threading.RLock()
        self._battery_lock = threading.Lock()
        self._uis_idle_lock = threading.Lock()
        self._uis_idle_stop = threading.Event()
        self._rex_idle_candidate_lock = threading.Lock()
        self._rex_idle_candidate_stop = threading.Event()
        self._audio_lock = threading.RLock()
        self._audio_ready = threading.Condition(self._audio_lock)
        self._network_monitor = MachineMonitor()
        os.environ['MSM5XXX_STATE_DIR'] = str(Path(temporary.name) / 'state')
        os.environ['MSM5XXX_LOG_DIR'] = str(Path(temporary.name) / 'logs')
        lcd_listener, input_listener, gdb_listener = (loopback_listener() for _ in range(3))
        new_ports = {'lcd': lcd_listener.getsockname()[1],
                     'input': input_listener.getsockname()[1],
                     'gdb': gdb_listener.getsockname()[1],
                     'networkqmp': self._network_monitor.listener.getsockname()[1]}
        for name, old_port in ports.items():
            prefix = f'socket,id={name},'
            argv = [arg.replace(f'port={old_port},', f'port={new_ports[name]},')
                    if arg.startswith(prefix) else arg for arg in argv]
        try:
            self.process = launch_qemu(argv, stdout=subprocess.DEVNULL,
                                       stderr=self.stderr, text=True)
        except BaseException:
            for listener in (lcd_listener, input_listener, gdb_listener):
                listener.close()
            self._network_monitor.close()
            self.stderr.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise
        self.matrix_input_profile = load_calibration(state_dir, self.matrix_input_profile)
        self._connect_qemu(lcd_listener, input_listener, gdb_listener, None, None, True, first_ns)
        return True

    def _connect_qemu(self, lcd_listener, input_listener, gdb_listener,
                      audio_listener, audio_host_socket, virtual_time, virtual_first_ns):
        try:
            if virtual_time:
                self._verification_audio_log = tempfile.TemporaryFile(mode='w+b')
                self._verification_audio_hash = hashlib.sha256()
                self._verification_audio_records = 0
                self._verification_audio_rejections = 0
            try:
                self.audio_socket = audio_host_socket
                self.lcd_socket = self._accept_qemu(lcd_listener, 'LCD')
                self.input_socket = self._accept_qemu(input_listener, 'input')
                if audio_listener is not None:
                    self.audio_socket = self._accept_qemu(audio_listener, 'audio')
                gdb_socket = self._accept_qemu(gdb_listener, 'GDB')
            finally:
                lcd_listener.close()
                input_listener.close()
                if audio_listener is not None:
                    audio_listener.close()
                gdb_listener.close()
            self.lcd_socket.settimeout(0.2)
            self.input_socket.settimeout(0.2)
            if self.audio_socket is not None:
                self.audio_socket.settimeout(0.2)
                if self.audio_socket.family == socket.AF_INET:
                    self.audio_socket.setsockopt(
                        socket.IPPROTO_TCP, socket.TCP_NODELAY, 1
                    )
            self.input_socket.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_NODELAY, 1
            )
            gdb_socket.settimeout(None if virtual_time else 10)
            remote = Remote(gdb_socket)
            remote.control_lock = self._cpu_control_lock
            remote.command("qSupported:qXfer:features:read+")
            if self._native_nand_listener is not None:
                self._connect_native_nand_monitor()
            if self._network_monitor is not None:
                self._network_monitor.connect()
                if virtual_time:
                    self._network_monitor.socket.settimeout(None)
                    self._initialize_virtual_peer()
                    self._network_monitor.arm_virtual_pause(virtual_first_ns)
            if (self._uis_idle_addresses is None
                    and self._rex_idle_candidate_address is None):
                if virtual_time:
                    self.virtual_wall_started = time.monotonic()
                self._start_cpu(remote)
            elif self._uis_idle_addresses is not None:
                gdb_socket.settimeout(None)
                self._start_uis_idle_observer(remote, gdb_socket)
                gdb_socket = None
            else:
                gdb_socket.settimeout(None)
                self._start_rex_idle_candidate_observer(remote, gdb_socket)
                gdb_socket = None
        except Exception as error:
            self._discard_native_nand()
            startup_error = self._startup_error(error)
            if 'gdb_socket' in locals() and gdb_socket is not None:
                gdb_socket.close()
            lcd_listener.close()
            input_listener.close()
            gdb_listener.close()
            if hasattr(self, "lcd_socket"):
                self.lcd_socket.close()
            if hasattr(self, "input_socket"):
                self.input_socket.close()
            if hasattr(self, "audio_socket") and self.audio_socket is not None:
                self.audio_socket.close()
            self._terminate_process()
            if self._network_monitor is not None:
                self._network_monitor.close()
            self.stderr.close()
            if getattr(self, '_verification_audio_log', None) is not None:
                self._verification_audio_log.close()
            self.decoder.close()
            self.temporary.cleanup()
            raise startup_error from error

    def _start_cpu(self, remote: Remote) -> None:
        if remote.command("D") != "OK":
            raise RuntimeError("QEMU GDB detach failed")
        remote.sock.close()

    def _initialize_virtual_peer(self):
        switch = self._board_peer_profile()
        if switch is None:
            return
        peer = self._network_monitor.board_status_peer()
        if peer is not None and peer[:2] == (switch.address, switch.mask):
            self.board_status_peer_snapshot = dict(address=peer[0], mask=peer[1],
                                                   level=peer[2], events=0, rejections=0)


    def _accept_qemu(self, listener: socket.socket,
                     channel: str = 'transport') -> socket.socket:
        listener.settimeout(0.1)
        attempts = 0
        while getattr(self, '_virtual_time', False) or attempts < 50:
            attempts += 1
            try:
                return listener.accept()[0]
            except socket.timeout:
                status = self.process.poll()
                if status is not None:
                    detail = self._stderr_text()
                    raise RuntimeError(
                        f"QEMU exited with status {status} before transport"
                        f" connection ({channel}){': ' + detail if detail else ''}"
                    )
        status = self.process.poll()
        if status is not None:
            detail = self._stderr_text()
            raise RuntimeError(
                f"QEMU exited with status {status} before transport"
                f" connection ({channel}){': ' + detail if detail else ''}"
            )
        raise TimeoutError(
            f"timed out waiting for QEMU transport connection ({channel}); "
            "QEMU is still running"
        )

    def _startup_error(self, error: Exception) -> RuntimeError:
        status = self.process.poll()
        # Reap the writer before reading: startup errors may follow socket closure.
        self._terminate_process()
        detail = self._stderr_text()
        message = f"QEMU startup failed: {error}"
        if status is not None:
            message += f"; QEMU exit status {status}"
        if detail:
            message += f"\nQEMU stderr:\n{detail}"
        return RuntimeError(message)

    def _stderr_text(self) -> str:
        self.stderr.flush()
        self.stderr.seek(0)
        return self.stderr.read().strip()


    def _release_uim(self) -> None:
        lock = getattr(self, "_uim_lock", None)
        if lock is not None:
            self._uim_lock = None
            lock.__exit__(None, None, None)

    def _terminate_process(self) -> None:
        self._finish_native_nand()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self._release_uim()

    def interrupt(self) -> None:
        """Wake the replay worker before its owned decoder is closed."""
        self._stop_uis_idle_observer()
        self._stop_rex_idle_candidate_observer()
        if getattr(self, "_native_nand_lock", None) is not None:
            self._terminate_process()
        try:
            self.lcd_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.input_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._close_audio_channel()
        self._terminate_process()

    def _close_audio_channel(self) -> None:
        audio_socket = getattr(self, "audio_socket", None)
        if audio_socket is None:
            return
        try:
            audio_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            audio_socket.close()
        except OSError:
            pass

    def _reject_audio_stream(self, reason: str, dropped: int = 0) -> None:
        callback_reason = None
        with self._audio_lock:
            first_rejection = self.audio_stream_status != "rejected"
            if first_rejection:
                self.audio_stream_status = "rejected"
                self.audio_stream_reject_reason = reason
                callback_reason = reason
                self.audio_native = False
                if not getattr(self, '_virtual_time', False):
                    self.native_audio_packets.clear()
                self._audio_ready.notify_all()
            self.audio_stream_dropped = max(self.audio_stream_dropped, dropped)
        if getattr(self, '_virtual_time', False):
            with self._virtual_condition:
                self._virtual_audio_error = reason
                self._virtual_condition.notify_all()
        transport = getattr(self.decoder, "audio_transport", None)
        if transport is not None and first_rejection:
            transport.renderer_submission(False, callback_reason)

    def _replay_audio_write(self, record: bytes | bytearray) -> None:
        if self.audio_stream_status == "rejected":
            return
        if (not self.audio_stream_enabled or record[1] != 1
                or record[2:4] != b"\0\0"):
            self._reject_audio_stream("qemu-audio-write-shape")
            return
        pc, packed, order = struct.unpack_from("<III", record, 4)
        if packed & 0xFFFF0000:
            self._reject_audio_stream("qemu-audio-write-shape")
            return
        expected = 1 if not self.audio_stream_seen else (
            self.audio_stream_order + 1
        ) & 0xFFFFFFFF
        if order != expected:
            self._reject_audio_stream("qemu-audio-order-gap")
            return
        if (getattr(self, "audio_native_ma5_pcm", False)
                or getattr(self, "audio_native_ma3_pcm", False)):
            self.audio_stream_seen = True
            self.audio_stream_order = order
            return
        port = packed & 0xFF
        value = packed >> 8 & 0xFF
        transport = getattr(self.decoder, "audio_transport", None)
        if transport is None and self.audio_native:
            self.audio_stream_seen = True
            self.audio_stream_order = order
            return
        if (port > transport.data_offset or not transport.write(
                pc, transport.base + port, 1, value)):
            self._reject_audio_stream("qemu-audio-site-mismatch")
            return
        self.audio_stream_seen = True
        self.audio_stream_order = order
        if not getattr(self, "audio_native", False):
            self.audio_stream_status = "active"

    def _replay_audio_status(self, record: bytes | bytearray) -> None:
        if (self.audio_stream_status == "rejected"
                and record[1] != AUDIO_STATUS_RESET):
            return
        status = record[1]
        order, dropped, detail = struct.unpack_from("<III", record, 4)
        admitted = (self.audio_stream_enabled
                    or getattr(self, "audio_native_ma5_pcm", False) is True
                    or getattr(self, "audio_native_ma3_pcm", False) is True)
        if (not admitted
                and status == AUDIO_STATUS_RESET
                and record[2:4] == b"\0\0"
                and order == dropped == detail == 0):
            return
        if (not admitted or record[2:4] != b"\0\0"):
            self._reject_audio_stream("qemu-audio-status-shape")
        elif status == AUDIO_STATUS_OVERFLOW and dropped and detail == 0:
            self.audio_stream_order = order
            self._reject_audio_stream("qemu-audio-overflow", dropped)
        elif (status == AUDIO_STATUS_RESET and (order or dropped)
              and detail == 0):
            reset_epoch = order | dropped << 32
            with self._audio_lock:
                self.audio_stream_seen = False
                self.audio_stream_order = 0
                self.audio_stream_dropped = 0
                self.audio_wave_trace_dropped = 0
                self.audio_hardware_events_dropped = 0
                self.audio_hardware_horizons_coalesced = 0
                self.audio_stream_reject_reason = None
                self.audio_pcm_underflow_frames = 0
                self.audio_pcm_overflow_frames = 0
                self.audio_pcm_epoch = 0
                self.audio_timing_late_events = 0
                self.audio_timing_collapsed_events = 0
                self.audio_timing_max_lateness_ns = 0
                self.audio_reject_witness = None
                self.audio_native = True
                self.audio_stream_status = "native"
                current_is_newer = self.native_audio_epoch and (
                    (self.native_audio_epoch - reset_epoch)
                    & 0xFFFFFFFFFFFFFFFF
                ) < 0x8000000000000000
                if getattr(self, '_virtual_time', False):
                    self.native_audio_reset_epoch = 0
                elif (self.native_audio_epoch == reset_epoch
                        or current_is_newer):
                    self.native_audio_reset_epoch = 0
                else:
                    self.native_audio_packets.clear()
                    self.native_audio_reset_epoch = reset_epoch
                self._audio_ready.notify_all()
        elif (status == AUDIO_STATUS_REJECTED and order >= dropped > 0
              and detail != 0):
            self.audio_stream_dropped = dropped
            first_order = order - dropped + 1
            witness = self.audio_reject_witness
            suffix = ""
            if witness is not None and witness[0] == first_order:
                (_order, pc, port, value, page, index, control) = witness
                suffix = (
                    f":pc=0x{pc:08x}:port={port}:value=0x{value:02x}:"
                    f"page={page}:index=0x{index:02x}:control=0x{control:02x}"
                )
            self._reject_audio_stream(
                f"qemu-audio-core-rejected:0x{detail:08x}:"
                f"order={first_order}{suffix}"
            )
        elif (status == AUDIO_STATUS_REJECTED and order == dropped == detail == 0
              and getattr(self, "audio_native_ma5_pcm", False)):
            self._reject_audio_stream("qemu-ma5-pcm-output-stopped")
        elif (status == AUDIO_STATUS_REJECTED and order == dropped == detail == 0
              and getattr(self, "audio_native_ma3_pcm", False)):
            self._reject_audio_stream("qemu-ma3-pcm-output-stopped")
        elif status == AUDIO_STATUS_NATIVE and order == dropped == detail == 0:
            self.audio_native = True
            self.audio_stream_status = "native"
        else:
            self._reject_audio_stream("qemu-audio-status-shape")

    def _replay_records(self, records: memoryview) -> None:
        """Replay a complete batch without allocating a bytes object per LCD write.

        Keep non-LCD handling in the single-record dispatcher: audio and status
        records are infrequent and retain their existing validation boundaries.
        The caller releases the view before resizing its receive buffer.
        """
        if not hasattr(self, "_display_local"):
            self._display_local = None
            if os.environ.get("MSM5XXX_DISPLAY_FAST_LIB"):
                from .display_fast import LocalDisplayFast
                self._display_local = LocalDisplayFast()
        local = self._display_local
        if local is not None:
            local.replay(self, records)
            return
        decoder = self.decoder
        offset = 0
        for kind, size, address, value, _tail in _LCD_RECORD.iter_unpack(records):
            if kind == LCD_WRITE:
                decoder._lcd_write(decoder.uc, 0, address, size, value, None)
            else:
                self._replay_record(bytes(records[offset:offset + RECORD_SIZE]))
            offset += RECORD_SIZE

    def _replay_record(self, record: bytes | bytearray) -> None:
        if (getattr(self, '_virtual_time', False) and record[0] in
                (AUDIO_WRITE, AUDIO_STATUS, AUDIO_PCM_TELEMETRY,
                 AUDIO_TIMING_TELEMETRY, AUDIO_REJECT_TELEMETRY, AUDIO_DROP_TELEMETRY)):
            if self._verification_audio_log.write(record) != len(record):
                raise OSError('verification audio trace write failed')
            if record[0] in (AUDIO_WRITE, AUDIO_REJECT_TELEMETRY):
                self._verification_audio_hash.update(record)
                self._verification_audio_records += 1
            if record[0] == AUDIO_STATUS and record[1] == AUDIO_STATUS_REJECTED:
                self._verification_audio_rejections += 1
            if (getattr(self, 'audio_socket', None) is None and
                    record[0] in (AUDIO_WRITE, AUDIO_STATUS, AUDIO_REJECT_TELEMETRY)):
                if record[2:4] != b'\0\0':
                    raise RuntimeError('invalid verification audio record')
                if record[0] == AUDIO_WRITE and (record[1] != 1 or
                        int.from_bytes(record[8:12], 'little') & 0xffff0000):
                    raise RuntimeError('invalid verification audio write')
                if record[0] == AUDIO_STATUS:
                    if record[1] not in (AUDIO_STATUS_OVERFLOW, AUDIO_STATUS_RESET,
                                         AUDIO_STATUS_REJECTED, AUDIO_STATUS_NATIVE):
                        raise RuntimeError('invalid verification audio status')
                    order, dropped, detail = struct.unpack_from('<III', record, 4)
                    if ((record[1] == AUDIO_STATUS_NATIVE and (order or dropped or detail)) or
                            (record[1] == AUDIO_STATUS_OVERFLOW and not dropped) or
                            (record[1] in (AUDIO_STATUS_OVERFLOW, AUDIO_STATUS_RESET) and detail)):
                        raise RuntimeError('invalid verification audio status')
                    if record[1] in (AUDIO_STATUS_OVERFLOW, AUDIO_STATUS_REJECTED) and \
                            dropped:
                        raise RuntimeError('verification audio stream dropped records')
                return
        if record[0] == LCD_WRITE:
            _kind, size, address, value, _tail = _LCD_RECORD.unpack_from(record)
            self.decoder._lcd_write(
                self.decoder.uc, 0, address, size, value, None,
            )
        elif record[0] == TELEMETRY:
            self.decoder._lcd_page_flush_current()
            self.decoder._flush_indexed_frame()
            self.pc = int.from_bytes(record[4:8], "little")
            self.instructions = int.from_bytes(record[8:16], "little")
        elif record[0] == DEVICE_TELEMETRY:
            phase_cycles = int.from_bytes(record[4:8], "little")
            self.ready_status = record[1]
            self.ready_phase = phase_cycles & 0xff
            self.ready_cycles = phase_cycles >> 8
            self.ready_reads = int.from_bytes(record[8:12], "little")
            self.ready_responses = int.from_bytes(record[12:16], "little")
        elif record[0] == INPUT_TELEMETRY:
            matrix = int.from_bytes(record[4:8], "little")
            self.input_pressed = bool(record[1])
            self.input_row = matrix & 0xff
            self.input_sense = matrix >> 8 & 0xff
            self.input_rejections = matrix >> 16
            self.input_host_events = int.from_bytes(record[8:12], "little")
            self.input_active_reads = int.from_bytes(record[12:16], "little")
        elif record[0] == BOARD_STATUS_TELEMETRY:
            peer = record[3] == 1
            profile = self._board_peer_profile() if peer else self._board_input_profile()
            address = int.from_bytes(record[4:8], "little")
            if (profile is not None and address == profile.address
                    and record[2] == profile.mask and record[3] in (0, 1)
                    and not record[1] & ~profile.mask):
                snapshot = {
                    "address": address,
                    "mask": record[2],
                    "level": record[1],
                    "events": int.from_bytes(record[8:12], "little"),
                    "rejections": int.from_bytes(record[12:16], "little"),
                }
                if peer:
                    self.board_status_peer_snapshot = snapshot
                    self._board_status_peer_initializing = False
                else:
                    self.board_status_snapshot = snapshot
                    switch = self._board_peer_profile()
                    if (not getattr(self, '_virtual_time', False) and switch is not None and
                            getattr(self, 'board_status_peer_snapshot', None) is None
                            and not getattr(self, '_board_status_peer_initializing', False)):
                        self._board_status_peer_initializing = self._set_board_input_level(switch.default, 1)
        elif record[0] == AUDIO_WRITE:
            self._replay_audio_write(record)
        elif record[0] == AUDIO_STATUS:
            self._replay_audio_status(record)
        elif record[0] == AUDIO_PCM_TELEMETRY:
            with self._audio_lock:
                self.audio_pcm_underflow_frames = int.from_bytes(
                    record[4:8], "little"
                )
                self.audio_pcm_overflow_frames = int.from_bytes(
                    record[8:12], "little"
                )
                self.audio_pcm_epoch = int.from_bytes(record[12:16], "little")
        elif record[0] == AUDIO_TIMING_TELEMETRY:
            with self._audio_lock:
                self.audio_timing_late_events = int.from_bytes(
                    record[4:8], "little"
                )
                self.audio_timing_collapsed_events = int.from_bytes(
                    record[8:12], "little"
                )
                self.audio_timing_max_lateness_ns = int.from_bytes(
                    record[12:16], "little"
                )
        elif record[0] == AUDIO_DROP_TELEMETRY:
            with self._audio_lock:
                self.audio_wave_trace_dropped = int.from_bytes(record[4:8], "little")
                self.audio_hardware_events_dropped = int.from_bytes(record[8:12], "little")
                self.audio_hardware_horizons_coalesced = int.from_bytes(record[12:16], "little")
        elif record[0] == AUDIO_REJECT_TELEMETRY:
            pc, order, packed = struct.unpack_from("<III", record, 4)
            if self.audio_stream_enabled and record[2:4] == b"\0\0" and order:
                self.audio_reject_witness = (
                    order, pc, packed & 0xFF, packed >> 8 & 0xFF,
                    packed >> 16 & 0xFF, packed >> 24 & 0xFF, record[1],
                )

    def audio_pcm_snapshot(self) -> tuple[int, int, int]:
        with self._audio_lock:
            return (self.audio_pcm_underflow_frames,
                    self.audio_pcm_overflow_frames,
                    self.audio_pcm_epoch)

    def verification_audio_snapshot(self):
        if not self._virtual_time or not self._virtual_paused:
            raise RuntimeError('verification audio snapshot requires a paused guest')
        with self._virtual_condition:
            while self._virtual_busy:
                self._virtual_condition.wait()
            self._verification_audio_log.flush()
            return {'audio_records': self._verification_audio_records,
                    'audio_sha256': self._verification_audio_hash.hexdigest(),
                    'audio_rejections': self._verification_audio_rejections}

    def save_verification_audio(self, destination):
        if not self._virtual_time or not self._virtual_paused:
            raise RuntimeError('verification audio export requires a paused guest')
        with self._virtual_condition:
            while self._virtual_busy:
                self._virtual_condition.wait()
            self._verification_audio_log.flush()
            self._verification_audio_log.seek(0)
            try:
                with Path(destination).open('xb') as output:
                    shutil.copyfileobj(self._verification_audio_log, output)
            finally:
                self._verification_audio_log.seek(0, os.SEEK_END)

    def audio_timing_snapshot(self) -> tuple[int, int, int]:
        with self._audio_lock:
            return (self.audio_timing_late_events,
                    self.audio_timing_collapsed_events,
                    self.audio_timing_max_lateness_ns)

    def _native_audio_has_capacity(self) -> bool:
        with self._audio_lock:
            return (len(self.native_audio_packets)
                    < self.native_audio_packets.maxlen)

    def _replay_native_audio(self, stop: threading.Event) -> None:
        pending = bytearray()
        audio_socket = self.audio_socket
        while not stop.is_set() and self.process.poll() is None:
            with self._audio_ready:
                while (len(self.native_audio_packets)
                       >= self.native_audio_packets.maxlen
                       and not stop.is_set()
                       and self.process.poll() is None):
                    self._audio_ready.wait(0.02)
            if stop.is_set() or self.process.poll() is not None:
                return
            if len(pending) >= 1796:
                record = bytes(pending[:1796])
                del pending[:1796]
                self._queue_native_audio(record)
                if getattr(self, '_virtual_time', False):
                    with self._virtual_condition:
                        self._virtual_audio_busy = bool(pending)
                        self._virtual_activity = time.monotonic()
                        self._virtual_condition.notify_all()
                continue
            try:
                readable, _, _ = select.select((audio_socket,), (), (), 0.02)
            except (OSError, ValueError):
                if stop.is_set() or self.process.poll() is not None:
                    return
                raise
            if not readable:
                continue
            try:
                chunk = audio_socket.recv(AUDIO_PACKET_BYTES - len(pending))
            except TimeoutError:
                continue
            except OSError:
                if stop.is_set() or self.process.poll() is not None:
                    return
                raise
            if not chunk:
                if not stop.is_set() and self.process.poll() is None:
                    self._reject_audio_stream("qemu-audio-channel-closed")
                return
            pending.extend(chunk)
            if getattr(self, '_virtual_time', False):
                with self._virtual_condition:
                    self._virtual_audio_busy = True
                    self._virtual_activity = time.monotonic()
                    self._virtual_condition.notify_all()

    def _replay_batch(self, pending: bytearray, complete: int) -> None:
        # Bound continuous decoder ownership of the GIL even without audio.
        # A single record is atomic; never discard/reorder LCD state writes.
        deadline = time.monotonic_ns() + 2_000_000
        step = 256 * RECORD_SIZE
        for offset in range(0, complete, step):
            with memoryview(pending)[offset:min(offset + step, complete)] as records:
                self._replay_records(records)
            if (offset + step < complete
                    and time.monotonic_ns() >= deadline):
                time.sleep(0)
                deadline = time.monotonic_ns() + 2_000_000
        del pending[:complete]
        if complete:
            # Also hand off after short bursts, including input ACK bursts.
            time.sleep(0)

    def replay(self, stop: threading.Event) -> None:
        input_pending = bytearray()
        lcd_pending = bytearray()
        audio_socket = getattr(self, "audio_socket", None)
        audio_worker = None
        if audio_socket is not None:
            def replay_audio() -> None:
                try:
                    self._replay_native_audio(stop)
                except Exception:
                    if not stop.is_set() and self.process.poll() is None:
                        self._reject_audio_stream("qemu-audio-channel-error")
                finally:
                    if not stop.is_set() and self.process.poll() is None:
                        self._close_audio_channel()

            audio_worker = threading.Thread(
                target=replay_audio,
                name="msm5xxx-qemu-audio-replay",
                daemon=True,
            )
            audio_worker.start()
        streams = (
            (self.input_socket, input_pending),
            (self.lcd_socket, lcd_pending),
        )
        try:
            while not stop.is_set() and self.process.poll() is None:
                # Firmware calibration can change at a fixed battery level.
                if (not getattr(self, '_virtual_time', False) and
                    (getattr(self, '_battery_pending', False) or
                     getattr(self, '_battery_level', -1) >= 0) and
                        time.monotonic() >= self._battery_next_update):
                    self._battery_next_update = time.monotonic() + 0.5
                    self._apply_battery()
                try:
                    readable, _, _ = select.select(
                        tuple(stream for stream, _pending in streams),
                        (), (), 0.02,
                    )
                except (OSError, ValueError):
                    if stop.is_set() or self.process.poll() is not None:
                        break
                    raise
                for stream, pending in streams:
                    if stream not in readable:
                        continue
                    try:
                        chunk = stream.recv(4096)
                    except TimeoutError:
                        continue
                    except OSError:
                        if stop.is_set() or self.process.poll() is not None:
                            return
                        raise
                    if not chunk:
                        if not stop.is_set() and self.process.poll() is None:
                            channel = (
                                "input" if stream is self.input_socket
                                else "LCD"
                            )
                            self.decoder.input_error = (
                                f"QEMU {channel} channel closed"
                            )
                            self._terminate_process()
                        return
                    if getattr(self, "_virtual_time", False):
                        with self._virtual_condition:
                            self._virtual_activity = time.monotonic()
                            self._virtual_busy = True
                    try:
                        pending.extend(chunk)
                        if stream is self.lcd_socket and getattr(self, "display_native", False):
                            self._display_wire.feed(pending)
                        else:
                            complete = len(pending) // RECORD_SIZE * RECORD_SIZE
                            self._replay_batch(pending, complete)
                    finally:
                        if getattr(self, "_virtual_time", False):
                            with self._virtual_condition:
                                self._virtual_activity = time.monotonic()
                                self._virtual_busy = False
                                self._virtual_condition.notify_all()
        finally:
            stop.set()
            if audio_worker is not None:
                with self._audio_ready:
                    self._audio_ready.notify_all()
                self._close_audio_channel()
                audio_worker.join(1)
        if audio_worker is not None and audio_worker.is_alive():
            self._reject_audio_stream("qemu-audio-worker-stuck")

    def virtual_pause(self, deadline_ns: int, stop: threading.Event,
                      inputs=()) -> int:
        """Stop at a virtual deadline, drain streams, and inject scheduled keys."""
        if not self._virtual_time or self._virtual_paused or deadline_ns != self._virtual_deadline:
            raise ValueError('virtual deadline was not armed')
        inputs = tuple(inputs)
        for bit, pressed in inputs:
            if type(bit) is not int or not 0 <= bit < 32 or type(pressed) is not bool:
                raise ValueError('invalid scheduled key')
        monitor = self._network_monitor
        monitor.wait_virtual_pause(self.process)
        with self._virtual_condition:
            self._virtual_activity = time.monotonic()
        actual = monitor.virtual_time_ns()
        # shortcut: icount rounding and the idle-warp guard can add up to 64 ns;
        # upgrade when sub-instruction virtual timing is modeled.
        if not deadline_ns <= actual <= deadline_ns + 64:
            raise RuntimeError(f'QEMU stopped at virtual {actual}, expected {deadline_ns}')
        # shortcut: a 50 ms quiet interval assumes local sockets; use explicit
        # stream markers if a remote transport or unusually delayed socket is added.
        had_pending = False
        while True:
            pending = monitor.flush_virtual_lcd()
            audio_full = (getattr(self, 'audio_socket', None) is not None and
                          not self._native_audio_has_capacity())
            with self._virtual_condition:
                if had_pending and not pending:
                    self._virtual_activity = time.monotonic()
                had_pending = bool(pending)
                elapsed = time.monotonic() - self._virtual_activity
                if stop.is_set() or self.process.poll() is not None:
                    raise RuntimeError('replay stopped during virtual checkpoint')
                if getattr(self, '_virtual_audio_error', None):
                    raise RuntimeError('virtual audio stream failed: ' + self._virtual_audio_error)
                if (not pending and not audio_full and not self._virtual_busy and
                        not getattr(self, '_virtual_audio_busy', False) and elapsed >= 0.05):
                    break
                self._virtual_condition.wait(max(0.02 if audio_full else 0.001, 0.05 - elapsed))
        self._virtual_paused = True
        for bit, pressed in inputs:
            already_held = bit in self.matrix_held or bit in self.sideband_held
            board_key = self._status_key(bit) if pressed or not already_held else None
            if board_key:
                before = self._board_input_snapshot(board_key[0])
                if before is None:
                    raise RuntimeError('board input readback unavailable')
            events = before['events'] if board_key else self.input_host_events
            rejected = before['rejections'] if board_key else self.input_rejections
            if not board_key and rejected == 0xffff and not (pressed and already_held):
                raise RuntimeError('input rejection counter saturated')
            if not self.set_key(bit, pressed):
                raise RuntimeError('scheduled key was rejected')
            if board_key or not (pressed and already_held):
                with self._virtual_condition:
                    while True:
                        after = self._board_input_snapshot(board_key[0]) if board_key else None
                        new_events = after['events'] if board_key else self.input_host_events
                        new_rejected = after['rejections'] if board_key else self.input_rejections
                        if new_rejected != rejected:
                            raise RuntimeError('QEMU rejected scheduled key')
                        if new_events != events:
                            break
                        if stop.is_set() or self.process.poll() is not None:
                            raise RuntimeError('replay stopped before input acknowledgement')
                        self._virtual_condition.wait(0.05)
        return actual

    def virtual_continue(self, deadline_ns: int) -> None:
        if (not self._virtual_time or not self._virtual_paused or
                self._virtual_deadline is None or type(deadline_ns) is not int or
                deadline_ns <= self._virtual_deadline):
            raise ValueError('invalid next virtual deadline')
        self._network_monitor.arm_virtual_pause(deadline_ns)
        self._virtual_deadline = deadline_ns
        self._virtual_paused = False
        self._resume_virtual()

    def _resume_virtual(self) -> None:
        self._network_monitor.resume_virtual()

    def _queue_native_audio(self, record: bytes) -> None:
        with self._audio_lock:
            if self.audio_stream_status == "rejected":
                return
            if len(record) != 1796 or record[:8] != b"M5P2\x02\0\0\0":
                self._reject_audio_stream("qemu-audio-pcm-shape")
                return
            epoch, sequence, start_frame = struct.unpack_from("<QQQ", record, 8)
            end_frame = start_frame + (len(record) - 32) // 4
            if not epoch or not sequence or end_frame > 0x7FFFFFFFFFFFFFFF:
                self._reject_audio_stream("qemu-audio-pcm-shape")
                return
            if self.native_audio_reset_epoch and not getattr(self, '_virtual_time', False):
                reset_is_newer = epoch != self.native_audio_reset_epoch and (
                    (epoch - self.native_audio_reset_epoch)
                    & 0xFFFFFFFFFFFFFFFF
                ) < 0x8000000000000000
                if epoch != self.native_audio_reset_epoch and not reset_is_newer:
                    return
                if sequence != 1:
                    self._reject_audio_stream("qemu-audio-pcm-sequence")
                    return
                self.native_audio_packets.clear()
                self.native_audio_reset_epoch = 0
            if epoch != self.native_audio_epoch:
                if self.native_audio_epoch and (
                    (self.native_audio_epoch - epoch) & 0xFFFFFFFFFFFFFFFF
                ) < 0x8000000000000000:
                    if getattr(self, '_virtual_time', False):
                        self._reject_audio_stream("qemu-audio-pcm-epoch")
                    return
                if sequence != 1:
                    self._reject_audio_stream("qemu-audio-pcm-sequence")
                    return
                if not getattr(self, '_virtual_time', False):
                    self.native_audio_packets.clear()
            elif (sequence != self.native_audio_sequence + 1
                  or start_frame != self.native_audio_end_frame):
                self._reject_audio_stream("qemu-audio-pcm-sequence")
                return
            self.native_audio_epoch = epoch
            self.native_audio_sequence = sequence
            self.native_audio_end_frame = end_frame
            self.native_audio_packets.append(record)
            self._audio_ready.notify()

    def take_native_audio(self, timeout: float = 0.0) -> bytes:
        with self._audio_ready:
            if (not self.native_audio_packets and timeout > 0
                    and self.audio_stream_status != "rejected"):
                self._audio_ready.wait(timeout)
            if (self.audio_stream_status == "rejected" and
                    not (getattr(self, '_virtual_time', False) and self.native_audio_packets)):
                return b""
            record = (self.native_audio_packets.popleft()
                      if self.native_audio_packets else b"")
            if record:
                self._audio_ready.notify()
            return record


    def update_network_time(self, timestamp=None, refresh=False, ltm_off=None):
        if getattr(self, '_virtual_time', False) and (not self._virtual_paused or timestamp is None or refresh):
            raise ValueError("virtual network updates require a paused guest and explicit time")
        if self.virtual_cell_status != 'configured' or self._network_monitor is None or self.process.poll() is not None:
            raise RuntimeError("virtual network is not running")
        self._network_monitor.update(timestamp, refresh,
                                     self._network_ltm_off if ltm_off is None else ltm_off,
                                     legacy=self._legacy_cell)

    def battery_state(self):
        with self._battery_lock:
            return {'supported': self._battery_profile is not None, 'level': self._battery_level,
                    'raw': self._battery_raw, 'pending': self._battery_pending, 'error': self._battery_error}

    def set_battery_level(self, level):
        if getattr(self, '_virtual_time', False) and not self._virtual_paused:
            raise ValueError("virtual battery updates require a paused guest")
        device_domain('sbi').validate_level(level)
        with self._battery_lock:
            self._battery_level = level
            self._battery_pending = self._battery_profile is not None
            self._battery_error = ''
        self._apply_battery()
        return self.battery_state()

    def _apply_battery(self):
        with self._battery_lock:
            if self._battery_profile is None or not self._battery_pending and self._battery_level < 0:
                return
            try:
                bus = self._battery_profile.get('bus', 'legacy')
                selector = self._battery_profile['selector']
                if self._battery_level == -1:
                    raw = self._battery_default_raw
                else:
                    curve = self._network_monitor.battery_curve(self._battery_profile)
                    try:
                        if bus == 'dc0':
                            raw = device_domain('sbi').dc0_raw_for_level(self._battery_level, *curve)
                        elif bus == 'a00' and 'table' in self._battery_profile:
                            *calibration, selector = curve
                            raw = device_domain('sbi').cached_raw_for_level(
                                self._battery_level, *calibration)
                        elif bus == 'a00':
                            minimum, span, selector = curve
                            raw = device_domain('sbi').a00_raw_for_level(
                                self._battery_level, minimum, span,
                                self._battery_profile['scaled_low'], self._battery_profile['scaled_full'])
                        else:
                            margin = curve[3] if 'margin_address' in self._battery_profile else self._battery_profile['margin']
                            raw = device_domain('sbi').raw_for_level(
                                self._battery_level, *curve[:3], margin,
                                self._battery_profile.get('adc_margin', (0, 0)),
                                self._battery_profile.get('raw_bounds', (0, 255)))
                    except ValueError:
                        self._battery_pending = True
                        return  # Guest calibration has not initialized yet.
                if (self._battery_pending or self._battery_error or raw != self._battery_raw or
                        selector != getattr(self, '_battery_selector', None)):
                    value = None if self._battery_level == -1 and bus != 'dc0' else raw
                    if bus == 'legacy':
                        self._network_monitor.set_battery_input(selector, value)
                    else:
                        self._network_monitor.set_battery_input(selector, value, bus=bus)
            except (OSError, RuntimeError, ValueError) as error:
                self._battery_error = str(error)
            else:
                self._battery_raw = raw
                self._battery_selector = selector
                self._battery_error = ''
            self._battery_pending = False

    def close(self) -> None:
        if self._network_monitor is not None:
            self._network_monitor.close()
            self._network_monitor = None
        self._stop_uis_idle_observer()
        self._stop_rex_idle_candidate_observer()
        if getattr(self, "_native_nand_lock", None) is not None:
            self._terminate_process()
        self.lcd_socket.close()
        self.input_socket.close()
        self._close_audio_channel()
        self._terminate_process()
        self.stderr.close()
        if getattr(self, '_verification_audio_log', None) is not None:
            self._verification_audio_log.close()
        w18_working = getattr(self, '_w18_working', None)
        try:
            if w18_working is not None:
                data = w18_working.read_bytes()
                if len(data) != len(self.decoder.flash.data):
                    raise ValueError("W18 working flash size changed")
                self.decoder.flash.data[:] = data
            self.decoder.close()
        except Exception as error:
            if w18_working is not None:
                raise RuntimeError(f"W18 state save failed; working image preserved at {w18_working}") from error
            raise
        if w18_working is not None:
            w18_working.unlink()
        self.temporary.cleanup()
