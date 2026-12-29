"""Source-qualified machine properties owned by this device domain."""
from msm5xxx_emulator.detection.facts import facts_for
import struct
from msm5xxx_emulator.detection.devices.input.distributed7 import find_seven_row_input_profile
from msm5xxx_emulator.detection.devices.input.seven_row import find_seven_row_scanners
from msm5xxx_emulator.detection.devices.input.boot_keysense import find_boot_keysense_release
from msm5xxx_emulator.detection.devices.input.halfword_status import resolve_indirect_board_status
from msm5xxx_emulator.detection.devices.input.descriptor import _descriptor_mmio_provenance
from msm5xxx_emulator.detection.devices.input.legacy_descriptor_low5 import find_legacy_descriptor_low5_matrix_scanner
from msm5xxx_emulator.detection.devices.input.split_port_low5 import find_split_port_low5_matrix_scanner
from msm5xxx_emulator.detection.devices.input.byte_armed_keypad import byte_armed_keypad_source
from msm5xxx_emulator.detection.devices.input.board_gpio_status import (board_gpio_status_descriptor, board_gpio_status_event_source,
                                                                         board_gpio_status_profile)
from msm5xxx_emulator.detection.devices.input.matrix import ASCII_KEY_EVENTS, _samsung_sideband_51_family_metadata
from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.arm import _thumb_path_preserves_register, thumb_bl_target, thumb_literal_value
from msm5xxx_emulator.detection.contracts import boot_storage_profile as _boot_storage_profile
from msm5xxx_emulator.detection.contracts import source_class_limit as _source_class_limit
from .matrix import (HOST_INPUT, qemu_legacy_keypad_status_available, qemu_legacy_keypad_source_matches, matrix_senses, qemu_split_port_matrix_property,
    qemu_legacy_c80_matrix_irq_compatible, qemu_descriptor_menu_highlight_contact, qemu_low5_matrix_property, qemu_descriptor_low5_contact_sites, qemu_rotated_low5_contact_sites,
    qemu_numeric_matrix_profile, qemu_legacy_descriptor_low5_matrix_property, qemu_descriptor_global_sense_matrix_property, qemu_descriptor_scan_status_source, qemu_lg_matrix_irq_property, qemu_matching_c80_irq)
from .contacts import (qemu_descriptor_status_source, qemu_low5_rex_c80_property, qemu_low5_initial_ram_seed, qemu_mapped_scan_gate_property,
    qemu_halfword_matrix_property, qemu_distributed_sideband_producer, qemu_distributed_matrix_property, qemu_seven_row_matrix_property)
from .halfword import (qemu_halfword_status_property, qemu_boot_keysense_property, qemu_row734_property, matrix_input_command, sideband_input_command)
REQUIRES = {'eeprom_gpio_profile': ('eeprom', 'eeprom_gpio_profile'), 'qemu_board_revision_property': ('boot.transport_projection',
    'qemu_board_revision_property'), '_required_board_contact_matrix_status_matches': ('board_contact', 'matrix_status_matches'),
    '_rex_legacy_irq_route_metadata_valid': ('rex.route_metadata', 'legacy_irq_route_metadata_valid')}
