"""Admission and resource arbitration for native device properties."""
from __future__ import annotations
from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.core.constants import STABLE_MSM_MMIO
from msm5xxx_emulator.detection.facts import source_prefix
from .table_rows import table_row_property
from .three_port_rows import three_port_row_property
from .sparse_rows import sparse_row_property
from .encoded_ports import encoded_ports_property
from .byte_rows import byte_row_property, direct_row_wiring_from_profile
from .dispatch_rows import dispatch_row_property
from .pair_rows import pair_row_property
from .external_rows import external_row_property
from .mapped_seven_rows import mapped_seven_row_property
from .five_column_rows import five_column_row_property, five_column_wiring_property
from .drive_select_rows import drive_select_property
from .status_port_rows import status_port_row_property
from .halfword_jump_rows import halfword_jump_row_property
from .released_contact import released_contact_property, append_row_contact_properties
from .stack_contact import stack_contact_property
from .fold_switch import find_fold_switch
from .row_timer import row_timer_profile
from .wire_boot_contact import wire_boot_contact_profile
from .transport_projection.contacts import qemu_halfword_wire_property
from .latch_contacts import find_latch_contacts, navigation_events

def sv130_rex_property(machine, controller_layout=None):
    owners = ('chip-irq-controller=', 'rex-irq=', 'rex-static-c80=', 'rex-sv130=')
    if controller_layout is not None or any(part.startswith(owners) for part in machine.split(',')):
        return None
    return 'rex-sv130=on'

def select_inputs(self, detector_image, legacy_keypad, machine, experimental_distributed, experimental_halfword, experimental_low5, experimental_ma5_irq,
    experimental_status_level, temporary):
    immutable_size=getattr(self.config,'flash_size',None)
    if type(immutable_size)is int and immutable_size>=0:
        detector_image=source_prefix(detector_image,immutable_size)
    direct = self.decoder.direct_input_profile
    seven_row, _ = find_seven_row_input_profile(detector_image, self.config.load_address)
    if seven_row is not None and self.config.board_status_input is None:
        lid = seven_row["lid_input"]
        self.config.board_status_input = BoardStatusInput(lid["address"], lid["mask"], lid["open_value"])
        self.config.detection_notes.append("source-closed seven-row scanner: default open lid contact")
    if (self.config.board_status_input is None and isinstance(direct, dict)
            and direct.get("grammar") == "direct-low-nibble-6-row-v1" and type(direct.get("event_sink")) is int):
        fold = find_fold_switch(detector_image, direct["event_sink"] - self.config.load_address)
        if fold is not None:
            self.config.board_status_input = fold
            self.config.detection_notes.append("keypad event sink: folder switch open by default")
    board_status = self.config.board_status_input
    if qemu_legacy_keypad_status_available(legacy_keypad, board_status):
        board_status = BoardStatusInput(0x03000664, 0x10, 0x10)
        machine += ",board-status-input-peer=300066c:20:20"
        direct = legacy_keypad
        self.decoder.direct_input_profile = direct
        self.decoder.direct_input_positions = self.decoder._direct_matrix_positions(direct)
        machine += ",matrix-gpio=3000694:3000660:3f:0:0:0:0:10"
        self.matrix_input_profile = direct
        self.config.detection_notes.append("source GPIO keypad and external board inputs")
    else:
        legacy_keypad = None
    self._descriptor_status_source_closed = bool(board_status is None and direct is not None and qemu_descriptor_status_source(detector_image, self.config, direct))
    self._descriptor_scan_status_source_closed = bool(board_status is None and direct is not None and qemu_descriptor_global_sense_matrix_property(detector_image, self.config, direct) is
        not None and qemu_descriptor_scan_status_source(detector_image, self.config, direct) and qemu_lg_matrix_irq_property(self.config, direct) is not None and (self.rex_c80_profile
        is None or qemu_matching_c80_irq(self.rex_c80_profile, qemu_lg_matrix_irq_property(self.config, direct))) and self.rex_w1c_profile is None and
        self.rex_stack_w1c_profile is None and not experimental_ma5_irq)
    if self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed:
        # The scanner's admission gate consumes this active-high status.
        board_status = BoardStatusInput(0x03000720, 1, 1)
        self.config.board_status_input = board_status
    seven_row_status = find_seven_row_board_status(detector_image)
    sd810_status = (board_status is not None and getattr(self.config, "sd810_gpio_profile", None) == (0x03000720, 1, 1) and self.config.chipset == "MSM5100" and
        (board_status.address, board_status.mask, board_status.default) == (0x03000720, 1, 1))
    if board_status is not None:
        machine += ',' + _required_board_contact_property_value(board_status)
        if sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed:
            # The firmware keeps the port pointer in descriptor + 4.
            # Native code verifies it before overlaying this input bit.
            descriptor = 0x01816618 if sd810_status else int(direct['descriptor_pointer'])
            machine += f",board-status-descriptor={descriptor:x}"
    fold_irq = None
    if (sd810_status and direct is not None and not experimental_ma5_irq and type(direct.get("raw_enqueue")) is int):
        bridge = direct.get("timer_bridge")
        route = bridge.get("irq_route") if isinstance(bridge, dict) else None
        if isinstance(route, dict):
            fold_irq = sd810_fold_irq_source(detector_image, int(direct["raw_enqueue"]) - self.config.load_address, route,)
    self._sd810_fold_source_closed = fold_irq is not None
    if fold_irq is not None:
        group, vector, callback, slot, handler = fold_irq
        callback = ((callback & ~1) + self.config.load_address) | 1
        handler = ((handler & ~1) + self.config.load_address) | 1
        machine += (f",sd810-fold-irq={group:x}:{vector:x}:{callback:x}:"
                    f"{slot:x}:{handler:x}")
    if (direct is not None and direct is not legacy_keypad and direct.get("grammar") == "direct-low-nibble-6-row-v1" and int(direct.get("sense_bits", 0)) == 4):
        wiring = direct_row_wiring_from_profile(detector_image, self.config, direct,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        gpio_property = wiring.pop("row_gpio_property") if wiring is not None else None
        if wiring is not None:
            direct.update(wiring)
        register = int(direct["register"])
        reset = next((value[0] for address, value in STABLE_MSM_MMIO if address == register and len(value) == 1), None)
        if reset is not None:
            sideband_producers = [producer for producer in self.decoder._validated_direct_sideband_producers() if int(producer["register"]) == register and int(producer["register_width"])
                == 1 and producer["polarity"] == "active-low" and int(producer["mask"]) & 0x0f == 0 and int(producer["mask"]) & (int(producer["mask"]) - 1) == 0
                and int(producer["mask"]) & reset == int(producer["mask"])]
            sideband = (sideband_producers[0] if len(sideband_producers) == 1 else None)
            candidate = direct.get('sideband_input')
            if sideband is None:
                sideband = candidate
            elif candidate is not None and any(sideband.get(key) != candidate.get(key)
                    for key in ('register', 'register_width', 'mask', 'polarity', 'event')):
                direct['sideband_reject_reason'] = 'existing-sideband-owner'
            sideband_mask = int(sideband["mask"]) if sideband else 0
            sense_bitmap = sum(1 << sense for sense in matrix_senses(direct))
            if gpio_property is not None:
                machine += "," + gpio_property + f":{sideband_mask:x}"
                direct['native_row_coordinate'] = 'wire'
            else:
                # shortcut: direct scans without an exclusive GPIO proof keep
                # counter-qualified reads; upgrade when presence and ownership close.
                machine += (
                    f",matrix-input={register:x}:"
                    f"{int(direct['sense_site']):x}:"
                    f"{int(direct['no_key']):x}:{reset:x}:"
                    f"{int(direct['row_register']):x}:"
                    f"{int(direct['rows']):x}:{sideband_mask:x}:"
                    f"{sense_bitmap:x}"
                )
            self.matrix_input_profile = direct
            self.matrix_input_sideband_producer = sideband
            if direct.get('status_input_contract') is not None:
                machine = append_row_contact_properties(machine, direct, self.config)
    descriptor_contact_source_closed = (direct is not None and qemu_descriptor_low5_contact_sites(detector_image, self.config, direct) is not None)
    matrix_irq = qemu_lg_matrix_irq_property(self.config, direct)
    matrix_irq_available = bool(qemu_matching_c80_irq(self.rex_c80_profile, matrix_irq) or (self.rex_c80_profile is None and matrix_irq is not None and
        self.rex_w1c_profile is None and self.rex_stack_w1c_profile is None and not experimental_ma5_irq))
    rotated_contact_source_closed = (direct is not None and qemu_rotated_low5_contact_sites(detector_image, self.config, direct) is not None and matrix_irq_available)
    if descriptor_contact_source_closed or rotated_contact_source_closed:
        # The table proves digit identities, but not the nonnumeric
        # physical labels. Do not fall back to positional key numbering.
        direct = qemu_numeric_matrix_profile(direct)
        self.decoder.direct_input_profile = direct
        self.decoder.direct_input_positions = self.decoder._direct_matrix_positions(direct)
    legacy_descriptor_property = (qemu_legacy_descriptor_low5_matrix_property(detector_image, self.config, direct) if matrix_irq_available else None)
    if legacy_descriptor_property is not None:
        machine += f",{legacy_descriptor_property}"
        self.matrix_input_profile = direct
    split_port_property = (qemu_split_port_matrix_property(detector_image, self.config, direct) if qemu_legacy_c80_matrix_irq_compatible(self.rex_c80_profile,
        self.rex_w1c_profile, self.rex_stack_w1c_profile, experimental_ma5_irq) else None)
    if split_port_property is not None:
        machine += f",{split_port_property}"
        self.matrix_input_profile = direct
    descriptor_global_sense_property = (qemu_descriptor_global_sense_matrix_property(detector_image, self.config, direct) if matrix_irq_available else None)
    if descriptor_global_sense_property is not None:
        direct = qemu_numeric_matrix_profile(direct)
        self.decoder.direct_input_profile = direct
        self.decoder.direct_input_positions = self.decoder._direct_matrix_positions(direct)
        machine += f",{descriptor_global_sense_property}"
        self.matrix_input_profile = direct
    sv130_source_closed = bool(direct is not None and self.rex_c80_profile is None and self.rex_w1c_profile is None
        and self.rex_stack_w1c_profile is None and not experimental_ma5_irq and self.config.rex_irq_arm_address is None and sv130_keypad_source(detector_image,
        self.config, direct) and _rex_legacy_irq_route_metadata_valid(direct['timer_bridge']['irq_route']))
    if sv130_source_closed:
        sv130_wire_property, sv130_wire_reject = qemu_low5_matrix_property(
            detector_image, self.config, direct)
        if sv130_wire_property is None:
            sv130_source_closed = False
            self.config.detection_notes.append(
                f"SV130 keypad wiring rejected: {sv130_wire_reject}; native fallback retained")
    if sv130_source_closed:
        direct = qemu_numeric_matrix_profile(direct)
        self.decoder.direct_input_profile = direct
        self.decoder.direct_input_positions = self.decoder._direct_matrix_positions(direct)
        if "matrix-halfword-five-wires=" not in machine:
            machine += "," + sv130_wire_property
        rex_property = sv130_rex_property(machine, enabled_controller_layout(detector_image))
        if rex_property is not None:
            machine += "," + rex_property
        self.matrix_input_profile = direct
    if experimental_low5 or sd810_status or descriptor_contact_source_closed or rotated_contact_source_closed:
        low5_property, low5_reject = qemu_low5_matrix_property(detector_image, self.config, direct)
        if low5_property is not None:
            if "matrix-halfword-five-wires=" not in machine:
                machine += f",{low5_property}"
            if sd810_status:
                verified = qemu_sd810_sxs_menu_selection(detector_image, self.config, direct)
                if verified is not None:
                    direct = verified
                    self.decoder.direct_input_profile = direct
                    self.decoder.direct_input_positions = (self.decoder._direct_matrix_positions(direct))
            self.matrix_input_profile = direct
            if sd810_status:
                # The pre-scan active-low contact emits the KEYEMUL E event.
                direct["sd810_end_contact"] = True
            self.config.detection_notes.append("QEMU five-column matrix temporary: descriptor/selector-gated electrical input")
            if (self.rex_c80_profile is None and self.rex_w1c_profile is None and self.rex_stack_w1c_profile is None):
                input_rex_property, input_rex_reject = (qemu_low5_rex_c80_property(self.config, direct))
                if input_rex_property is not None:
                    self.rex_c80_profile = input_rex_property.split("=", 1)[1]
                    self.config.rex_static_controller_experimental = True
                    self.config.detection_notes.append("QEMU explicit low-five input enables its closed 5 ms C80 parent route; live vector and callback gates remain active")
                    seed_range = qemu_sv130_initial_ram_seed(detector_image, self.config, direct, input_rex_property, enabled=experimental_low5,)
                    if seed_range is not None:
                        seed_offset, seed_size, seed_base = seed_range
                        seed_path = temporary / "sv130-initial-ram-seed.raw"
                        seed_path.write_bytes(detector_image[seed_offset:seed_offset + seed_size])
                        self.ram_seed_loader_args = [
                            "-device",
                            f"loader,file={seed_path},addr=0x{seed_base:x},force-raw=on",
                        ]
                        self.config.detection_notes.append("QEMU explicit SV130 input experiment seeds the full validated RAM image; default RAM remains unseeded")
                elif input_rex_reject is not None:
                    self.config.detection_notes.append(
                        f"QEMU low-five C80 parent route rejected: {input_rex_reject}; scanner remains untriggered"
                    )
        elif low5_reject is not None:
            self.config.detection_notes.append(
                f"QEMU five-column matrix rejected: {low5_reject}; native fallback retained"
            )
    if (self.matrix_input_profile is not None and self.rex_c80_profile is None and matrix_irq_available and matrix_irq is not None):
        self.rex_c80_profile = matrix_irq
        self.config.rex_static_controller_experimental = True
    if experimental_halfword or direct is None:
        halfword, status, _ = resolve_indirect_matrix_input(detector_image, self.config.load_address)
        if halfword is not None and direct is None:
            halfword_property, status = qemu_halfword_matrix_property(detector_image, self.config, halfword, enabled=experimental_halfword)
            if halfword_property is not None:
                machine += f",{halfword_property}"
                self.matrix_input_profile = halfword
                self.config.detection_notes.append("QEMU halfword matrix temporary: static scanner; live descriptor gates")
                if not experimental_halfword and halfword.get("scan_gates") is not None:
                    self.config.detection_notes.append("QEMU mapped input provisional: scan-enabled contact/status levels; "
                        "physical roles unassigned; live descriptor/read-site gates")
        elif halfword is not None:
            status = "conflicting-direct-profile"
        if self.matrix_input_profile is not halfword or halfword is None:
            self.config.detection_notes.append(
                f"QEMU halfword matrix rejected: {status}; native fallback retained"
            )
    if experimental_distributed and seven_row is not None and direct is None and self.matrix_input_profile is None:
        machine += "," + qemu_seven_row_matrix_property(detector_image, self.config, seven_row)
        self.matrix_input_profile = seven_row
        contact = seven_row["sideband_input"]
        self.matrix_input_sideband_producer = { "register": contact["address"], "register_width": 1, "mask": contact["mask"], "polarity": "active-low",
            "semantic_key": 7, "event": contact["press_event"], }
        self.config.detection_notes.append("seven-row distributed GPIO keypad enabled; native seven-row support required")
    elif experimental_distributed:
        distributed, status, _ = resolve_distributed_matrix_input(detector_image, self.config.load_address)
        if distributed is not None and direct is None and self.matrix_input_profile is None:
            distributed_property, status = qemu_distributed_matrix_property(detector_image, self.config, distributed)
            if distributed_property is not None:
                machine += f",{distributed_property}"
                self.matrix_input_profile = distributed
                self.matrix_input_sideband_producer, _ = qemu_distributed_sideband_producer(detector_image, self.config, distributed)
                if status is not None:
                    self.config.detection_notes.append(
                        f"QEMU distributed sideband rejected: {status}; native fallback retained")
                self.config.detection_notes.append("QEMU distributed matrix temporary: numeric-only; live GPIO selectors")
        elif distributed is not None:
            status = "conflicting-matrix-profile"
        if distributed is None or self.matrix_input_profile is not distributed:
            self.config.detection_notes.append(
                f"QEMU distributed matrix rejected: {status}; native fallback retained"
            )
    if self.matrix_input_profile is None and direct is None:
        table7 = find_table7_matrix(detector_image)
        if table7 is not None:
            if (self.config.load_address == 0 and self.config.ram_base <= table7["descriptor"] <= self.config.ram_base + self.config.ram_size - 0x38 and all(0
                <= a <= min(len(detector_image), self.config.flash_size) - n for a, n in table7["dependencies"])):
                machine += "," + qemu_halfword_wire_property(
                    [0x03000724], [table7["row_select_mask"]],
                    row_wire_order=list(range(table7["rows"])),
                    senses=table7["single_key_column_sense"])
                self.matrix_input_profile = table7
                self.config.detection_notes.append("Table-driven 7x4 GPIO matrix: released columns and separate "
                    "active-low scan contact; numeric semantics from same-image table")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = table_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Table-driven seven-row keypad: numeric contacts from the column/event loop and copied row table")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = sparse_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            note = "GPIO keypad: numeric contacts and physical row wires derived from each scan path"
            if profile.get("shared_pad_reset_read_sites"):
                note += "; shared-pad reset read retains scanner-site gating"
            self.config.detection_notes.append(note)
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = encoded_ports_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Encoded keypad: numeric inputs from the linked two-port event lookup")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = byte_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            if profile.get("shared_released_column") is not None:
                column_property = "," + _required_board_contact_property_value(board_status)
                if machine.count(column_property) != 1:
                    raise ValueError("released column has no unique board input owner")
                machine = machine.replace(column_property, "", 1)
                board_status = None
                self.config.board_status_input = None
                self.config.detection_notes.append("GPIO matrix columns also supply the source-proven released board input")
            if profile.get('sideband_input') is not None:
                property_value += f":{profile['sideband_input']['mask']:x}"
                self.matrix_input_sideband_producer = profile['sideband_input']
            if profile.get('status_input_contract') is not None:
                property_value = append_row_contact_properties(property_value, profile, self.config)
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Byte GPIO keypad: physical row pins and numeric contacts from the linked scan loop")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = dispatch_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Descriptor keypad: counter bounds, row dispatch and numeric contacts source-closed")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = pair_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Seven-row keypad: copied GPIO descriptor, row wiring and event-pair consumers source-closed")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = mapped_seven_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Seven-row keypad: reset-owned selector map and numeric lookup source-closed")
    if self.matrix_input_profile is None and direct is None:
        status_claimed = sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed
        property_value, profile = five_column_row_property(detector_image, self.config,
            status_descriptor_claimed=status_claimed)
        if property_value is None and not status_claimed:
            property_value, profile = five_column_wiring_property(detector_image, self.config)
        if property_value is None and not status_claimed:
            property_value, profile = drive_select_property(detector_image, self.config)
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Five-column keypad: copied GPIO descriptor and electrical row loop source-closed")
    if self.matrix_input_profile is None and board_status is None and self.config.board_status_input is None:
        property_value, profile = status_port_row_property(detector_image)
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Five-column keypad with end, folder and headset pins on its GPIO ports")
    if self.matrix_input_profile is None and direct is None:
        property_value, profile = halfword_jump_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Six-row keypad: bounded halfword dispatch, copied pin descriptor and numeric lookup source-closed")
    if self.matrix_input_profile is None and direct is None and self.rex_c80_profile is not None:
        property_value, profile = three_port_row_property(detector_image, self.config,
            status_descriptor_claimed=(sd810_status or self._descriptor_status_source_closed or self._descriptor_scan_status_source_closed))
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("Seven-row keypad: three-port row wires, key interrupt and numeric lookup source-closed")
    contact_property, contact_profile = None, None
    # A scan that proves which pin is the end key and which is the folder outranks an unnamed released level.
    contacts = (find_latch_contacts(detector_image, self.matrix_input_profile, self.config)
        if direct is None and board_status is None and self.config.board_status_input is None
        and experimental_status_level is None else None)
    if contacts is None and not (isinstance(self.matrix_input_profile, dict)
            and self.matrix_input_profile.get("released_contact")):
        contact_property, contact_profile = released_contact_property(
            detector_image, self.config, self.matrix_input_profile)
        if contact_property is None:
            contact_property, contact_profile = stack_contact_property(
                detector_image, self.config, self.matrix_input_profile)
    if contact_property is not None:
        machine += "," + contact_property
        self.matrix_input_profile = dict(self.matrix_input_profile,
            released_contact=contact_profile)
        self.config.detection_notes.append("Independent active-low matrix contact released at its linked debounce read")
    elif contacts is not None:
        fold = contacts["fold"]
        machine += (f",board-status-input={self.matrix_input_profile['sense_address']:x}:10:10,"
                    f"board-status-input-peer={fold['address']:x}:{fold['mask']:x}:{fold['default']:x}")
        self.matrix_input_profile = dict(self.matrix_input_profile, end_status_levels=(0, 0x10), fold_peer=fold,
            navigation_events=navigation_events(self.matrix_input_profile.get("event_codes")))
        self.config.detection_notes.append("Keypad scanner's folder switch open and end key released at their GPIO pins")
    if (self.matrix_input_profile is not None and self.rex_c80_profile is None
            and self.rex_w1c_profile is None
            and self.rex_stack_w1c_profile is None and not experimental_ma5_irq):
        timer_property, timer_profile = row_timer_profile(
            detector_image, self.config, self.matrix_input_profile)
        if timer_property is not None:
            self.rex_c80_profile = timer_property
            self.config.rex_static_controller_experimental = True
            self.matrix_input_profile = dict(self.matrix_input_profile,
                scanner_timer=timer_profile)
            self.config.detection_notes.append("Keypad timer callback and copied C80 interrupt route source-closed")
    status_property, status_reject = ((None, None) if contacts is not None else
        qemu_halfword_status_property(detector_image, self.config.load_address, self.matrix_input_profile,
            experimental_status_level, board_status))
    if status_property is not None:
        machine += f",{status_property}"
        self.config.detection_notes.append("QEMU status input provisional: scan-enabled electrical level; " "live descriptor gate; physical role unassigned" if
            experimental_status_level is None else "QEMU status input experimental: explicit electrical level; "
            "live descriptor gate; physical role unassigned")
    elif status_reject is not None:
        self.config.detection_notes.append(
            f"QEMU status input rejected: {status_reject}; native fallback retained"
        )
    return (machine, legacy_keypad, board_status, seven_row_status, status_property,)

def project_boot_keys(self, machine, detector_image):
    boot_property, boot_reject = qemu_boot_keysense_property(self.config, detector_image, input_claimed=(self.matrix_input_profile is not None or self.decoder.direct_input_profile
        is not None),)
    if boot_property is not None:
        machine += "," + boot_property
        self.config.detection_notes.append("QEMU source-PC-bound boot key release enabled; active keys unchanged")
    elif boot_reject is not None:
        self.config.detection_notes.append(
            f"QEMU boot key release rejected: {boot_reject}; native fallback retained"
        )
    return machine, boot_property

def project_loaded_contact(self, machine, boot_property, detector_image, primary_seed, status_property, experimental_halfword, experimental_low5,
    experimental_status_level, eeprom_profile, ram_reserved, primary_profile, record_profile, mapped_primary_profile, upper_x16_profile, intel_profile,
    amd_profile):
    contact_candidate = getattr(self.config, "boot_keysense_release", None)
    if (isinstance(contact_candidate, dict) and contact_candidate.get("signature") == "arm-thumb-single-boot-contact-v1"):
        other_input = (self.decoder.direct_input_profile is not None or
            status_property is not None or experimental_halfword or experimental_low5 or experimental_status_level is not None)
        layout_claimed = any(value is not None for value in (ram_reserved,
            primary_profile, record_profile, mapped_primary_profile, upper_x16_profile, intel_profile, amd_profile, self.config.upper_flash_address, self.config.secondary_flash_address,
            self.config.native_nand_profile, self.config.nand_image))
        shared_profile = None
        if self.matrix_input_profile is not None and not other_input and boot_property is None:
            shared_profile, _ = wire_boot_contact_profile(self.config,
                detector_image, primary_seed, self.matrix_input_profile,
                eeprom_window=eeprom_gpio_window(eeprom_profile), layout_claimed=layout_claimed)
        if shared_profile is not None:
            self.matrix_input_profile = dict(self.matrix_input_profile,
                boot_contact=shared_profile)
            self.config.detection_notes.append(
                "Source-linked boot contact uses the matrix column sense register")
        else:
            boot_property, contact_reject = qemu_boot_contact_property(self.config,
                detector_image, primary_seed, input_claimed=(self.matrix_input_profile is not None or other_input),
                eeprom_window=eeprom_gpio_window(eeprom_profile), layout_claimed=layout_claimed)
            if boot_property is not None:
                machine += "," + boot_property
                self.config.detection_notes.append("source-bound released boot contact enabled at its single guest read")
            elif contact_reject is not None:
                self.config.detection_notes.append(
                    f"QEMU boot contact rejected: {contact_reject}; native fallback retained")
    return machine, boot_property

def validate_loaded_status(loaded, board_status, seven_row_status, *, matrix=None, config=None):
    if (seven_row_status is not None and board_status == seven_row_status and find_seven_row_board_status(loaded) != seven_row_status):
        raise ValueError('loaded seven-row lid source mismatch')
    if isinstance(matrix, dict) and any(matrix.get(key) is not None
                                      for key in ("scan_status", "keyemu_mappings")):
        _, current = sparse_row_property(loaded, config)
        fields = ("grammar", "descriptor", "presence_site", "sense_site", "source_sites",
                  "row_ports", "row_masks", "row_wire_order", "event_codes",
                  "scan_status", "keyemu_mappings", "shared_pad_reset_read_sites",
                  "matrix_wire_pc_sites")
        if current is None or any(current.get(key) != matrix.get(key) for key in fields):
            raise ValueError('loaded sparse-row status source mismatch')

def project_external_input(self, machine, detector_image):
    """Compose a keypad only after its external bus backing is admitted."""
    immutable_size=getattr(self.config,'flash_size',None)
    if type(immutable_size)is int and immutable_size>=0:
        detector_image=source_prefix(detector_image,immutable_size)
    if (self.matrix_input_profile is None
            and self.decoder.direct_input_profile is None
            and "external-cs09=on" in machine.split(",")):
        property_value, profile = external_row_property(detector_image, self.config)
        if property_value is not None:
            machine += "," + property_value
            self.matrix_input_profile = profile
            self.config.detection_notes.append("External keypad: source row latches, column senses and numeric event lookup")
    return machine


def project_five_column_fallback(self, machine, detector_image, *,
                                 input_claimed=False, loaded_image=None,
                                 timer_claimed=False):
    """Replace only a matching unadmitted static scanner candidate."""
    immutable_size=getattr(self.config,'flash_size',None)
    if type(immutable_size)is int and immutable_size>=0:
        detector_image=source_prefix(detector_image,immutable_size)
    direct = self.decoder.direct_input_profile
    if (self.matrix_input_profile is not None or input_claimed
            or getattr(self.config, "board_status_input", None) is not None
            or not isinstance(direct, dict)):
        return machine
    property_value, profile = five_column_row_property(detector_image, self.config)
    if property_value is None:
        property_value, profile = five_column_wiring_property(detector_image, self.config)
    if property_value is None:
        property_value, profile = drive_select_property(detector_image, self.config)
    if property_value is None or not isinstance(profile, dict):
        return machine
    matches = {
        "descriptor_pointer": "descriptor", "register": "sense_address",
        "rows": "rows", "columns": "columns",
        "single_key_column_sense": "single_key_column_sense",
    }
    if profile.get("admission") != "electrical-wiring-only":
        matches.update(event_table="event_table", event_codes="event_codes")
    if any(direct.get(old) != profile.get(new) or direct.get(old) is None
           for old, new in matches.items()):
        return machine
    if profile.get("end_contact") is not None:
        # Code, not the event table, names this contact.
        row, column = profile["end_contact"]
        events = list(profile["event_codes"])
        events[column * profile["rows"] + row] = 0x51
        profile = dict(profile, event_codes=events)
    self.matrix_input_profile = profile
    self.config.detection_notes.append(
        "Five-column keypad: static candidate matched to reset-owned electrical row wiring")
    machine += "," + property_value
    irq_owners = ("rex_c80_profile", "rex_w1c_profile",
                  "rex_stack_w1c_profile")
    if (isinstance(loaded_image, bytes) and not timer_claimed
            and enabled_controller_layout(detector_image) is None
            and not any(getattr(self, name, None) is not None for name in irq_owners)
            and not any(field.startswith("rex-") for field in machine.split(","))):
        timer_property, timer_profile = row_timer_profile(detector_image, self.config, profile)
        if timer_property is not None:
            loaded_property, loaded_profile = row_timer_profile(loaded_image, self.config, profile)
            if (loaded_property, loaded_profile) == (timer_property, timer_profile):
                self.rex_c80_profile = timer_property
                self.config.rex_static_controller_experimental = True
                self.matrix_input_profile = dict(profile, scanner_timer=timer_profile)
                machine += ",rex-static-c80=" + timer_property
                self.config.detection_notes.append(
                    "Keypad clock: separate reset-owned IRQ tables and loaded source route agree")
    return machine


def project_row734(self, machine, detector_image, boot_property, status_property, experimental_halfword, experimental_low5, experimental_status_level,
    eeprom_profile, *, loaded_image=None, timer_claimed=False):
    row_property, row_reject = qemu_row734_property(detector_image, self.config, self.row734_source_profile, input_claimed=(self.matrix_input_profile is not
        None or boot_property is not None or status_property is not None or experimental_halfword or experimental_low5 or experimental_status_level is not None),
        eeprom_window=eeprom_gpio_window(eeprom_profile))
    if row_property is not None:
        machine += "," + row_property
        self.matrix_input_profile = self.row734_source_profile
        direct_profile = dict(self.row734_source_profile, function=self.row734_source_profile["dispatcher"], event_sink_family=self.row734_source_profile["family"],
            evidence="source-bound descriptor/scanner/byte-ring; numeric mapping provisional", grammar_fingerprint=self.row734_source_profile["grammar"])
        self.decoder.direct_input_profile = direct_profile
        self.decoder.direct_input_positions = self.decoder._direct_matrix_positions(direct_profile)
        self.decoder.direct_input_detection = "source-native-row734"
        self.config.detection_notes.append("QEMU source-bound row734 matrix enabled; numeric mappings provisional, "
            "auxiliary identity and physical timing unverified; secondary UI consumer unverified")
    elif row_reject is not None:
        self.row734_reject_reason = row_reject
        self.config.detection_notes.append(
            f"QEMU row734 rejected: {row_reject}; native fallback retained")
    machine = project_external_input(self, machine, detector_image)
    return project_five_column_fallback(self, machine, detector_image,
        loaded_image=loaded_image, timer_claimed=timer_claimed,
        input_claimed=(boot_property is not None or status_property is not None
                       or experimental_halfword or experimental_low5
                       or experimental_status_level is not None
                       or eeprom_profile is not None))

REQUIRES = {'enabled_controller_layout': ('rex.block', 'enabled_controller_layout'), 'find_seven_row_board_status': ('input.seven_row', 'find_seven_row_board_status'), 'find_seven_row_input_profile': ('input.distributed7',
    'find_seven_row_input_profile'), 'matrix_senses': ('input.transport_projection', 'matrix_senses'), 'qemu_distributed_matrix_property': ('input.transport_projection',
    'qemu_distributed_matrix_property'), 'qemu_distributed_sideband_producer': ('input.transport_projection', 'qemu_distributed_sideband_producer'),
    'qemu_halfword_matrix_property': ('input.transport_projection', 'qemu_halfword_matrix_property'), 'qemu_halfword_status_property': ('input.transport_projection',
    'qemu_halfword_status_property'), 'qemu_descriptor_global_sense_matrix_property': ('input.transport_projection', 'qemu_descriptor_global_sense_matrix_property'), 'qemu_descriptor_scan_status_source': ('input.transport_projection',
    'qemu_descriptor_scan_status_source'), 'qemu_legacy_c80_matrix_irq_compatible': ('input.transport_projection', 'qemu_legacy_c80_matrix_irq_compatible'), 'qemu_split_port_matrix_property': ('input.transport_projection',
    'qemu_split_port_matrix_property'), 'qemu_legacy_descriptor_low5_matrix_property': ('input.transport_projection', 'qemu_legacy_descriptor_low5_matrix_property'), 'qemu_legacy_keypad_status_available': ('input.transport_projection',
    'qemu_legacy_keypad_status_available'), 'qemu_lg_matrix_irq_property': ('input.transport_projection', 'qemu_lg_matrix_irq_property'),
    'qemu_low5_matrix_property': ('input.transport_projection', 'qemu_low5_matrix_property'), 'qemu_low5_rex_c80_property': ('input.transport_projection',
    'qemu_low5_rex_c80_property'), 'qemu_matching_c80_irq': ('input.transport_projection', 'qemu_matching_c80_irq'), 'qemu_sd810_sxs_menu_selection': ('input.transport_projection',
    'qemu_sd810_sxs_menu_selection'), 'qemu_descriptor_low5_contact_sites': ('input.transport_projection', 'qemu_descriptor_low5_contact_sites'), 'qemu_numeric_matrix_profile': ('input.transport_projection',
    'qemu_numeric_matrix_profile'), 'qemu_descriptor_status_source': ('input.transport_projection', 'qemu_descriptor_status_source'), 'qemu_rotated_low5_contact_sites': ('input.transport_projection',
    'qemu_rotated_low5_contact_sites'), 'qemu_seven_row_matrix_property': ('input.transport_projection', 'qemu_seven_row_matrix_property'),
    'qemu_sv130_initial_ram_seed': ('input.transport_projection', 'qemu_sv130_initial_ram_seed'), 'resolve_distributed_matrix_input': ('input.matrix',
    'resolve_distributed_matrix_input'), 'resolve_indirect_matrix_input': ('input.halfword', 'resolve_indirect_matrix_input'), 'sd810_fold_irq_source': ('input.sd810',
    'sd810_fold_irq_source'), 'sv130_keypad_source': ('input.sv130', 'sv130_keypad_source'), 'find_table7_matrix': ('input.table7', 'find_table7_matrix'),
    '_required_board_contact_property_value': ('board_contact', 'property_value'), '_rex_legacy_irq_route_metadata_valid': ('rex.route_metadata',
    'legacy_irq_route_metadata_valid'), 'qemu_boot_keysense_property': ('input.transport_projection', 'qemu_boot_keysense_property'),
    'qemu_boot_contact_property': ('external_bus.transport_projection', 'qemu_boot_contact_property'), 'eeprom_gpio_window': ('eeprom', 'eeprom_gpio_window'),
    'qemu_row734_property': ('input.transport_projection', 'qemu_row734_property')}

def single_boot_contact(config):
    profile = getattr(config, 'boot_keysense_release', None)
    return isinstance(profile, dict) and profile.get('signature') == 'arm-thumb-single-boot-contact-v1'
