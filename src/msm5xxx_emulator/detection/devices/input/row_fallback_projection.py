"""Fallback projection for source-proven row scanners."""
from msm5xxx_emulator.detection.facts import source_prefix

REQUIRES = {
    'external_row_property': ('input.external_rows', 'external_row_property'),
    'five_column_row_property': ('input.five_column_rows', 'five_column_row_property'),
    'five_column_wiring_property': ('input.five_column_rows', 'five_column_wiring_property'),
    'drive_select_property': ('input.drive_select_rows', 'drive_select_property'),
    'enabled_controller_layout': ('rex.block', 'enabled_controller_layout'),
    'row_timer_profile': ('input.row_timer', 'row_timer_profile'),
    'qemu_row734_property': ('input.transport_projection', 'qemu_row734_property'),
    'eeprom_gpio_window': ('eeprom', 'eeprom_gpio_window'),
}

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
