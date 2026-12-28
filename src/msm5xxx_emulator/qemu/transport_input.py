from __future__ import annotations

from . import transport
from msm5xxx_emulator.core.config import BoardStatusInput


def _fold_mask(matrix, profile) -> int:
    """The fold's own bit where the board input also holds other pins."""
    return matrix.get('fold_mask', profile.mask) if isinstance(matrix, dict) else profile.mask


class TransportInput:
    def _auxiliary_input_profile(self):
        matrix = getattr(self, 'matrix_input_profile', None)
        if not isinstance(matrix, dict):
            return None
        aux = matrix.get('auxiliary_status')
        if not isinstance(aux, dict):
            return None
        if matrix.get('grammar') == 'descriptor-row734-low5-6x5-v1':
            expected = (0x03000720, 4, 4, 2, 0)
        elif (matrix.get('grammar') == 'descriptor-drive-select-low5-v1'
                and matrix.get('columns') == 5 and matrix.get('no_key') == 31
                and matrix.get('sense_address') in (0x0300066c,0x0300072c)
                and isinstance(matrix.get('status_input_contract'), dict)
                and matrix['status_input_contract'].get('grammar') == 'drive-select-bit2-status-v1'
                and aux.get('source') == 'drive-select-bit2-status-v1'
                and aux.get('candidate_codes') == [0x51, 0x75]):
            expected = (matrix['sense_address']-12, 4, 4, 1, 0)
        elif (matrix.get('grammar') in ('byte-row-six-keypad-v1', 'direct-low-nibble-6-row-v1')
                and matrix.get('columns') == 4 and matrix.get('no_key') == 15
                and matrix.get('sense_address', matrix.get('register')) == 0x03000694
                and isinstance(matrix.get('status_input_contract'), dict)
                and matrix['status_input_contract'].get('grammar') == 'byte-status-candidate-inputs-v1'):
            expected = (0x03000670, 16, 16, 1, 0)
        elif (matrix.get('grammar') == 'table-row-halfword-seven-v1'
                and matrix.get('columns') == 4 and matrix.get('no_key') == 15
                and matrix.get('sense_address') == 0x03000670
                and isinstance(matrix.get('status_input_contract'), dict)
                and matrix['status_input_contract'].get('grammar') == 'rom-row-bit4-candidate-v1'
                and aux.get('source') == 'rom-row-bit4-candidate-v1'):
            expected = (0x03000670, 16, 16, 2, 0)
        elif (matrix.get('grammar') == 'table-row-halfword-seven-v1'
                and matrix.get('columns') == 4 and matrix.get('no_key') == 15
                and matrix.get('sense_address') == 0x0300072c
                and isinstance(matrix.get('status_input_contract'), dict)
                and matrix['status_input_contract'].get('grammar') == 'copied-row-bit4-status-v1'
                and aux.get('source') == 'copied-row-bit4-status-v1'
                and aux.get('candidate_codes') == [0x51, 0x5e]):
            expected = (0x0300072c, 16, 16, 2, 0)
        elif (matrix.get('grammar') == 'descriptor-dispatch-six-row-v1'
                and matrix.get('columns') == 4 and matrix.get('no_key') == 15
                and matrix.get('sense_address') in (0x0300066c, 0x0300072c)):
            expected = (matrix['sense_address'], 16, 16, 2, 0)
        elif (matrix.get('grammar') in ('sparse-halfword-five-row-v1',
                'sparse-halfword-six-row-v1', 'sparse-halfword-seven-row-v1')
                and matrix.get('columns') == 4 and matrix.get('no_key') == 15
                and matrix.get('sense_address') in (0x0300066c, 0x0300072c)):
            expected = (matrix['sense_address'], 16, 16, 1, 0)
        else:
            return None
        if tuple(aux.get(field) for field in ('address', 'mask', 'level', 'width', 'active_level')) != expected:
            return None
        return BoardStatusInput(aux['address'], aux['mask'], aux['level'])

    def _board_peer_profile(self):
        pins = (getattr(self, 'matrix_input_profile', None) or {}).get('scan_pins')
        if pins and len(pins) == 2:
            return BoardStatusInput(*pins[1])
        return self._fold_peer() or self._matrix_switch_profile()

    def _board_input_profile(self):
        pins = (getattr(self, 'matrix_input_profile', None) or {}).get('scan_pins')
        if pins:
            return BoardStatusInput(*pins[0])
        if self._fold_peer() is not None:
            return BoardStatusInput(self.matrix_input_profile['sense_address'], 0x10, 0x10)
        profile = self.config.board_status_input
        return profile if profile is not None else self._auxiliary_input_profile()

    def _matrix_switch_profile(self):
        matrix = getattr(self, 'matrix_input_profile', None)
        if (not isinstance(matrix, dict) or matrix.get('grammar') != 'table-row-halfword-seven-v1'
                or matrix.get('switch_input_native') is not True):
            return None
        switch = matrix.get('switch_input')
        if not isinstance(switch, dict):
            return None
        contract = matrix.get('switch_input_contract')
        if (contract == {'grammar': 'table-matrix-switch-v1'}
                and switch.get('address') in (0x03000668, 0x03000728)):
            expected = (2, 2, 1, 1)
        elif (contract == {'grammar': 'rom-row-bit2-switch-v1'}
                and switch.get('source') == 'rom-row-bit2-switch-v1'
                and switch.get('address') == 0x03000664):
            expected = (4, 0, 1, 1)
        else:
            return None
        if tuple(switch.get(key) for key in ('mask', 'default', 'active_level', 'width')) != expected:
            return None
        return BoardStatusInput(switch['address'], switch['mask'], switch['default'])

    def can_set_matrix_switch(self) -> bool:
        """The source proves a separate switch; its physical label is unknown."""
        profile = self._matrix_switch_profile()
        snapshot = getattr(self, 'board_status_peer_snapshot', None)
        return (profile is not None and snapshot is not None
                and (snapshot.get('address'), snapshot.get('mask')) == (profile.address, profile.mask))

    def set_matrix_switch(self, asserted: bool) -> bool:
        if type(asserted) is not bool or not self.can_set_matrix_switch():
            return False
        profile = self._matrix_switch_profile()
        return self._set_board_input_level(profile.mask if asserted else 0, 1)

    def _fold_peer(self) -> BoardStatusInput | None:
        """The folder pin when the end key occupies the first board input."""
        fold = (getattr(self, 'matrix_input_profile', None) or {}).get('fold_peer')
        return BoardStatusInput(fold['address'], fold['mask'], fold['default']) if isinstance(fold, dict) else None

    def fold_is_open(self) -> bool:
        """Compare the native readback with the level of an open folder."""
        peer = self._fold_peer()
        if peer is not None:
            return self.board_status_peer_snapshot["level"] == peer.default
        profile = self.config.board_status_input
        mask = _fold_mask(getattr(self, 'matrix_input_profile', None), profile)
        return not (self.board_status_snapshot["level"] ^ profile.default) & mask

    def can_set_fold(self) -> bool:
        peer = self._fold_peer()
        if peer is not None:
            snapshot = getattr(self, 'board_status_peer_snapshot', None)
            return snapshot is not None and (snapshot.get('address'), snapshot.get('mask')) == (peer.address, peer.mask)
        profile = self.config.board_status_input
        matrix = getattr(self, 'matrix_input_profile', None)
        if isinstance(matrix, dict) and matrix.get('grammar') == 'descriptor-row734-low5-6x5-v1':
            return False
        auxiliary = self._auxiliary_input_profile()
        if auxiliary is not None and auxiliary == self._board_input_profile():
            return False
        if (getattr(self, "_fold_level_only", False) or getattr(self, "_descriptor_status_source_closed", False)
                or getattr(self, "_descriptor_scan_status_source_closed", False)):
            # The default is source-proven; its edge IRQ is not modeled yet.
            return False
        if (getattr(self.config, "board_gpio_status_profile", None) == (0x03000720, 1, 1) and profile is not None
                and (profile.address, profile.mask) == (0x03000720, 1)):
            # The UI name is inferred: the source proves the logical status
            # produces open/closed events and gates keys, not the sensor type.
            if not getattr(self, "_board_gpio_status_irq_source_closed", False):
                return False
        mask = _fold_mask(matrix, profile) if profile is not None else 0
        return (mask > 0 and mask & (mask - 1) == 0
                and self.board_status_snapshot is not None)

    def list_contacts(self) -> list[dict]:
        """Source-proven physical pins with levels from native readback."""
        profile = self.config.board_status_input
        if (not getattr(self, "_board_gpio_status_irq_source_closed", False)
                or not self.can_set_fold() or profile is None
                or (profile.address, profile.mask) != (0x03000720, 1)):
            return []
        # shortcut: only source-qualified GPIO0, extend after closing other pin routes.
        # The consumer proves open/closed events; the physical sensor role
        # remains unknown. The matrix continues to own its existing bits.
        return [{"pin": 0, "role": None,
                 "level": bool(self.board_status_snapshot["level"] & 1)}]

    def set_contact_level(self, pin: int, level: bool) -> bool:
        """Set a detected physical pin; a sent level is not native readback."""
        if type(pin) is not int or type(level) is not bool:
            return False
        if not any(contact["pin"] == pin for contact in self.list_contacts()):
            return False
        return self._set_board_input_level(int(level))

    def set_fold(self, opened: bool) -> bool:
        """Experimental polarity: asserted detector default means open.

        Capability and current state come from native readback, not a sent key.
        """
        if not isinstance(opened, bool) or not self.can_set_fold():
            return False
        peer = self._fold_peer()
        if peer is not None:
            level = peer.default if opened else peer.default ^ peer.mask
            return self._set_board_input_level(level, 1)
        profile = self.config.board_status_input
        mask = _fold_mask(getattr(self, 'matrix_input_profile', None), profile)
        level = (self.board_status_snapshot["level"] & ~mask) | (profile.default & mask)
        if not opened:
            level ^= mask
        if self.list_contacts():
            return self.set_contact_level(0, bool(level))
        return self._set_board_input_level(level)

    def set_auxiliary_input(self, pressed: bool) -> bool:
        """Set the separately detected raw auxiliary contact without a label."""
        auxiliary = self._auxiliary_input_profile()
        status = self._board_input_profile()
        if (type(pressed) is not bool or auxiliary is None or auxiliary != status
                or self.board_status_snapshot is None
                or (self.board_status_snapshot.get('address'), self.board_status_snapshot.get('mask'))
                    != (status.address, status.mask)):
            return False
        return self._set_board_input_level(status.default ^ (status.mask if pressed else 0))

    def _set_board_input_level(self, level: int, endpoint: int = 0) -> bool:
        if not self._input_update_allowed():
            return False
        try:
            self.input_socket.sendall(bytes((transport.HOST_BOARD_STATUS, level, endpoint, 0)))
        except OSError as error:
            self.decoder.input_error = f"QEMU board input transport failed: {error}"
            return False
        self.decoder.input_error = ""
        return True

    def _status_key(self, bit: int, event_code: int | None = None) -> tuple[int, int, int] | None:
        """Board endpoint, mask and pressed bits for a key outside the matrix."""
        profile = getattr(self, 'matrix_input_profile', None) or {}
        levels = profile.get("end_status_levels")
        if bit == 7 and levels and event_code in (None, 0x51):
            mask = levels[0] ^ levels[1]
            return profile.get("end_status_endpoint", 0), mask, levels[0] & mask
        if event_code is None or bit == 7 and event_code == 0x51:
            mask = (profile.get("status_key_masks") or {}).get(bit)
            if mask:
                return 0, mask, 0
        return None

    def _board_input_snapshot(self, endpoint: int):
        return self.board_status_peer_snapshot if endpoint else self.board_status_snapshot

    def can_set_key(self, bit: int, event_code: int | None = None) -> bool:
        profile = self.matrix_input_profile
        key = self._status_key(bit, event_code)
        if key:
            return self._board_input_snapshot(key[0]) is not None
        return (profile is not None and
                (self._sideband_input_producer(bit, event_code) is not None
                 or self._matrix_input_position(bit, event_code)
                 is not None))

    def matrix_grid(self) -> dict | None:
        """Rows, columns and ROM table codes of the detected physical matrix, for a raw contact pad."""
        profile = self.matrix_input_profile
        if not isinstance(profile, dict) or profile.get("grammar") in (
                "encoded-two-port-keypad-v1", "encoded-inline-two-port-keypad-v1"):
            return None
        try:
            rows, columns = int(profile["rows"]), len(transport.matrix_senses(profile))
        except (KeyError, TypeError, ValueError):
            return None
        if rows <= 0 or columns <= 0:
            return None
        table = profile.get("firmware_key_table")
        table_codes = table.get("codes") if isinstance(table, dict) else None
        table_valid = (isinstance(table, dict) and table.get("tier") in ("proven", "code-referenced", "observed")
                       and table.get("rows") == rows and table.get("columns") == columns
                       and isinstance(table_codes, list) and len(table_codes) == rows * columns
                       and all(type(code) is int for code in table_codes))
        codes = (table_codes if table_valid else
                 profile.get("event_codes") if isinstance(profile.get("event_codes"), list) else [])
        cells = {} if table_valid else {(c["row"], c["column"]): c["event"] for c in profile.get("token_cells") or ()
                 if isinstance(c, dict) and type(c.get("row")) is int and type(c.get("column")) is int}
        def code(row, column):
            value = cells.get((row, column)) if cells else (codes[column * rows + row] if column * rows + row < len(codes) else None)
            return value if type(value) is int else None
        return {"rows": rows, "columns": columns,
                "codes": [[code(r, c) for c in range(columns)] for r in range(rows)]}

    def key_matrix_position(self, bit: int, event_code: int | None = None) -> tuple[int, int] | None:
        """The effective detected matrix route, excluding keys routed through sideband input."""
        if self.matrix_grid() is None or self._sideband_input_producer(bit, event_code) is not None:
            return None
        position = self._matrix_input_position(bit, event_code)
        return position[1:] if position is not None else None

    def set_key_contact(self, bit: int, row: int, column: int, pressed: bool) -> bool:
        """A user-selected cell, held under the keypad bit so releases retain their owner."""
        grid = self.matrix_grid()
        if pressed and (grid is None or not (0 <= row < grid["rows"] and 0 <= column < grid["columns"])):
            return False
        position = (grid["codes"][row][column] or 0, row, column) if pressed else None
        return self._set_input_contact(bit, pressed, position, None)

    def set_matrix_contact(self, row: int, column: int, pressed: bool) -> bool:
        """Close or open one raw matrix contact; same one-key rule as set_key."""
        if not self._input_update_allowed():
            return False
        grid = self.matrix_grid()
        if pressed:
            if grid is None or not (0 <= row < grid["rows"] and 0 <= column < grid["columns"]):
                return False
            if self.matrix_held or self.sideband_held:
                self.decoder.input_error = "direct input supports one key at a time"
                return False
            position = (grid["codes"][row][column] or 0, row, column)
        elif self.matrix_held.get(-1, (None, None, None))[1:] != (row, column):
            return False
        try:
            packet = transport.matrix_input_command(self.matrix_input_profile, position if pressed else None, pressed)
            self.input_socket.sendall(packet)
        except (OSError, ValueError) as error:
            self.decoder.input_error = f"matrix contact failed: {error}"
            return False
        if pressed:
            self.matrix_held[-1] = position
        else:
            self.matrix_held.pop(-1, None)
        self.decoder.input_error = ""
        return True

    def set_key(self, bit: int, pressed: bool,
                event_code: int | None = None) -> bool:
        # A remapped key releases the contact that handled its press.
        if not pressed and (bit in getattr(self, "matrix_held", ()) or bit in getattr(self, "sideband_held", ())):
            return self._set_input_contact(bit, False, None, None)
        key = self._status_key(bit, event_code)
        if key:
            endpoint, mask, active = key
            snapshot = self._board_input_snapshot(endpoint)
            if snapshot is None:
                return False
            # Preserve neighboring pins, including the fold switch.
            level = (snapshot["level"] & ~mask) | (active if pressed else active ^ mask)
            return self._set_board_input_level(level, endpoint)
        sideband = self._sideband_input_producer(bit, event_code) if pressed else None
        position = self._matrix_input_position(bit, event_code) if pressed else None
        return self._set_input_contact(bit, pressed, position, sideband)

    def set_matrix_cell(self, row: int, column: int, pressed: bool) -> bool:
        """Set a zero-based scan cell without a key label or event table."""
        if (type(row) is not int or type(column) is not int
                or type(pressed) is not bool or row < 0 or column < 0):
            return False
        profile = self.matrix_input_profile
        if pressed and (profile is None
                or profile.get('grammar') in ('encoded-two-port-keypad-v1', 'encoded-inline-two-port-keypad-v1')
                or row >= profile['rows'] or column >= profile['columns']):
            return False
        hardware_row = row
        if pressed and profile.get('grammar') == 'lg-descriptor-low5-6x5-raw-v1':
            order = profile.get('row_order')
            if (not isinstance(order, list) or any(type(pin) is not int for pin in order)
                    or sorted(order) != list(range(profile['rows']))):
                return False
            hardware_row = order[row]
        try:
            return self._set_input_contact(('matrix-cell', row, column), pressed,
                                           (0, hardware_row, column), None)
        except ValueError as error:
            self.decoder.input_error=str(error)
            return False

    def _set_input_contact(self, bit, pressed, position, sideband):
        if not self._input_update_allowed():
            return False
        profile = self.matrix_input_profile
        if profile is None and pressed:
            return False
        if pressed:
            if bit in self.matrix_held or bit in self.sideband_held:
                return True
            if self.matrix_held or self.sideband_held:
                self.decoder.input_error = (
                    "direct input supports one key at a time"
                )
                return False
            if sideband is not None:
                packet = transport.sideband_input_command(sideband, True)
            elif position is not None:
                packet = transport.matrix_input_command(profile, position, True)
            else:
                return False
        else:
            position = self.matrix_held.get(bit)
            if bit in self.sideband_held:
                # Release the approved physical contact even if metadata changed.
                packet = transport.sideband_input_command({}, False)
            elif position is not None:
                packet = transport.matrix_input_command(profile, position, False)
            else:
                return False
        self.input_send_started_ns = transport.time.monotonic_ns()
        try:
            self.input_socket.sendall(packet)
        except OSError as error:
            self.decoder.input_error = f"QEMU input transport failed: {error}"
            return False
        finally:
            self.input_send_completed_ns = transport.time.monotonic_ns()
            self.input_send_duration_ns = (
                self.input_send_completed_ns - self.input_send_started_ns
            )
        if pressed:
            if sideband is not None:
                self.sideband_held.add(bit)
            else:
                assert position is not None
                self.matrix_held[bit] = position
        else:
            self.sideband_held.discard(bit)
            self.matrix_held.pop(bit, None)
        self.decoder.input_error = ""
        return True

    def _input_update_allowed(self):
        if getattr(self, '_virtual_time', False) and not getattr(self, '_virtual_paused', False):
            self.decoder.input_error = 'virtual input updates require a paused guest'
            return False
        return True
