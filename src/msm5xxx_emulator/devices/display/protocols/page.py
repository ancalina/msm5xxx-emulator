"""Display methods owned by protocols/page."""
from __future__ import annotations

from collections import deque


_WINDOW_RAW8_SEPARATE_COMMAND_PORT = 0x02000000
_WINDOW_RAW8_SEPARATE_DATA_PORT = 0x02200002
_WINDOW_RAW8_SEPARATE_WIDTH = 64
_WINDOW_RAW8_SEPARATE_HEIGHT = 96
_RAW_LCD_STREAM_PORT_LIMIT = 32
_RGB6 = bytes(value * 255 // 63 for value in range(64))
_PAIRED_PAGE_CLASSES = ("source-byte-paired-plane-page-v1", "source-byte-pair128-page-v1")
_SHIFTED_ORIENTATION_PREFIX = tuple(
    (address, 2, value)
    for command, values in ((6, (0x24, 0x60)), (0x88, (0x15E, 0)),
                            (0x8A, (0x1B6, 0)), (0x42, (0, 0)),
                            (0x44, ()))
    for address, value in ((0x02000000, 0), (0x02000000, command),
                           *((0x02000002, value) for value in values))
)



class PageProtocolMixin:
    def _lcd_shifted_set_direction(self, state: dict, natural: bool) -> None:
        if (state["natural_columns"] != natural and state["qualified"]
                and getattr(self.config, "display_geometry_source", None)
                == "runtime:shifted-pair-fifo-rgb565"):
            stride = self.config.width * 3
            for start in range(0, self.config.height * stride, stride):
                row = self.framebuffer[start:start + stride]
                self.framebuffer[start:start + stride] = b''.join(
                    row[offset:offset + 3] for offset in range(stride - 3, -1, -3))
            self._publish_frame()
        state["natural_columns"] = natural

    def _lcd_odd_page_clear_proof(self) -> None:
        self._lcd_page_qualified = self._lcd_page_dirty = False
        self._lcd_page_source_profile = self._lcd_page_port = None
        self._lcd_page_current = self._lcd_page_last_finished = -1
        self._lcd_page_column_high = None
        self._lcd_page_column_ready = False
        self._lcd_page_column = self._lcd_page_start_column = 0
        self._lcd_page_data_count = self._lcd_page_row_bytes = 0
        self._lcd_page_width = self._lcd_page_height = 0
        self._lcd_page_candidate_rows = 0
        self._lcd_page_bits_per_pixel = 1
        self._lcd_page_geometry_rendered = False
        self._lcd_page_seen.clear()
        self._lcd_page_ram[:] = bytes(len(self._lcd_page_ram))

    def _lcd_odd_page_reject(self, state: dict, reason: str) -> None:
        state["rejected"], state["reason"] = True, reason
        if state["acquired"]:
            self._lcd_odd_page_clear_proof()
            self._lcd_page_width_hint = state["prior_width_hint"]
            state["acquired"] = False

    def _lcd_odd_page_write(self, address: int, size: int, value: int) -> bool:
        """Route only the unique source-bound byte page producer."""
        state = getattr(self, "_lcd_odd_page_state", None)
        owner = self._lcd_raw_streams
        if state is None or state["owner"] is not owner:
            if address not in (0x02000000, 0x02000001, 0x02000002, 0x02000003):
                return False
            from msm5xxx_emulator.detection.registry import device_domain
            image = getattr(self, "image", b"")
            profile, reason = device_domain("display.page_binding").resolve_page_profile(
                image, getattr(self, "_lcd_page_loaded_image", image), self.config)
            state = self._lcd_odd_page_state = {
                "owner": owner, "profile": profile, "reason": reason,
                "rejected": False, "blocked": False, "acquired": False,
                "prior_width_hint": self._lcd_page_width_hint,
                "icon": False, "high": None,
                "column": None, "argument": None, "init_position": 0,
                "icon_ram": bytearray(132), "icon_words": 0,
            }
        profile = state["profile"]
        if profile is None or state["rejected"] or state["blocked"]:
            return False
        command, data = profile["command_port"], profile["data_port"]
        if address not in (command, data):
            if state["acquired"] and 0x02000000 <= address < 0x02001000:
                self._lcd_page_finish_transfer()
                self._lcd_odd_page_reject(state, "foreign-aperture-owner")
            return False
        if (self._lcd_page_qualified
                and (not state["acquired"] or (self._lcd_page_port != command and not
                    (profile.get("class_name") in (*_PAIRED_PAGE_CLASSES,
                        "descending-paired-byte-page128-v1",
                        "interleaved-page128-v1")
                     and self._lcd_page_source_profile is profile)))):
            state["blocked"], state["reason"] = True, "qualified-foreign-page-owner"
            return False
        # The same panel also receives low-byte halfword transactions during
        # its second initializer and clear; they have the same page grammar.
        if (profile.get("class_name") == "interleaved-page128-v1"
                and size == 2 and 0 <= value <= 255):
            size = 1
        if size != profile["access_width"] or not 0 <= value <= 255:
            self._lcd_odd_page_reject(state, "width-value-or-page-owner")
            return False
        prefix = profile.get("init_commands", ())
        position = state["init_position"]
        if ((profile.get("page_step") == -1 or
             profile.get("class_name") == "source-byte-paired-plane-page-v1")
                and address == command and prefix
                and value == prefix[0] and position == len(prefix)):
            state.update(acquired=False, init_position=0, icon=False,
                         high=None, column=None, argument=None)
            position = 0
        elif (profile.get("bits_per_pixel") == 2 and not profile.get("whole_rows_only") and address == command
              and self._lcd_page_data_count & 1):
            self._lcd_odd_page_reject(state, "incomplete-page-plane-pair")
            return False
        if position < len(prefix):
            if address != command or (prefix[position] is not None and value != prefix[position]):
                if position:
                    self._lcd_odd_page_reject(state, "init-command-sequence-mismatch")
                return False
            state["init_position"] += 1
        if not state["acquired"]:
            if address != command:
                return False
            self._lcd_odd_page_clear_proof()
            state["acquired"] = True
        if address == command:
            state["argument"] = None
            if (profile.get("bits_per_pixel") == 2 and 0 <= value < 16
                    and self._lcd_page_current >= 0 and self._lcd_page_column_high is not None
                    and not 0 <= ((self._lcd_page_column_high << 4) | value) - profile["column_bias"] < profile["width"]):
                self._lcd_odd_page_reject(state, "column-outside-source-viewport")
                return False
            if value == 0xB8 and profile["icon_page"] == 8:
                self._lcd_page_finish_transfer()
                self._lcd_page_current = -1
                self._lcd_page_column_ready = False
                self._lcd_page_data_count = 0
                state.update(icon=True, high=None, column=None)
                return True
            if state["icon"]:
                if 0x10 <= value <= 0x1F:
                    state.update(high=value & 15, column=None)
                    return True
                if value < 16 and state["high"] is not None:
                    state["column"] = state["high"] * 16 + value - profile["column_bias"]
                    return True
                state.update(icon=False, high=None, column=None)
            argument = profile.get("init_data_argument")
            if argument is not None and value == argument["command"]:
                state["argument"] = argument["value"]
            self._lcd_page_begin_command(address, size, value,
                                         byte_wide=True, source_profile=profile)
            return True
        if state["argument"] is not None:
            expected, state["argument"] = state["argument"], None
            if value != expected:
                self._lcd_odd_page_reject(state, "init-argument-mismatch")
            return True
        if state["icon"]:
            column = state["column"]
            if column is not None and 0 <= column < len(state["icon_ram"]):
                state["icon_ram"][column] = value
                state["column"] += 1
                state["icon_words"] += 1
            else:
                self._lcd_odd_page_reject(state, "icon-column-unaddressed-or-overflow")
            return True
        if (self._lcd_page_column_ready
                and not 0 <= self._lcd_page_column < profile.get("column_capacity", profile["width"])):
            self._lcd_odd_page_reject(state, "main-column-overflow")
            return False
        if profile.get("bits_per_pixel") == 2 and not self._lcd_page_column_ready:
            self._lcd_odd_page_reject(state, "data-without-page-column")
            return False
        self._lcd_page_feed_data(address, size, value)
        return True

    def odd_page_snapshot(self) -> dict[str, object]:
        state = getattr(self, "_lcd_odd_page_state", {})
        result = {"source_bound": state.get("profile") is not None,
                "rejected": state.get("rejected", False),
                "blocked": state.get("blocked", False),
                "reason": state.get("reason", "source-not-observed"),
                "icon_words": state.get("icon_words", 0),
                "icon_bytes": bytes(state.get("icon_ram", b"")),
                "main_raster": ((state["profile"]["width"], state["profile"]["height"])
                                if state.get("profile") else None),
                "optical_polarity": None}
        if (state.get("profile") or {}).get("bits_per_pixel") == 2:
            profile = state["profile"]
            result.update(logical_y_reverse=profile.get("logical_y_reverse", True),
                          logical_plane_weights=([1, 2] if profile.get("first_plane_low") else [2, 1]),
                          physical_calibration=None)
        return result

    def _lcd_observe_shifted_orientation(self, address: int, size: int,
                                         value: int) -> None:
        # shortcut: the shifted-pair grammar is specific to this controller;
        # extend admission when another bus encoding is verified.
        owner = self._lcd_raw_streams
        state = getattr(self, "_lcd_shifted_orientation", None)
        if state is None or state["owner"] is not owner:
            state = self._lcd_shifted_orientation = {
                "owner": owner, "prefix": 0, "eligible": False,
                "qualified": False, "command_zero": False, "mode": None,
                "ever_qualified": False,
                "natural_columns": False,
                "scan_zero": False, "scan_args": None, "scan_value": None,
                "window_x": (0, 175), "window_y": (0, 219),
                "partial": None, "partial_done": False, "cursor": (0, 0),
            }
        if (self.config.width, self.config.height) != (176, 220):
            state["eligible"] = state["qualified"] = False
            state["prefix"] = 0
            state["mode"] = None
            state["command_zero"] = False
            state["scan_zero"] = False
            state["scan_args"] = state["scan_value"] = None
            return
        # R01 is sent as a doubled index and two shifted eight-bit halves;
        # its SS bit controls the source-driver scan direction.
        if address == 0x02000000 and size == 2:
            if value == 0:
                state["scan_zero"], state["scan_args"] = True, None
            else:
                state["scan_args"] = [] if state["scan_zero"] and value == 2 else None
                state["scan_zero"] = False
        elif state["scan_args"] is not None:
            if address != 0x02000002 or size != 2 or not 0 <= value <= 0x1FE or value & 1:
                state["scan_args"] = None
            else:
                state["scan_args"].append(value >> 1)
                if len(state["scan_args"]) == 2:
                    high, low = state["scan_args"]
                    state["scan_value"] = high << 8 | low
                    state["scan_args"] = None
                    self._lcd_shifted_set_direction(state, bool(high & 1))
        else:
            state["scan_zero"] = False
        if address != 0x02000000 and state["command_zero"]:
            state["command_zero"] = False
        event = (address, size, value)
        position = state["prefix"]
        if position < len(_SHIFTED_ORIENTATION_PREFIX):
            if event == _SHIFTED_ORIENTATION_PREFIX[position]:
                position += 1
            else:
                position = int(event == _SHIFTED_ORIENTATION_PREFIX[0])
            state["prefix"] = position
            if position == len(_SHIFTED_ORIENTATION_PREFIX):
                state["eligible"] = True
                if state["scan_value"] is not None:
                    self._lcd_shifted_set_direction(state, bool(state["scan_value"] & 0x100))
                else:
                    # shortcut: retain the pre-init fallback until reset scanout is proven.
                    from msm5xxx_emulator.detection.registry import device_domain
                    image = getattr(self, 'image', b'')
                    state['natural_columns'] = device_domain('display.page_binding').natural_columns(
                        image, getattr(self, '_lcd_page_loaded_image', image))
        pending = state["mode"]
        if pending is not None:
            expected, values = pending
            if address != 0x02000002 or size != 2:
                state["mode"] = None
                state["eligible"] = state["qualified"] = False
                state["prefix"] = 0
                return
            values.append(value)
            if len(values) == 2:
                valid = tuple(values) == expected
                if state["qualified"] and expected == (None, None):
                    y, x = values
                    valid = not ((x | y) & 1) and x // 2 <= 175 and y // 2 <= 219
                    if valid:
                        state["cursor"] = (x // 2, y // 2)
                elif state["qualified"] and expected in ((0x15E, 0), (0x1B6, 0)):
                    limit = 175 if expected[0] == 0x15E else 219
                    high, low = values
                    valid = not ((high | low) & 1) and 0 <= low <= high <= 2 * limit
                    if valid:
                        key = "window_x" if limit == 175 else "window_y"
                        state[key] = (low // 2, high // 2)
                state["eligible"] = valid
                state["qualified"] = state["qualified"] and valid
                state["prefix"] = state["prefix"] if valid else 0
                state["mode"] = None
            return
        if not state["eligible"] and not state["qualified"]:
            return
        if address == 0x02000000:
            self._lcd_shifted_flush_window(state)
            state["partial"] = None
            state["partial_done"] = False
            if size != 2:
                state["eligible"] = state["qualified"] = False
                state["prefix"] = 0
                return
            if value == 0:
                state["command_zero"] = True
            else:
                paired = state["command_zero"]
                state["command_zero"] = False
                if paired and value == 0x44 and state["qualified"]:
                    port = (0x02000002, 2)
                    stream = self._lcd_raw_streams.get(port)
                    if stream is not None:
                        stream.clear()
                    self._lcd_raw_counts[port] = 0
                    segment = self._lcd_raw_segment_streams.get(port)
                    if segment is not None:
                        segment.clear()
                    self._lcd_raw_segment_counts[port] = 0
                if paired and value == 0x44 and state["qualified"]:
                    state["partial"] = []
                expected = {6: (0x24, 0x60), 0x88: (0x15E, 0),
                            0x8A: (0x1B6, 0), 0x42: (None, None)}.get(value)
                if expected is not None:
                    state["eligible"] = False
                    state["mode"] = (expected, []) if paired else None
                    if not paired:
                        state["qualified"] = False
                        state["prefix"] = 0

    def _lcd_shifted_flush_window(self, state: dict) -> None:
        words = state.get("partial")
        if not words or len(words) & 1:
            return
        pixels = self._lcd_decode_shifted_pair_rgb565(tuple(words), allow_blank=True)
        if pixels is None:
            return
        x0, x1 = state["window_x"]
        y0, y1 = state["window_y"]
        width, height = x1 - x0 + 1, y1 - y0 + 1
        x, y = state["cursor"]
        if not (x0 <= x <= x1 and y0 <= y <= y1):
            return
        start = (y - y0) * width + x - x0
        for index, pixel in enumerate(pixels):
            row, column = divmod((start + index) % (width * height), width)
            x = x0 + column
            if not state["natural_columns"]:
                x = 175 - x
            self._pixel((y0 + row) * 176 + x, pixel)
        position = (start + len(pixels)) % (width * height)
        row, column = divmod(position, width)
        state["cursor"] = (x0 + column, y0 + row)
        self._lcd_protocol = "shifted-pair-fifo-rgb565"
        self._publish_frame()

    def _lcd_shifted_window_data(self, address: int, size: int, value: int) -> bool:
        state = getattr(self, "_lcd_shifted_orientation", None)
        if (not state or address != 0x02000002 or size != 2
                or getattr(self.config, "display_geometry_source", None) != "runtime:shifted-pair-fifo-rgb565"
                or self._lcd_raw_port != (address, size)):
            return False
        words = state.get("partial")
        if words is None:
            return bool(state.get("partial_done"))
        x0, x1 = state["window_x"]
        y0, y1 = state["window_y"]
        width, height = x1 - x0 + 1, y1 - y0 + 1
        words.append(value & 0xffff)
        if len(words) == 2 * width * height:
            self._lcd_shifted_flush_window(state)
            state["partial"] = []
        return True

    def shifted_orientation_snapshot(self) -> dict[str, object]:
        state = getattr(self, "_lcd_shifted_orientation", {})
        qualified = bool(state.get("qualified") and state.get("eligible"))
        return {"qualified": qualified,
                "reason": "temporary-ordered-shifted-pair-scanout" if qualified
                          else "ordered-scanout-grammar-unqualified"}

    def _lcd_publish_shifted_pixels(self, decoded: list[int],
                                    port: tuple[int, int]) -> None:
        state = getattr(self, "_lcd_shifted_orientation", None)
        reverse = bool(state and state["eligible"] and port == (0x02000002, 2)
                       and (self.config.width, self.config.height) == (176, 220)
                       and len(decoded) == 176 * 220)
        if reverse:
            state["qualified"] = True
            state["ever_qualified"] = True
        for index, pixel in enumerate(decoded):
            destination = index
            if reverse and not state["natural_columns"]:
                y, x = divmod(index, 176)
                destination = y * 176 + 175 - x
            self._pixel(destination, pixel)

    @staticmethod
    def _lcd_decode_shifted_pair_rgb565(
            values: tuple[int, ...], *, allow_blank: bool = False,
    ) -> list[int] | None:
        """Decode a full stream only when every shifted pair is exact."""
        if len(values) & 1 or (not allow_blank and not any(values)):
            return None
        pixels = []
        for first, second in zip(values[::2], values[1::2]):
            pixel = (second >> 1) | ((first & 0x100) << 7)
            expected_first = (
                ((pixel >> 8) & 0x7) | ((pixel >> 7) & 0x1F0)
            )
            if (first != expected_first
                    or second != (pixel << 1) & 0xFFFF):
                return None
            pixels.append(pixel)
        return pixels

    def _lcd_page_set_geometry(self) -> None:
        """Adopt a geometry proved by a byte-wide page-controller scan."""
        if (not self._lcd_page_qualified or not self._lcd_page_width
                or not self._lcd_page_height):
            return
        target = (self._lcd_page_width, self._lcd_page_height)
        changed = target != (self.config.width, self.config.height)
        if changed:
            # A 128-pixel-high panel identifies itself by reaching page B8
            # during its blank first scan, before we have published pixels.
            # Preserve an already visible frame rather than guessing its
            # geometry during a later rectangle update.
            self._set_display_geometry(
                *target, source=f"runtime:page-{self._lcd_page_bits_per_pixel}bpp",
                force=self.frame_sequence == 0,
            )
        if (target == (self.config.width, self.config.height)
                and (changed or not self._lcd_page_geometry_rendered)):
            self._lcd_page_geometry_rendered = True
            if self._lcd_page_render_all():
                self._lcd_protocol = f"page-{self._lcd_page_bits_per_pixel}bpp"
                self._publish_frame()

    @staticmethod
    def _lcd_page_layout(row_bytes: int,
                         width_hint: int | None) -> tuple[int, int]:
        """Separate physical columns from interleaved page bitplanes."""
        if (width_hint is not None and row_bytes % width_hint == 0
                and row_bytes // width_hint in (1, 2)):
            return width_hint, row_bytes // width_hint
        return row_bytes, 1

    def _lcd_page_render_column(self, page: int, column: int) -> bool:
        """Render one physical column from one or two interleaved bitplanes."""
        if not (0 <= page < self.config.height // 8
                and 0 <= column < self.config.width):
            return False
        bits_per_pixel = self._lcd_page_bits_per_pixel
        raw = page * 256 + column * bits_per_pixel
        ram = self._lcd_page_ram
        if raw + bits_per_pixel > len(ram):
            return False
        if bits_per_pixel not in (1, 2):
            planes = ram[raw:raw + bits_per_pixel]
            changed = False
            for bit in range(8):
                offset = ((page * 8 + bit) * self.config.width + column) * 3
                before = self.framebuffer[offset:offset + 3]
                level = 0
                for plane_index, value in enumerate(planes):
                    level |= ((value >> bit) & 1) << (
                        bits_per_pixel - plane_index - 1
                    )
                shade = level * 255 // ((1 << bits_per_pixel) - 1)
                self.framebuffer[offset:offset + 3] = bytes((shade,) * 3)
                changed |= before != self.framebuffer[offset:offset + 3]
            return changed
        first = ram[raw]
        second = ram[raw + 1] if bits_per_pixel == 2 else 0
        cache = getattr(self, "_lcd_page_shade_cache", None)
        if cache is None:
            cache = self._lcd_page_shade_cache = {}
        profile = getattr(self, "_lcd_page_source_profile", None)
        first_low = bool(profile and profile.get("first_plane_low"))
        key = bits_per_pixel << 17 | int(first_low) << 16 | second << 8 | first
        shades = cache.get(key)
        if shades is None:
            if bits_per_pixel == 1:
                shades = bytes(
                    ((first >> bit) & 1) * 255 for bit in range(8)
                )
            else:
                shades = bytes(
                    ((((second >> bit) & 1) << 1 | ((first >> bit) & 1))
                     if first_low else
                     (((first >> bit) & 1) << 1 | ((second >> bit) & 1))) * 85
                    for bit in range(8)
                )
            # ponytail: bounded glyph cache; raise only if high-entropy page
            # panels are measured to benefit from a larger working set.
            if len(cache) < 1024:
                cache[key] = shades
        framebuffer = self.framebuffer
        width = self.config.width
        profile = getattr(self, "_lcd_page_source_profile", None)
        if profile and profile.get("logical_y_reverse") is True:
            page = self.config.height // 8 - 1 - page
            shades = shades[::-1]
        offset = (page * 8 * width + column) * 3
        stride = width * 3
        end = offset + stride * 8
        changed = (
            framebuffer[offset:end:stride] != shades
            or framebuffer[offset + 1:end:stride] != shades
            or framebuffer[offset + 2:end:stride] != shades
        )
        framebuffer[offset:end:stride] = shades
        framebuffer[offset + 1:end:stride] = shades
        framebuffer[offset + 2:end:stride] = shades
        return changed

    def _lcd_page_render_current(self) -> bool:
        """Apply the current page transfer after its protocol is validated."""
        if (not self._lcd_page_qualified or self._lcd_page_current < 0
                or not self._lcd_page_data_count):
            return False
        self._lcd_page_set_geometry()
        if (self.config.width, self.config.height) != (
                self._lcd_page_width, self._lcd_page_height):
            return False
        native = getattr(self, "_lcd_native_page_row", None)
        self._lcd_native_page_row = None
        if native is not None:
            page, width, height, count, pixels, changed = native
            if (page == self._lcd_page_current
                    and (width, height) == (self.config.width, self.config.height)
                    and count == self._lcd_page_data_count):
                start = page * width * 24
                # Another aperture may have touched these pixels since the
                # native run. Publication compares at the original flush.
                changed = self.framebuffer[start:start + len(pixels)] != pixels
                self.framebuffer[start:start + len(pixels)] = pixels
                return changed
        changed = False
        for column in range(self._lcd_page_width):
            changed |= self._lcd_page_render_column(self._lcd_page_current, column)
        return changed

    def _lcd_page_render_all(self) -> bool:
        """Restore page RAM after the first controller-proven geometry change."""
        if (self.config.width, self.config.height) != (
                self._lcd_page_width, self._lcd_page_height):
            return False
        changed = False
        for page in range(self._lcd_page_height // 8):
            for column in range(self._lcd_page_width):
                changed |= self._lcd_page_render_column(page, column)
        return changed

    def _lcd_page_flush_current(self) -> None:
        """Publish a validated partial page without treating a chunk as a row end."""
        panel = getattr(self, "_lcd_secondary_panel", None)
        if panel is not None:
            with self._display_lock:
                if panel.rejection is None:
                    panel.flush()
        if not self._lcd_page_dirty:
            return
        profile = getattr(self, "_lcd_page_source_profile", None)
        if profile and profile.get("whole_rows_only") and self._lcd_page_data_count != profile["init_row_bytes"]:
            return
        if profile and profile.get("bits_per_pixel") == 2 and self._lcd_page_data_count & 1:
            return
        changed = self._lcd_page_render_current()
        self._lcd_page_dirty = False
        if changed:
            self._lcd_protocol = f"page-{self._lcd_page_bits_per_pixel}bpp"
            self._publish_frame()

    def _lcd_page_finish_transfer(self) -> None:
        """Close a page transfer when firmware selects the next command."""
        page = self._lcd_page_current
        count = self._lcd_page_data_count
        if page < 0:
            self._lcd_page_data_count = 0
            self._lcd_page_dirty = False
            return
        profile = getattr(self, "_lcd_page_source_profile", None)
        if profile and profile.get("whole_rows_only") and count != profile["init_row_bytes"]:
            self._lcd_page_data_count = 0
            self._lcd_page_dirty = False
            return
        whole_row = (self._lcd_page_start_column == 0 and (count in (128, 256) or
            (profile and profile.get("class_name") == "source-byte-paired-plane-page-v1"
             and count == profile.get("init_row_bytes") == 240)))
        profile = getattr(self, "_lcd_page_source_profile", None)
        step = profile.get("page_step", 1) if profile else 1
        if whole_row:
            if not self._lcd_page_row_bytes:
                self._lcd_page_row_bytes = count
                profile = getattr(self, "_lcd_page_source_profile", None)
                (self._lcd_page_width,
                 self._lcd_page_bits_per_pixel) = (
                    (profile["width"], profile.get("bits_per_pixel", 1)) if profile
                    else self._lcd_page_layout(count, self._lcd_page_width_hint)
                )
                self._lcd_page_candidate_rows = 1
            elif (count == self._lcd_page_row_bytes
                  and page == self._lcd_page_last_finished + step):
                self._lcd_page_candidate_rows += 1
            elif count == self._lcd_page_row_bytes:
                self._lcd_page_candidate_rows = 1
            elif not self._lcd_page_qualified:
                self._lcd_page_row_bytes = count
                profile = getattr(self, "_lcd_page_source_profile", None)
                (self._lcd_page_width,
                 self._lcd_page_bits_per_pixel) = (
                    (profile["width"], profile.get("bits_per_pixel", 1)) if profile
                    else self._lcd_page_layout(count, self._lcd_page_width_hint)
                )
                self._lcd_page_candidate_rows = 1
            self._lcd_page_last_finished = page
            profile = getattr(self, "_lcd_page_source_profile", None)
            required = profile.get("required_pages", 8) if profile else 2
            if self._lcd_page_candidate_rows >= required:
                self._lcd_page_qualified = True
        elif count and not self._lcd_page_qualified:
            self._lcd_page_candidate_rows = 0
        self._lcd_page_flush_current()

    def _lcd_page_begin_command(self, address: int, size: int, value: int,
                                *, byte_wide: bool = False,
                                source_profile: dict | None = None) -> bool:
        """Recognise a page-LCD command grammar on its command port."""
        owner = getattr(self, "_lcd_page_source_profile", None)
        if self._lcd_page_qualified and owner and address != owner["command_port"]:
            return False
        if (size not in (1, 2) or (size == 2 and value > 0xFF)
                or (byte_wide and size != 1)):
            return False
        command = value & 0xFF
        if 0xB0 <= command <= 0xBF:
            self._lcd_page_finish_transfer()
            page = command & 0x0F
            self._lcd_page_source_profile = source_profile
            if source_profile is not None:
                if page not in source_profile["main_pages"]:
                    self._lcd_page_current = -1
                    self._lcd_page_column_ready = False
                    return False
                self._lcd_page_width_hint = source_profile["width"]
                self._lcd_page_height = source_profile["height"]
            self._lcd_page_current = page
            self._lcd_page_port = address
            self._lcd_page_column_high = None
            self._lcd_page_column_ready = False
            self._lcd_page_column = 0
            self._lcd_page_start_column = 0
            self._lcd_page_data_count = 0
            self._lcd_page_seen.add(page)
            if source_profile is None and page >= 8:
                self._lcd_page_height = 128
            elif (page == 0 and not self._lcd_page_height
                  and all(index in self._lcd_page_seen for index in range(8))):
                # A B0 restart after B0..B7 is a complete 64-pixel page scan.
                self._lcd_page_height = 64
            self._lcd_page_set_geometry()
            return True
        if (self._lcd_page_current < 0 or self._lcd_page_port != address):
            return False
        if 0x10 <= command <= 0x1F:
            if byte_wide and source_profile is None and command != 0x10:
                self._lcd_page_finish_transfer()
                self._lcd_page_current = -1
                self._lcd_page_port = None
                self._lcd_page_column_high = None
                self._lcd_page_column_ready = False
                return False
            self._lcd_page_finish_transfer()
            self._lcd_page_data_count = 0
            self._lcd_page_column_high = command & 0x0F
            self._lcd_page_column_ready = False
            return True
        if 0x00 <= command <= 0x0F and self._lcd_page_column_high is not None:
            if byte_wide and source_profile is None and (command or self._lcd_page_column_high):
                self._lcd_page_finish_transfer()
                self._lcd_page_current = -1
                self._lcd_page_port = None
                self._lcd_page_column_high = None
                self._lcd_page_column_ready = False
                return False
            self._lcd_page_finish_transfer()
            self._lcd_page_start_column = (
                self._lcd_page_column_high << 4 | command & 0x0F
            )
            if source_profile is not None:
                self._lcd_page_start_column -= source_profile["column_bias"]
                if not 0 <= self._lcd_page_start_column < source_profile["width"]:
                    self._lcd_page_column_ready = False
                    return False
            self._lcd_page_column = self._lcd_page_start_column * (
                self._lcd_page_bits_per_pixel if self._lcd_page_qualified else 1
            )
            self._lcd_page_data_count = 0
            self._lcd_page_column_ready = True
            return True
        # A different command ends a page span; do not let its future data
        # bytes be mistaken for a continuation of the previous column run.
        self._lcd_page_finish_transfer()
        self._lcd_page_data_count = 0
        self._lcd_page_column_high = None
        self._lcd_page_column_ready = False
        if byte_wide:
            self._lcd_page_current = -1
            self._lcd_page_port = None
        return False

    def _lcd_page_feed_data(self, address: int, size: int, value: int) -> bool:
        """Record page-RAM data and consume it once the grammar is proven."""
        self._lcd_native_page_row = None
        profile = getattr(self, "_lcd_page_source_profile", None)
        data_port = profile["data_port"] if profile else (
            self._lcd_page_port + 4 if self._lcd_page_port is not None else None)
        if (self._lcd_page_port is None
                or address != data_port
                or size not in (1, 2)
                or (size == 2 and value > 0xFF)
                or (self._lcd_page_port == 0x02000000 and size != 1
                    and not self._lcd_page_qualified)
                or self._lcd_page_current < 0
                or not self._lcd_page_column_ready):
            return False
        column = self._lcd_page_column
        if profile and profile.get("whole_rows_only"):
            # Main driver always sends 128 paired columns. The shared-port
            # secondary controller sends 84-byte rows. Commit only a proved
            # complete main row; unrelated sub-panel bytes cannot change it.
            if not self._lcd_page_data_count:
                self._lcd_page_pending_row = bytearray()
            self._lcd_page_pending_row.append(value & 0xff)
            self._lcd_page_column += 1
            self._lcd_page_data_count += 1
            if self._lcd_page_start_column == 0 and self._lcd_page_data_count == profile["init_row_bytes"]:
                start = self._lcd_page_current * 256
                self._lcd_page_ram[start:start+256] = self._lcd_page_pending_row
                self._lcd_page_dirty = True
            return True
        if 0 <= column < (profile.get("column_capacity", profile["width"]) if profile else 256):
            self._lcd_page_ram[self._lcd_page_current * 256 + column] = value & 0xFF
            self._lcd_page_dirty = True
        self._lcd_page_column += 1
        self._lcd_page_data_count += 1
        if (profile and profile.get("init_row_bytes") == self._lcd_page_data_count
                and self._lcd_page_current == profile["main_pages"][-1]
                and self._lcd_page_last_finished == self._lcd_page_current - profile.get("page_step", 1)
                and self._lcd_page_candidate_rows + 1 >= profile["required_pages"]):
            self._lcd_page_qualified = True
        return self._lcd_page_qualified

    def _lcd_lowbyte_page_reset(self, *, replay: bool) -> None:
        """Discard a failed sidecar only after restoring its raw FIFO words."""
        words = self._lcd_lowbyte_page_words
        self._lcd_lowbyte_page_stage = ""
        self._lcd_lowbyte_page_page = -1
        self._lcd_lowbyte_page_last = -1
        self._lcd_lowbyte_page_high = -1
        self._lcd_lowbyte_page_rows = 0
        self._lcd_lowbyte_page_words = []
        if replay:
            for word in words:
                self._capture_raw_lcd_stream(
                    0x02000004, 2, word, lowbyte_page_sidecar=False
                )

    def _lcd_lowbyte_page_event(self, address: int, size: int, value: int) -> None:
        """Track a strict sidecar candidate without changing normal routing."""
        stage = self._lcd_lowbyte_page_stage
        data = (address == 0x02000004 and size == 2 and 0 <= value <= 0xFF)
        if stage == "data" and data:
            return
        command = (value if address == 0x02000000 and size == 1
                   and 0 <= value <= 0xFF else None)
        if stage == "high" and command is not None and 0x10 <= command <= 0x1F:
            self._lcd_lowbyte_page_high = command & 0x0F
            self._lcd_lowbyte_page_stage = "low"
            return
        if stage == "low" and command is not None and 0 <= command <= 0x0F:
            if (self._lcd_lowbyte_page_high << 4 | command) == 4:
                self._lcd_lowbyte_page_stage = "data"
                return
        if (stage == "next" and command is not None and 0xB0 <= command <= 0xB7
                and (command & 0x0F) == self._lcd_lowbyte_page_last + 1):
            self._lcd_lowbyte_page_page = command & 0x0F
            self._lcd_lowbyte_page_stage = "high"
            return
        if stage:
            self._lcd_lowbyte_page_reset(replay=True)
        if command is not None and 0xB0 <= command <= 0xB7:
            self._lcd_lowbyte_page_page = command & 0x0F
            self._lcd_lowbyte_page_stage = "high"

    def _lcd_lowbyte_page_raw_word(self, address: int, size: int, value: int) -> bool:
        """Buffer one strict candidate word; suppress only after two rows."""
        if (self._lcd_lowbyte_page_stage != "data" or address != 0x02000004
                or size != 2 or not 0 <= value <= 0xFF):
            return False
        self._lcd_lowbyte_page_words.append(value)
        if len(self._lcd_lowbyte_page_words) % 96:
            return True
        self._lcd_lowbyte_page_last = self._lcd_lowbyte_page_page
        self._lcd_lowbyte_page_rows = min(2, self._lcd_lowbyte_page_rows + 1)
        self._lcd_lowbyte_page_stage = "next"
        if self._lcd_lowbyte_page_rows == 2:
            self._lcd_lowbyte_page_words.clear()
        return True

    def _lcd_packed_window_observe(self, address: int, size: int, value: int) -> None:
        """Observe the bounded full-window split18 transfer before raw capture."""
        if getattr(self, "_lcd_packed_window_streams", None) is not self._lcd_raw_streams:
            self._lcd_packed_window_streams = self._lcd_raw_streams
            self._lcd_packed_window_stage = 0
            self._lcd_packed_window_armed = False
            self._lcd_packed_window_reject = "reset"
            self._lcd_packed_rect = None
            self._lcd_packed_rect_words = []
        if (address, size) == (0x02800080, 2) and self._lcd_packed_window_armed:
            return
        if (address, size) == (0x02800080, 2) and self._lcd_packed_rect is not None:
            return
        self._lcd_packed_rect_observe(address, size, value)
        prefix = (0x0200, 0x0300, 0x0477, 0x059F, 0x0D00, 0x0E00)
        stage = self._lcd_packed_window_stage
        self._lcd_packed_window_armed = False
        if ((address, size) == (0x02800000, 2)
                and value == prefix[stage]):
            stage += 1
            if stage == len(prefix) and self._lcd_packed_rect is not None:
                stage = 0
            elif stage == len(prefix):
                stage = 0
                self._lcd_packed_window_armed = True
                self._lcd_packed_window_reject = None
                port = (0x02800080, 2)
                self._lcd_raw_streams.pop(port, None)
                self._lcd_raw_counts[port] = 0
            self._lcd_packed_window_stage = stage
            return
        self._lcd_packed_window_stage = int(
            (address, size, value) == (0x02800000, 2, prefix[0])
        )
        self._lcd_packed_window_reject = "window-or-interrupted"

    def _lcd_packed_rect_observe(self, address: int, size: int, value: int) -> None:
        """Arm a window once a full frame proved the panel.

        The commands carry X0, Y0, X1, Y1, the colour mode (0 for RGB666 in
        two halfwords, 1 for RGB565 in one) and the memory write.
        """
        words = self._lcd_packed_rect_words
        if self._lcd_packed_rect is not None:
            # An abandoned window leaves pixels behind.
            words.clear()
            self._lcd_packed_rect = None
        if ((address, size) != (0x02800000, 2)
                or value >> 8 != (0x02, 0x03, 0x04, 0x05, 0x0D, 0x0E)[len(words)]):
            words.clear()
            if (address, size, value >> 8) != (0x02800000, 2, 0x02):
                return
        words.append(value & 0xFF)
        if len(words) < 6:
            return
        x0, y0, x1, y1, mode, start = words
        words.clear()
        if (getattr(self.config, "display_geometry_source", None) == "runtime:packed-fifo-rgb666"
                and self._lcd_raw_port == (0x02800080, 2) and mode <= 1 and start == 0
                and x0 <= x1 < 120 and y0 <= y1 < 160):
            self._lcd_packed_rect = (x0, y0, x1, y1, 2 - mode)

    def _lcd_packed_rect_data(self, value: int) -> None:
        """Draw the armed window once its last pixel arrives."""
        x0, y0, x1, y1, halfwords = self._lcd_packed_rect
        words = self._lcd_packed_rect_words
        words.append(value & 0xFFFF)
        width = x1 - x0 + 1
        if len(words) < halfwords * width * (y1 - y0 + 1):
            return
        if halfwords == 1:
            for index, pixel in enumerate(words):
                self._pixel((y0 + index // width) * 120 + x0 + index % width, pixel)
            self._lcd_protocol = "packed-fifo-rgb565"
            self._publish_frame()
        elif not any(high & ~3 for high in words[::2]):
            pixels = bytearray()
            for high, low in zip(words[::2], words[1::2]):
                pixels += bytes((_RGB6[(high << 4 | low >> 12) & 0x3F], _RGB6[low >> 6 & 0x3F], _RGB6[low & 0x3F]))
            for row in range(y0, y1 + 1):
                source, output = (row - y0) * width * 3, (row * 120 + x0) * 3
                self.framebuffer[output:output + width * 3] = pixels[source:source + width * 3]
            self._lcd_protocol = "packed-fifo-rgb666"
            self._publish_frame()
        words.clear()
        self._lcd_packed_rect = None

    def _lcd_packed_window_telemetry(self) -> dict:
        return {"stage": getattr(self, "_lcd_packed_window_stage", 0),
                "armed": getattr(self, "_lcd_packed_window_armed", False),
                "reject": getattr(self, "_lcd_packed_window_reject", None)}

    def _capture_raw_lcd_stream(self, address: int, size: int, value: int,
                                *, lowbyte_page_sidecar: bool = True) -> None:
        """Render a proven full FIFO stream from an otherwise unknown LCD port.

        Older handsets move RGB565 pixels through board-specific addresses in
        the 0x02000000 LCD aperture.  Their controller programming is still
        firmware-owned, so this fallback deliberately does *not* invent a
        command response: it merely exposes a full, sustained pixel-sized
        write stream after it has happened.  The ordinary command decoders
        take precedence and therefore remain lossless for known panels.
        """
        # Once the source-bound main panel drew a frame, other ports belong to a second LCD.
        if getattr(self._lcd_b0_source_page, 'owns_primary', False):
            return
        if (lowbyte_page_sidecar
                and self._lcd_lowbyte_page_raw_word(address, size, value)):
            return
        if size != 2 or not (
                0x02000000 <= address < 0x02001000
                or address in (0x02800004, 0x0280000C)
                or 0x02800020 <= address < 0x02801000):
            return
        # 0x020000FA is the packed LG stream handled above.  Capturing its
        # halfwords again would desynchronise the already validated decoder.
        if address == 0x020000FA:
            return
        if self._lcd_shifted_window_data(address, size, value):
            return
        pixels = self.config.width * self.config.height
        if pixels <= 0:
            return
        port = (address, size)
        source = getattr(
            self.config, "display_geometry_source", "external-config"
        )
        shifted_pair_qualified = (
            source == "runtime:shifted-pair-fifo-rgb565"
            and (self.config.width, self.config.height) == (176, 220)
            and self._lcd_raw_port == port
        )
        shifted_pair_candidate = (
            0x02000000 <= address < 0x02001000
            and (self.config.width, self.config.height) == (176, 220)
            and (source == "auto-default" or shifted_pair_qualified)
        )
        packed_window = (getattr(self, "_lcd_packed_window_streams", None)
                     is self._lcd_raw_streams
                     and getattr(self, "_lcd_packed_window_armed", False))
        stream = self._lcd_raw_streams.get(port)
        if stream is None:
            if len(self._lcd_raw_streams) >= _RAW_LCD_STREAM_PORT_LIMIT:
                victim = next((candidate for candidate in self._lcd_raw_streams
                               if candidate != self._lcd_raw_port), None)
                if victim is None:
                    return
                self._lcd_raw_streams.pop(victim, None)
                self._lcd_raw_counts.pop(victim, None)
                self._lcd_raw_frames.pop(victim, None)
                self._lcd_raw_segment_streams.pop(victim, None)
                self._lcd_raw_segment_counts.pop(victim, None)
            stream = deque(maxlen=(2 * pixels if shifted_pair_candidate
                                  or (port == (0x02800080, 2) and packed_window) else pixels))
            self._lcd_raw_streams[port] = stream
        stream.append(value & 0xFFFF)
        self._lcd_raw_counts[port] += 1
        # X800-class boards use +2 as a raw RGB565 FIFO.  Preserve each
        # command-delimited transfer separately so an exact 128x160 raster
        # cannot be obscured by later short register/rectangle writes.
        if port == (0x02000002, 2):
            segment = self._lcd_raw_segment_streams.get(port)
            if segment is None:
                segment = deque(maxlen=2 * 176 * 220)
                self._lcd_raw_segment_streams[port] = segment
            segment.append(value & 0xFFFF)
            self._lcd_raw_segment_counts[port] += 1
            if source == "runtime:raw-fifo-120x160":
                # Commands delimit this scanout. A rolling count would shift
                # every later frame after one incomplete transfer.
                return
        count = self._lcd_raw_counts[port]
        packed_source = source == "runtime:packed-fifo-rgb666"
        if packed_source and port == (0x02800080, 2) and self._lcd_packed_rect is not None:
            self._lcd_packed_rect_data(value)
            return
        if packed_source and (port != self._lcd_raw_port
                              or (port == (0x02800080, 2) and not packed_window)):
            return
        commands = tuple(self._lcd_recent_commands)
        if (port == (0x02000004, 2) and count == 96
                and len(commands) >= 3 and 0xB0 <= commands[-3] <= 0xB7
                and commands[-2:] == (0x12, 0x00)
                and not any(pixel > 0xFF for pixel in stream)):
            # X150 sends 96 low-byte page words after this exact grammar.
            # They are not fragments of a rolling RGB565 raster.
            stream.clear()
            self._lcd_raw_counts[port] = 0
            return
        if (port == (0x02800004, 2) and len(commands) >= 6
                and commands[-6] == 0x43 and commands[-3] == 0x42):
            x0, x1 = commands[-5:-3]
            y0, y1 = commands[-2:]
            width, height = x1 - x0 + 1, y1 - y0 + 1
            expected = width * height
            if width > 0 and height > 0 and count == expected:
                geometry = self._lcd_full_window_geometry(
                    [x0, x1], [y0, y1]
                )
                source = getattr(
                    self.config, "display_geometry_source", "external-config"
                )
                if (geometry is not None
                        and (geometry == (self.config.width, self.config.height)
                             or source == "auto-default")):
                    self._set_display_geometry(
                        *geometry, source="runtime:window-fifo"
                    )
                    self._lcd_028_window_fifo_qualified = (
                        geometry == (self.config.width, self.config.height)
                    )
                if (self._lcd_028_window_fifo_qualified
                        and x1 < self.config.width
                        and y1 < self.config.height):
                    for index, pixel in enumerate(stream):
                        x = x0 + index % width
                        y = y0 + index // width
                        self._pixel(y * self.config.width + x, pixel)
                    self._lcd_raw_frames[port] += 1
                    self._lcd_raw_port = port
                    self._lcd_protocol = "window-fifo-rgb565"
                    self._publish_frame()
                    stream.clear()
                    self._lcd_raw_counts[port] = 0
                    return
        # A 128x160 RGB565 scanout is common on the unknown-name Samsung/KTF
        # dumps.  When an otherwise unclassified +4 FIFO reaches *exactly*
        # that full raster before the generic 176x220 threshold, it is stronger
        # evidence than the filename fallback.  Known model geometry is left
        # untouched, as a 128x160 transfer can also be a rectangle update.
        if shifted_pair_candidate:
            words = 2 * pixels
            if shifted_pair_qualified and count < words:
                return
            if count in (pixels, words):
                values = tuple(stream)
                decoded = self._lcd_decode_shifted_pair_rgb565(
                    values, allow_blank=shifted_pair_qualified
                ) if len(values) == count else None
                if decoded is not None and count == pixels:
                    return
                if decoded is not None:
                    self._set_display_geometry(
                        176, 220, source="runtime:shifted-pair-fifo-rgb565"
                    )
                    self._lcd_publish_shifted_pixels(decoded, port)
                    self._lcd_raw_frames[port] += 1
                    self._lcd_raw_port = port
                    self._lcd_protocol = "shifted-pair-fifo-rgb565"
                    self._lcd_expected = 0
                    self._lcd_streamed = 0
                    self._publish_frame()
                    segment = self._lcd_raw_segment_streams.get(port)
                    if segment is not None:
                        segment.clear()
                    self._lcd_raw_segment_counts[port] = 0
                    stream.clear()
                    self._lcd_raw_counts[port] = 0
                    return
                if shifted_pair_qualified:
                    stream.clear()
                    self._lcd_raw_counts[port] = 0
                    return
                # Preserve the generic RGB565 path after a near miss.
                stream = deque(values[-pixels:], maxlen=pixels)
                self._lcd_raw_streams[port] = stream
        paired_qualified = (
            source == "runtime:paired-fifo-rgb565"
            and (self.config.width, self.config.height) == (120, 160)
            and self._lcd_raw_port == port
        )
        if paired_qualified and port == (0x02000080, 2):
            if count < 2 * 120 * 160:
                return
            if count == 2 * 120 * 160:
                values = tuple(stream)
                paired = len(values) == 2 * 120 * 160 and any(values)
                if paired:
                    for index in range(0, len(values), 2):
                        first, second = values[index], values[index + 1]
                        if (first & 0x0400 or second & 1
                                or (first & 0x03FF)
                                != (second >> 2 & 0x03FF)):
                            paired = False
                            break
                if paired:
                    for index in range(0, len(values), 2):
                        first, second = values[index], values[index + 1]
                        self._pixel(
                            index // 2,
                            (first & 0xF800) | (second >> 1 & 0x07FF),
                        )
                    self._lcd_raw_frames[port] += 1
                    self._lcd_raw_port = port
                    self._lcd_protocol = "paired-fifo-rgb565"
                    self._publish_frame()
                stream.clear()
                self._lcd_raw_counts[port] = 0
                return
        packed_rgb666_qualified = (
            source == "runtime:packed-fifo-rgb666"
            and self._lcd_raw_port == port
            and (self.config.width, self.config.height) == (120, 160)
        )
        # This FIFO stays two-halfword RGB666 after its first full frame.
        # Hold the complete pair stream so the generic RGB565 fallback cannot
        # publish each 19,200-word half as a separate corrupted frame.
        if ((port == (0x02000080, 2)
                 or (port == (0x02800080, 2) and packed_window))
                and ((self.frame_sequence == 0 and source == "auto-default")
                     or packed_rgb666_qualified)):
            if (packed_rgb666_qualified or port == (0x02800080, 2)) and count < 2 * 120 * 160:
                return
            if count == 2 * 120 * 160:
                values = tuple(stream)
                packed_rgb666 = (
                    len(values) == 2 * 120 * 160
                    and (packed_rgb666_qualified or any(values))
                    and all(not (first & ~0x3) for first in values[::2])
                )
                if port == (0x02800080, 2):
                    self._lcd_packed_window_armed = False
                    self._lcd_packed_window_reject = (
                        None if packed_rgb666 else "packed-shape"
                    )
                if packed_rgb666:
                    if not packed_rgb666_qualified:
                        self._set_display_geometry(
                            120, 160, source="runtime:packed-fifo-rgb666"
                        )
                    framebuffer = self.framebuffer
                    for offset in range(0, len(values), 2):
                        pixel = values[offset] << 16 | values[offset + 1]
                        output = offset // 2 * 3
                        framebuffer[output] = (pixel >> 12 & 0x3F) * 255 // 63
                        framebuffer[output + 1] = (
                            (pixel >> 6 & 0x3F) * 255 // 63
                        )
                        framebuffer[output + 2] = (pixel & 0x3F) * 255 // 63
                    self._lcd_raw_frames[port] += 1
                    self._lcd_raw_port = port
                    self._lcd_protocol = "packed-fifo-rgb666"
                    self._publish_frame()
                    stream.clear()
                    # Initial geometry promotion clears these dictionaries.
                    self._lcd_raw_streams[port] = stream
                    self._lcd_raw_counts[port] = 0
                    return
                if packed_rgb666_qualified:
                    stream.clear()
                    self._lcd_raw_counts[port] = 0
                    return
        if self.frame_sequence == 0:
            # Some boards split one RGB565 pixel into two adjacent halfwords:
            # the first retains red and the upper ten low-color bits, and the
            # second is the original word shifted left once.  Require every
            # pair before replacing the ordinary 160x240 raw-FIFO fallback.
            if (getattr(self.config, "display_geometry_source", "external-config")
                    == "auto-default"
                    and port == (0x02000080, 2)
                    and count == 2 * 120 * 160):
                values = tuple(stream)
                paired = len(values) == 2 * 120 * 160 and any(values)
                if paired:
                    for index in range(0, len(values), 2):
                        first, second = values[index], values[index + 1]
                        if (first & 0x0400 or second & 1
                                or (first & 0x03FF) != (second >> 2 & 0x03FF)):
                            paired = False
                            break
                if paired:
                    self._set_display_geometry(
                        120, 160, source="runtime:paired-fifo-rgb565"
                    )
                    for index in range(0, len(values), 2):
                        first, second = values[index], values[index + 1]
                        self._pixel(
                            index // 2,
                            (first & 0xF800) | (second >> 1 & 0x07FF),
                        )
                    self._lcd_raw_frames[port] += 1
                    self._lcd_raw_port = port
                    self._lcd_protocol = "paired-fifo-rgb565"
                    self._publish_frame()
                    stream.clear()
                    # Geometry promotion clears the raw dictionaries. Keep
                    # this proven port and its full-pair capacity for frame 2+.
                    self._lcd_raw_streams[port] = stream
                    self._lcd_raw_counts[port] = 0
                    return
            if (getattr(self.config, "display_geometry_source", "external-config")
                    == "auto-default"
                    and address in (0x02000004, 0x02800004, 0x02C00004)
                    and count == 128 * 160):
                self._set_display_geometry(
                    128, 160, source="runtime:raw-fifo"
                )
            # The KP8500/LP2400-style FIFO has a fixed 160x240 transfer at
            # an otherwise unused LCD aperture.  Its exact 38,400-pixel run
            # is sufficient proof of panel size before publishing a frame.
            elif (getattr(self.config, "display_geometry_source", "external-config")
                  == "auto-default"
                  and address in (0x02000080, 0x02800080)
                  and count == 160 * 240):
                self._set_display_geometry(
                    160, 240, source="runtime:raw-fifo"
                )
        pixels = self.config.width * self.config.height
        # A partial transfer is often a command table or a rectangle update;
        # require a complete scanout before treating it as a framebuffer.
        if count < pixels or count % pixels:
            return
        if (source == "source-window-fifo-clear"
                and not self._lcd_028_window_fifo_qualified):
            # The initialized clear establishes size, not a framed scanout.
            # Publishing it as a raw FIFO changes command decoding too early.
            return
        if (getattr(self, "_lcd_028_window_fifo_qualified", False)
                and port != (0x02800004, 2)):
            # A controller-bounded window outranks another port's unframed
            # length heuristic. Keep its raw capture, not a shared scanout.
            return
        page_port = getattr(self, "_lcd_page_port", None)
        if (getattr(self, "_lcd_page_qualified", False)
                and getattr(self, "_lcd_page_geometry_rendered", False)
                and (getattr(self, "_lcd_page_width", 0),
                     getattr(self, "_lcd_page_height", 0))
                    == (self.config.width, self.config.height)
                and isinstance(page_port, int)
                and (address & ~0xFFF) != (page_port & ~0xFFF)):
            # A rendered page controller outranks another aperture's
            # unframed length heuristic; retain its raw observations only.
            return
        values = tuple(stream)
        if len(values) != pixels or not any(values):
            return
        for index, pixel in enumerate(values):
            self._pixel(index, pixel)
        self._lcd_raw_frames[port] += 1
        self._lcd_raw_port = port
        self._lcd_protocol = f"raw-fifo@0x{address:08X}"
        self._publish_frame()

    def _finish_020_raw_segment(self, incoming_command: int) -> None:
        """Promote controller-delimited +2 raw RGB565 rasters."""
        port = (0x02000002, 2)
        count = self._lcd_raw_segment_counts[port]
        stream = self._lcd_raw_segment_streams.get(port)
        source = getattr(
            self.config, "display_geometry_source", "external-config"
        )
        shifted_pair_qualified = (
            source == "runtime:shifted-pair-fifo-rgb565"
            and (self.config.width, self.config.height) == (176, 220)
            and self._lcd_raw_port == port
        )
        if (stream is not None and count == 2 * 176 * 220
                and (source == "auto-default" or shifted_pair_qualified)):
            values = tuple(stream)
            decoded = self._lcd_decode_shifted_pair_rgb565(
                values, allow_blank=shifted_pair_qualified
            )
            if decoded is not None:
                self._set_display_geometry(
                    176, 220, source="runtime:shifted-pair-fifo-rgb565"
                )
                self._lcd_publish_shifted_pixels(decoded, port)
                self._lcd_raw_frames[port] += 1
                self._lcd_raw_port = port
                self._lcd_protocol = "shifted-pair-fifo-rgb565"
                self._lcd_expected = 0
                self._lcd_streamed = 0
                self._publish_frame()
                self._lcd_raw_streams[port] = deque(maxlen=2 * 176 * 220)
                self._lcd_raw_counts[port] = 0
        elif (stream is not None and count == 128 * 160
                and getattr(self.config, "display_geometry_source",
                            "external-config") == "auto-default"
                and self.frame_sequence == 0
                and incoming_command & 0xFF == 0x43):
            values = tuple(stream)
            if len(values) == 128 * 160 and any(values):
                self._set_display_geometry(
                    128, 160, source="runtime:raw-fifo"
                )
                for index, pixel in enumerate(values):
                    self._pixel(index, pixel)
                self._lcd_raw_frames[port] += 1
                self._lcd_raw_port = port
                self._lcd_protocol = "raw-fifo@0x02000002"
                self._publish_frame()
        elif (stream is not None and count == 120 * 160
              and (source == "runtime:raw-fifo-120x160"
                   or source == "auto-default" and incoming_command == 0x1002)):
            # A full-word 0x1002 terminator closes an exact 120x160 RGB565
            # scanout on this command/data pair.  Until qualified, ignore a blank
            # clear pass; a nonzero complete pass proves the geometry and encoding.
            values = tuple(stream)
            if (len(values) == 120 * 160
                    and (any(values) or source != "auto-default")):
                self._set_display_geometry(
                    120, 160, source="runtime:raw-fifo-120x160"
                )
                if (self.config.width, self.config.height) == (120, 160):
                    for index, pixel in enumerate(values):
                        self._pixel(index, pixel)
                    self._lcd_raw_frames[port] += 1
                    self._lcd_raw_port = port
                    self._lcd_protocol = "raw-fifo@0x02000002"
                    self._publish_frame()
        if stream is not None:
            stream.clear()
        self._lcd_raw_segment_counts[port] = 0

    def _lcd_window_raw8_separate_reset(self, *, replay: bool) -> None:
        """Reject an incomplete separate-data raw8 candidate without loss."""
        events = tuple(self._lcd_window_raw8_separate_events)
        self._lcd_window_raw8_separate_events.clear()
        self._lcd_window_raw8_separate_stage = ""
        self._lcd_window_raw8_separate_axis.clear()
        self._lcd_window_raw8_separate_window = None
        self._lcd_window_raw8_separate_payload.clear()
        if replay:
            for address, size, value in events:
                self._lcd_route_write(None, 0, address, size, value, None)

    def _lcd_window_raw8_separate_publish(
        self, window: tuple[int, int, int, int], payload: bytes,
    ) -> bool:
        """Render a complete 64x96 raw8 window as a grayscale preview."""
        x0, x1, y0, y1 = window
        if not self._lcd_window_raw8_separate_qualified:
            if window != (0, _WINDOW_RAW8_SEPARATE_WIDTH - 1,
                          0, _WINDOW_RAW8_SEPARATE_HEIGHT - 1):
                return False
            self._set_display_geometry(
                _WINDOW_RAW8_SEPARATE_WIDTH, _WINDOW_RAW8_SEPARATE_HEIGHT,
                source="runtime:window-raw8",
            )
            if (self.config.width, self.config.height) != (
                    _WINDOW_RAW8_SEPARATE_WIDTH, _WINDOW_RAW8_SEPARATE_HEIGHT):
                return False
            self._lcd_window_raw8_separate_qualified = True
        elif (self.config.width, self.config.height) != (
                _WINDOW_RAW8_SEPARATE_WIDTH, _WINDOW_RAW8_SEPARATE_HEIGHT):
            return False
        ram = self._lcd_window_raw8_separate_ram
        width = x1 - x0 + 1
        for index, shade in enumerate(payload):
            x = x0 + index % width
            y = y0 + index // width
            ram[y * _WINDOW_RAW8_SEPARATE_WIDTH + x] = shade
            offset = (y * self.config.width + x) * 3
            self.framebuffer[offset:offset + 3] = bytes((shade,)) * 3
        self._lcd_protocol = "window-raw8-gray"
        self._publish_frame()
        return True

    def _lcd_window_raw8_separate_mismatch(
        self, event: tuple[int, int, int],
    ) -> bool:
        self._lcd_window_raw8_separate_reset(replay=True)
        if event == (_WINDOW_RAW8_SEPARATE_COMMAND_PORT, 1, 0x07):
            self._lcd_window_raw8_separate_events.append(event)
            self._lcd_window_raw8_separate_stage = "x"
            return True
        return False

    def _lcd_window_raw8_separate_write(self, address: int, size: int,
                                        value: int) -> bool:
        """Recognise 07/x/06/y/08 raw8 windows on a separate data aperture."""
        event = (address, size, value)
        stage = self._lcd_window_raw8_separate_stage
        data = (address == _WINDOW_RAW8_SEPARATE_DATA_PORT and size == 1
                and 0 <= value <= 0xFF)
        if not stage:
            if event == (_WINDOW_RAW8_SEPARATE_COMMAND_PORT, 1, 0x07):
                self._lcd_window_raw8_separate_events.append(event)
                self._lcd_window_raw8_separate_stage = "x"
                return True
            return False
        if stage == "x":
            if not data:
                return self._lcd_window_raw8_separate_mismatch(event)
            self._lcd_window_raw8_separate_events.append(event)
            self._lcd_window_raw8_separate_axis.append(value)
            if len(self._lcd_window_raw8_separate_axis) < 2:
                return True
            x0, x1 = self._lcd_window_raw8_separate_axis
            if not (0 <= x0 <= x1 < _WINDOW_RAW8_SEPARATE_WIDTH):
                self._lcd_window_raw8_separate_events.pop()
                return self._lcd_window_raw8_separate_mismatch(event)
            self._lcd_window_raw8_separate_axis.clear()
            self._lcd_window_raw8_separate_window = (x0, x1, -1, -1)
            self._lcd_window_raw8_separate_stage = "y-command"
            return True
        if stage == "y-command":
            if event == (_WINDOW_RAW8_SEPARATE_COMMAND_PORT, 1, 0x06):
                self._lcd_window_raw8_separate_events.append(event)
                self._lcd_window_raw8_separate_stage = "y"
                return True
            return self._lcd_window_raw8_separate_mismatch(event)
        if stage == "y":
            if not data:
                return self._lcd_window_raw8_separate_mismatch(event)
            self._lcd_window_raw8_separate_events.append(event)
            self._lcd_window_raw8_separate_axis.append(value)
            if len(self._lcd_window_raw8_separate_axis) < 2:
                return True
            y0, y1 = self._lcd_window_raw8_separate_axis
            if not (0 <= y0 <= y1 < _WINDOW_RAW8_SEPARATE_HEIGHT):
                self._lcd_window_raw8_separate_events.pop()
                return self._lcd_window_raw8_separate_mismatch(event)
            x0, x1, _, _ = self._lcd_window_raw8_separate_window
            self._lcd_window_raw8_separate_axis.clear()
            self._lcd_window_raw8_separate_window = (x0, x1, y0, y1)
            self._lcd_window_raw8_separate_stage = "pixels-command"
            return True
        if stage == "pixels-command":
            if event == (_WINDOW_RAW8_SEPARATE_COMMAND_PORT, 1, 0x08):
                self._lcd_window_raw8_separate_events.append(event)
                self._lcd_window_raw8_separate_stage = "pixels"
                return True
            return self._lcd_window_raw8_separate_mismatch(event)
        if not data:
            return self._lcd_window_raw8_separate_mismatch(event)
        self._lcd_window_raw8_separate_events.append(event)
        self._lcd_window_raw8_separate_payload.append(value)
        x0, x1, y0, y1 = self._lcd_window_raw8_separate_window
        expected = (x1 - x0 + 1) * (y1 - y0 + 1)
        if len(self._lcd_window_raw8_separate_payload) < expected:
            return True
        if self._lcd_window_raw8_separate_publish(
                self._lcd_window_raw8_separate_window,
                bytes(self._lcd_window_raw8_separate_payload)):
            self._lcd_window_raw8_separate_reset(replay=False)
        else:
            self._lcd_window_raw8_separate_reset(replay=True)
        return True

    def _lcd_window_raw8_note_mode(self, address: int, size: int,
                                   value: int) -> None:
        """Latch command 7's 0x0D/0x2D colour and scan argument."""
        pending = self._lcd_window_raw8_mode_pending
        if pending:
            self._lcd_window_raw8_mode_pending = False
            if address == 0x02000000 and size == 1 and value in (0x0D, 0x2D):
                self._lcd_window_raw8_rgb332 = True
                self._lcd_window_raw8_column_major = value == 0x2D
                return
        if address == 0x02000000 and size == 1 and value == 0x07:
            self._lcd_window_raw8_mode_pending = True

    def _lcd_window_raw8_reset(self, *, replay: bool) -> None:
        """Drop one incomplete byte-window candidate without losing traffic."""
        header = tuple(self._lcd_window_raw8_header)
        payload = bytes(self._lcd_window_raw8_payload)
        self._lcd_window_raw8_header.clear()
        self._lcd_window_raw8_payload.clear()
        self._lcd_window_raw8_window = None
        if not replay:
            return
        for address, size, value in header:
            self._lcd_route_write(None, 0, address, size, value, None)
        for value in payload:
            self._lcd_route_write(
                None, 0, 0x02000002, 1, value, None
            )

    def _lcd_window_raw8_publish(self) -> None:
        """Render one area-closed raw8 window as RGB332 or a gray preview."""
        window = self._lcd_window_raw8_window
        if window is None:
            return
        rgb332 = bool(
            self._lcd_window_raw8_rgb332
            or (self._lcd_window_raw8_header
                and self._lcd_window_raw8_header[0][2] == 0x21)
        )
        x0, y0, x1, y1 = window
        payload = bytes(self._lcd_window_raw8_payload)
        if not self._lcd_window_raw8_qualified:
            self._set_display_geometry(
                128, 128, source="runtime:window-raw8-preview"
            )
            if (self.config.width, self.config.height) != (128, 128):
                self._lcd_window_raw8_reset(replay=True)
                return
            self._lcd_window_raw8_qualified = True
        width = x1 - x0 + 1
        height = y1 - y0 + 1
        column_major = self._lcd_window_raw8_column_major
        for index, packed in enumerate(payload):
            if column_major:
                x = x0 + index // height
                y = y0 + index % height
            else:
                x = x0 + index % width
                y = y0 + index // width
            raw = y * 128 + x
            self._lcd_window_raw8_ram[raw] = packed
            if rgb332:
                self._lcd_028_rgb332_pixel(raw, packed)
            else:
                offset = raw * 3
                self.framebuffer[offset:offset + 3] = bytes((packed,)) * 3
        self._lcd_window_raw8_header.clear()
        self._lcd_window_raw8_payload.clear()
        self._lcd_window_raw8_window = None
        self._lcd_protocol = (
            "window-raw8-rgb332" if rgb332 else "window-raw8-preview"
        )
        self._publish_frame()

    def _lcd_window_raw8_write(self, address: int, size: int,
                               value: int) -> bool:
        """Recognise area-closed byte windows, including proven axis reorder."""
        start_31 = (0x02000000, 1, 0x31)
        start_21 = (0x02000000, 1, 0x21)
        starts = ((start_31, start_21) if self._lcd_window_raw8_qualified
                  else (start_31,))
        event = (address, size, value)
        header = self._lcd_window_raw8_header
        window = self._lcd_window_raw8_window
        if window is not None:
            if event in starts:
                self._lcd_window_raw8_reset(replay=True)
                header.append(event)
                return True
            if address == 0x02000000 and size == 1 and 0 <= value <= 0xFF:
                # Observed controller commands can interleave a payload.
                self._lcd_route_write(None, 0, address, size, value, None)
                return True
            if address == 0x02000002 and size == 1 and 0 <= value <= 0xFF:
                self._lcd_window_raw8_payload.append(value)
                x0, y0, x1, y1 = window
                if len(self._lcd_window_raw8_payload) == (
                        (x1 - x0 + 1) * (y1 - y0 + 1)):
                    self._lcd_window_raw8_publish()
                return True
            self._lcd_window_raw8_reset(replay=True)
            self._lcd_route_write(None, 0, address, size, value, None)
            return True
        if not header:
            if event not in starts:
                return False
            header.append(event)
            return True
        expected_axis = 0x21 if header[0][2] == 0x31 else 0x31
        if (event in starts
                and not (len(header) == 3 and value == expected_axis)):
            self._lcd_window_raw8_reset(replay=True)
            header.append(event)
            return True
        if address != 0x02000000 or size != 1 or not 0 <= value <= 0xFF:
            self._lcd_window_raw8_reset(replay=True)
            self._lcd_route_write(None, 0, address, size, value, None)
            return True
        if len(header) == 3 and value != expected_axis:
            header.append(event)
            self._lcd_window_raw8_reset(replay=True)
            return True
        header.append(event)
        if len(header) < 6:
            return True
        first0, first1, second0, second1 = (
            header[1][2], header[2][2], header[4][2], header[5][2])
        if header[0][2] == 0x31:
            # 0x31 programs columns, 0x21 programs rows; the pixel loop is
            # x-fast. Swapping these axes transposes a square panel.
            x0, x1, y0, y1 = first0, first1, second0, second1
        else:
            # The qualified UI writer uses 0x21 for its y bounds, then 0x31
            # for x, and streams x-fast RGB332 rows.
            y0, y1, x0, x1 = first0, first1, second0, second1
        valid = (
            0 <= x0 <= x1 < 128 and 0 <= y0 <= y1 < 128
            and (self._lcd_window_raw8_qualified
                 or (x0, y0, x1, y1) == (0, 0, 127, 127))
            and (not self._lcd_window_raw8_qualified
                 or (self.config.width, self.config.height) == (128, 128))
        )
        if not valid:
            self._lcd_window_raw8_reset(replay=True)
            return True
        self._lcd_window_raw8_window = (x0, y0, x1, y1)
        return True

    def _lcd_byte_020_row_reset(self, *, replay: bool) -> None:
        """Reject an incomplete byte-page candidate without swallowing traffic."""
        events = tuple(self._lcd_byte_020_row_events)
        self._lcd_byte_020_row_probe.clear()
        self._lcd_byte_020_row_events.clear()
        self._lcd_byte_020_row_stage = ""
        self._lcd_byte_020_row_y = -1
        self._lcd_byte_020_row_words.clear()
        if replay:
            for address, size, value in events:
                self._lcd_route_write(None, 0, address, size, value, None)

    def _lcd_byte_020_row_publish(self) -> bool:
        """Publish a bounded column run of eight-pixel, interleaved 2bpp words."""
        self._set_display_geometry(
            128, 160, source="runtime:byte-page-2bpp",
            force=getattr(self.config, "display_geometry_source", "") in
            ("auto-default", "runtime:byte-page-2bpp"),
        )
        if (self.config.width, self.config.height) != (128, 160):
            return False
        address = self._lcd_byte_020_row_y
        x0, page = address >> 5, (address & 0x1F) - 1
        for x, word in enumerate(self._lcd_byte_020_row_words, x0):
            for bit in range(8):
                level = (word >> (2 * bit) & 3) * 85
                offset = ((page * 8 + bit) * 128 + x) * 3
                self.framebuffer[offset:offset + 3] = bytes((level,)) * 3
        self._lcd_byte_020_row_events.clear()
        self._lcd_byte_020_row_words.clear()
        self._lcd_byte_020_row_y = -1
        self._lcd_byte_020_row_stage = "ready"
        self._lcd_protocol = "byte-page-2bpp"
        self._publish_frame()
        return True

    def _lcd_byte_020_row_commit(self, command: int, word: int) -> bool:
        """Decode BE register packets after page-count and write-mask setup.

        Register 11 packs the column above a one-based five-bit page address;
        register 12 contains eight vertical pixels, least significant pair first.
        A new address or setup can terminate a partial column run. Unsupported
        packets replay through the legacy paths without publishing that run.
        """
        stage = self._lcd_byte_020_row_stage
        valid_address = word >> 5 < 128 and 1 <= (word & 0x1F) <= 20
        boundary = ((command == 0x11 and valid_address)
                    or (command == 0x05 and word == 0x14))
        if stage == "data" and self._lcd_byte_020_row_words and boundary:
            packet = self._lcd_byte_020_row_events[-4:]
            if not self._lcd_byte_020_row_publish():
                self._lcd_byte_020_row_reset(replay=True)
                return True
            self._lcd_byte_020_row_events.extend(packet)
            stage = "ready"
        if command == 0x05 and word == 0x14 and stage in ("", "ready"):
            self._lcd_byte_020_row_stage = "x"
            return True
        if command == 0x10 and word == 0 and stage in ("x", "ready"):
            self._lcd_byte_020_row_stage = "y"
            return True
        if command == 0x11 and stage in ("y", "ready") and valid_address:
            self._lcd_byte_020_row_y = word
            self._lcd_byte_020_row_stage = "data"
            return True
        if command == 0x12 and stage == "data":
            words = self._lcd_byte_020_row_words
            words.append(word)
            if len(words) < 128 - (self._lcd_byte_020_row_y >> 5):
                return True
            if self._lcd_byte_020_row_publish():
                return True
        self._lcd_byte_020_row_reset(replay=True)
        return True

    def _lcd_byte_020_row_write(self, address: int, size: int, value: int) -> bool:
        """Recognise 0x02000000/+2 byte-bus register and packed-page packets."""
        event = (address, size, value)
        probe = self._lcd_byte_020_row_probe
        expected = ((0x02000000, 1), (0x02000000, 1),
                    (0x02000002, 1), (0x02000002, 1))
        if not probe:
            if (address, size, value) != (0x02000000, 1, 0):
                if self._lcd_byte_020_row_stage:
                    self._lcd_byte_020_row_events.append(event)
                    self._lcd_byte_020_row_reset(replay=True)
                    return True
                return False
            probe.append(event)
            self._lcd_byte_020_row_events.append(event)
            return True
        wanted_address, wanted_size = expected[len(probe)]
        if ((address, size) != (wanted_address, wanted_size)
                or not 0 <= value <= 0xFF):
            self._lcd_byte_020_row_events.append(event)
            self._lcd_byte_020_row_reset(replay=True)
            return True
        probe.append(event)
        self._lcd_byte_020_row_events.append(event)
        if len(probe) < len(expected):
            return True
        _zero, command, high, low = probe
        probe.clear()
        return self._lcd_byte_020_row_commit(
            command[2], high[2] << 8 | low[2]
        )

    def _lcd_byte_raster_write(self, address: int, size: int,
                               value: int) -> bool:
        """Observe a complete 128x160 byte-command RGB565 raster."""
        if size != 1 or address not in (0x02000000, 0x02000002):
            return False
        stage = self._lcd_byte_raster_stage
        if address == 0x02000000:
            expected = {"": 0x05, "x-command": 0x03,
                        "pixels-command": 0x0B, "done-command": 0x2B}
            if expected.get(stage) == value:
                self._lcd_byte_raster_stage = {
                    "": "row", "x-command": "x",
                    "pixels-command": "pixels", "done-command": "done",
                }[stage]
            else:
                self._lcd_byte_raster_stage = "row" if value == 0x05 else ""
                self._lcd_byte_raster_row = 0
                self._lcd_byte_raster_pixels.clear()
            return False
        if stage == "row" and value == self._lcd_byte_raster_row:
            self._lcd_byte_raster_stage = "x-command"
        elif stage == "x" and value == 0:
            self._lcd_byte_raster_stage = "pixels-command"
        elif stage == "pixels":
            self._lcd_byte_raster_pixels.append(value)
            row_bytes = len(self._lcd_byte_raster_pixels) - self._lcd_byte_raster_row * 256
            if row_bytes == 256:
                self._lcd_byte_raster_row += 1
                self._lcd_byte_raster_stage = (
                    "done-command" if self._lcd_byte_raster_row == 160 else ""
                )
        elif stage == "done" and value == 1:
            payload = bytes(self._lcd_byte_raster_pixels)
            self._set_display_geometry(
                128, 160, source="runtime:byte-raster-rgb565", force=True
            )
            if (self.config.width, self.config.height) != (128, 160):
                self._lcd_byte_raster_stage = "qualified"
                return True
            for index in range(0, len(payload), 2):
                self._pixel(index // 2, payload[index] << 8 | payload[index + 1])
            self._lcd_protocol = "byte-raster-rgb565"
            self._publish_frame()
            self._lcd_byte_raster_stage = "qualified"
            return True
        else:
            self._lcd_byte_raster_stage = ""
            self._lcd_byte_raster_row = 0
            self._lcd_byte_raster_pixels.clear()
        return False
