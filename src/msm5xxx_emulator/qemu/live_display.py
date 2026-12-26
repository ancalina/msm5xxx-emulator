"""Run QEMU with the desktop LCD, input, and settings interface."""
from __future__ import annotations
import msm5xxx_emulator.detection.plan as boot_plan

import argparse
from datetime import datetime
import os
from pathlib import Path
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from PIL import Image, ImageTk


from .transport import *  # noqa: F403
from msm5xxx_emulator.detection.registry import device_domain
DEFAULT_STATE_ROOT = device_domain('storage.configuration').DEFAULT_STATE_ROOT
from ..gui.app import Window, choose_firmware
from ..gui.controls import KEYS, detect_profile
from ..gui.locale import UI_TEXT, display_model_name, resolve_ui_language
from ..gui.firmware_library import FirmwareLibrary
from ..gui.library_view import choose_from_library
from ..gui.worker import _prepared_profile_matches
from .virtual_cell import virtual_cell_scenario
from ..backend.profile import parse_network_start_time  # noqa: F401
from ..backend.session import setting as app_setting
from ..devices.uim import DEFAULTS as UIM_DEFAULTS




class LiveWindow(Window):
    def __init__(self, root: tk.Tk, firmware: Path,
                 qemu: Path, state_dir: Path | None = None,
                 experimental_c80: bool = False) -> None:
        self.qemu = qemu
        self.state_dir = state_dir
        self.library = FirmwareLibrary(DEFAULT_STATE_ROOT / "firmware_library.json")
        self.persistent_state_enabled = self._load_persistent_state()
        self.experimental_c80 = experimental_c80 or self._load_virtual_network("experimental_rex")
        self.virtual_network_enabled = self._load_virtual_network()
        self._active_virtual_network = self.virtual_network_enabled
        self.network_host_time_enabled = self._load_virtual_network("network_host_time")
        self._active_network_host_time = self.network_host_time_enabled
        self.network_start_time = self._load_network_start_time()
        self._active_network_start_time = self.network_start_time
        self.transport: Transport | None = None
        self._matrix_session = None
        self._shortcut4_supported = False
        self._active_firmware: Path | None = None
        self._active_overrides: dict[str, object] = {}
        super().__init__(root, firmware)
        self.root.after(100, self._refresh_qemu_metrics)
        self.root.after(5, self._forward_qemu_keys)

    def _build(self) -> None:
        super()._build()
        self.editing_input_mapping = False
        self.settings_button.configure(text=self._text("more"), command=self._show_more)
        self.fold_button = ttk.Button(
            self.controls, text=self._text("fold_short_open"),
            command=self._toggle_fold, state="disabled", style="Phone.TButton",
        )
        self.fold_button.grid(row=2, column=0, sticky="nsew", padx=2, pady=1)
        self._fold_is_open = False
        self._bind_text_tooltip(self.fold_button, lambda: self._text(
            "fold_access_close" if self._fold_is_open else "fold_access_open"))
        self._bind_text_tooltip(self.settings_button, lambda: self._text("menu_access"))
        self.persistent_state_var = tk.BooleanVar(master=self.root, value=self.persistent_state_enabled)
        self.experimental_rex_var = tk.BooleanVar(master=self.root, value=self.experimental_c80)
        self.virtual_network_var = tk.BooleanVar(
            master=self.root, value=self.virtual_network_enabled)
        self.network_host_time_var = tk.BooleanVar(
            master=self.root, value=self.network_host_time_enabled)
        self.network_start_time_var = tk.StringVar(master=self.root, value=self.network_start_time)
        self.secondary_window = tk.Toplevel(self.root)
        self.secondary_window.withdraw()
        self.secondary_window.title(self._text("secondary_title"))
        self.secondary_window.resizable(True, True)
        self.secondary_window.minsize(112, 104)
        self.secondary_window.protocol("WM_DELETE_WINDOW", self.secondary_window.withdraw)
        self.secondary_view = ttk.Frame(self.secondary_window, padding=8)
        self.secondary_view.pack(fill="both", expand=True)
        self.secondary_image = tk.Canvas(
            self.secondary_view, width=192, height=128,
            background="black", highlightthickness=0,
        )
        self.secondary_image.pack(fill="both", expand=True)
        self.secondary_status = ttk.Label(self.secondary_view)
        self.secondary_status.pack()
        self._secondary_cache = None
        self._secondary_size = None
        self._secondary_owner = None
        self._secondary_auto_open = True
        self.display_menu = tk.Menu(self.root, tearoff=False)
        self.display_menu.add_command(label=self._text("additional_display"),
                                      command=self._show_secondary_display,
                                      state="disabled")
        self.screen.bind("<Button-3>", self._display_popup)

    def _settings_main_controls(self, page) -> None:
        ttk.Checkbutton(page, text=self._text("persistent_state"),
                        variable=self.persistent_state_var,
                        command=self._set_persistent_state).pack(anchor="w")
        ttk.Checkbutton(page, text=self._text("experimental_rex"),
                        variable=self.experimental_rex_var,
                        command=self._set_experimental_rex).pack(anchor="w")

    def _settings_display_controls(self, page) -> None:
        ttk.Button(page, text=self._text("additional_display"),
                   command=self._show_secondary_display).pack(anchor="w", pady=4)
        position = ttk.Frame(page)
        position.pack(anchor="w")
        ttk.Label(position, text=self._text("display_position")).pack(side="left")
        for side in ("left", "right"):
            ttk.Button(position, text=self._text("display_" + side),
                       command=lambda value=side: self._position_secondary(value)).pack(side="left")

    def _set_editing_input(self, enabled: bool) -> None:
        if enabled:
            self._release_all()
            for bit in tuple(self.held):
                self._key(bit, False, f"mouse:{bit}")
        self.editing_input_mapping = enabled
        self.settings_button.configure(text=self._text("done_editing" if enabled else "more"))

    def _show_more(self) -> None:
        if self.editing_input_mapping:
            self._set_editing_input(False)
            return
        running = self.transport is not None
        if running:
            self._shortcut4_supported = self._key_supported(28, self._manual_key_event(28))
        if hasattr(self, "_more_menu"):
            self._more_menu.destroy()
        menu = tk.Menu(self.root, tearoff=False)
        menu.add_checkbutton(label=self._text("virtual_network_menu"), variable=self.virtual_network_var,
                             command=self._set_virtual_network)
        menu.add_command(label=self._text("start"), command=self._restart, state="disabled" if running else "normal")
        menu.add_command(label=self._text("stop_emulator"), command=self._stop_transport, state="normal" if running else "disabled")
        menu.add_command(label=self._text("reboot_emulator"), command=self._restart, state="normal" if running else "disabled")
        menu.add_command(label=self._text("choose_firmware_menu"), command=self._choose_firmware_from_menu)
        menu.add_command(label=self._text("edit_input"), command=lambda: self._set_editing_input(True),
                         state="normal" if running else "disabled")
        if self._shortcut4_supported:
            menu.add_command(label=UI_TEXT["ko"]["_key_text"][self.ui_language]["shortcut-4"],
                             command=self._press_shortcut4, state="normal" if running else "disabled")
        menu.add_command(label=self._text("input_matrix"), command=self._show_matrix,
                         state="normal" if running else "disabled")
        time_menu = tk.Menu(menu, tearoff=False)
        mode = tk.StringVar(master=self.root, value="host" if self.network_host_time_enabled else "fixed")
        self._more_time_var = mode
        time_menu.add_radiobutton(label=self._text("host_time"), variable=mode, value="host",
                                  command=lambda: self._choose_network_time(True))
        time_menu.add_radiobutton(label=self._text("set_time"), variable=mode, value="fixed",
                                  command=lambda: self._choose_network_time(False))
        menu.add_cascade(label=self._text("time"), menu=time_menu)
        menu.add_command(label=self._text("settings") + "…", command=self._settings)
        self._more_menu = menu
        try:
            menu.tk_popup(self.settings_button.winfo_rootx(),
                          self.settings_button.winfo_rooty() + self.settings_button.winfo_height())
        finally:
            menu.grab_release()

    def _press_shortcut4(self) -> None:
        if not self._key_supported(28, self._manual_key_event(28)):
            return
        self._key(28, True, "menu:28", self._manual_key_event(28))
        self.root.after(150, lambda: self._key(28, False, "menu:28"))
    def _show_matrix(self) -> None:
        from ..backend.server import Backend
        from ..gui.matrix_view import MatrixWindow
        self._release_all()
        for bit in tuple(self.held):
            self._key(bit, False, f"mouse:{bit}")
        backend = Backend(self.qemu)
        backend.session = self._matrix_session
        self._matrix_window = MatrixWindow(self, backend)

    def _refresh_network_time(self) -> None:
        transport = self.transport
        if transport is None or not self._active_virtual_network:
            return
        timestamp = None if self.network_host_time_enabled else parse_network_start_time(self.network_start_time)
        def refresh():
            try:
                transport.update_network_time(timestamp, refresh=True)
            except Exception as error:
                self.root.after(0, lambda error=error: messagebox.showerror(self._text("settings_error"), str(error), parent=self.root))
        threading.Thread(target=refresh, daemon=True).start()

    def _choose_firmware_from_menu(self) -> None:
        chosen = choose_from_library(self.root, self.library, self.ui_language)
        if hasattr(self, "persistent_state_var"):
            self.persistent_state_enabled = self._load_persistent_state()
            self.persistent_state_var.set(self.persistent_state_enabled)
            self.virtual_network_enabled = self._load_virtual_network()
            self.virtual_network_var.set(self.virtual_network_enabled)
            self.network_host_time_enabled = self._load_virtual_network("network_host_time")
            self.network_host_time_var.set(self.network_host_time_enabled)
            self.network_start_time = self._load_network_start_time()
            self.network_start_time_var.set(self.network_start_time)
        if chosen is None:
            return
        if self.transport is not None and not messagebox.askokcancel(
                self._text("choose_firmware_menu"), self._text("confirm_firmware"), parent=self.root):
            return
        self.firmware = chosen
        self.overrides = self._load_config()
        self._restart()

    def _choose_network_time(self, host: bool) -> None:
        if host:
            self.network_start_time = ""
            self.network_start_time_var.set("")
        else:
            value = simpledialog.askstring(self._text("set_time"), self._text("time_format"),
                                           parent=self.root, initialvalue=self.network_start_time)
            if value is None:
                return
            try:
                if parse_network_start_time(value) is None:
                    raise ValueError("empty time")
            except (ValueError, OverflowError, OSError):
                messagebox.showerror(self._text("settings_error"), self._text("network_time_error"), parent=self.root)
                return
            self.network_start_time = value
            self.network_start_time_var.set(value)
        self.network_host_time_enabled = host
        self.network_host_time_var.set(host)
        self._save_config()

    def _set_experimental_rex(self) -> None:
        old = self.experimental_c80
        self.experimental_c80 = self.experimental_rex_var.get()
        try:
            self._save_config()
        except OSError as error:
            self.experimental_c80 = old
            self.experimental_rex_var.set(old)
            messagebox.showerror(self._text("settings_save_error"), str(error), parent=self.root)
            return
        if old != self.experimental_c80 and self.transport is not None:
            self._restart()

    def _set_persistent_state(self) -> None:
        old = self.persistent_state_enabled
        self.persistent_state_enabled = self.persistent_state_var.get()
        try:
            self._save_config()
        except OSError as error:
            self.persistent_state_enabled = old
            self.persistent_state_var.set(old)
            messagebox.showerror(self._text("settings_save_error"), str(error), parent=self.root)
            return
        if old != self.persistent_state_enabled and self.transport is not None:
            self._restart()

    def _set_virtual_network(self, key: str = "virtual_network") -> None:
        variable = getattr(self, key + "_var")
        requested = variable.get()
        if requested == getattr(self, key + "_enabled"):
            return
        setattr(self, key + "_enabled", requested)
        try:
            # The clock source only matters while the virtual network is on.
            if self.transport is not None and (key == "virtual_network" or self.virtual_network_enabled):
                self._restart()
        finally:
            variable.set(getattr(self, key + "_enabled"))
        if getattr(self, key + "_enabled") == requested:
            try:
                self._save_config()
            except (OSError, TimeoutError) as error:
                messagebox.showerror(
                    self._text("settings_save_error"), str(error), parent=self.root)

    def _set_network_host_time(self) -> None:
        self._set_virtual_network("network_host_time")

    def _set_network_start_time(self, event=None) -> None:
        value = self.network_start_time_var.get()
        if value == self.network_start_time:
            return
        try:
            parse_network_start_time(value)
        except (ValueError, OverflowError, OSError):
            self.network_start_time_var.set(self.network_start_time)
            messagebox.showerror(self._text("settings_save_error"), self._text("network_time_error"), parent=self.root)
            return
        self.network_start_time = value
        if self.virtual_network_enabled:
            self._restart()
        try:
            self._save_config()
        except (OSError, TimeoutError) as error:
            messagebox.showerror(self._text("settings_save_error"), str(error), parent=self.root)

    def _virtual_network_notice(self, transport: Transport) -> str:
        if not self.virtual_network_enabled:
            return ""
        key = ("virtual_network_active" if transport.virtual_cell_status == "configured"
               else "virtual_network_unavailable")
        return " · " + self._text(key)

    def _display_popup(self, event) -> None:
        try:
            self.display_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.display_menu.grab_release()

    def _position_secondary(self, side: str) -> None:
        self.secondary_window.update_idletasks()
        x = (self.root.winfo_x() - self.secondary_window.winfo_reqwidth() - 12
             if side == "left" else self.root.winfo_x() + self.root.winfo_width() + 12)
        x = max(0, min(x, self.root.winfo_screenwidth() - self.secondary_window.winfo_reqwidth()))
        y = max(0, min(self.root.winfo_y(),
                       self.root.winfo_screenheight() - self.secondary_window.winfo_reqheight()))
        self.secondary_window.geometry(f"+{x}+{y}")
        self._show_secondary_display()

    def _show_secondary_display(self) -> None:
        if self._secondary_cache is not None:
            self.secondary_window.deiconify()
            self.secondary_window.lift()

    def _refresh_secondary_display(self, emulator) -> None:
        if emulator is not self._secondary_owner:
            self._secondary_owner = emulator
            self._secondary_cache = None
            self._secondary_auto_open = True
            self.secondary_window.withdraw()
        snapshot = emulator.secondary_display_snapshot()
        if snapshot is None or not snapshot["qualified"]:
            self.secondary_window.withdraw()
            self.display_menu.entryconfigure(0, state="disabled")
            self._secondary_cache = None
            return
        available = (max(1, self.secondary_image.winfo_width()),
                     max(1, self.secondary_image.winfo_height()))
        if snapshot == self._secondary_cache and available == self._secondary_size:
            return
        width, height = snapshot["width"], snapshot["height"]
        frame = (bytes(width * height * 3) if snapshot["enabled"] is False
                 else snapshot["frame"])
        image = Image.frombytes("RGB", (width, height), frame)
        scale = min(available[0] / width, available[1] / height)
        size = (max(1, round(width * scale)), max(1, round(height * scale)))
        self.secondary_photo = ImageTk.PhotoImage(
            image.resize(size, Image.Resampling.NEAREST))
        self.secondary_image.delete("all")
        self.secondary_image.create_image(
            available[0] // 2, available[1] // 2, image=self.secondary_photo,
        )
        power = self._text({True: "power_on", False: "power_off", None: "power_unknown"}[snapshot["enabled"]])
        note = self._text("secondary_preview" if snapshot.get("encoding") == "unverified-byte-preview"
                          else "secondary_unknown")
        self.secondary_status.configure(
            text=f"{power} · {width}×{height} · {note}")
        self._secondary_cache = snapshot
        self._secondary_size = available
        self.display_menu.entryconfigure(0, state="normal")
        if self._secondary_auto_open:
            self._secondary_auto_open = False
            self.secondary_window.update_idletasks()
            x = min(self.root.winfo_x() + self.root.winfo_width() + 12,
                    self.root.winfo_screenwidth() - self.secondary_window.winfo_reqwidth())
            y = min(self.root.winfo_y(), self.root.winfo_screenheight()
                    - self.secondary_window.winfo_reqheight())
            self.secondary_window.geometry(f"+{max(0, x)}+{max(0, y)}")
            self._show_secondary_display()

    def _toggle_fold(self) -> None:
        transport = self.transport
        if transport is None or not transport.can_set_fold():
            return
        if not transport.set_fold(not transport.fold_is_open()):
            self.status.set(transport.decoder.input_error)

    def _restart(self) -> None:
        requested_firmware = self.firmware
        requested_overrides = dict(self.overrides)
        prepared = self._prepared_profile
        self._prepared_profile = None
        try:
            if _prepared_profile_matches(
                    prepared, requested_firmware, requested_overrides):
                assert prepared is not None
                config = prepared[0]
                requested_overrides = dict(prepared[1])
            else:
                config, requested_overrides = detect_profile(
                    requested_firmware, requested_overrides
                )
        except Exception as error:
            if self._active_firmware is None:
                raise
            self.firmware = self._active_firmware
            self.overrides = dict(self._active_overrides)
            self.virtual_network_enabled = self._active_virtual_network
            self.virtual_network_var.set(self.virtual_network_enabled)
            self.network_host_time_enabled = self._active_network_host_time
            self.network_host_time_var.set(self.network_host_time_enabled)
            if hasattr(self, "network_start_time_var"):
                self.network_start_time = self._active_network_start_time
                self.network_start_time_var.set(self.network_start_time)
            self.status.set(str(error))
            messagebox.showerror(
                self._text("settings_error"), str(error), parent=self.root
            )
            return

        self.generation += 1
        self.stop.set()
        for callback in self.pending_key_releases.values():
            self.root.after_cancel(callback)
        self.pending_key_releases.clear()
        self.keyboard_bits.clear()
        self.keyboard_sources.clear()
        self.held.clear()
        self.commands = queue.SimpleQueue()
        self._stop_transport()
        self.stop = threading.Event()
        self._render_cache = None
        try:
            transport = Transport(
                self.qemu, requested_firmware, self.state_dir if self.persistent_state_enabled else None,
                self.experimental_c80, config=config,
                ma_hw_backend=app_setting("ma_hw_backend"),
                uim_card_present=app_setting("uim_card_present"),
                uim_profile={key: app_setting(key) for key in UIM_DEFAULTS},
                virtual_cell=virtual_cell_scenario(
                    self.virtual_network_enabled, host_time=self.network_host_time_enabled,
                    start_time=parse_network_start_time(getattr(self, "network_start_time", ""))),
            )
        except Exception as error:
            if self._active_firmware is None:
                raise
            self.firmware = self._active_firmware
            self.overrides = dict(self._active_overrides)
            self.virtual_network_enabled = self._active_virtual_network
            self.virtual_network_var.set(self.virtual_network_enabled)
            self.network_host_time_enabled = self._active_network_host_time
            self.network_host_time_var.set(self.network_host_time_enabled)
            if hasattr(self, "network_start_time_var"):
                self.network_start_time = self._active_network_start_time
                self.network_start_time_var.set(self.network_start_time)
            save_error = None
            try:
                self._save_config()
            except (OSError, TimeoutError) as restore_error:
                save_error = restore_error
            try:
                rollback, _cleaned = detect_profile(
                    self.firmware, self.overrides
                )
                transport = Transport(
                    self.qemu, self.firmware, self.state_dir if self.persistent_state_enabled else None,
                    self.experimental_c80, config=rollback,
                    ma_hw_backend=app_setting("ma_hw_backend"),
                    uim_card_present=app_setting("uim_card_present"),
                    uim_profile={key: app_setting(key) for key in UIM_DEFAULTS},
                    virtual_cell=virtual_cell_scenario(
                        self.virtual_network_enabled, host_time=self.network_host_time_enabled,
                        start_time=parse_network_start_time(getattr(self, "network_start_time", ""))),
                )
            except Exception as rollback_error:
                detail = f"{error}; {self._text('restore_failed')}: {rollback_error}"
                if save_error is not None:
                    detail += f"; {self._text('restore_save_failed')}: {save_error}"
                self.status.set(detail)
                messagebox.showerror(
                    self._text("settings_error"), detail, parent=self.root
                )
                return
            self._activate_transport(
                transport, self.firmware, self.overrides
            )
            detail = f"{self._text('settings_restored')}: {error}"
            if save_error is not None:
                detail += f"; {self._text('restore_save_failed')}: {save_error}"
            self.status.set(detail)
            messagebox.showerror(
                self._text("settings_error"), detail, parent=self.root
            )
            return
        self._activate_transport(
            transport, requested_firmware, requested_overrides
        )

    def _activate_transport(
            self, transport: Transport, firmware: Path,
            overrides: dict[str, object]) -> None:
        self.transport = transport
        from ..backend.session import Session
        self._matrix_session = Session(self.qemu, firmware)
        self._matrix_session.transport = transport
        self._matrix_session.config = transport.config
        self.emulator = transport.decoder
        self._last_detected_config = transport.config
        self.firmware = firmware
        self.overrides = dict(overrides)
        self._active_firmware = firmware
        try:
            self.library.add_file(firmware)
            for entry in self.library.entries:
                if entry.get("path") == str(firmware.resolve()):
                    entry["last_booted"] = time.time()
                    entry["sha256"] = str(transport.config.firmware_sha256)
            self.library.save()
        except OSError:
            pass
        self._active_overrides = dict(overrides)
        self._active_virtual_network = self.virtual_network_enabled
        self._active_network_host_time = self.network_host_time_enabled
        self._active_network_start_time = getattr(self, "network_start_time", "")
        config = transport.config
        self.model.set(display_model_name(
            config.model, config.verified_model, self.ui_language, firmware.stem
        ))
        self.device_details.set(
            f"QEMU TCG · {config.chipset} · {config.width}×{config.height}"
            + self._virtual_network_notice(transport)
        )
        self.status.set(self._text("transport_status"))
        self.worker = threading.Thread(
            target=transport.replay, args=(self.stop,), daemon=False
        )
        self.worker.start()

    def _stop_transport(self) -> None:
        if self.transport is not None:
            self._shortcut4_supported = self._key_supported(28, self._manual_key_event(28))
        if hasattr(self, "secondary_window"):
            self.secondary_window.withdraw()
            self._secondary_cache = None
            self._secondary_owner = None
            self.display_menu.entryconfigure(0, state="disabled")
        if getattr(self, "_matrix_window", None) is not None:
            if self._matrix_window.window.winfo_exists():
                self._matrix_window.close()
            self._matrix_window = None
        transport = self.transport
        worker = self.worker
        if transport is not None and self.emulator is not None and self._active_firmware is not None:
            try:
                width, height, frame = self.emulator.display_snapshot()
                image = Image.frombytes("RGB", (width, height), frame)
                image.thumbnail((160, 160), Image.Resampling.NEAREST)
                for entry in self.library.entries:
                    if entry.get("path") == str(self._active_firmware.resolve()) and entry.get("sha256"):
                        directory = self.library.path.parent / "library-thumbnails"
                        directory.mkdir(parents=True, exist_ok=True)
                        thumbnail = directory / (entry["sha256"] + ".png")
                        image.save(thumbnail)
                        entry["thumbnail"] = str(thumbnail)
                        self.library.save()
                        break
            except (OSError, ValueError):
                pass
        self.transport = None
        self._matrix_session = None
        self.worker = None
        self.emulator = None
        if transport is None:
            return
        self.stop.set()
        transport.interrupt()
        if worker is not None and worker.is_alive():
            worker.join()
        transport.close()

    def _key_supported(self, bit: int,
                       event_code: int | None = None) -> bool:
        session = getattr(self, "_matrix_session", None)
        return (self.transport is not None
                and ((session is not None and session.key_available(bit))
                     or self.transport.can_set_key(bit, event_code)))

    def _forward_qemu_keys(self) -> None:
        if self.closing:
            return
        transport = self.transport
        if transport is None:
            self.root.after(5, self._forward_qemu_keys)
            return
        delay = 5
        while True:
            try:
                command = self.commands.get_nowait()
            except queue.Empty:
                break
            if len(command) in (2, 3) and isinstance(command[0], int):
                event_code = int(command[2]) if len(command) == 3 else None
                session = getattr(self, "_matrix_session", None)
                if session is None:
                    transport.set_key(int(command[0]), bool(command[1]), event_code)
                else:
                    session.set_key(int(command[0]), bool(command[1]))
                # Keep a fast click observable across the guest's debounce scan.
                delay = 20
                break
            elif command[0] == "framebuffer-format" and len(command) == 2:
                transport.decoder.set_framebuffer_format(str(command[1]))
                self._active_overrides = dict(self.overrides)
        self.root.after(delay, self._forward_qemu_keys)

    def _refresh_qemu_metrics(self) -> None:
        if self.closing:
            return
        transport = self.transport
        if transport is None:
            self.root.after(100, self._refresh_qemu_metrics)
            return
        emulator = transport.decoder
        for label, button in self.key_buttons.items():
            supported = self._key_supported(KEYS[label], self._manual_key_event(KEYS[label]))
            button.configure(state="normal" if supported or self.editing_input_mapping else "disabled")
        supported = transport.can_set_fold()
        self.fold_button.configure(state="normal" if supported else "disabled")
        if supported:
            opened = transport.fold_is_open()
            self._fold_is_open = opened
            self.fold_button.configure(text=self._text("fold_short_close" if opened else "fold_short_open"))
        else:
            self._fold_is_open = False
            self.fold_button.configure(text=self._text("fold_short_open"))
        width, height, _frame = emulator.display_snapshot()
        self.device_details.set(
            f"QEMU TCG · {emulator.config.chipset} · {width}×{height}"
            + self._virtual_network_notice(transport)
        )
        self.metric_values["run"].set(f"{transport.instructions:,}")
        self.metric_values["pc"].set(f"0x{transport.pc:08X}")
        self.metric_values["lcd"].set(f"{emulator.lcd_writes:,}")
        secondary = emulator.secondary_display_snapshot()
        sub_frames = secondary.get("sequence", 0) if secondary else 0
        frames = str(emulator.frame_sequence)
        if sub_frames:
            frames += f" + {sub_frames}"
        self.metric_values["frame"].set(frames)
        self.root.after(100, self._refresh_qemu_metrics)

    def _refresh_display(self) -> None:
        super()._refresh_display()
        if self.emulator is not None:
            self._refresh_secondary_display(self.emulator)

    def _close(self) -> None:
        if not self.closing:
            self._stop_transport()
        super()._close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("firmware", nargs="?", type=Path)
    parser.add_argument(
        "--qemu", type=Path,
        default=Path(os.environ.get("MSM5XXX_QEMU",
            Path(__file__).resolve().parents[3] / "bin" /
            ("qemu-system-arm.exe" if os.name == "nt" else "qemu-system-arm"))),
    )
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument(
        "--experimental-static-rex-controller",
        "--experimental-c80-controller",
        dest="experimental_c80_controller", action="store_true",
    )
    args = parser.parse_args()
    root = tk.Tk()
    firmware = args.firmware
    if firmware is None:
        root.withdraw()
        firmware = choose_from_library(root, FirmwareLibrary(DEFAULT_STATE_ROOT / "firmware_library.json"),
                                       resolve_ui_language("auto"))
        if firmware is None:
            root.destroy()
            return 0
        root.deiconify()
    state_dir = args.state_dir or DEFAULT_STATE_ROOT / "qemu-state"
    window = LiveWindow(
        root, firmware.resolve(), args.qemu.resolve(),
        state_dir.resolve(),
        args.experimental_c80_controller,
    )
    try:
        root.mainloop()
    finally:
        window._close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
