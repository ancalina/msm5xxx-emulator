#!/usr/bin/env python3
from __future__ import annotations
import msm5xxx_emulator.detection.plan as boot_plan

import logging
from pathlib import Path
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from PIL import ImageTk

from ..core.constants import BUILD_CODENAME
from msm5xxx_emulator.detection.registry import device_domain
DEFAULT_STATE_ROOT = device_domain('storage.configuration').DEFAULT_STATE_ROOT
from .controls import ControlsMixin, LAYOUT, METRIC_TEXT
from .display_view import DisplayViewMixin
from .locale import UI_TEXT, resolve_ui_language, system_ui_language


LOGGER = logging.getLogger("gui")


STATE_ROOT = DEFAULT_STATE_ROOT
LAST_CONFIG = STATE_ROOT / "last_config.json"


def choose_firmware() -> Path | None:
    root = tk.Tk()
    root.withdraw()
    try:
        chosen = filedialog.askopenfilename(
            filetypes=((UI_TEXT[system_ui_language()]["firmware_file_type"], "*.bin *.hex *.hxb"),
                       (UI_TEXT[system_ui_language()]["all_file_types"], "*"))
        )
    finally:
        root.destroy()
    return Path(chosen) if chosen else None


class Window(ControlsMixin, DisplayViewMixin):
    def __init__(self, root: tk.Tk, firmware: Path, *,
                 experimental_c80_controller: bool = False) -> None:
        LOGGER.info("window create firmware=%s build=%s", firmware.name, BUILD_CODENAME)
        self.root = root
        self.root.minsize(360, 640)
        self.firmware = firmware
        self.ui_language_preference = self._load_ui_language()
        self.ui_language = resolve_ui_language(self.ui_language_preference)
        self.overrides = self._load_config()
        if experimental_c80_controller:
            self.overrides["rex_static_controller_experimental"] = True
        self.emulator: object | None = None
        self.worker: threading.Thread | None = None
        self.stop = threading.Event()
        self.generation = 0
        self.closing = False
        self.commands: queue.SimpleQueue[tuple[object, ...]] = queue.SimpleQueue()
        self.states: queue.SimpleQueue[tuple[int, dict[str, object]]] = queue.SimpleQueue()
        self.save_errors: queue.SimpleQueue[str] = queue.SimpleQueue()
        self.held: dict[int, set[str]] = {}
        self.keyboard_bits: dict[str, int] = {}
        self.keyboard_sources: set[str] = set()
        self.pending_key_releases: dict[str, str] = {}
        self.photo: ImageTk.PhotoImage | None = None
        self._screen_item: int | None = None
        self._render_cache: tuple[object, bytes, int, int, int, int] | None = None
        self._prepared_profile: tuple[object, dict[str, object]] | None = None
        self._settings_requested = False
        self.status = tk.StringVar(value=self._text("ready"))
        self.model = tk.StringVar(value=self._text("detecting"))
        self.device_details = tk.StringVar(value="")
        self.metric_values = {
            "run": tk.StringVar(value="—"), "pc": tk.StringVar(value="—"),
            "lcd": tk.StringVar(value="—"), "frame": tk.StringVar(value="—"),
        }
        self.metric_titles: dict[str, ttk.Label] = {}
        self._tooltip_after: str | None = None
        self._tooltip_window: tk.Toplevel | None = None
        self._configure_style()
        self._build()
        self._bind_keyboard()
        self._restart()
        self.root.after(50, self._refresh)
        self.root.after(50, self._refresh_display)
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Phone.TFrame", background="#242424")
        style.configure("Phone.TLabel", background="#242424", foreground="#eeeeee")
        style.configure("Device.Phone.TLabel", background="#242424",
                        foreground="#ffffff", font=("TkDefaultFont", 9, "bold"),
                        padding=0)
        style.configure("Detail.Phone.TLabel", background="#242424",
                        foreground="#aeb7c2", font=("TkDefaultFont", 8), padding=0)
        style.configure("MetricName.Phone.TLabel", background="#242424",
                        foreground="#8fa1b5", font=("TkDefaultFont", 8), padding=0)
        style.configure("MetricValue.Phone.TLabel", background="#242424",
                        foreground="#e8edf2", font=("TkFixedFont", 8), padding=0)
        style.configure("Phone.TButton", padding=(4, 1), width=6, anchor="center")
        style.configure("Tool.Phone.TButton", padding=(4, 1), width=10)
        style.configure("Half.Phone.TButton", padding=(0, 1), anchor="center",
                        font=("TkDefaultFont", 7))
        style.configure("Nav.Phone.TButton", padding=(0, 1), anchor="center")
        self.root.configure(background="#1b1b1b")

    def _build(self) -> None:
        outer = ttk.Frame(self.root, style="Phone.TFrame", padding=10)
        outer.pack(fill="both", expand=True, padx=8, pady=8)

        self.screen = tk.Canvas(outer, width=1, height=1, background="black",
                                highlightthickness=0, bd=0)
        self.screen.pack(fill="both", expand=True, pady=(0, 6))

        controls = ttk.Frame(outer, style="Phone.TFrame")
        controls.pack()
        self.controls = controls
        self.key_buttons: dict[str, ttk.Button] = {}
        # Every cell takes the previous keypad's key size: a span-2 front key and a side key are one
        # standard key, a half column is half of one; labels never stretch the grid.
        probe = ttk.Button(controls, text="Cancel", style="Phone.TButton")
        key_width, key_height = probe.winfo_reqwidth() + 4, probe.winfo_reqheight() + 2
        probe.destroy()
        controls.columnconfigure(0, minsize=key_width)
        for column in range(1, 7):
            controls.columnconfigure(column, weight=1, uniform="front")
        navigation = ttk.Frame(controls, style="Phone.TFrame")
        row, column, columns, rows = UI_TEXT["ko"]["_navigation_layout"]
        navigation.grid(row=row, column=column, columnspan=columns, rowspan=rows, sticky="nsew")
        for index in range(3):
            navigation.columnconfigure(index, weight=1, uniform="navigation")
            navigation.rowconfigure(index, weight=1, uniform="navigation")
        for label, row, column, *options in LAYOUT:
            span = options[0] if options else 1
            parent = navigation if len(options) > 1 and options[1] == "navigation" else controls
            button = ttk.Button(parent, text=self._key_text(label),
                                style="Phone.TButton", takefocus=False)
            if parent is navigation:
                button.configure(width=0, style="Nav.Phone.TButton")
            elif column > 0 and span == 1:
                # Half-width satellites keep the standard key size; a smaller label fits it.
                button.configure(width=0, style="Half.Phone.TButton")
            button.grid(row=row, column=column, columnspan=span, sticky="nsew", padx=2, pady=1)
            self.key_buttons[label] = button
            button.bind("<ButtonPress-1>",
                        lambda _event, key=label: self._mouse_key_press(key)
                        if not self.key_buttons[key].instate(["disabled"]) else "break")
            button.bind("<ButtonRelease-1>",
                        lambda _event, key=label: self._mouse_key_release(key))
            button.bind("<Button-3>",
                        lambda _event, key=label: self._edit_key_mapping(key))
        rows = 1 + max(row for _, row, *_ in LAYOUT)
        for row in range(rows):
            controls.rowconfigure(row, weight=1, uniform="rows")
        # Fixed size: grid shrinks label-wide cells back to the standard key size instead of growing.
        controls.configure(width=key_width * 4, height=key_height * rows)
        controls.grid_propagate(False)

        tools = ttk.Frame(outer, style="Phone.TFrame")
        tools.pack(pady=(2, 4))
        self.settings_button = ttk.Button(tools, text=self._text("settings"),
                                          command=self._settings,
                                          style="Tool.Phone.TButton")
        self.settings_button.grid(row=0, column=0, padx=2)
        self.capture_button = ttk.Button(tools, text=self._text("capture"),
                                         command=self._save_png,
                                         style="Tool.Phone.TButton")
        self.capture_button.grid(row=0, column=1, padx=2)

        ttk.Separator(outer).pack(fill="x", pady=(3, 1))
        self.model_label = ttk.Label(outer, textvariable=self.model, anchor="w",
                                     justify="left", wraplength=330,
                                     style="Device.Phone.TLabel")
        self.model_label.pack(fill="x")
        self.device_details_label = ttk.Label(
            outer, textvariable=self.device_details, anchor="w", justify="left",
            wraplength=330, style="Detail.Phone.TLabel",
        )
        self.device_details_label.pack(fill="x")
        metrics = ttk.Frame(outer, style="Phone.TFrame")
        metrics.pack(fill="x")
        for column in range(2):
            metrics.columnconfigure(column, weight=1, uniform="metric")
        for index, key in enumerate(("run", "pc", "lcd", "frame")):
            cell = ttk.Frame(metrics, style="Phone.TFrame")
            cell.grid(row=index // 2, column=index % 2, sticky="ew", padx=(0, 8))
            title = ttk.Label(cell, text=METRIC_TEXT[self.ui_language][key][0],
                              style="MetricName.Phone.TLabel")
            title.pack(side="left")
            value = ttk.Label(cell, textvariable=self.metric_values[key],
                              style="MetricValue.Phone.TLabel")
            value.pack(side="left", padx=(6, 0))
            self.metric_titles[key] = title
            self._bind_metric_tooltip(title, key)
            self._bind_metric_tooltip(value, key)
        self.status_label = ttk.Label(outer, textvariable=self.status, anchor="w",
                                      justify="left", wraplength=330,
                                      style="Detail.Phone.TLabel")
        self.status_label.pack(fill="x")
        self.status.trace_add("write", self._sync_status_visibility)

        def wrap_status(event: tk.Event) -> None:
            length = max(120, event.width - 24)
            self.model_label.configure(wraplength=length)
            self.device_details_label.configure(wraplength=length)
            self.status_label.configure(wraplength=length)

        outer.bind("<Configure>", wrap_status)
        self._apply_ui_language()

    def _sync_status_visibility(self, *_args: object) -> None:
        if self.status.get():
            if not self.status_label.winfo_manager():
                self.status_label.pack(fill="x")
        else:
            self.status_label.pack_forget()

    def _close(self) -> None:
        if self.closing:
            return
        self.closing = True
        self._hide_metric_tooltip()
        firmware = getattr(self, "firmware", None)
        firmware_name = firmware.name if isinstance(firmware, Path) else "unknown"
        LOGGER.info("window close begin firmware=%s", firmware_name)
        self.generation += 1
        self.stop.set()
        if self.worker and self.worker.is_alive():
            self.worker.join()
        self._show_save_errors()
        try:
            self.root.destroy()
        except tk.TclError:
            pass
        LOGGER.info("window close complete firmware=%s", firmware_name)


def main() -> int:
    """Compatibility module entry point for the QEMU desktop application."""
    from ..qemu.live_display import main as qemu_main
    return qemu_main()


if __name__ == "__main__":
    raise SystemExit(main())
