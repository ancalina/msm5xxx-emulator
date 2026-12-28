# Backend protocol (version 1)

The native desktop apps (Windows, macOS, Linux) draw their own UI and run the emulator through
this backend process:

```
python -m msm5xxx_emulator.backend [--qemu PATH]      # PYTHONPATH=<bundle>/src
```

`--qemu` defaults to `MSM5XXX_QEMU`, then `<bundle>/bin/qemu-system-arm[.exe]`.
`MSM5XXX_STATE_DIR` moves all saved state (default `~/.msm5xxx-emulator`).

## Framing

- One JSON object per line, UTF-8, on stdin (requests) and stdout (replies). Logs go to stderr.
- Request: `{"id": <int>, "method": "<name>", "params": {...}}` (`params` may be omitted).
- Reply: `{"id": <same>, "result": <value>}` or `{"id": <same>, "error": {"code": "...", "message": "..."}}`.
- Requests are answered strictly in order, one at a time. Slow calls (`library.scan`,
  `session.start`, `session.stop`) block the process, so a GUI runs them off its UI thread.
- Closing stdin stops the session (QEMU included) and ends the process.
- Error `message` is already in the UI language when the code is user-facing
  (`settings_error`, `mapping_invalid`, `network_time_error`, `detection_not_ready`, `input_error`).
  Other codes: `bad_request`, `unknown_method`, `bad_params`, `no_session`, `session_running`,
  `invalid_setting`, `battery_error`, `session_not_running`, `internal`.

Use one backend process per emulator window (multiple firmware run side by side, isolated) and
one for the library window.

## Methods

| Method | Params | Result |
| --- | --- | --- |
| `hello` | – | `{protocol, language, state_root}` |
| `ui.layout` | `all_keys=false` | `{language, keys:[{label, bit, row, column, column_span, group?, text, accessible_name}], navigation:{row, column, column_span, row_span}, metrics:[{key, title, description}], keyboard:{keysym: bit}, key_hold_ms}` |
| `settings.get` | – | `{persistent_state, virtual_network, network_host_time, network_start_time, network_signal, network_sid, network_nid, network_timezone, experimental_rex, ui_language, battery_level, uim_card_present, uim_mdn, uim_imsi, uim_min, uim_sid, uim_nid, uim_pin, uim_phonebook, uim_sms}` |
| `settings.set` | `key, value` | `null`; value type must match `settings.get`; `ui_language` ∈ `auto, ko, en`; `network_start_time` is `""` or `YYYY-MM-DD HH:MM`; UIM fields are validated by the card profile rules |
| `library.scan` | – | `{folders:[path], entries:[{path, name, model, chipset, size, available, last_booted, thumbnail, sha256}]}` (hashes and detects new files: slow) |
| `library.add_file` | `path` | `null` |
| `library.add_folder` | `path` | `null` |
| `library.remove_folder` | `path` | `null` |
| `library.remove` | `path` | `null` |
| `session.open` | `firmware` | `null`; selects the firmware for this process |
| `session.start` | – | `{title, model, chipset, width, height, firmware_sha256, keys:[bit], native_keys:[bit]}` (detection + QEMU launch: slow). `width/height` are the detected profile; the real LCD size comes with frames. `keys` is the bits that work now, including manual mappings. `native_keys` is the firmware-supported set without mappings. A client that stores mappings itself must treat `native_keys` as the firmware set; clearing a mapping then drops a key that was not in `native_keys`, with no restart |
| `session.stop` | – | `null`; powers off and saves the library thumbnail |
| `session.frame` | `since=-1, secondary_since=-1` | `{running, seq, [width, height, rgb], [secondary:{seq, enabled, preview, [width, height, rgb]}]}`; `rgb` is base64 of `width*height*3` bytes (R, G, B rows, top-down), present only when `seq` differs from `since`. Poll at 30 Hz |
| `session.state` | – | `{running, chipset, width, height, fold, virtual_cell, virtual_cell_reason, metrics:{run, pc, lcd, frame}, input_error}`; `fold`: `null` (no lid), `true` open, `false` closed. `virtual_cell_reason` reports a rejection, a receive-only limit or an access-only limit. Otherwise it is `null`. Poll at 10 Hz |
| `session.key` | `bit, pressed` | `bool` (accepted). Hold each press at least `key_hold_ms` before releasing |
| `session.keys` | – | `[bit]`; the same bits as `session.start`'s `keys`. Call it after changing or clearing a mapping when the client does not keep `native_keys` and mappings separately. No restart needed |
| `session.battery` | optional `level` (`-1` or integer `0..100`) | `{supported, level, raw, pending, error}`; changes ADC input live; omitted level queries current state |
| `session.fold` | – | `null`; toggles the lid |
| `session.network_time` | – | `null`; re-sends network time after a time setting change |
| `session.settings` | – | `{sections:[{title, fields:[{name, label, value, choices}]}]}`; `choices` is `null` for free text |
| `session.apply_settings` | `values:{name: text}` | `null`; validated; used by the next `session.start` (restart to apply) |
| `session.key_mapping` | `bit` | manual override `int` or `null` |
| `session.key_default` | `bit` | detected firmware event byte `int` or `null`, independent of overrides |
| `session.set_key_mapping` | `bit, value, clear_if_default?` | saved code or `null`; `value` `""` clears, else decimal, `0x..` or zero-prefixed hex byte; `clear_if_default` clears a value equal to the detected default |

Desktop positions come from `gui/locales/*.json` (`ko` is the shared geometry source).
Each `_layout` / `_extra_layout` entry is `[label, row, column, column_span?, group?]`;
three-element entries still mean one cell. `ui.layout` exposes the same coordinates
and `column_span` (default 1). Missing `group` means the outer keypad. Column 0 is
reserved for each desktop's existing side controls; columns 1–6 are equal front columns.
Rows 0–8 contain soft keys, the three navigation rows, Call/Clear/End, then the four digit rows.
Shortcut 4 (bit 28) is a desktop More menu action, not a grid cell.
`_navigation_layout` is `[row, column, column_span, row_span]` in that outer grid.
It is served as `navigation`, the bounds of a nested three-column, three-row grid.
Keys with `group: "navigation"` use coordinates local to that grid: Up (0,1),
Left (1,0), OK (1,1), Right (1,2), Down (2,1). All cells use normal platform buttons.
Consumers accept absent spans as 1 and absent navigation/group as a flat layout,
so earlier layout responses remain renderable. Spans and the optional group/bounds
are additive protocol-1 fields; clients must honor them to render this layout.

All 28 other key slots are always present in the grid, once each, including unsupported bits 23–27.
`ui.layout(all_keys=true)` lists all 29 roles as the role chooser catalogue; bit 28 has `row: null` and `column: null` because it has no grid cell. `all_keys` must be a boolean.
Disable and dim unsupported keys using `session.start` / `session.keys`, without
removing or moving them. Show Shortcut 4 only when supported and enable it only while
running. Protocol-1 clients may still receive a bit-28 layout entry from an older
backend; an absent entry means no grid cell is shown. Refresh key support after mapping changes. Optional contacts
still fill bits 23–28 in ascending event-byte order only when the detected table has
unused, unique physical contacts. These slot names do not assert firmware functions.
The keyboard bindings and matrix contact press/release path are unchanged, including
source-validated encoded contacts. Mobile frontends retain their own layouts.


Changes to `settings.*` that affect a running machine (`persistent_state`, `virtual_network`,
`network_host_time`, `network_start_time`, `experimental_rex`) take effect on restart
(`session.stop` + `session.start`), except network time, which `session.network_time` applies live.
`battery_level` applies live; `-1` preserves the configured ADC default (normally exactly `0xc2`).
Non-default values wait for firmware calibration. See [battery conversion](../../../docs/battery.md).

### Native Linux updates

`updates.check` takes `{"current":"0.2.0-rc"}` and returns null or a release object
with `version`, a GitHub release `page`, and its AppImage `asset`. `updates.prepare`
takes that object as `release`, validates the download's size and SHA-256, and
stores it in user state. `updates.apply` atomically replaces the user-owned
`APPIMAGE`, retains `<image>.old`, and schedules a restart after the native UI
stops its sessions and exits. It rejects a .deb/source installation. The Linux
client uses a separate backend connection for updates, keeping session requests
responsive. `check_updates_on_start` is a boolean app setting, defaulting to true.
Windows uses Velopack and macOS uses Sparkle; source-archive replacement is retired.


### Input matrix roles

| Method | Parameters | Result |
| --- | --- | --- |
| `session.matrix` | – | `{rows, columns, codes:[[int or null]]}` or `null` without a physical matrix |
| `session.contact` | `row, column, pressed` | `bool`; hold/release a raw physical contact |
| `session.matrix_bindings` | – | `[{bit, row, column, source}]`; effective keypad routes into the matrix |
| `session.set_matrix_binding` | `row, column, bit=null` | Updated effective bindings; assign a keypad role, or reset that cell's user assignment |
| `session.reset_matrix_bindings` | – | Updated effective bindings; remove all matrix assignments for this firmware |

Rows and columns are zero-based. `codes` preserves ROM values, including zero,
no-key sentinels and duplicate codes; `null` means no ROM value is available.
Raw contact release must name the held row and column; a different cell is left held.
Always display the code alongside any friendly name. A role is a bit from
`ui.layout(all_keys=true)`, not a ROM event code. `source` is `detected`,
`user` (matrix assignment), or `key_mapping` (the existing event-byte override).
Show detected versus user-assigned status, with the key name and coordinates
in tooltips and accessible labels. Multiple roles can reach one contact.

Assignment requires completed detection and a live physical matrix. Coordinates
must be JSON integers in the detected bounds; `bit` must be an integer from
the role catalogue or `null`. Booleans and numeric strings are rejected.
Invalid values return `invalid_matrix_binding`; unavailable firmware identity
returns `detection_not_ready`. Failed writes leave existing settings intact.
One user matrix assignment is kept per bit and per cell: assigning a bit moves
its previous assignment and replaces any user role on the destination cell.
Reset removes only matrix assignments; detected routes and existing event-byte
mappings remain available.

A verified scanner calibration uses the same `detected` route as a firmware
table. It supplies defaults only when the static table is absent. Calibration
does not modify the saved assignments or event-byte overrides.

Assignments persist in `last_config.json` under `matrix_keymaps`, keyed by the
same detected firmware SHA-256 as `manual_keymaps`. Each firmware value is an
object of bit strings to `[row, column]`; copies with the same identity share
assignments. Settings writes use the existing shared lock and atomic replacement.
Invalid saved cells are ignored against the current geometry.

`session.key` gives a user matrix assignment priority over the detected route
and event-byte override for that bit. It holds the physical contact until
release, retaining the original pressed contact across mapping edits. The
existing one-key-at-a-time rule applies; a rejected press does not release
another key. `session.keys` includes matrix-only roles. Frontends must refresh
both `session.keys` and `ui.layout` after edits so optional roles become usable,
and release held input when leaving a window or edit mode. Use an explicit edit
action and a role chooser; normal matrix gestures keep using `session.contact`.

### REX task inspection

`session.tasks` takes no parameters and returns a coherent list of
`{tcb, name, entry, state, sigs, wait_mask, priority, timers}` records.
Each timer has `{address, remaining_ticks, sigs, wakes}`; `wakes` means its
signal intersects this task's wait mask. Callback delivery has `wakes: null`
and includes its callback address; its eventual signal effects are unknown.
Ticks use the firmware timer API's units; absolute-deadline timers also include
`deadline`. An opaque nonzero `notification_arg` has `wakes: null`. Diagnostic
`?address:ticks` entries have unproven wake effects. `state` is `running`, `ready`, or `blocked`. `name` and `entry` are
null when the code does not establish them. The snapshot briefly stops the
CPU and restores its prior run state. Unsupported signatures, an unstarted
session, or an uninitialized task list return `[]`; corrupt lists raise an
error rather than returning incomplete results. `session.task_diagnostics`
returns the task/wait/timer stall line, including unsupported/unavailable
status. Inspection never writes guest memory. Callback-capable tasks also report
`suspended` and the raw pending `callbacks` count. Unknown names/entries remain
null; REX embedded names are bounded to the code-proven field size.

UIM controls apply at the next boot. `uim_card_present` defaults to true. MDN and MIN require ten digits, IMSI requires fifteen digits, SID is 0–32767, and NID is 0–65535. PIN is empty or 4–8 digits. Phonebook accepts up to 16 `Name|number` lines, and SMS accepts up to 16 hexadecimal record lines. The PIN field is masked in the Tk settings window. Changing or clearing the test PIN selects a separate card. Each persistent card retains its own retry counter and guest edits.

Network controls apply at the next boot: `network_signal` is 0–100 percent of the ideal decoded energy (default 100; the firmware determines bars); `network_sid` is -1 (signature-selected default) or 0–32767; `network_nid` is -1 (default 65535) or 0–65535; `network_timezone` is -33 (existing automatic offset) or -32–31 signed half hours from UTC. Defaults preserve existing cell messages and RF selection. An explicit offset also applies when refreshing network time.

Admission binds decoder, IRQ and RF instruction signatures. The legacy receive-only path also recognizes an IRAM FIFO copy helper and the GPIO 0x03000720 LSB-first 24-bit RF serializer; its copied helper is revalidated live at every access. Bit 8 of the native `legacy-profile` PLL encoding selects the LSB-first format without changing the existing 22/24-bit encodings. A zero PLL width selects the indexed searcher and its low-register writer. The indexed layout reads search status at 0x03000298 and writes encoder data at 0x03000484. The other encoder layout uses 0x03000298 for transmit data.

A configured cell does not establish that firmware has reached RF initialization, accepted sync or started paging. With an access-only limit, the cell can acknowledge access attempts on the paging channel but cannot assign a traffic channel. An origination alone does not confirm a connected call or delivered SMS. Refreshing network time updates the sync message live. The handset reads the new time when it next acquires sync.

Native probe offsets 0x264/0x268/0x26c report legacy search hits, gate/RF/mode state and decoder frames, respectively. Offset 0x270 reports the raw transmit power byte sampled at the start of the last admitted burst.

`session.gpio_contacts` returns detected physical contacts as
`[{"pin": 0, "role": null, "level": true}]`. Levels come from native readback;
`null` means the physical consumer role is unproven. An empty list means no
source-qualified live pins are available. `session.gpio_level` takes
`{"pin": 0, "level": false}` and returns whether the request was sent. The
next contact readback confirms the resulting level. The current GPIO0 route
shares the existing open/closed input transport; matrix contacts keep their
separate `session.contact` API and ownership.
