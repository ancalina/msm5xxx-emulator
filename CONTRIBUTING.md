# Contributing

- Never commit firmware dumps, state sidecars, logs, screenshots,
  reverse-engineering project files (e.g. IDA databases, Ghidra projects),
  SoundFonts, credentials, or absolute local paths.
- Add a synthetic regression test for behavior changes.
- Preserve deterministic guest CPU, memory, device, timer, and storage behavior.
- Describe firmware evidence by hash, offset, and minimal trace; do not attach
  proprietary bytes.
- Contributions must be compatible with `GPL-2.0-or-later`. Do not submit
  GPLv3-only or AGPL code: distribution with QEMU must use GPLv2.

## Layout

| Path | Contents |
| --- | --- |
| `src/msm5xxx_emulator/` | Python package: detectors, devices, GUI, `qemu/` transport and live display |
| `native/qemu/` | QEMU machine sources, upstream patches, pinned build inputs and scripts |
| `android/` | Android client and its runtime build scripts |
| `ios/` | iOS GLib/QEMU cross-build scripts and the SwiftUI app shell |
| `tests/` | Unit and native regression tests |
| `docs/` | Backend and source distribution notes |
| `dev-tools/` | Contributor tools, e.g. `profile_diff.py` for checking a change against your firmware |

Run the tests from the repository root:

```sh
python3 -m pip install -e ".[test]"
PYTHONPATH=src:tests python3 -m unittest discover -s tests
```

Tk tests require the interpreter’s Tk bindings and a display; Xvfb works on Linux.

## Guidelines for coding agents

These rules apply equally to people and to AI coding agents. Agents should read
this section before changing code.

### Do not

- Select device behaviour by model name, file name, file hash, environment
  variable or command-line flag. Behaviour is chosen only from code signatures
  found in the firmware image.
- Hardcode ROM addresses, register values or tables taken from one image.
  Derive them at runtime from the code pattern that uses them.
- Commit firmware, firmware-derived data (formatted storage images, address
  tables, screenshots, disassembly, reverse-engineering project files) or
  fixtures built from them. Tests use synthetic data.
- Bypass firmware checks (RAM tests, battery, storage, watchdog) or patch,
  seed or force guest code, registers or memory. Model the hardware instead.
- Leave debug hooks, trace/force tools or global debug state in production
  code paths.
- Draw over or alter the emulated screen, or change the overall app flow.
  Desktop and mobile frontends follow their platform's UI conventions.
- Mix unrelated changes, reformat untouched code, or break existing tests.
- Ignore I/O errors on persistent state. A failed read or short write must
  never turn into an erased or truncated image; report it instead.
- Accept unchecked input. Parse device properties and host files completely,
  check ranges and sizes, and reject invalid values.
- Copy guest memory through host-endian types. Use explicit little-endian
  reads and writes.
- Keep device state in globals. Devices own their state and register reset
  handling; stored contents survive a reset, transient state does not.
- Write native C in a different style. Match the surrounding code: braced
  blocks, one statement per line.
- Quote or reference leaked or proprietary source code.
- Open pull requests from `dev` to `main`. Work on a topic branch and target
  `dev`.
- Merge `dev` into your branch. Rebase onto the current `dev` instead.
- Compare firmware bytes, tables or code against values copied from one image.
  An equality check against one dump is a hash check in disguise.
- Change behaviour for the whole CPU or machine (instruction semantics, memory
  map, timers, interrupt routing) because one signature matched. Limit the
  change to the code or device that was detected.

### Detectors

- Verify the whole code path the device depends on: every call, literal pool
  and caller chain that the model relies on. One matching instruction is not
  evidence.
- Take sizes, addresses and geometry from what the firmware programs, not from
  published specifications or from the dump you tested.
- Bounds-check every read. Truncated or unrelated input must return "not
  found"; a detector must never raise on it.
- Add negative tests with synthetic data: unrelated code, similar code with
  other constants, and truncated input.
- Know every image the detector matches (see below). If it matches images you
  did not target, show that they use the same hardware, or narrow it.

### Changes to shared code

The CPU model, machine core, `qemu/transport.py`, timers, interrupt routing and
storage persistence affect every firmware. Open an issue that explains the
hardware behaviour before changing them, and expect the full regression check
below to be required.

### Before opening a pull request

Check the change against every firmware dump you have, not only the one you
fixed. A change must not make any working firmware worse.

1. Run the unit tests.
2. Find the images the change affects. With a `dev` worktree as the base and a
   built `qemu-system-arm`:

   ```sh
   python3 dev-tools/profile_diff.py --base ../dev-tree --candidate . \
       --qemu path/to/qemu-system-arm --out ~/msm5xxx-profile-diff ~/firmware
   ```

   It only reads the dumps and builds the QEMU launch without starting it. It
   lists every image whose detection or QEMU machine changes.
3. Run each listed image, and the image you targeted, before and after the
   change: fresh state, no key input, screenshots at 5/15/30/60/120 s. Any image
   that loses its screen, boots less far or starts failing blocks the pull
   request unless the description explains it.
4. For native changes, run the native tests.

Coding agents: firmware collections belong to the user. Ask the user before
reading a firmware folder or running the emulator on it, and say which folder
and roughly how long it takes. Work on copies; never modify, move, upload or
commit dumps, and never paste their contents into a pull request.

### Pull request description

- The hardware behaviour modelled and the code evidence (image hash, offsets,
  a minimal trace).
- Scope: how many images were scanned, which ones the detection matches and
  changes (hash prefix), and a before/after table for them.
- Known limits, and anything inferred rather than verified.
- Commit messages: one plain subject line that describes the change. Leave out
  tool or AI attribution lines; they are removed when merging.

### Development direction

- One generic MSM5xxx machine. Detectors read the firmware, build a validated
  device profile, and pass it to the native QEMU devices as properties.
- Prefer modelling a chip or standard part once over fixing a single image.
  A new device goes in its own module, not into the machine core.
- Work on families, not single dumps. When fixing one firmware, look for other
  dumps on the user's computer that share its hardware: the same driver code,
  the same detector match, or the same chipset and manufacturer generation.
  Compare them and develop the model so that it covers all of them, and report
  which ones it fixes, leaves unchanged or cannot handle yet. Coding agents ask
  the user before searching or running those dumps (see "Before opening a pull
  request").
- Guest behaviour must stay deterministic and reproducible.
- A change must not make any previously working firmware worse. Check the
  affected images before and after (see "Before opening a pull request").
- Native C handles timing-critical devices; Python handles detection, the
  backend protocol and the frontends, which all share one backend.

### Shaping a change

The emulator is organised as chip blocks (UART, interrupt controller, timers,
GPIO and keypad matrix, SBI, DMD and sound ports, modem registers), standard
parts (NOR and NAND flash, EEPROM, LCD controllers, sound chips, PMIC and ADC)
and a board description that says which parts a phone has and how they are
wired. Aim each change at one of these layers.

- One model per piece of hardware. Before adding a detector or a device path,
  look for the existing model of that part (fold and other board inputs, flash
  geometry, battery ADC, display writers) and extend it. A second, parallel
  reader for the same hardware is harder to keep correct than one model with
  one more variant.
- Split by hardware, not by phone. A pull request titled after one phone that
  also changes several shared parts is hard to review and to land. Send the
  shared part (for example a flash command set or a board input) as its own
  pull request, and let the phone-specific description list which parts it
  uses.
- Match meaning, not bytes. Long fixed byte sequences of one compiled function
  usually match one firmware build only. Anchor on short instruction patterns
  and then check the data flow: which register or table is read, where the
  value goes, which call consumes it. Accept compiler variations (register
  allocation, instruction order, literal pool placement) that do not change
  that flow.
- Take sizes and windows from evidence. A size inferred from what is left
  over in an address window, a fixed open/closed state, or an ignored command
  is a shortcut: mark it in the code as `shortcut: <limit>, <when to upgrade>`
  and mention it in the pull request.
- Keep model names out of the code. Identifiers, constants, file names and
  test names describe the hardware concept (`board_input`, `x16_nor`), never a
  phone model. For standard parts prefer the standard name (command set,
  interface) over a vendor name. Model names belong only in the pull request
  text.
- Tests prove the behaviour with synthetic code. Do not select test images by
  file name, and do not mock away the detector being tested.
- Native sources are split into regions listed in
  `native/qemu/msm5xxx-poc-source-map.json`. Regenerate the map with
  `dev-tools/split_native.py` after moving or adding code; do not edit it by
  hand, and do not drop declarations or functions that other regions use.
- Rebase onto the current `dev` before opening a pull request; a branch based
  on an old `dev` usually has to be reimplemented instead of merged.
- Never synthesise subscriber identity or bypass a lock or security check in
  the firmware (UIM/RUIM, SPC, SIM lock). Model the card or part; if the
  firmware stops at an "insert card" screen, that is the correct result.
