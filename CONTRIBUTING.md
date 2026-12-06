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

### Development direction

- One generic MSM5xxx machine. Detectors read the firmware, build a validated
  device profile, and pass it to the native QEMU devices as properties.
- Prefer modelling a chip or standard part once over fixing a single image.
  A new device goes in its own module, not into the machine core.
- Guest behaviour must stay deterministic and reproducible.
- A change must not make any previously working firmware worse. Check the
  affected images before and after (screenshots at 5/15/30/60/120 s).
- Native C handles timing-critical devices; Python handles detection, the
  backend protocol and the frontends, which all share one backend.
