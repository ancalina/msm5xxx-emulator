# Optional native display pixel runs

The default decoder retains the existing Python protocol and publication rules.
Its hot router now avoids repeated optional-observer lookups and calls to absent
observers. An additional, disabled-by-default path executes already-admitted
pixel runs in the QEMU process and returns pixels plus exact cursor/counter
state. No firmware identifiers, recorded frame hashes, or guessed source
bindings select this path.

## Enable and disable

Build the patched QEMU with the existing staging/build scripts, then launch the
ordinary frontend with:

```sh
MSM5XXX_DISPLAY_NATIVE=1 PYTHONPATH=src python -m msm5xxx_emulator.qemu.live_display \
  /path/to/firmware.bin --qemu /path/to/patched/qemu-system-arm
```

The transport adds `display-native=on` to the MSM machine properties and uses
the new parser only on its LCD socket. The default is off. Unset the variable,
or set it to `0`, to retain the legacy 16-byte LCD stream with the Python
dispatch improvement. Native mode requires both the patched QEMU and patched
Python frontend; a pre-change QEMU does not recognize the machine property.

`MSM5XXX_DISPLAY_FAST_LIB` is a separate **offline test** option. It loads a
prebuilt shared library through ctypes and executes the same C engine in the
host process. It is not required for live QEMU mode. Leave it unset during
normal live use and performance measurements of the QEMU-side path.

```sh
cc -std=c11 -O3 -Wall -Wextra -Werror -pedantic -fPIC -shared \
  native/qemu/msm5xxx-display-fast.c -o /tmp/libdisplay-fast.so
MSM5XXX_DISPLAY_FAST_LIB=/tmp/libdisplay-fast.so \
MSM5XXX_DISPLAY_FAST_VERIFY=1 PYTHONPATH=src python /path/to/replay.py
```

`MSM5XXX_DISPLAY_FAST_VERIFY=1` runs a Python shadow for each accepted offline
native prefix, compares framebuffer, counters, cursors and both display APIs,
and raises at the first checked differing state field/primary byte with the
end-of-prefix logical record position. Secondary differences name the field.
This verification mode adds deliberate overhead. The supplied
`result/equivalence/compare.py` additionally runs independent original and
candidate interpreters and compares every primary publication and every batch
snapshot, including Python fallback. The live synthetic integration harness
mirrors the canonical guest writes and actual received telemetry in Python.

## Ownership and supported work

Python continues to decide protocol, geometry, source admission, commands,
power state, fallback and publication. The existing `_lcd_fast_write` binding
is the prerequisite for offering a native seed. The C core accepts only the
following bounded states:

| Mode | C work | Python-owned boundary |
| --- | --- | --- |
| 1: primary page | One/two-bit page RAM writes and an RGB scanout of the current eight-row page | Geometry must already be rendered and stable; source-specific page dialects remain Python-owned; original page flush publishes |
| 2: RGB565 GRAM | Halfword data at `0x02800002`, window cursor progression and dirty RGB spans | Existing parallel-2 GRAM addressing must be active; original command/telemetry flush publishes |
| 3: direct RGB565/RGB444 | Halfword pixels, original origin/wrap/axis order, exact expected-write completion | Existing direct transfer must be active; completion is returned immediately so Python publishes at the same logical write |
| 4: secondary page | The exact generic `PagePanel` data path, its 2,048-byte RAM and full 96×64 RGB scanout | Committed generic panel only; original commands and flush retain sequence, enable state, rejection and snapshot semantics |

Secondary subclasses, source-bound panels, audio-overlapping ports, incomplete
admission and unsupported formats retain Python execution. A native run stops
**before** the first unowned address, width, value or record kind. A completed
direct frame also stops the run immediately. Its result precedes any following
legacy record. Raw writes invalidate cached native page renders so that later
Python mutations cannot reuse stale pixels.

For primary pages, the cached row is compared with the current working
framebuffer at the original flush point. Another display aperture can modify
that framebuffer after the native run, so the changed bit computed earlier by
C is not sufficient to decide publication. For secondary pages, unchanged
dirty RAM still increments the panel sequence when the original `flush()` does;
the native cache does not turn that into a no-change suppression.

The separate `msm5xxx-display-packed2.c` is a complete C11 port of the Packed2
parallel observer, with canonical state import/export and an optional Python
shadow wrapper. It is compiled into the staged QEMU build but is not an
exclusive stream owner in this integration. Packed2 observation runs alongside
the generic decoder in the original design. Replacing that observer alone
cannot suppress the generic writes or redefine the primary frame sequence.
Its standalone speed measurements must therefore be reported separately from
live transport gains.

## Code boundaries

| File | Responsibility |
| --- | --- |
| `native/qemu/msm5xxx-display-fast.c/.h` | Pure C11 state validation, bounded prefix execution, pixel conversion and portable result serialization |
| `native/qemu/msm5xxx-display-bridge.c/.h` | QEMU/GLib chardev negotiation, pending-write catch-up, framing, compression and reset handling |
| `native/qemu/msm5xxx-display-packed2.c/.h` | Independent Packed2 observer with full retained state |
| `src/msm5xxx_emulator/qemu/display_fast.py` | Seed qualification, atomic result validation/import, incremental live parser and offline differential wrapper |
| `src/msm5xxx_emulator/qemu/native_packed2.py` | Explicit prebuilt-library Packed2 adapter and observer shadow mode |
| `transport.py` | Opt-in launch property and LCD parser selection; public frontend APIs remain unchanged |

The existing MSM device has small hooks at record append, periodic flush,
send completion, initialization and reset. New engines remain separate from
the large device file. The staging script hashes, copies and compiles all six
new C/header files. There is no new language or runtime compiler dependency.

## Stream protocol

All integers are little endian. Legacy records remain 16 bytes and retain
their original bytes and ordering. Audio, storage, input and other non-display
consumers keep their existing dispatcher and dedicated channels. The existing
LCD chardev is full duplex; no new socket is needed.

| Direction | Envelope | Body |
| --- | --- | --- |
| QEMU → Python checkpoint | `kind=E0:u8`, `version=1:u8`, `reserved=0:u16`, `anchor:u32`, `capabilities:u32`, `reserved=0:u32` | None; capability bit 0 supports zlib seeds |
| Python → QEMU raw seed | `M5H1`, `length:u32`, `anchor:u32`, `reserved=0:u32` | Core seed |
| Python → QEMU compressed seed | `M5Z1`, `encoded_length:u32`, `anchor:u32`, `decoded_length:u32` | One complete zlib stream |
| QEMU → Python raw result | `kind=E1:u8`, `version=1:u8`, `reserved=0:u16`, `length:u32`, `anchor:u32`, `reserved=0:u32` | Core result, padded with zeros to 16 bytes |
| QEMU → Python compressed result | `kind=E1:u8`, `version=2:u8`, `reserved=0:u16`, `encoded_length:u32`, `anchor:u32`, `decoded_length:u32` | One complete zlib stream, padded with zeros to 16 bytes |

A checkpoint is appended at the existing periodic flush. Python processes all
preceding records, then may send a seed for its established pixel state. QEMU
accepts it only after the checkpoint has been completely sent and before any
subsequent output has escaped. It first executes any still-buffered raw prefix,
then subsequent compatible writes. A stale offer is ignored and raw streaming
continues. The guest does not wait for a seed response or a synchronous host
round trip.

The 96-byte core seed is 24 unsigned 32-bit fields, starting with `M5D1`,
version 1, mode, port, access size, width and height. Remaining fields encode
only the selected mode's cursor/window/count/format state. Page seeds append
current RAM and retained scanout. RGB span modes need no initial framebuffer,
because they return only pixels actually written.

The 128-byte result starts with `M5R1` and the returned 24-field state, followed
by consumed-write count, reserved zero, flags, span count, body size and three
reserved zeros. Flag bit 0 marks immediate publication; bit 1 describes a
page-scanout change. The body is page RAM plus RGB, or ordered non-overlapping
spans of `first_pixel:u32`, `pixel_count:u32`, then packed RGB888 bytes. Python
validates the entire result, original immutable seed fields and all span
bounds before mutating counters or display state.

Encoded and decoded messages are limited to 4 MiB. Zlib level 1 compresses
seeds when it saves more than 64 bytes and results when it saves at least
64 bytes. The decoder requires one exact
stream with the declared output length; truncation, trailing data,
concatenated streams and oversized expansion are rejected. QEMU already
requires zlib. The bridge can be compiled with `MSM5XXX_DISPLAY_NO_ZLIB` for a
raw-only build; the pure C pixel engine never depends on zlib or GLib.

Reset invalidates ownership and queued seeds. If part of an outbound message
has already been sent, its remaining tail is retained so the host can finish
the frame. Whole unsent messages are discarded. A partially received seed
envelope is drained across reset and its stale anchor cannot acquire state.
This preserves stream framing without applying a stale execution plan.

## Verification and current limits

Synthetic differential tests cover page bitplanes, direct/GRAM cursors,
secondary page state, control and telemetry handoff, partial transfers,
rejection, frame timing and malformed packets. Bridge tests compile the real C
bridge against GLib/zlib, use minimal QEMU chardev-registration stubs, and run
ASan/UBSan. A separate generated ARM guest tests the actual built QEMU,
compressed socket messages and Python decoder against a reference at every
logical publication boundary. See the result reports for executed counts and
the exact source/build hashes.

The supplied corpus lacks the original firmware files required by all 268
constructors. It also has empty/truncated/trailing recordings and one missing
memory-mapped framebuffer seed. Runtime-only original/candidate comparison is
useful regression evidence, but it does not recreate source-specific geometry
or source-bound secondary admission. Native mode remains opt-in until those
source-complete replays and target-device measurements are available.

The implementation avoids a full protocol port because the measurements show
dispatch overhead dominates, most protocol decisions are rare, and broader
ownership would require evidence unavailable from this input. Small page runs
can cost more to seed and serialize than their raw records; compression reduces
traffic but cannot guarantee CPU savings for every pattern. Measure the actual
firmware and host before choosing native mode as a default.
