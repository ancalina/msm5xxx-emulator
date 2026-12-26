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
mkdir -p build
cc -std=c11 -O3 -Wall -Wextra -Werror -pedantic -fPIC -shared \
  native/qemu/msm5xxx-display-fast.c -o build/libdisplay-fast.so
MSM5XXX_DISPLAY_FAST_LIB="$PWD/build/libdisplay-fast.so" \
MSM5XXX_DISPLAY_FAST_VERIFY=1 PYTHONPATH=src python /path/to/replay.py
```

`MSM5XXX_DISPLAY_FAST_VERIFY=1` runs a Python shadow for each accepted offline
native prefix, compares framebuffer, counters, cursors and both display APIs,
and raises at the first checked differing state field/primary byte with the
end-of-prefix logical record position. Secondary differences name the field.
This verification mode adds deliberate overhead. The private comparison harness additionally runs independent original and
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

## Verification and rollout

The strict firmware-backed gate uses pristine `dev` at `642d826` and separate
original/candidate interpreters. It preserves recorded batch boundaries and
compares every primary publication, both display snapshots, geometry, protocol
labels, sequence counters, LCD totals and reconstructed per-port totals.
Firmware and recordings remain private analysis inputs outside the repository.

| Strict constructor comparison | Recordings |
| --- | ---: |
| Complete byte-identical replay | 260 |
| Byte-identical available prefix; incomplete recording | 4 |
| Empty recording, no positive replay evidence | 4 |
| Candidate-only differences | 0 |

The gate compared 383,776 batches and 58,393 individual primary publications.
The C engine consumed 120,806 records in 598 runs across 16 recordings.
All 268 primary firmware files were available. Two recordings are truncated;
two contain bytes outside their recorded batch lists. Their missing boundaries
remain input gaps; no batch list was shortened to manufacture a pass.

Pristine constructor replay matches 225 recorded primary outputs and disagrees
with 35. Full transport initialization is required to distinguish omitted live
source bindings from real disagreements in the existing decoder. It executes
normal source admission and stops before guest launch. Recorded geometry and
pixel hashes never authorize a device or native path.

Of the 35 constructor disagreements, 32 come from missing transport bindings
in the supplied harness. Full initialization restores their recorded output.
Three remain real baseline disagreements: normal admission rejects unclosed
GPIO serial/boot-page sources; each has one fewer primary publication. Both original and candidate produce the same rejection and every
available pixel/counter state. Those admission rules are preserved.

The complete strict comparison was repeated after rebasing onto `7114de2`.
All 260 complete replays and four usable prefixes remain byte-identical;
four empty inputs remain without positive evidence. There are zero candidate
mismatches or blocked comparisons. Full initialization matches 257 recorded
outputs and retains the same three baseline disagreements. Every classification
is unchanged after the rebase. Initialized replay compares 62,280 primary
publications and 151 secondary events across 383,776 batches.

After rebasing onto `7114de2`, the complete suite passes: 2,637 tests under a
6 GiB Python address-space limit, including 484 environment/fixture skips, plus
two ASan/UBSan tests separately. ASan needs a larger virtual shadow mapping;
its two small tests pass without that virtual-address restriction. The new
regression test verifies that native raw fallback
retains the existing 256-record replay chunks and GIL yield checks. The patched
monolith also passes the mechanical splitter's parsing step, producing 12 C
files (36,562 lines after the rebase). Native engines and bridge logic remain
in separate files.

A Linux x86-64 QEMU 10.2.1 build used the existing pinned-DTC build script.
The standalone engine also builds as C11 with strict warnings. Synthetic suites
cover bitplanes, direct/GRAM cursors, secondary state and power, publication
boundaries, malformed/compressed packets, partial transfers and reset.
Real synthetic ARM guests also pass GRAM and secondary-display scenarios with
native disabled, native enabled, and fragmented native packets. Every primary
publication, secondary publication, telemetry snapshot and final state matches
a fresh pristine process replaying the same reconstructed stream.

Twenty display-heavy firmware images ran for 120 seconds per mode on the
rebased `7114de2` build. All 20 have comparable results, zero losses, and no new
errors or rejections. Nine have differing wall-clock checkpoints from animation,
fading or boot progress. E430's static/blank classification changes while its
final pixels are identical. The initial 642d826-based gate had the inverse
classification change on that image, also with identical final pixels. Six
additional off/on captures on that initial base cover the classification change,
a fading image and a black-frame checkpoint; all reproduce pristine decoding
exactly for their own streams. On the rebased build, one real firmware consumed
9,926 native records in one packet and retained equal checkpoints. These
elapsed-time comparisons do not assert identical guest scheduling.

### Live decoder CPU

These 60-second boot samples compare pristine `7114de2` with the rebased patch
using the original cProfile-enabled measurement method on an i7-8700K under
WSL2. Percentages are one core's Python decoder CPU;
they include profiling overhead and exclude GUI CPU. The same patched QEMU
binary is used throughout, with native execution disabled for the pristine and
stage-1 conditions.

| Firmware | Pristine | Stage 1, native off | Native on |
| --- | ---: | ---: | ---: |
| x4000 | 34.22% | 28.28% | 30.43% |
| SCH-E140 | 9.62% | 7.43% | 7.60% |

The x4000 samples processed 480,984 / 643,455 / 643,940 LCD writes; E140 processed
187,011 / 186,954 / 186,954. Equal wall time does not imply equal guest work.
Neither target consumed native pixel records, so these samples cover the
Python dispatch and transport paths. Packed2 has no exclusive live C ownership.
Five uninstrumented 60-second samples per condition, after a 10-second warmup,
give these median decoder CPU percentages:

| Firmware | Pristine | Stage 1, native off | Native on |
| --- | ---: | ---: | ---: |
| x4000 | 15.06% | 12.75% | 12.99% |
| SCH-E140 | 1.52% | 1.52% | 1.42% |

Mode order alternates between samples. Source replays ran concurrently; host
scheduling and guest work vary between samples. Raw instruction/write counts and per-write costs are retained with the private
measurements. Neither target used native pixel records in any sample. The
native-on/off spread therefore does not demonstrate a C pixel-engine gain.

Keep native mode opt-in on desktop and Android. Packed2 remains an independent
observer beside the generic decoder. Short secondary runs can cost more to
seed and return than their raw writes, and ARM/Android performance is unmeasured.
A default change requires representative end-to-end gains, preserved publication
semantics, and target-device measurements.

## Multiple displays and rectangular writes

`FirmwareConfig.displays` lists the main screen first. Each `BoardDisplay`
records the controller, visible dimensions, command and data ports, and
controller-space origin. Detection supplies the initial description. The loaded
display plan replaces it after checking writer ownership and geometry. A
controller reported as `auto` still uses the existing runtime probes. Port
numbers describe the board bus. For example, the native 0x1c002000 alias emits
0x1c000002 in the trace.

On boards with a shared mode register, both entries report it as the command
port and identify the main and outer lanes separately. A linear GRAM panel has
a pixel port and no single command port. The page and packed grayscale panels
report visible pixel dimensions even when one write transfers several pixels.

The two halfword FIFOs at 0x02800000 and 0x02000000 are independent only
when the main initializer, outside clear and byte-to-halfword rectangle
writer agree. Both controllers keep the 0x43 column and 0x42 row bounds.
Only the visible rows of the outside RAM reach the frontend. Its byte values
use the existing `unverified-byte-preview` encoding. The byte-wide 0x44/0x45
controller shares the indexed RGB565 window writer. Its first frame requires
coverage of every screen pixel. Later windows retain the surrounding pixels.

Use `display_snapshot()` and `secondary_display_snapshot()` for the two
scanouts. The backend's `session.frame` accepts independent `since` and
`secondary_since` sequence numbers. A secondary-only update can return
`secondary.rgb` without a new main RGB payload. The GUI layout is unchanged.
