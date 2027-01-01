# Experimental QEMU TCG backend

Status: developer preview. All guest execution uses QEMU; root launchers
open the QEMU live display.

## Boundary

The backend uses QEMU system emulation with native C MMIO/device hot paths.
Python performs firmware detection, constructs fail-closed machine properties,
decodes completed LCD writes, and owns the GUI. GDB and QMP are control and
checkpoint interfaces; they are not per-access device buses.
Loopback LCD/GDB control sockets assume a trusted local user session.

The prototype currently provides:

- ARMv4T execution with explicit reset CPSR and detected RAM/SP geometry;
- deterministic instruction-counted virtual time;
- native IRQ, SBI/DC0, LCD, matrix, exact-site MA2 command bus,
  REX timer,
  CFI command set 0002 x16 NOR, and GPIO 24LC256 boundaries;
- persistent raw NOR/EEPROM images scoped by firmware SHA-256;
- a batched full-duplex LCD/input transport;
- native fallback or rejection when a detector cannot close a protocol class.

The secondary x16 NOR property keeps its existing name, `fujitsu-x16-nor`.
Its five hexadecimal fields give the primary size, command base, aperture size
and two identification words. A sixth field specifies the erase layout.
`uniform` uses 64 KiB sectors. `bottom` divides the first 64 KiB into eight
8 KiB sectors. `dual` divides both ends. The detector checks the driver record,
command bus and sector map or erase routine independently of the returned
identification words. The aperture can exceed the driver's sector range.
Where the map is absent or conflicts with the existing device, the five-field
form retains the legacy geometry. Storage file sizes and offsets stay unchanged.

The MA2 path currently models the indexed command bus, physical FIFOs,
virtual-time compact sequencer, channel assignment, controls, and exact
voice-record decode. Audio output uses the native chip renderer and PCM transport; renderer
coverage remains experimental.

No detector uses a firmware filename or model-name branch. Device properties
come from firmware signatures, call shapes, consumers, and runtime readback.

## Partial flash dumps

Detection notes list missing address ranges referenced by recognized startup
copy loops, checksum loops and flash drivers. The first address is included
and the end address is excluded. A validated read past the supplied bytes
can extend the NOR map up to the next supported capacity below RAM. The
loader fills missing bytes with `0xFF` and keeps them out of the supplied
code used for detection. Erased flash cannot restore missing code or assets.

A linked page-program descriptor supplies the sector layout for a writable
top-boot bank. When a block-unlock driver walks two IDs with identical
uniform sectors, bounds and callbacks, the virtual bank reports the first
supported ID. An unlock-bypass writer and erase routine can identify a
missing bank between checksum ranges. Without its sector table, the emulator
uses virtual 64 KiB sectors and reports an unknown device ID. Blank banks
start erased so the guest can format them.

Select the boot image first. Use the secondary flash and NAND image settings
for separate parts on supported boards. The emulator keeps the supplied
prefix of each bank. Timed NAND input must contain complete main/OOB pages.
Missing rows start erased. A main-only bridge uses the data area of each
page. Saved device state is separate from the input files. A storage-only
dump does not identify its boot image.

## External RAM boot devices

The queued SBI bridge at `0x03000a00` is admitted by complete initialization,
write and completion-poll code signatures in both original and loaded ROM.
Packed register transactions to PMIC slave `0x22` complete on a guest START
pulse. Completion bit 16 at `0x03000a80` is latched and write-one-to-clear.
The PMIC ADC exposes the existing configured virtual ADC byte after conversion.
Unsupported slaves and overflowing transactions receive no completion.

A separately qualified filesystem driver describes the external Intel/Sharp
NOR bank at `0x12000000`. Its 8 MiB supplied dump bank contains a filesystem
partition of 96 sectors of 64 KiB and resources above `0x12600000`. The first supported descriptor
in its supplied ordered table determines the ID. The driver either identifies
at that address or uses a four-byte query aperture at `0x00400000`; normal reads
at the latter retain boot ROM contents. The existing QEMU CFI01 implementation
handles the array, status, PCR, block locks, erase and program commands.

The supplied upper 8 MiB bank seeds an independent persistent backing file,
retaining its filesystem and resources. Existing backing is retained, and a size
mismatch is rejected. Original and loaded driver bodies,
RAM-copy descriptor linkage, sector geometry and read callback are checked before
admission. The separately qualified QDSP address translator, bounds checker and
reset-control descriptor also admit the `0x08000000..0x08ffffff` program/data
aperture, with the existing `0x08c00000` controller overlay. Upload-table RAM
plans subtract that admitted aperture, retaining disjoint uploads without
duplicating native RAM owners. Neither the RAM test nor firmware battery/storage
checks are bypassed.

An admitted byte-wide 43/42 LCD producer also supports MSB-first RGB565 and
its two-pixel address offset. Original and loaded initialization/window/blit
bundles must match; the retained raster requires the complete source init and
full pixel coverage before publication. Unclassified control traffic retains
the last complete raster and requires fresh initialization before further updates.

A delay-table MA-5 driver can place its byte index and data ports outside
the LCD window. The paired register-bank reset checks and linked byte accessors
identify the port addresses. They remain mapped when PCM output is disabled.
The halfword LCD mirror keeps its separate access-width contract.

The sparse halfword six-row keypad can bind its scan-enabled status level only
when the descriptor-backed, paired-event debounce helper shares the scanner's
byte queue. The live descriptor remains checked on GPIO reads, and the loaded
source is revalidated. Menu and confirm mappings additionally require the exact
same-image KEYEMUL grammar and unique corresponding matrix cells.

For a five-column scanner with one sense port, the wire model treats each
driven column as an output. Driving all five low checks for a pressed key.
Driving one low selects just that column. The detector follows the byte decode
and event tables to map contacts and uses the separate status pin for End.
When a flip input occupies the first slot, End uses the second slot for both
updates and acknowledgements.

A 42/43 window initializer with matching 16,384-pixel FIFO clear establishes
128×128 geometry before execution. The decoder waits for a bounded window
before publishing that port, so an unframed boot clear cannot select a raw
protocol or displace the panel's later rectangle updates.

## DMD and MA2 launch decisions

At revision `83f640e2`, the loader can change the in-memory boot copy of
the DMD download routine or the MA2 FIFO wait. To count these changes,
inspect the final patch selections in `qemu/transport.py` after resolving
overlaps and immediately before copying the bytes. A mapped DMD programming
port takes precedence over the legacy download patch. If both patches would
write the same byte, the loader drops the MA2 patch.

An audit of 830 images found identical selections in default and virtual
network modes. Each row counts images once per mode.

| Routine | Earlier detector count | Current candidates reaching selection | Boot copies changed |
|---|---:|---:|---:|
| DMD download | 148 | 158 | 29 |
| MA2 FIFO wait | 7 | 9 | 9 |

Of the 129 DMD candidates left unchanged, 37 used programming ports,
64 had a different entry signature and 28 failed the remaining legacy
loader checks. No MA2 patch was dropped for overlap. The two sets of
changed boot copies were disjoint.

In each mode, 53 images failed before selection. The loader found no ARM
exception vector table in 37 images and rejected 16 board input mappings
that overlapped existing MMIO. Six of the earlier DMD candidates were in
this group. The counts describe launch decisions only. They do not show
whether the guest executed a changed routine.

## Current representative gate

`handset idle` means entry into the firmware's statically identified idle
consumer with supporting frame/task evidence. Process liveness, a visible
frame, or a running scheduler does not count.

| Firmware | Current final-source result |
|---|---|
| SCH-X350 | cold storage initialization, then one same-state warm QEMU process reaches UISIdle entry `0xC125C`, body `0xC1308`, and 20M further guest instructions; physical END reaches the input task, while UI power/reset effects remain pending |
| SCH-X250 | Anycall splash/animation; idle entry not reached in 30 s |
| SCH-X250RUS | Anycall splash/animation, then fatal loop at `0x1608`; idle entry not reached |
| SD810 | detector-accepted DMD completion reaches one 120×160 boot splash frame; the idle timer/IRQ route remains unresolved |
| KTFT-X3500 | detector-admitted DC0 battery profile reaches a stable standby frame, but current module remains module0B and the module1/idle consumer is not closed |

No row is yet a release pass. X350 cold initializes the raw storage; restarting
with the same `--state-dir` reaches the entry and body in one process without
guest register or memory writes. The strict idle-consumer boundary is closed,
and REX/LCD activity continues for 20M further instructions. Physical END
press/release reaches the input task, but its UI power effect, reset, and
cross-firmware gates remain. SD810 keeps native
fallback because the periodic IRQ producer is not evidence-closed. The project
alpha gate remains five real handset-idle passes among the fixed set.

Input support is also evidence-scoped. A physical event must have one unique
matrix or sideband producer. END event `0x51` is no longer rejected merely
because it is absent from the matrix table; absent, ambiguous, or colliding
physical producers still fail closed. X350 has carried END press/release into
its input task, but the downstream UI/power effect is not yet proven.

The drive/select low-five scanner admits label-free geometry: a reset-copied
row table selects active-high GPIO734/GPIO674 lines while GPIO728/GPIO668 drives the same bits
low. Both conditions must hold for a pressed cell to pull a column low. The
GPIO720/GPIO660 bit2 status contact is a separate unclassified input. Its source codes
do not establish a physical END, power, or fold label. The exact row loop and
its copied descriptor, prefix signal-clear store, IRQ helpers and settling
driver are checked independently of event table contents. Raw cell input follows
the source row permutation and remains available when event-table storage
cannot be resolved; semantic key labels remain unavailable.

Input and board-contact admission clip source bytes to the configured NOR
extent. Trailing file bytes must not become immutable values at RAM addresses.
The seven-row switch also accepts a source-bounded plain counter and a
source-closed IRQ helper that clears two row-shadow banks. Its descriptor may
come from the early reset overlay copy, including the explicit GPIO1080 byte
pulse, rather than the ordinary initialized-data copy. Same-ISA ARM manual
calls retain validated literal return continuations and require source-backed
callee instructions.

## Determinism and reset

The interactive runner uses:

```text
-icount shift=6,align=on,sleep=on
```

Guest virtual time remains instruction-counted. LCD batching uses the virtual
clock. A QMP system reset clears device state, counters, pending IRQ/timers,
matrix/ready state, and bit-banged I2C transaction state while retaining RAM
and persistent flash/EEPROM contents. A native reset smoke verifies those
boundaries.

Headless verification can opt in with `Transport(..., virtual_time=True,
virtual_first_ns=deadline)`. This uses `-icount shift=6,align=off,sleep=off`.
Start `replay()` in a thread, call `virtual_pause(deadline, stop, inputs)` to
wait for the virtual deadline and drain the device streams, and call
`virtual_continue(next_deadline)` to arm the next checkpoint and resume.
`inputs` contains `(key_bit, pressed)` pairs injected while paused; choose the
first deadline as the earliest input or sample. Deadlines are absolute virtual
nanoseconds; the actual stop is returned, within one 64 ns instruction quantum.
This mode is intended for headless verification.

Verification disables the GDB idle observer, host audio output, and periodic
wall-clock battery updates. Battery and explicit network-time changes require
the guest to be paused. An audio stream, when requested, must be consumed
concurrently; verification applies backpressure instead of discarding LCD or
audio stream data. `MachineMonitor.verification_summary()` reports stream
drops and the existing SBI and LCD access counters at a paused checkpoint.
The separate fixed-size `lcd-trace` capture cannot be combined with
verification; use the streamed LCD records instead.
Audio sideband records are retained in a temporary stream for the run. When
PCM is disabled, unsupported audio operations remain guest-device rejections
and do not stop frame verification; their records remain available for the
checkpoint event count and digest. `save_verification_audio(path)` exports the
complete stream while paused and refuses to overwrite an existing file.

Fresh default headless runs may supply `verification_cache=private_directory`.
The cache records the prepared decoder, QEMU arguments, and initial device
files, keyed by firmware bytes, source and QEMU fingerprints, configuration,
and relevant environment. Existing persistent state or external media bypass
the cache; cached seeds are copied into a fresh state directory. The directory
must be private to the current user and contains firmware-derived data.

The 24LC256 device implements 64-byte page wrapping. Write-cycle busy/NACK
timing is intentionally still unmodeled until a firmware-visible timing class
is proven.

## Build and run

The local verified target is QEMU `v10.2.1`, `arm-softmmu`. Linux and macOS use
the checked source staging and native build wrapper:

```sh
./native/qemu/build_qemu_native.sh \
  /path/to/qemu-10.2.1.tar.xz /new/build/work
```

Set `MSM5XXX_DTC_SOURCE` to a checkout at the revision recorded in
`native/qemu/qemu_build_inputs.env`.

The Windows workflow calls the same staging script before its MinGW build.

Run a matching binary archive:

```sh
./run_linux.sh                         # firmware chooser
./run_linux.sh FIRMWARE --state-dir /path/to/qemu-state
./run_macos.command                    # Intel macOS 15+ chooser
```

Windows uses `run_windows.bat`; double-click for the chooser or drag one
firmware file onto it. Source builds can set `MSM5XXX_QEMU` to an external
`qemu-system-arm` path.

The Android arm64 client and its pinned QEMU build command are in the
[public Android source tree](https://github.com/ancalina/msm5xxx-emulator/tree/engine/qemu-tcg-alpha-20260809/android-client).

Applying boot settings restarts the native QEMU process. Keep the same state
directory across restarts; firmware-owned cold storage initialization can be
required before a persistent warm boot reaches idle. Writable state is kept in
a separate firmware-identity subdirectory. Existing root-level state remains
assigned to the first firmware opened after upgrading.

## Release gates

1. Close the current X250RUS early-device fatal protocol without invented RX.
2. Prove real handset-idle paths, including persistent warm storage.
3. Verify reset, storage parity/quiescence, input effect, and reject telemetry.
4. Run the full source tests and native build on the exact staged tree.
5. Verify Linux, Windows, and Intel macOS 15+ archives without firmware or evidence.

A six-row, five-column scanner may also read its end key, folder switch and
headset detect from GPIO pins. When the scan loop, the folder and headset
consumers and the initialised port descriptor all match, the machine holds the
end key released, the folder open and the headset absent. The host end key
drives that status pin. Folder closing and headset insertion are not offered.
Named keys beyond digits, clear, send and end apply only to the one ROM key
table whose screens were checked.
