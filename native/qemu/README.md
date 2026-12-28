# QEMU TCG probe machine

This directory contains the experimental QEMU `v10.2.1` backend used by the
root launchers. It includes no firmware.

Stage and build the pinned QEMU source on Linux or macOS:

```sh
./native/qemu/build_qemu_native.sh \
  /path/to/qemu-10.2.1.tar.xz /new/build/work
```

Set `MSM5XXX_DTC_SOURCE` to a checkout at the revision recorded in
`qemu_build_inputs.env`.
Set `MSM5XXX_TCG_INTERPRETER=1` to build QEMU with its TCG interpreter
instead of native code generation. Interpreter builds use `-O3`.

The same staging script is used by the Windows build. It verifies the pinned
upstream archive and patches, derives hashes for local sources, and verifies
the staged copies against those hashes. The generated manifest records the
hashes used for the build.

Run:

```sh
PYTHONPATH=src python3 -m msm5xxx_emulator.qemu.live_display [FIRMWARE] \
  --qemu /path/to/qemu-system-arm --state-dir /path/to/qemu-state
```

The live display reuses the existing firmware detector and display decoder.
Omitting `FIRMWARE` opens the same chooser as the desktop GUI.
It passes only detector-accepted machine properties, starts QEMU without GDB
register/memory seeding, and transports LCD writes plus accepted physical input
edges over a loopback TCP chardev. A second loopback chardev releases the paused
QEMU startup through GDB. Per-MMIO Python callbacks are not used.

`Transport.set_matrix_cell(row, column, pressed)` accepts zero-based firmware
scan coordinates through the same native input path as labeled keys. It applies
the detected row permutation and column sense levels without requiring an event
table. Cell and labeled-key presses share the one-contact limit; release uses
the remembered contact. Electrical-only profiles expose no inferred key labels.
Legacy low-five key-table positions already name hardware rows; the cell API
converts its scan index separately.
Source-qualified row734 and direct-byte-sense scanners also expose their separate
GPIO720 bit-2, GPIO66c bit-4 or descriptor-dispatch GPIO72c bit-4 contact through
`set_auxiliary_input(pressed)`.
Row734 status contacts also retain their physical level across byte, halfword
and other readers; descriptor and opcode checks remain diagnostic telemetry.
Their physical identities remain unclassified. These inputs are independent of
the held matrix cell; status bits outside the column mask retain their own level.
Byte scans can also expose GPIO694 bit-4 (candidate 0x51) through the matrix
sideband and GPIO670 bit-4 (candidate 0x87) through the auxiliary input. Both
remain unclassified. The GPIO670 software gate and the original two-scan press /
one-scan release filter remain firmware-owned; their key table is not required.
Halfword wire and KP low-five models read physical row-latch state for byte and
halfword sense accesses, including readers outside the matched scanner.
Output-row wire models preserve GPIO readback until every declared row's output
enable is set; reset-time GPIO tests run before the keypad configures those pins.

Byte GPIO scans may select six rows in a loop and a seventh row in a separate
column*7+6 phase. Detection proves the extra bank is inactive in the loop,
selected alone in the tail phase, and selected with all other rows for presence.
The scan order is independent of register order and key-table availability.
A source-linked GPIO694 bit4 contact remains separate from the low4 columns;
its original candidate filter requires two equal press scans and one release.

Some copied-row scanners also sample a separate GPIO728 bit1 switch. Its
source filter produces 0x5f on the high path and 0x60 on the low path, requiring
one equal high scan and two equal low scans under the original guards. The
physical sensor type remains unverified. `set_matrix_switch(asserted)` controls
this input independently of a held matrix cell and the auxiliary contact.
The high default selects the source's high switch state; software guards remain
firmware-owned. A peer sharing the EEPROM GPIO aperture retains that backing
and its writes; overlapping EEPROM data, direction or clock pins are rejected.
An existing boot contact on a matrix sense pin retains its source-qualified
read before keypad output directions are enabled.

The four-byte board input packet is `(0x81, level, endpoint, 0)`: endpoint 0
controls the primary status input and endpoint 1 controls its configured peer.
Levels must fit the selected mask. Board telemetry byte 3 identifies the same
endpoint; addresses, masks, levels and accepted/rejected command counts remain
independent. The peer keeps unrelated GPIO bits and row latches intact.

Row734 rows conduct when their GPIO734 output is high and their GPIO728 enable is low;
source and RAM checks remain diagnostic telemetry. KP rows
use GPIO728 bits 1–4 and GPIO720 bits 10/9, with pull-ups when no row is selected
and conduction through any selected held row. Split low-five rows use GPIO728
bits 0–4 and GPIO724 bit 14 with the same physical sensing semantics. Their source read PCs remain
admission evidence. Copied seven-row tables use the same physical wire plane
for sparse GPIO724 row masks, including pre-scan and other sense readers. Their
separately proven GPIO72c bit-4 input remains unclassified; firmware owns its
qualification counters and any GPIO720 bit-13 gate. Their physical rows and
columns remain available when event labels are missing or ambiguous. Byte GPIO models also
use the physical latches across all detected row banks.
Direct scanners use physical GPIO row latches when their scan loop, event
lookup, presence writes, and input ownership match the byte GPIO detector.
Their labeled event-table positions remain in firmware scan coordinates.
The GPIO property keeps its legacy PC fields as source proof anchors; an
unconditional scanner uses its row-initialization instruction as the first anchor.
Sparse halfword and byte GPIO rows also remain available when the addressed
event grid lacks verified digit labels; raw cells do not infer those labels.
A source-closed byte row switch and idle scan can expose physical cells when
the key-table lookup is unavailable; such profiles carry no inferred events.
Descriptor row shadows can also use direct byte sense reads and reset-copied
lookup tables. Five-row scans retain their source-proved pin permutation.
Source-proved stack lookup copies preserve their byte provenance. Scan slots
that drive every row inactive are excluded from the physical cell coordinates.

QEMU owns persistent NOR/EEPROM state. The desktop
default is `~/.msm5xxx-emulator/qemu-state`; `--state-dir` overrides that root.
Applying boot settings restarts QEMU. Different firmware images use separate
SHA-256 subdirectories. Existing root-level state stays with the first
firmware opened after upgrading.

Current representative firmware status and release gates are documented in
[../../docs/QEMU_TCG_BACKEND.md](../../docs/QEMU_TCG_BACKEND.md). A visible frame or live process is not by itself a
handset-idle pass.

For native boot-input diagnostics, the disabled-by-default machine property
`experimental-boot-contact=GPIO:PC:MASK:WIDTH` accepts hexadecimal fields. GPIO
must be `0300066c` or `0300072c`; byte loads support masks `2` and `4`, and
halfword loads support masks `8` and `1f`. The configured Thumb guest load receives the
released bits while other reads and all writes retain the MSM backing value.
The entire four-byte register must have no other device owner. Every matching
load receives the release, including after reset; `boot-contact-state` counters
accumulate across resets. Automatic binding is limited to complete reset/key/LCD
source classes, reparsed against the immutable loaded image with RAM and GPIO
ownership checks. Other uses remain manual diagnostics.

The DMD programming device is selected from the firmware register protocol.
`dmd-programming-ports=on` enables its command, data and reset state machine;
`dmd-programming-readback-760=on` selects the alternate readback port pair.
The device captures uploaded halfwords and serves the two readback streams in
protocol order without consulting guest PCs or CPU registers. `dmd-5500-device=on`
enables the start/status/completion protocol; completion is raised by a QEMU
virtual timer and acknowledged by the guest.

`experimental-gpio660-lcd=on` enables a passive GPIO observer.
Halfword writes to 0x03000660 enter the existing LCD trace stream regardless
of the writer. All access widths and reads retain the actual backing bytes.
The whole four-byte register must have exclusive MSM backing at its correct offset;
no input, status, clock, GPIO or pixel value is synthesized. `gpio660-lcd-state`
reports captures. Source graph/loaded-image admission and serial decoding are
separate requirements before automatic use.

The paired DMD readback layout is selected by the source-code recognizer and
uses the alternate readback port pair when required by that protocol.
late release with the alternate address register. Values are hexadecimal.
No layout preloads DSP words or skips guest comparisons. All captured halfwords,
barriers, widths, source PCs and register contexts remain required. This property
has no automatic source admission yet.

The optional `sharp-primary-nv=BASE:SIZE:SECTOR:ID0:ID1` machine property maps an
exclusive writable x16 CFI01 partition inside the primary ROM envelope. It is
experimental and disabled by default. The caller must preserve all supplied
bytes in the drive seed and exclude that range from raw loader writes.

ID `b0:e1` with size `200000` and sector `2000` selects a bottom-boot part:
eight 8 KiB blocks, then 31 blocks of 64 KiB, with no partition or lock
commands. Only this part may start at `200000`.

Its `sharp-pcr` flash capability records matching halfword `60/04` transactions
and reads back address-latched partition bits through identifier word 6. The
flash property `sharp-pcr-reset` chooses a compatible bottom (`0x100`, default)
or top (`0x400`) reset value; this choice does not identify the original part.
The `sharp-locks` capability tracks lock and lock-down bits per block, including
identifier readback and protection for single-word program, buffered program,
and erase. Blocks reset to locked. The machine mode enables this capability;
`sharp-nv-wp-high=on` explicitly selects a compatible WP# high pin level (the
default is low). This fixed virtual pin does not establish original GPIO wiring.
Partition timing and read-while-write execution remain unimplemented.

Automatic EFS selection requires a source-qualified Sharp driver, descriptor,
and relocated table, rechecked against the loaded image. The selected range is
seeded from the capture and excluded from raw loader writes. The observed x16
driver configures PCR separately from block locks; it unlocks before erase and
relocks after programming. The selected board mirrors status into both x16
byte lanes for its two observed polling conventions; the opt-in
`sharp-nv-status-mirror` property leaves the existing default unchanged.
This admission does not establish physical WP# wiring
or the original part's reset orientation.

`intel-adjacent-nv16=BASE:SIZE:SECTOR:ID0:ID1` selects a single x16 CFI01 device
between the primary ROM end and RAM, with the same exclusive-owner checks as
`intel-adjacent-nv`. Its status lane is `0x80`; the older adjacent mode retains
two x8 lanes (`0x8080`). The new mode enables confirmed erase: `20` arms an
operation and a valid `D0` in the same sector is required to modify the array.
All supplied primary bytes remain immutable. These properties do not infer
physical geometry or reconstruct missing NV records.

The copied middle-aperture x16 NAND class uses data/address/command ports at
`0x01800000`/`0x01900000`/`0x01a00000`, with 16 MiB of main data, 512-byte pages
and 32-page erase blocks. Automatic binding requires a reset-linked copy table,
closed producer instruction contracts, matching loaded source, and a compatible
NOR/RAM map. It does not use a model name or whole-image hash allowlist.

This class also requires `raw-nand-ready=ADDRESS:MASK`: the source-owned GPIO
input is either `03000728:1` or `03000720:10`. It follows NAND status bit 6;
other GPIO bits and backing writes are retained. The final memory map must leave
the entire halfword on the passive MSM RAM underlay. Operations in this existing
main-area bridge complete synchronously. Original NAND contents, spare/OOB
storage and physical timing are not supplied; an erased virtual main area can
legitimately lead firmware to a missing-data error screen.

ARMv4/v5 word transfers honor the alignment-check control bit. With checks
disabled, word loads rotate an aligned word and word stores align the address
down; explicit alignment requirements and ARMv6+ behavior are preserved.

The default-off `experimental-contract-gpio-pmic-serial` property supplies a
64-register readback device on GPIO output `030006e8` (data 9, clock 10),
direction `030006f4` bit 9, and input `03000720` bit 9. The seven-bit command
contains a six-bit register address and read/write bit; data transfers are eight
bits, most significant first. Registers reset to zero and acquire values only
from guest writes. GPIO backing and unrelated input bits are preserved. The
selected GPIO bank must have exclusive ownership throughout machine setup.

`pmic-control=VARIANT:RESET` selects the same serial core with chip-select framing
and eight reset bytes (16 hex digits). Variants 0..3 set the low five bits
of registers 1..8.
Variant 0 uses the word GPIO ports above and active-low select bit 16.
Variant 3 uses those word ports with data bit 18, clock bit 19, and select bit 16.
Variants 1/2 use halfword output/input `03000668`, direction `03000678`,
data bit 3, clock bit 4, and active-low select bit 1/2 respectively.
For these variants the detector matches relocated writer/reader signatures,
closes their descriptor and interrupt-mask route, and decodes the expected-value
switch linked to the readback waiter. Actual loaded source spans must match.
An existing source-detected serial contract keeps ownership of the GPIO path.
Reads sample before a rising clock edge and advance after its falling edge;
repeated MMIO reads keep the current bit. Deselect or invalid turnaround aborts
an incomplete frame. Complete writes replace the stored byte.

Variant 4 uses halfword GPIO `03000724` for data bit 14 and clock bit 8,
`03000730` for direction and `03000728` bit 9 for active-high select.
Six address bits precede a two-bit command (`10` read, `01` write). Readers
sample after each falling edge. The first reset byte sets power status
register `0x20`. The remaining seven bytes must be zero. Selection requires
the matching clock and sampling code, a copied GPIO descriptor, and the
register's masked startup check.
Reset low bits are a virtual policy derived from the firmware's pre-write
requirements; physical part identity and upper reset bits are unverified.
`pmic-control-state` reports completed read/write transaction counts.
QEMU `-d unimp` logs each completed `pmic-control` transaction as its wiring
variant, read/write operation, six-bit register and stored byte. Aborted frames
produce no transaction record. Register 0x0a/0x0c status-clear semantics remain
unverified; they retain ordinary byte storage rather than an inferred W0C/W1C.

`experimental-contract-lcd-1c-selector` requires `external-lcd-1c=on`. It binds
writes at offset 0 as a command/data selector (0/1) and offset 2 as the payload.
Only payload writes enter the LCD trace. Other offsets retain backing values.
Automatic selection requires paired serial routines with register-readback
consumers, and a separate selector/window/pixel-clear grammar for the display.
The clear extent supplies display dimensions when no explicit geometry exists.

The source-linked boot-sector route uses `boot-status-nor=on` with the
private `msm5xxx-boot-status-nor-state` backend. Its protected x16 instance
owns one supplied 64 KiB sector at `boot-status-nor-base` (default
`0x007f0000`). The secondary NOR remains separate. The detector checks
the linked erase, ready poll and address unlock. A caller can establish
the sector through its erase argument and shared status descriptor or
through the original four-byte program path. An unlock routine that masks
the sector index and complement to six bits selects
`boot-status-nor-six-bit=on`. The default width is seven bits. Erase takes
1 ms of virtual time. Reset preserves committed private media. Migration
is unsupported. No physical IDs or missing media are supplied. The
distinct 0x60/0xd0 bus is excluded.

`mdocplus=BASE` maps a DiskOnChip Millennium Plus register window (0x2000
bytes, `DoC_Mplus_*` layout) with the named private `msm5xxx-mdocplus` backend:
one 16 MiB floor, ChipID `41`, 32768 pages of 512+16 bytes, 32 pages per block.
The detector takes BASE from the TrueFFS scan, which writes DOCControl and its
complement to CtrlConfirm and accepts ChipID `40`/`41`, at the end of a single
direct call chain. The window may replace part of an inferred main-RAM span but
no other device. New media is erased and the guest formats it. Program and erase
reach the backend before the array changes; a failed write leaves the array
unchanged and sets NAND status FAIL. Reset keeps stored contents.
`companion-link=STATUS:BASE` models the command lane of a companion processor
that owns the display. The detector takes both addresses from the linked frame
sender, receiver and pixel writer. STATUS bits 0-5 are the chip's active-low
ready inputs and bit 6 is its reset line. Each `02`, hex digits, `03` frame on
BASE+`1c` is answered on BASE+`14`: `06` when the third decoded byte equals the
frame length, otherwise `15`. Lane writes stay in the display trace, so the host
decoder sees commands in order with the pixel bytes at BASE+`3a`. The audio and
bulk receive lanes always report empty.

`serial-rf-synth` models the external GPIO serial synthesizer selected by a
matched bank-2 pin initializer, slave-4 writer, GPIO port table, and bit-zero
lock consumer. GPIO
`09000008` uses active-low select `100`, clock `200`, and data `400`; the input
is `03000730` bit zero. All three pins must be outputs in `09000000`. A frame has a start clock and three MSB-first octets,
each followed by a turnaround clock. Only complete slave `44` writes commit.
The lock input resets low, stays low while unprogrammed or disabled, and rises
when the enabled PLL has received its ordered `12`/`13`/`14` divider fields.
Control register `0a` bit `10` enables it; bit `80` inhibits it. Reads never
advance a poll counter. Other register bits retain their previous backing.
No chip IDs, received samples, or media bytes are supplied. Settling is modeled
at transaction completion; a timed analog PLL is outside this consumer contract.
`check_rf_synth_native.py QEMU` verifies the MMIO adapter without firmware.

The signature-selected W1C interrupt layouts use `msm5xxx-irq.c` for masked
pending aggregation and byte-wise acknowledgement. The 620 and FB0 layouts
have two banks; C80 has two or three. The third C80 status halfword is CB0,
its clear halfword is CCC, and its enable halfword is CC4. All banks contribute
to CPU IRQ independently of the handler PC or software route admission.
The 620 layout additionally exposes the source-backed FIQ masks at 638/63c.
Later-family FIQ decode and physical level re-latching remain unresolved;
existing producers retain their evidence-based admission rules. Zero masks
and pending at machine reset are emulator seeds, not measured silicon values.

Common chip device state resets with or without `memory-profile`. CPU stack
setup, RAM clearing and RAM seed bytes remain owned by `memory-profile`.

Source-qualified classic UART ready bridges and the `register-and` console
dialect use the native register file at 0x030007ac or 0x03000f0c. CSR writes select baud; SR reads describe FIFO
occupancy. TX drains against virtual elapsed time only for the verified
c0/af/80/19 and c0/b2/7d/1c clock tuples. The latter follows the TCXO/4
setup in [AOSP msm_serial_debugger.c](https://android.googlesource.com/kernel/msm/+/42bad328ba45ee4fe93216e7e99fe79a782d9155/drivers/serial/msm_serial_debugger.c). Disconnected UARTs have no RX source or local echo.
RX overrun survives draining until error reset; FIFO resets clear their own
queues. ISR reports FIFO levels; MISR filters them through IMR. Reading MISR
does not acknowledge a level condition. CPU interrupt routing remains owned by the chip controller.
The 64-byte FIFO bound follows the Linux MSM UART driver; older-silicon depth
and other M/N/D/MND clocks require additional source/transaction evidence.

The classic UART register file owns the bit-3 SR aliases at 0x030007b4 and
0x03000f14 and the interrupt-status read at 0x030007c0. Separate UART register
files model status at 0x03000b14 and 0x03000e94. Status follows each UART's
FIFO and RX state. The LCD controller at 0x02800000 starts
a busy interval on halfword command/data writes at +8/+0xc; halfword reads at
+0xc report bit 3 busy for 200000 guest instructions.

### Keypad calibration

Run calibration from the source root with an icount-capable native build.

```sh
PYTHONPATH=src python3 tools/calibrate_keys.py --native /path/to/qemu-system-arm /path/to/image
```

Use `--check` on a firmware with a detected table to compare every cell without
writing a cache. Normal calibration requires a rectangular scanner with no
`firmware_key_table`. It starts an isolated guest, lets it boot for 120 virtual
seconds and drives one physical matrix contact at a time. A debugger breakpoint
reads the event byte at a scanner-proven post or queue write. The firmware
handles debounce and generates the events. No queue, register or firmware writes
are performed by the observer.

The reverse pass must reproduce every cell. The cache requires one unique
contact for each digit and Send. A zero means no press was observed. End can be
a dedicated contact outside the table. The result reports `end` separately.
If End cannot be verified, the tool reports the measured codes without writing a cache.

Persistent sessions read `key-calibration.json` in the firmware's QEMU state
directory. Use the same `MSM5XXX_STATE_DIR` for calibration and the session.
A static firmware table takes priority over calibration. Saved key mappings and
user-assigned matrix positions retain their priority over either source. Removing
the calibration file leaves user assignments intact.

### Removable UIM test card

Card settings take effect on boot. The emulator connects the card only when
the driver programs UART2 and the supported reset and power outputs. Clear
**Card present** to boot with the slot empty. With a card, the UART returns
the transmitted byte on its single wire and delivers the ATR, T=0 procedure
bytes, file data and status words through the receive FIFO.

Use artificial test data. Settings and the local card file are unencrypted.
The default all-zero numbers leave the subscriber identity unprogrammed.
The guest can report a damaged or unprovisioned card or enforce a handset
lock. The card supplies no authentication keys or network service.

| Setting | Format |
| --- | --- |
| MDN and MIN | 10 decimal digits each |
| IMSI | 15 digits. Its first five digits also prefix the MIN in IMSI_M. |
| Home SID and NID | 0–32767 and 0–65535 respectively |
| Optional test PIN | 4–8 digits. Enter it in the guest. Three failed attempts block verification. |
| Phonebook | Up to 16 lines of `Name\|number`, with 1–18 printable ASCII characters and 1–20 digits |
| SMS records | Up to 16 lines of hexadecimal record data, 1–255 bytes per line, without spaces |

With device persistence enabled the emulator stores retries and guest-edited
records in the device state's `uim/` directory. A different PIN (including
an empty PIN) selects a separate card. Switching back restores the original
card, including any block. Settings provide the initial records. Editing one
line replaces that slot on the next boot.
Stateless sessions discard guest edits on exit. The native `uim-card` switch
and `uim-storage` file path are supplied by the launcher.
