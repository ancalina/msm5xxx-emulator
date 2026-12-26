# Reset-linked bootstrap configuration outputs

`boot-ebi-config` admits the 600-bus reset configuration contract independently
of NAND media. The transport enables it only for a reset-linked instruction and
literal signature in `detection/devices/memory/boot_rules.py`.

The signature requires event initialization at `0x80001600`, the
stack/control-register setup, all configuration stores below, and the
subsequent high Thumb `BLX` handoff. It also requires either reset halfword
outputs at `0x58000008` and `0x58000000`, or a reset exception handler that
clears `0x58000008`.
An optional pair of halfword event writes at `0x80001200/0x8000120c` is checked
explicitly. The interworking call selects the existing ARMv5 CPU path.
Every admitted instruction and literal must have supplied source bytes.
This identifies a consumer contract; it does not establish a positive silicon ID.

| Address | Width | Reset-path write |
| --- | ---: | ---: |
| `0x60000080`, `0x60000088` | 32 | `0` |
| `0x60000084` | 32 | `0x11` in the high initializer when present |
| `0x600000a0` | 32 | `0x200` |
| `0x600000a8`, `0x600000ac` | 32 | `0` |
| `0x600000a8` | 8 | `1` in the high initializer |
| `0x600000b0` | 32 | `0x11111` |
| `0x600000b8`, `0x600000c0`, `0x600000c8` | 32 | `0x12200` |
| `0x600000b4`, `0x600000bc`, `0x600000c4`, `0x600000cc` | 8 | `0` |
| `0x600000d0` | 8 | `1` when the high initializer sees status bit 0 clear |
| `0x600000d4` | 8 | status bit 0 follows `0x600000d0` bit 0 by convention |

The native owner maps these sixteen registers. Writes update private latches;
the high initializer also reads back `0x600000a0`. Other reads and unsupported
widths return decode errors. Reset clears the latches.
Unlisted addresses remain unmapped, including the distinct `0x60000044` input.

Tests: `tests/test_boot_ebi_config.py`, `tests/test_boot_control_config_native.py`.

The legacy boot clock owns `0x88004000..0x88008fff`, including the latched
boot output at `0x88004010`. Enabling `boot-output-880` together with that clock
reuses its backing; it does not allocate another route. Other overlaps remain
errors. `tests/test_boot_w18_native.py` checks both options and output readback.

A separate reset-table signature admits the existing boot-events bank when a
reset callback initializes `0x80001600`, `0x80000748`, and `0x88004010`.
The detector resolves the reset vector, callback table, Thumb entry, and all
three literals before selecting the bank. It does not identify the chip or
select the separate high-address bootstrap shadow.

For reset sequences that call a high Thumb initializer, `boot-shadow` exposes
the first 12 KiB of boot ROM at `0xffff0000`. If reset also clears high memory,
writes go to a writable shadow and other bytes read the ROM; reset restores the
ROM view. Admission resolves the high call to a low-image control initializer
and, for writable mode, the bounded reset clear. A separate form resolves
high-ROM copies and a clear into a bounded low SRAM overlay, then verifies a
call into the copied code. `tests/test_boot_shadow.py` and
`tests/test_boot_shadow_native.py` cover admission and shadow state.

For word NAND, a reset-linked helper's all-ones absence branch alone does not
prove an inactive board state. Linked-helper admission of fixed `0x1f` is
qualified for the consumed 99-pin board initializer with GPIO32 input/pull-up
and all five key-sense pins (GPIO62,63,46,47,48) configured as input/pull-up.
GPIO32 distinguishes the qualified board setup; it is not a key-sense pin.
Other board setups retain control-window behavior until their released-key boot
is validated. Direct-reset admission remains supported.
`tests/test_word_boot_presence.py` checks these source signatures.

Reset-linked board initializers can also expose the `0x58000000` board bank.
The traced output registers retain halfword and word writes; the released input
at `0x58000070` defaults to bit 4 high. Existing chip-select owners take
precedence over this fallback bank.

Reset-linked board inputs expose the released GPIO levels at `0x48000040`,
`0x48000044`, and `0x48000050`; GPIO output writes are retained. The sampled
`0x60000044` strap defaults to the cold path, and `0x80005320` bit 4 marks the
cold reset path. Where the high bootstrap initializer uses `0x60000100` and
`0x63800000`, its traced control writes are retained as register state.

## High reset calls and saved context

An ARM reset path can also save its banked registers, read a retained flag,
push a frame on a high stack, or set that stack before programming the event
bank. A reachable literal load and BLX must resolve to the corresponding
Thumb initializer in supplied low ROM. These paths use the writable shadow
for calls, stack and reset stores. A banked save outside the shadow gets
only its own page. Existing high-stack, NAND, signal-memory and board input
routes keep precedence. The ARM CPU still selects exception vectors from
its own control register. A high data access alone does not change vectors.

For an ARM handoff that calls a word-copy loop, the loop's three literal
references must resolve to adjacent source, destination and count fields
in the shadow. When both spans occupy distinct pages above the shadow and
below the handoff stack, the machine backs those pages and loads only the
supplied source span from the active ROM. The guest executes the copy.
Incomplete sources, overlapping pages and inconsistent tables are rejected.
