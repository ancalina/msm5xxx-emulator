# Reset-linked bootstrap configuration outputs

`boot-ebi-config` admits the 600-bus reset configuration contract independently
of NAND media. The transport enables it only for a reset-linked instruction and
literal signature in `detection/devices/memory/boot_rules.py`.

The signature requires the event initialization at `0x80001600`, halfword
outputs at `0x58000008` and `0x58000000`, the stack/control-register setup,
all configuration stores below, and the subsequent high Thumb `BLX` handoff.
An optional pair of halfword event writes at `0x80001200/0x8000120c` is checked
explicitly. The interworking call selects the existing ARMv5 CPU path.
Every admitted instruction and literal must have supplied source bytes.
This identifies a consumer contract; it does not establish a positive silicon ID.

| Address | Width | Reset-path write |
| --- | ---: | ---: |
| `0x600000a0` | 32 | `0x200` |
| `0x600000a8`, `0x600000ac` | 32 | `0` |
| `0x600000b0` | 32 | `0x11111` |
| `0x600000b8`, `0x600000c0`, `0x600000c8` | 32 | `0x12200` |
| `0x600000b4`, `0x600000bc`, `0x600000c4`, `0x600000cc` | 8 | `0` |

The native owner maps these eleven outputs, totaling 32 bytes. Writes update
private latches. Reads and unsupported widths return decode errors. Reset clears
private bookkeeping; no guest-readable reset value or ready status is supplied.
Unlisted addresses remain unmapped, including the distinct `0x60000044` input.

Tests: `tests/test_boot_ebi_config.py`, `tests/test_boot_control_config_native.py`.

The legacy boot clock owns `0x88004000..0x88008fff`, including the latched
boot output at `0x88004010`. Enabling `boot-output-880` together with that clock
reuses its backing; it does not allocate another route. Other overlaps remain
errors. `tests/test_boot_w18_native.py` checks both options and output readback.

For word NAND, a reset-linked helper's all-ones absence branch alone does not
prove an inactive board state. Linked-helper admission of fixed `0x1f` is
qualified for the consumed 99-pin board initializer with GPIO32 input/pull-up
and all five key-sense pins (GPIO62,63,46,47,48) configured as input/pull-up.
GPIO32 distinguishes the qualified board setup; it is not a key-sense pin.
Other board setups retain control-window behavior until their released-key boot
is validated. Direct-reset admission remains supported.
`tests/test_word_boot_presence.py` checks these source signatures.
