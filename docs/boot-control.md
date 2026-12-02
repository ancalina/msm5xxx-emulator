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
