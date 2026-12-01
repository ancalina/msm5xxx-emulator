# Proposed native owners

`split_native.py:owner()` is the authoritative ordered name map. It removes
`msm5xxx_poc_` / `msm5xxx_` and accessor prefixes before matching. It never uses
line numbers. Accessors follow their subsystem; unmatched accessors and the
machine class property registration live in `properties`. Unknown names stay
in `machine`. Update a name rule, then regenerate from the monolith when a new
subsystem needs its own owner.

All filenames below start with `native/qemu/msm5xxx-poc`; counts include generated
declarations and source-region comments, for origin/dev `5c1e89e`.

| Suffix | Owner | Lines |
| --- | --- | ---: |
| `-audio.c` | Audio, MA2/3/5/7, PCM, tone, synth | 4032 |
| `-bus.c` | Generic MMIO read/write, backing and ARM helpers | 558 |
| `-display.c` | LCD, display, DMD, DC0, RGB, pixels, framebuffer, indexed-18 | 2185 |
| `-flash.c` | NAND/NOR, boot-status NOR helpers, boot storage/control, reserved RAM, SPI NV, protected/adjacent flash | 3392 |
| `-gpio-eeprom.c` | GPIO, 24LCxx/EEPROM, board status/revision | 1989 |
| `-input.c` | Matrix, encoded input, contacts, fold/accessory, keysense, row/halfword sensing | 3314 |
| `-properties.c` | Generic accessors, property macros and class registration | 1265 |
| `-radio-dsp.c` | Search, fingers, codec, CDMA, traffic, virtual service, RF, MDSP, paging | 4177 |
| `-sbi-pmic.c` | SBI, PMIC, board ADC | 351 |
| `-timers-irq.c` | Timers, IRQ, watchdog, combiner, REX, ready/pause gates | 2137 |
| `-uart.c` | UART | 1276 |
| `.c` | Machine initialization/reset/finalization, registration and remaining definitions | 3994 |
| `-internal.h` | Original includes, macros, state/types, shared declarations | 2330 |

Functions and initializers retain their original text. Cross-owner references
remove only the definition's `static` storage class and add shared declarations.
Private functions retain local forward declarations. Property declaration macro
invocations stay with class registration; their macro definitions and undefinitions stay in original order and remain verbatim.

`-source-map.json` records original ordering, removed linkage tokens and region
IDs. Test readers reconstruct the original declaration view from the actual C
and header regions, including subsequent body edits. The map contains no copied
function bodies or initializers. Keep the region comments when editing existing
functions; add new extraction harnesses against their owning source directly.

The boot-status NOR implementation remains in `msm5xxx-boot-status-nor.c` / `.h`; its property macro and class registration belong to `-properties.c`, and its realization hook belongs to machine initialization in `msm5xxx-poc.c`. The `boot_status_nor` name pattern assigns any standalone matching helpers to `-flash.c`.
