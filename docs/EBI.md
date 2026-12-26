# External bus registers

The reset vector leads to ARM interworking calls. Their Thumb callees load
a page pointer, adjust it with adds or subtracts and issue stores. The
effective addresses and store widths distinguish two controllers. The
peripheral drivers and the reset RAM test identify the devices behind the
bus. An enabled UART alone does not identify a controller.

## Word controller

The reset helper writes the pair at `0x03000600` and `0x03000604`, then
uses a pointer to `0x0a000080`. Adding 64 and storing at displacements
16 through 40 reaches the timing bank. Some builds load the adjusted
pointer directly in later routines.

| Physical register | Width | Evidence and interpretation |
| --- | --- | --- |
| `0x0a0000a0`, `0x0a0000a8`, optionally `0x0a0000a4` | 32 | Initial configuration, in that order. A0 and A8 have independent nonzero forms. No observed base and limit calculation. |
| `0x0a0000d0`, `0x0a0000d4`, `0x0a0000d8`, `0x0a0000dc` | 32 | Independent timing words. Reset may skip individual slots. A later three-way mode switch changes them in place. A companion start routine brackets accesses to its halfword ports with two different DC settings. |
| `0x0a0000e0`, `0x0a0000e4`, `0x0a0000e8` | 32 | Second group. E0 varies separately and is often left alone when the switch retimes E4 and E8. |
| `0x0a0000b0`, optionally `0x0a0000b4` | 32 | Post-timing configuration. B0 bit 16 is built either by shifting one left 16 or by shifting the page pointer left nine, discarding the upper bits. |
| `0x0a0000b8` | 8 | Low three bits set after programming B0. There is no evidence assigning individual bits to chip selects. |
| `0x0a000040` | 16 | Final control write through the original pointer minus 64. A later load, OR of bit 7 and halfword store requires preserving the other bits. |

The mode setter compares one argument against 0, 1 and 2. In two arms
it adds 17 or 34 to the same timing template before storing D8 and DC.
The two low nibbles increase together without a carry into the higher
fields. Another helper subtracts 16 to change only bits 7–4. These are
consistent with two independently encoded wait counts. Their read/write
polarity and conversion to cycles remain unknown. The upper fields are
not proven address bits. The same companion port is used across timing
changes. Its ready test is on the peripheral, not on DC.

The reset detector accepts the shorter sequence without A4 only with
ordered word writes at A0, A8, D0, D4, D8 and B0 followed by a byte write
at B8 on one complete linear path. This extends the computed-write proof.
Existing direct-store proofs still apply. The instruction spans, literal
pools and reset call are checked against the loaded source by the
external bus plan. The resulting `external-cs0a` claim maps the controller
page. The register overlay uses that same backing and needs no new option.
The independent cached-revision detector also requires source-linked
A0 and B0 writes. Where a matching reader and feature comparison exist,
this proof can enable the read-only revision at `0x0300075c`. The bus
does not supply that value. The atlas omits the controller page. Counts
in `ebi-word.tsv` are unavailable.

## ASB controller

The other path uses `0x04800080` with four-byte spacing and halfword
stores. The layout evidence is the UART at `0x030007ac`, pause register
at `0x04800020` and one of the IRQ banks below. No ASB overlay is
installed from incomplete evidence.

| Physical register | IRQ at `0x03000620` | IRQ at `0x03000fb0` |
| --- | --- | --- |
| `0x04800080`, `0x04800084` | Independent 16-bit timing templates | Same widths, separate high fields |
| `0x04800088`, `0x0480008c` | 16-bit settings changed with the timing profile | 8C cleared before the first pair is written, 88 programmed later |
| `0x04800090`, `0x04800094`, `0x04800098`, `0x0480009c` | Halfwords written out of order, including explicit zero stores | Halfwords, with 9C built by adding to the 88 template |
| `0x048000a0` | Halfword after the timing setup | Halfword between the first pair and 94 |
| `0x048000a4` | Byte before the pause sequence | No corresponding store established |

A profile change pairs a write to `0x04800004` with a rewrite of the
first pair and 9C. One path subtracts 34 from a common value to reduce
both low nibbles. The aligned high fields stay unchanged. The bank does
not own the clock, pause, GPIO or SBI registers. The bit-zero poll after
peripheral setup reads `0x03000780`, outside this bank.

## Routing and limits

* Reset executes from low flash. Code copies and destructive RAM test
  loops address either low SRAM or a separate high SRAM window. A second
  SRAM allocation can coexist with the low one. Keep the NOR, linker
  extent and RAM-test owners. Neither timing template is a RAM size.
* A DSP translator adds a bank displacement and scaled index to the
  descriptor base. A companion bounds routine checks both ends. The DSP
  aperture and the smaller control overlay retain their separate
  priorities. Strap reads and other CS09 I/O also remain independent.
* Panel writers form the 18, 1A or 1C window with a shift and issue
  narrow stores. Multiple writers can coexist. A separate ASB audio
  driver writes a byte index, then individual bytes or a block to the
  data port two bytes above it. The existence of a timing slot cannot
  determine a panel or audio protocol.
* A companion driver switches DC, polls `0x16000004` twice for readiness,
  writes control there and checks a mode echo at `0x16000000` before
  restoring DC. The shared-memory companion model expects a different
  protocol. This poll can stall without the matching device. Returning
  ready from the bus would bypass its startup handshake.
* Before the shorter reset path was recognized, controller stores could
  hit the unclaimed bus and a subsequent read could fail. The old RAM
  pages otherwise already retained programmed values. The bank overlays
  only the documented lanes, preserves partial writes and leaves holes
  on the original pages. Registers retain their backing across warm
  reset. Hardware reset defaults are unknown.
* No sampled mode switch established a moving address window or a
  controller ready bit. Board-owned windows remain mapped while timing
  changes. Cycle delays, speculative remaps and peripheral responses are
  outside the register model.

## High bus variants

Some reset vectors lead directly to ARM setup. Others run a table of
interworking calls. The table dispatcher advances by one word, checks for
a null entry and saves the cursor across a mode change before BLX. Only
resolved stores from those paths select the extra banks. An embedded
address alone is insufficient. Existing bootstrap NAND and dedicated
high-stack board layouts retain their own routes.

| Bus registers | Reset evidence | Model |
| --- | --- | --- |
| `0x600000b0` through `0x600000cc` | After the event clear at `0x80001600`, four words at stride eight, then four bytes in the intervening slots, then one word at `0x600000a0` | Existing configuration port, including its separate byte lanes. No inference of base or extent from these words. |
| `0x600001b0`, `0x60000080`, `0x60000084`, `0x60000088` | Thumb initializer clears the event output, constructs the halfword destination by pointer arithmetic, writes bit 5, then sets word timings | Separate halfword and word latches. |
| `0x60000180` through `0x600001ac` | Callback programs twelve words. Calls calculate cycle counts with a shared clock parameter and different timing inputs. The first pair of counts is programmed after the middle eight. | Independent timing words, enabled only with all twelve stores. |
| `0x63800000`, `0x63800008` | Initializer sets enable then clears the second word | Controller latches. |
| `0x63800020`, `0x63800024`, `0x63800028` | Mode, refresh and configuration. The command sequence masks bits 8–7 through several phases and finally clears bits 1–0. | Preserve read-modify-write state. The gap at offset 0x2c remains invalid. |
| `0x63800030` through `0x63800058` | Each loop multiplies the clock by a timing input, counts increments of 1000 and stores a cycle count or that count minus one | Eleven programmable timing words. |
| `0x63800100` through `0x63800164` | Four paired bank words at stride 0x20. Setup changes bits 12–7 and 19 separately in the first word. | Only offsets 0 and 4 of each bank. |
| `0x63800200` through `0x63800274` | Thumb loop shifts a bank index left five and stops at four. The first word sets bits 7 and 0. It clears two words and stores three calculated timings. | Six words per static bank. Holes after the sixth word fault. |
| `0x60000040`, `0x48000008`, `0x48000000` | Event clears at `0x80000500` and `0x80000504`, strobe at `0x8000050c`, then a control word and GPIO writes | Separate control latch and existing GPIO bank. |
| `0x84005708`, `0x84005700` | Paired pin writes, sometimes through a table. A later input test shifts bit 3 of `0x84005750` into the sign bit. | Output latches only. The input level is unknown. |
| `0x60000240`, `0x80001b3c` | Dispatch writes 3 and clears the control after the loop. The initializer pulses the event output. Other variants use pairs at `0x8000072c` and `0x80000730` or byte writes at `0x80001220` and `0x80001224`. | Reuse the output and event devices. |

On the four-slot timing path the stack can start immediately after the
512-byte NAND page plus 16 spare bytes at the `0x64000000` controller.
A high Thumb routine pushes six registers there and reset can later call
into the buffer. A RAM aperture covers just these 528 bytes. It supplies
neither media nor a command-completion result.

The high-address captures also include banked register saves, descending
stacks and a retained flag. The context save writes registers followed by
CPSR and SPSR. Direct BLX calls into the high alias select the existing
writable boot shadow for paths without a higher-priority mapping. A word
copy reached from the strap handler supplies a source, destination and
count through three indirect loads. The loader seeds only the validated
source span of a bounded copy outside the 12 KiB shadow. The guest
performs the copy. Separate context, destination and stack pages use
the decoded operands. Hardware retention and power-on
input levels remain unknown. A store through an all-ones pointer provides
no evidence for a chip select and receives no mapping.

### Static bus pin outputs

The initializer that programs `0x600001b0` has two observed pin layouts.
One stores four halfwords at `0x58000020`, `0x58000024`, `0x58000028`
and `0x5800002c`. The first pair is cleared. The second pair is built
from an all-ones mask and its logical shift. An index loop directs one
range of pins to byte stores at `0x58000040` and `0x58000044`. Other
pins use the event bank. A byte load samples the existing released input
at `0x58000070`. The byte pair retains the last index and data writes.
The pad electrical behavior is unknown.

The other initializer writes four words from `0x88008030` through
`0x8800803c` at word stride, then a byte at `0x60000014`. Both sequences
use the static timing layout. The reset callees also write a halfword at
`0x60000020`, byte controls at offsets 8C, 90, A8, AC and E0, and words
at A0, 104 and 108 in the `0x60000000` bank. A separate helper writes
words at 10 and 14, reads a byte at 08, and writes 04 and 08 to toggle
the low bit. Only register state is represented. No autonomous transfer,
timer interrupt or completion bit is implied by those stores.

These accesses do not establish a contiguous register file, a running
compare clock, or the full extent of external RAM. In particular a
copy or clear loop bounds one transfer. Rounding its destination down to
a chip-select boundary would also map the unobserved gap.
