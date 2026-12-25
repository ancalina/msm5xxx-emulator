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
The atlas omits this page. Counts in `ebi-word.tsv` are unavailable.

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
