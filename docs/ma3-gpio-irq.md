# MA-3 GPIO interrupt routing

The detector closes the 48-pin Thumb GPIO registrar, its callback table,
GPIO dispatcher, bank descriptors, and parent registration to the already
validated C80 controller. Indexed transports retain their original registrar ABI; readback transports
require the extended registrar. The registered callback must reach the detected
MA-3 bus accessors. Admission uses instructions and table relationships;
addresses are extracted from code and data.

The native route checks the live handler slot, parent descriptor, GPIO bank
ports, callback slot, enable masks, polarity, and trigger state before latching
an interrupt. Admission retains reset vectors at the main RAM base; other
vector placements remain unqualified. The extended registrar must also close
its GPIO43 coordination sequence; different coordination tails remain
unqualified. GPIO status and parent status have independent write-one-to-clear
acknowledgements. A three-bank C80 controller retains its separate third-bank
status/clear semantics even where status overlaps a GPIO polarity address.
IRQ diagnostics include guest PCs and virtual nanoseconds.

SCH-E140 registers callback `0x0027913d` on active-low GPIO 0 at `0x0027a8de`,
through registrar `0x0010dd2c`. Its GPIO table is `0x0100f1a4`; callback slots
start at `0x011dbeb0`. GPIO status/clear is `0x03000c88`, enable is
`0x03000ca4`, polarity is `0x03000cb0`, and trigger is `0x0300074c`.
At `0x0010df1e`, setup registers dispatcher `0x0010dc65` on parent interrupt
42 through a veneer to `0x03804b90`. Parent status/clear is `0x03000c84`,
enable is `0x03000c98`, and the mask is `0x2000`. Parent dispatch runs at
`0x038048a8`, installed in slot `0x011c4d10`. The GPIO dispatcher calls the
MA-3 callback and then clears GPIO status at `0x0010dcb0`.

The MSM5100 route retains GPIO 23, parent interrupt 29, and its existing
11-field machine property. Synthetic tests cover both registrar allocations,
relocated code, rejected broken links, both GPIO masks, independent clears,
and the three-bank register overlap.
