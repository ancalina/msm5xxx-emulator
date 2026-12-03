# Boot service-mode inputs and memory

A serial monitor can be entered by a reset predicate, an exception handler, or
an application fatal-error path. A UART receive wait alone does not distinguish
these routes. Trace the check returns and exception vectors before changing
memory or input behavior.

The closed halfword GPIO key-chord predicate reads `0x0300066c`. Its row setup
writes `0x47f7`; reading that configuration back as input falsely selects the
7/d service chord. The existing board-status input owner holds the low four
input pins high when released and preserves unrelated bits and writes.

A reset-consumed application copy can extend beyond a short capture trailer.
The closed reset/copier signature in `storage/boot_extent.py` keeps that supplied
range in primary NOR instead of treating it as a RAM snapshot.

The copied AMD ID reader and linked `fs_dev` descriptor can declare a missing
NV bank immediately after primary NOR. The existing AMD NOR owner supplies its
physical mixed-sector range in private persistent storage. The descriptor selects
the Am29LV800BT; its reserved sectors remain accessible beyond the logical NV
partition. Unprovided original NV contents are not recovered. Conflicting owners,
changed command literals, and incompatible descriptors retain the fallback.

Absent application code remains absent. No boot check or exception is patched
to make an incomplete application image continue.

The closed copied Atmel ID reader selects the existing whole-primary x16 NOR
owner. The backing is a private copy of the supplied 2 MiB image. Its physical
geometry is eight 8 KiB sectors, two 32 KiB sectors and thirty 64 KiB sectors;
the firmware's five-sector NV partition retains its original addresses.
The part IDs and geometry follow the [AT49BV1614 data sheet, 0925K](https://media.digikey.com/pdf/Data%20Sheets/Atmel%20PDFs/AT49BV1604%28T%29%2C1614%28T%29.pdf).
The Am29LV800BT mixed geometry follows its [manufacturer data sheet](https://cms.nacsemi.com/content/AuthDatasheets/FASLS02690-1.pdf).

The sibling Intel probe chain selects the 28F160C3 command-set-1 owner, with
eight 8 KiB bottom blocks and thirty-one 64 KiB main blocks. Its locks and
confirmed erases use physical blocks; invalid commands and read-only backing
retain the existing protection. IDs `0089:88c3` identify the bottom-boot part in
the [Intel C3 data sheet](https://media.digikey.com/pdf/Data%20Sheets/Intel%20PDFs/28F160C3%2C320C3%2C640C3%2C800C3%20%28x16%29.pdf).

The closed reset-linked serial challenge selects the existing UART register
file. ISR bit 0 reports completed transmission; RX remains empty, so the finite
challenge times out and returns to application startup without host packets.

The external boot-upload consumer uses byte status/control/FIFO ports at
`0x02820000/2/6`. Its peer accepts AC/AD/AE address frames and payload streams,
stores uploaded bytes, and returns ACK/NACK for valid/invalid transactions.
This bounded peer models upload transport only; it does not execute the
uploaded secondary processor program.

The NV-relative AMD reader and reset-copied descriptor table select the
Am29DL323DT whole-primary owner (ID `0001:2250`). Its physical 4 MiB map has
sixty-three 64 KiB sectors and eight top 8 KiB sectors; the logical NV partition
is the last 1 MiB. The supplied short capture remains unchanged and the missing
physical tail starts erased. Geometry follows the
[Am29DL323D manufacturer data sheet](https://resources.ampheo.com/static/datasheets/advanced-micro-lites/am29dl323dt-90wdi.pdf).

The closed Intel NV-only class also binds its in-place ROM lock/status routine.
Its bounded ARM instruction view supplies the existing array bytes below the
NV boundary while flash data reads retain the CFI01 status/ID modes. The view
requires little-endian, MMU-off execution and does not cover the writable NV
partition. It is an immutable-code execution model, not a coherent cache model;
mutable NOR code requires a cache/coherency implementation before admission.

The direct-ROM x16 NAND sibling closes reset/status/read/program/erase call
edges, a 1024-block sweep, and its copied ready descriptor. It uses the existing
16 MiB main-area bridge with R/B at `0x03000728 & 0x800`; keypad recognition
does not gate this sibling’s NAND admission.
<!-- shortcut: this existing bridge has erased read-only OOB; upgrade to the
full main/OOB model when a traced spare-program path requires it. -->
