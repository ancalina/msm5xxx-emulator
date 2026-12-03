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
