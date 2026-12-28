# Compact NOR downloads

The supported SKD directory uses little-endian 32-bit values. The first
payload's file offset and byte length are at 0x20 and 0x30. The primary
erase list's file offset and entry count are at 0xa8 and 0xac. The count
includes the final 0xffff marker. Auxiliary loaders follow the payload.
Their vectors and code must stay out of flash detection.

The primary payload starts with eight ARM vectors. A Thumb checksum routine
defines three ordered, half-open flash ranges and the address of its stored
halfword. The payload runs from flash zero through the second range's end,
then contains the third range. The last run of 64 KiB sector addresses in
the erase list must agree with that third range. Earlier erase entries can
cover sectors absent from the payload.

Sum little-endian halfwords across all three ranges, subtract the stored
halfword once and compare modulo 65536 with that halfword. The loader
accepts only one unambiguous plan. It leaves missing sectors erased and
marks only supplied spans as present. Invalid directories or checksums
fall back to raw loading. Without the SKD signature the loader retains
the original bounded vector search and checksum checks.

Startup copy records determine where a complete LZ decoder executes.
Within its detected interval the CPU reads words at the byte address
for both LDR and LDM. A truncated dump cannot supply missing copy
records or decoder code.

## Missing spans in raw dumps

A raw reset loader can remain at its linked address while a later region
starts too early in the file. The loader preserves the initial register
table and checks for two layouts.

* When the exception vectors and a direct boot branch forward to a second
  vector table, the second reset routine must set up the ARM mode stacks
  and call a Thumb entry at the same displacement.
* For a reset-linked IRAM copy, the displaced scatter record must put an
  interworking veneer at the address called by a stack-local copy. The
  missing span is placed immediately before that copy's constant block.
  Earlier references could refine this boundary.

The inserted span reads as erased NOR and remains absent from the supplied
byte view. A copy whose source is missing entirely still reads erased data.

## Partitioned x16 NOR

An autoselect probe can add a partition's word offset twice to its chip
base to form the byte address. The detector checks the command writes,
both ID reads, the copied descriptor list and the program and erase
callbacks. Uniform sector sizes must agree with the descriptor's extent.
This permits a writable bank outside the supplied prefix of the NOR dump.
