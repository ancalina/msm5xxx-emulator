# Static register access evidence

`msm5xxx_emulator.detection.register_access.register_access(image)` returns a tuple of `RegisterAccess` records. Each record has an image-offset `pc`, `isa`, effective `address`, byte `width`, `operation` (`read` or `write`), optional written `value`, and `tested_mask`. A zero mask means no mask was established. A comparison of an unmasked read covers its full width.

`register_access_report(image)` returns the same records as `accesses` together with `candidate_roots`, `scanned_roots`, `incomplete_roots`, and `truncated`. Both APIs reuse the image's facts memo. Records are lexical evidence, not proof of code reachability.

The pass discovers aligned literals within 0x1000 bytes of the target ranges, ADR pointers to such literals, unconditional ARM immediate MOV bases, and the Thumb `mov #3; lsl #24` base. It follows a bounded instruction graph using the shared value engine. Immediate and known register offsets are supported without register shifts. Indexed-load lineage is enabled only for the atlas query; other detector queries retain their prior behavior. The target MMIO ranges are treated as volatile even when the raw image view overlaps them; relocation mappings are not inferred. Unknown values and conflicting paths remain unknown. It also records adjacent literal accesses separately.

Discovery has no fixed image prefix but stops each literal suffix to 8,192 matches and each opcode shape to 32,768 probes, and sparse-window candidates to 8,192 roots; deeper analysis samples at most 192 roots, with 40 steps from the lookbehind point and a 32-step fallback when needed. `truncated` reports these limits and incomplete control flow, but does not imply other unrecognised constructions are absent. Only scalar LDR/LDRB/LDRH/LDRSB/LDRSH and STR/STRB/STRH are reported; multiple-register transfers and shifted register offsets are not modelled. Test-mask lineage follows direct loads and AND masks; shifted and bitfield lineage is not reported. Other unsupported values remain unknown.

The sample prioritizes the IRQ vector and literal loads near known peripheral blocks; adjacent literal-based accesses are also collected outside the deeper root budget. Layout evidence distinguishes status reads from stores, includes the c40 and a80 interrupt layouts and the tick timer, and recognizes the third IRQ bank from both of its writes. These remain lexical observations and do not prove that a particular code path executes.

The `MSM6xxx-style` layout additionally requires a Thumb transmit loop at `0x80000f10` and a two-bank dispatcher at `0x80000c80`. The dispatcher recognizer uses a bounded lexical window; other dispatch grammars and RAM-only vector targets remain unresolved.

`chip_layout` also uses these accesses as fallback block evidence. Computed evidence has the access instruction offset in `instruction` and `literal=None`; the corresponding access record supplies the ISA and width. Conflicting variants remain unknown.

## Displayed chip family

Detection and condition reports expose `chip_family`, `chip_family_confidence` and
`chip_family_evidence`. The display keeps the detected chipset, including
MSM5105, and reports an unspecified MSM5xxx chipset as unknown. MSM6xxx-class
requires an aligned CP15 instruction-cache enable sequence and corroborating
register accesses. The UART and interrupt layouts alone cannot distinguish
core generations. The result does not set the emulated chipset or change
chip-layout machine properties.

When leading vectors are inconclusive, the boot classifier also checks for
banked stack initialization with a literal-backed ARM BLX, startup loops
that copy vectors to zero, or embedded vectors branching to reset code.
The detection notes give offsets in the normalized image. Firmware status
indicates executable startup code. It does not verify NAND unpacking, the
load address, peripheral support or successful boot.
