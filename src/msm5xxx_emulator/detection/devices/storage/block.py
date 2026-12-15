"""Machine properties for standard-part NAND storage blocks."""
from __future__ import annotations

from .dinor_part import find_dinor_part_profile
from .nand_part import find_nand_part_profile
from .transport_projection import qemu_native_nand_profile


def machine_properties(image: bytes, config: object) -> list[str]:
    if qemu_native_nand_profile(image, config)[0] is not None:
        return []
    props: list[str] = []
    profile = find_nand_part_profile(image, config)
    if profile is not None:
        fields = (
            profile["data_address"],
            profile["ale_address"],
            profile["cle_address"],
            profile["ready_address"],
            profile["ready_mask"],
            1 if profile["ready_active_high"] else 0,
            profile["blocks"],
            profile["page_size"],
            profile["spare_size"],
            profile["pages_per_block"],
            profile["bus_width"],
        )
        props.append("nand-part=" + ":".join(f"{value:x}" for value in fields))
    dinor = find_dinor_part_profile(image, config)
    if dinor is not None:
        dinor_fields = (
            dinor["bank_base"],
            dinor["bank_size"],
            dinor["sector_size"],
            dinor["packed_id"],
        )
        props.append("dinor-part=" + ":".join(f"{value:x}" for value in dinor_fields))
    return props
