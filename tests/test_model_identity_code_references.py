import re
import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.identity import model

from msm5xxx_emulator.detection.devices.identity.model import _model_code_reference_offsets


class ModelCodeReferenceTests(unittest.TestCase):
    product = f"SCP-{0:04d}"

    def test_thumb_adr_reaches_synthetic_model_string(self):
        image = bytearray(0x1000)
        model_offset = 0x400
        image[model_offset:model_offset + 8] = self.product.encode()
        pc = 0x300
        immediate = (model_offset - ((pc + 4) & ~3)) // 4
        image[pc:pc + 2] = (0xA000 | immediate).to_bytes(2, "little")

        self.assertEqual(
            _model_code_reference_offsets(bytes(image)),
            {self.product: (model_offset,)},
        )

    def test_thumb_literal_reaches_synthetic_model_string(self):
        image = bytearray(0x1000)
        model_offset = 0x400
        image[model_offset:model_offset + 8] = self.product.encode()
        pc = 0x200
        cell = 0x600
        immediate = (cell - ((pc + 4) & ~3)) // 4
        image[pc:pc + 2] = (0x4800 | immediate).to_bytes(2, "little")
        image[cell:cell + 4] = model_offset.to_bytes(4, "little")

        self.assertEqual(
            _model_code_reference_offsets(bytes(image)),
            {self.product: (model_offset,)},
        )

    def test_at_reply_must_copy_the_model_field_through_the_terminator(self):
        image = bytearray(1024)
        company = b"Example Electronics"
        record = company + b"\0LAB-0000\0"
        image[512:512 + len(record)] = record
        # A synthetic response uses r2 as source, r5 as destination and r3 as byte.
        code = [0x4a0f, 0x3200 + len(company) + 1, 0xe001,
                0x702b, 0x3501, 0x7813, 0x3201, 0x2b00, 0xd1f9, 0x2200, 0x702a]
        struct.pack_into('<11H', image, 0, *code)
        struct.pack_into('<I', image, 64, 512)
        pattern = re.compile(rb'(Example Electronics)\0(LAB-0000)\0')
        with patch.object(model, '_AT_SWVER_RE', pattern):
            self.assertEqual(model.verified_embedded_model(bytes(image)), 'LAB-0000')
            for i in (1, 3, 5, 8, 10):
                other = image.copy()
                other[2 * i] ^= 1
                self.assertIsNone(model.verified_embedded_model(bytes(other)))
