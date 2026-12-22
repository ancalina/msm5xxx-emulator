import unittest

from msm5xxx_emulator.detection.devices.identity.model import _model_code_reference_offsets


class ModelCodeReferenceTests(unittest.TestCase):
    def test_thumb_adr_reaches_synthetic_model_string(self):
        image = bytearray(0x1000)
        model_offset = 0x400
        image[model_offset:model_offset + 8] = b"SCP-0000"
        pc = 0x300
        immediate = (model_offset - ((pc + 4) & ~3)) // 4
        image[pc:pc + 2] = (0xA000 | immediate).to_bytes(2, "little")

        self.assertEqual(
            _model_code_reference_offsets(bytes(image)),
            {"SCP-0000": (model_offset,)},
        )

    def test_thumb_literal_reaches_synthetic_model_string(self):
        image = bytearray(0x1000)
        model_offset = 0x400
        image[model_offset:model_offset + 8] = b"SCP-0000"
        pc = 0x200
        cell = 0x600
        immediate = (cell - ((pc + 4) & ~3)) // 4
        image[pc:pc + 2] = (0x4800 | immediate).to_bytes(2, "little")
        image[cell:cell + 4] = model_offset.to_bytes(4, "little")

        self.assertEqual(
            _model_code_reference_offsets(bytes(image)),
            {"SCP-0000": (model_offset,)},
        )
