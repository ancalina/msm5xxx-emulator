import types
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection import registry


class BlockMachinePropertiesTests(unittest.TestCase):
    def test_empty_image_has_no_device_properties(self) -> None:
        self.assertEqual(registry.block_machine_properties(b"", None), [])

    def test_a_domain_block_module_adds_its_properties(self) -> None:
        module = types.SimpleNamespace(
            machine_properties=lambda image, config: [f"uart-model={len(image)}"])
        with patch('importlib.util.find_spec', return_value=object()), \
             patch.object(registry, 'device_domains', return_value=('uart_console',)), \
             patch.object(registry, 'device_domain', return_value=module):
            self.assertEqual(registry.block_machine_properties(b"abc", None), ["uart-model=3"])


if __name__ == "__main__":
    unittest.main()
