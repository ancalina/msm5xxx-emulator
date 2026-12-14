import sys
import types
import unittest
from importlib.machinery import ModuleSpec

from msm5xxx_emulator.detection import registry


class BlockMachinePropertiesTests(unittest.TestCase):
    def test_no_block_contributes_properties_yet(self) -> None:
        self.assertEqual(registry.block_machine_properties(b"", None), [])

    def test_a_domain_block_module_adds_its_properties(self) -> None:
        name = f"{registry.__package__}.devices.uart_console.block"
        module = types.ModuleType(name)
        module.__spec__ = ModuleSpec(name, None)
        module.machine_properties = lambda image, config: [f"uart-model={len(image)}"]
        sys.modules[name] = module
        try:
            self.assertEqual(registry.block_machine_properties(b"abc", None), ["uart-model=3"])
        finally:
            del sys.modules[name]
            registry._modules.pop("uart_console.block", None)


if __name__ == "__main__":
    unittest.main()
