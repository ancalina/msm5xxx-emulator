"""Shared GPIO discovery accepts a copied bank table outside the audio layout."""
import unittest
from corpus import firmware_path
from msm5xxx_emulator.detection.devices.rex.gpio_irq import c80_gpio_registrars


class C80GPIORegistrarTests(unittest.TestCase):
    def test_copied_nonadjacent_table_and_register_mutation(self):
        image = firmware_path("LG-SD810-General.bin").read_bytes()
        controller = {"accepted": True, "status": 0x03000C80,
                      "status_bank_count": 2, "rom_seed": 0xA455EC,
                      "registrar": 0xC1AC8}
        routes = c80_gpio_registrars(image, controller)
        self.assertEqual(set(routes), {0xC1CD4})
        self.assertEqual(routes[0xC1CD4][4], 0xA45638)
        # Primary A80 and GPIO child C88..C90 are separate address families.
        for status in (0x03000A80, 0x03000A88, 0x03000C88, 0x03000C90):
            with self.subTest(controller_status=hex(status)):
                self.assertEqual(c80_gpio_registrars(
                    image, dict(controller, status=status)), {})
        changed = bytearray(image)
        changed[0xA45638] ^= 4
        self.assertEqual(c80_gpio_registrars(bytes(changed), controller), {})
