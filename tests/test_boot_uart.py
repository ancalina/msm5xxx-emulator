import unittest
from types import SimpleNamespace
from msm5xxx_emulator.detection.devices.uart_console.boot_challenge import find_boot_uart_profile
from msm5xxx_emulator.detection.devices.uart_console.projection import qemu_loaded_uart_console_property, resource_windows


class BootUARTTests(unittest.TestCase):
    def test_loaded_serial_challenge_and_all_consumers(self):
        image = bytearray(0x4000)
        image[0x0:0x4] = bytes.fromhex(
            '9d0700ea'
        )
        image[0x1b80:0x1db8] = bytes.fromhex(
            'f0b5012400f03af80121ff2000f048f8184e0027f51d0935f05d00f0f7f8012000f0c0f8'
            '00061349000e0831c95d814202d0e95d814217d1002f03d12978814200d100240137082f'
            'e6d3002f0cdd01200949002c087003d10021ff2000f020f80120f0bc08bc18470121dd20'
            '00f018f80020f6e7683300000c9e3b0190b407490020cf1fff3f01226a3f01e00a700870'
            '3c792309fad390bc7047000080100003f0b52b4d041c002028712b4a280c87180129284e'
            '0ad100f063fc798a274b19407982798ab18000280ed10be000f058fc798a224b19408022'
            '11437982798ab180002801d100f058fcfff7c8ff1849c02010390871b22008727d200873'
            '1c202870134900202039087088811e20088110490020403988810e4a3420303a10701471'
            '3020107310201073107320201073107301201073042111730023094902e0177a08700b70'
            '17797f08f9d2f0bc08bc1847400f00032006000330553d013fff000080100003b0b40d4a'
            '0127d31dff336a33002400280cd00a491079450806d21f701c7001390029f7dc0120c043'
            'b0bc704710794108fad21f701c70f9e7100f0003a086010080b5071c012800d100e00020'
            'fff7d8ff831c05d1012f03d1981e80bc08bc1847402303400021c943002b044a01d18009'
            '02d3107a081cf0e7107aeee7100f0003b0b5041c0d1c00270ae00020fff7d8ff431c03d1'
            'd843b0bc08bc1847e0550137af42f2d30020f6e790b4084a0023d71fff3f01215a3f01e0'
            '117013703c786408fad30349087290bc7047000080100003100f0003'
        )
        image[0x1e7c:0x1f58] = bytes.fromhex(
            '60429fe5010014e35ce29f155ce29f0514ff2fe17847000054429fe5010014e350e29f15'
            '50e29f0514ff2fe17847000048429fe5010014e344e29f1544e29f0514ff2fe178470000'
            '3c429fe5010014e338e29f1538e29f0514ff2fe178470000000050e31c00001ad7f021e3'
            'd4d19fe5dbf021e31cd29fe5d3f021e3d8d19fe514429fe5010014e310e29f1510e29f05'
            '14ff2fe17847000008429fe5010014e304e29f1504e29f0514ff2fe178470000fc419fe5'
            '010014e3f8e19f15f8e19f0514ff2fe178470000000050e30100000a8c019fe510ff2fe1'
            'fd9a1cea'
        )
        image[0x2500:0x2530] = bytes.fromhex(
            '7847000000000fe1c01080e301f021e1c00000e21eff2fe17847000000000fe1c010c0e3'
            '01f021e1c00000e21eff2fe1'
        )
        image[0x3368:0x3380] = bytes.fromhex(
            '53444c5f5245510073646c5f727370005443584f72737000'
        )
        image[0x20c4:0x213c] = bytes.fromhex(
            '28b47101a12000004d0000002d1e0000301e000098b27101fbc948007d1f000029050000'
            '911e0000941e000019040000a91e0000ac1e00005d040000c11e0000c41e000078210000'
            'd91e0000dc1e000028b5710171060000111f0000141f0000a50b0000291f00002c1f0000'
            '811b0000411f0000441f0000'
        )
        original = bytes(image)
        profile = find_boot_uart_profile(original)
        self.assertIsNotNone(profile)
        self.assertEqual(resource_windows(profile), ((0x03000f0c, 0x24),))
        config = SimpleNamespace(load_address=0, entry=0, flash_size=0x8000, ram_image_size=0x800000)
        loaded = original.ljust(config.flash_size, b'\xff')
        self.assertEqual(qemu_loaded_uart_console_property(profile, original, loaded, config),
                         ('experimental-uart-register-file=3000f0c', None))
        for start, end in profile['code_intervals']:
            changed = bytearray(loaded)
            changed[end - 1] ^= 1
            self.assertIsNone(find_boot_uart_profile(bytes(changed)))
            self.assertIsNone(qemu_loaded_uart_console_property(profile, original, bytes(changed), config)[0])
        config.entry = 4
        self.assertIsNone(qemu_loaded_uart_console_property(profile, original, loaded, config)[0])
