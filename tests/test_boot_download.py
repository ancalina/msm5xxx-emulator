"""Synthetic UART boot-download GPIO recognition."""
import struct
import unittest

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.registry import device_domain

find_boot_download_inputs = device_domain(
    "external_bus.boot_download"
).find_boot_download_inputs
find_board_status_input = device_domain("input.rules").find_board_status_input


class HalfwordBootDownloadTests(unittest.TestCase):
    def image(self):
        image = bytearray(0x400)
        struct.pack_into("<H", image, 0x100, 0x490B)
        image[0x102:0x11A] = bytes.fromhex(
            "00b5042088820020088101300004000c6428fadb8889c008"
        )
        struct.pack_into("<HHHH", image, 0x11A, 0xD206, 0x4805, 0x8208, 0x8088)

        def bl(at, target):
            delta = target - at - 4
            struct.pack_into(
                "<HH",
                image,
                at,
                0xF000 | (delta >> 12 & 0x7FF),
                0xF800 | (delta >> 1 & 0x7FF),
            )

        bl(0x122, 0x200)
        bl(0x126, 0x280)
        struct.pack_into("<HHH", image, 0x12A, 0x2000, 0xBC08, 0x4718)
        struct.pack_into("<I", image, 0x130, 0x03000660)
        struct.pack_into("<I", image, 0x134, 0x408A)
        struct.pack_into("<H", image, 0x200, 0x227E)
        struct.pack_into("<HHI", image, 0x280, 0x4778, 0, 0xE321F0D3)
        return image

    def test_halfword_gpio_bit2_skips_uart_downloader(self):
        image = bytes(self.image())
        status = BoardStatusInput(0x0300066C, 4, 4)
        self.assertEqual(find_boot_download_inputs(image), {status})
        self.assertEqual(find_board_status_input(image), status)
        for offset in (0x102, 0x116, 0x11B, 0x11E, 0x200, 0x280, 0x130):
            altered = bytearray(image)
            altered[offset] ^= 1
            self.assertNotIn(status, find_boot_download_inputs(bytes(altered)))


class ChordBootDownloadTests(unittest.TestCase):
    def image(self):
        image = bytearray(0x400)
        struct.pack_into('<I', image, 0, 0xea00000e)
        struct.pack_into('<5I', image, 0x40, 0xe59f4078, 0xe3140001,
                         0x159fe074, 0x059fe074, 0xe12fff14)
        struct.pack_into('<H', image, 0x54, 0x4778)
        struct.pack_into('<3I', image, 0xc0, 0x101, 0x55, 0x58)
        image[0x100:0x152] = bytes.fromhex(
            "80b502201349888208811348888113480880134808821348"
            "8880081c808907073f0f072f06d1104800f0eeff012080bc"
            "08bc18470d2f0ad106488088c00804d3094800f0e1ff0220"
            "f1e70020efe70020ede7"
        )
        values = ((4, 1, 0x03000660), (10, 0, 0x47f7), (14, 0, 0xfbff),
                  (18, 0, 0x2d12), (22, 0, 0xbeff), (38, 0, 40000),
                  (56, 0, 0x03000660), (64, 0, 40000))
        for index, (offset, register, value) in enumerate(values):
            site, pool = 0x100 + offset, 0x200 + index * 4
            struct.pack_into('<H', image, site,
                             0x4800 | register << 8 | (pool - ((site + 4) & ~3)) // 4)
            struct.pack_into('<I', image, pool, value)
        for site in (0x128, 0x142):
            delta = 0x300 - site - 4
            struct.pack_into('<HH', image, site, 0xf000 | delta >> 12,
                             0xf800 | (delta >> 1 & 0x7ff))
        struct.pack_into('<H', image, 0x300, 0x4770)
        return image

    def test_released_pins_do_not_echo_service_chord_configuration(self):
        image = self.image()
        status = BoardStatusInput(0x0300066c, 0x0f, 0x0f)
        self.assertEqual(find_boot_download_inputs(bytes(image)), {status})
        for offset in (0, 0xc0, 0x122, 0x124, 0x13e, 0x142, 0x200, 0x218):
            changed = bytearray(image)
            changed[offset] ^= 1
            self.assertNotIn(status, find_boot_download_inputs(bytes(changed)), offset)
