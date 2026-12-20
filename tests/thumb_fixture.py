"""Small Thumb assembler for synthetic test fixtures."""
import struct


class _ThumbImage:
    """Small assembler for independent, complete Thumb contract fixtures."""
    def __init__(self, size=0x1800):
        self.image = bytearray(size)
        self.position = 0
        self.labels = {}
        self.calls = []
        self.branches = []
        self.unconditional_branches = []
        self.literals = []

    def at(self, address):
        self.position = address

    def label(self, name):
        self.labels[name] = self.position

    def h(self, value):
        struct.pack_into('<H', self.image, self.position, value)
        self.position += 2

    def words(self, *values):
        for value in values:
            self.h(value)

    def ldr(self, register, literal):
        self.literals.append((self.position, register, literal))
        self.h(0x4800 | register << 8)

    def bl(self, target):
        self.calls.append((self.position, target))
        self.h(0xF000)
        self.h(0xF800)

    def bcond(self, condition, target):
        self.branches.append((self.position, condition, target))
        self.h(0xD000 | condition << 8)

    def b(self, target):
        self.unconditional_branches.append((self.position, target))
        self.h(0xE000)

    def pool(self, name, value):
        if self.position & 3:
            self.h(0x46C0)
        self.labels[name] = self.position
        struct.pack_into('<I', self.image, self.position, value)
        self.position += 4

    def finish(self):
        for site, target_name in self.calls:
            target = self.labels[target_name]
            delta = target - site - 4
            struct.pack_into('<2H', self.image, site,
                             0xF000 | (delta >> 12 & 0x7FF),
                             0xF800 | (delta >> 1 & 0x7FF))
        for site, condition, target_name in self.branches:
            delta = self.labels[target_name] - site - 4
            self.image[site:site + 2] = struct.pack(
                '<H', 0xD000 | condition << 8 | ((delta >> 1) & 0xFF))
        for site, target_name in self.unconditional_branches:
            delta = self.labels[target_name] - site - 4
            self.image[site:site + 2] = struct.pack('<H', 0xE000 | (delta >> 1 & 0x7FF))
        for site, register, literal_name in self.literals:
            pool = self.labels[literal_name]
            pc = (site + 4) & ~3
            displacement = pool - pc
            if displacement < 0 or displacement & 3 or displacement > 1020:
                raise AssertionError('synthetic literal is outside Thumb reach')
            struct.pack_into('<H', self.image, site,
                             0x4800 | register << 8 | displacement // 4)
        return bytes(self.image)
