"""Synthetic qtest transactions against the page-program NOR with its boot blocks at the end."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get('MSM5XXX_BOOT_PAGE_QEMU'), 'native boot-page QEMU not supplied')
class TopBootPageNorNativeTests(unittest.TestCase):
    def test_page_program_and_both_block_sizes(self):
        with tempfile.TemporaryDirectory(prefix='top-boot-page-') as directory:
            media = Path(directory) / 'nor.raw'
            media.write_bytes(b'\xff' * 0x100000)
            process = subprocess.Popen(
                [os.environ['MSM5XXX_BOOT_PAGE_QEMU'], '-display', 'none', '-monitor', 'none',
                 '-serial', 'none', '-m', '16M', '-M',
                 'msm5xxx-poc,memory-profile=800000:1000000:17ffffc,'
                 'primary-x16-nor=cfi01-page:700000:100000:10000:1c:1234:f:10000:8:2000',
                 '-drive', f'file={media.as_posix()},if=pflash,format=raw,unit=0', '-qtest', 'stdio'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                def access(command):
                    process.stdin.write(command + '\n')
                    process.stdin.flush()
                    reply = process.stdout.readline().split()
                    self.assertEqual(reply[:1], ['OK'], command)
                    return int(reply[1], 0) if len(reply) > 1 else None

                def write(offset, value):
                    access(f'writew {0x700000 + offset:#x} {value:#x}')

                def read(offset):
                    return access(f'readw {0x700000 + offset:#x}')

                def program(offset, value):
                    write(offset, 0x41)
                    for index in range(128):
                        write(offset + index * 2, value)
                    write(0, 0xff)

                def erase(offset):
                    write(offset, 0x20)
                    write(offset, 0xd0)
                    write(0, 0xff)

                write(0, 0x90)
                self.assertEqual((read(0), read(2)), (0x1c, 0x1234))
                write(0, 0xff)
                pages = (0, 0xe000, 0x10000, 0xe0000, 0xf0000, 0xf1f00, 0xf2000, 0xfe000)
                for page in pages:
                    program(page, 0x5a5a)
                self.assertEqual([read(page) for page in pages], [0x5a5a] * len(pages))
                self.assertEqual(media.read_bytes()[0xf1f00:0xf2100], b'\x5a' * 0x200)
                program(0, 0x0fff)
                self.assertEqual(read(0), 0x0a5a)
                # A single halfword program only clears bits; the unlock sequence returns to the array.
                for value in (0x40, 0xf0ff):
                    write(0, value)
                write(0, 0xff)
                self.assertEqual(read(0), 0x005a)
                for value in (0x60, 0x12, 0xac, 0x6d, 0x7b):
                    write(0, value)
                self.assertEqual(read(0), 0x005a)
                # The chip base answers the ID too, and only until the read-array command.
                access('writew 0x0 0x90')
                self.assertEqual((access('readw 0x0'), access('readw 0x2')), (0x1c, 0x1234))
                access('writew 0x0 0xff')
                self.assertEqual(access('readw 0x0'), 0)
                # 64 KiB below the last eight blocks, 8 KiB inside them.
                erase(0x2000)
                erase(0xf0000)
                self.assertEqual([read(page) for page in pages],
                                 [0xffff, 0xffff, 0x5a5a, 0x5a5a, 0xffff, 0xffff, 0x5a5a, 0x5a5a])
            finally:
                process.kill()
                process.communicate()

    def test_uniform_blocks_below_other_data(self):
        with tempfile.TemporaryDirectory(prefix='uniform-page-') as directory:
            media = Path(directory) / 'nor.raw'
            media.write_bytes(b'\xff' * 0x20000)
            process = subprocess.Popen(
                [os.environ['MSM5XXX_BOOT_PAGE_QEMU'], '-display', 'none', '-monitor', 'none',
                 '-serial', 'none', '-m', '16M', '-M',
                 'msm5xxx-poc,memory-profile=800000:1000000:17ffffc,'
                 'primary-x16-nor=cfi01-page:700000:20000:10000:1c:1234:2:10000',
                 '-drive', f'file={media.as_posix()},if=pflash,format=raw,unit=0', '-qtest', 'stdio'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                def access(command):
                    process.stdin.write(command + '\n')
                    process.stdin.flush()
                    reply = process.stdout.readline().split()
                    self.assertEqual(reply[:1], ['OK'], command)
                    return int(reply[1], 0) if len(reply) > 1 else None

                pages = (0x700000, 0x70ff00, 0x710000, 0x71ff00)
                for page in pages:
                    access(f'writew {page:#x} 0x41')
                    for index in range(128):
                        access(f'writew {page + index * 2:#x} 0x5a5a')
                    self.assertEqual(access(f'readw {page:#x}') & 0x98, 0x80)
                    access(f'writew {page:#x} 0x50')
                    access(f'writew {page:#x} 0xff')
                self.assertEqual([access(f'readw {page:#x}') for page in pages], [0x5a5a] * 4)
                access('writew 0x700000 0x20')
                access('writew 0x700000 0xd0')
                self.assertEqual(access('readw 0x700000') & 0x80, 0x80)
                access('writew 0x700000 0xff')
                self.assertEqual([access(f'readw {page:#x}') for page in pages], [0xffff, 0xffff, 0x5a5a, 0x5a5a])
                self.assertEqual(access('readw 0x720000'), 0)
            finally:
                process.kill()
                process.communicate()


if __name__ == '__main__':
    unittest.main()
