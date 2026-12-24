"""Real CFI02 device: DQ5 acknowledges an erase suspend, and resume finishes the erase."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

BASE, SIZE = 0x400000, 0x400000


@unittest.skipUnless(os.environ.get('MSM5XXX_TEST_QEMU'), 'native QEMU not selected')
class AMDSuspendNativeTests(unittest.TestCase):
    def _run(self, options):
        with tempfile.TemporaryDirectory(prefix='amd-suspend-') as directory:
            root = Path(directory)
            (root / 'primary.bin').write_bytes(bytes(0x1000))
            (root / 'nv.raw').write_bytes(bytes(SIZE))
            with socket.create_server(('127.0.0.1', 0)) as listener:
                process = subprocess.Popen([
                    os.environ['MSM5XXX_TEST_QEMU'], '-accel', 'qtest', '-nographic', '-monitor', 'none', '-serial', 'none',
                    '-M', 'msm5xxx-poc,memory-profile=400000:1000000:17ffffc,amd-adjacent-nv=on,'
                    f'amd-x16-nor={BASE:x}:{SIZE:x}:10000:4:225f:{options}', '-m', '8M',
                    '-device', f'loader,file={root / "primary.bin"},addr=0,force-raw=on',
                    '-drive', f'file={root / "nv.raw"},if=pflash,format=raw,unit=0',
                    '-qtest', f'tcp:127.0.0.1:{listener.getsockname()[1]}',
                ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                try:
                    listener.settimeout(15)
                    try:
                        connection, _ = listener.accept()
                    except TimeoutError:
                        process.kill()
                        self.fail(process.stderr.read()[-2000:])
                    with connection, connection.makefile('rwb', buffering=0) as channel:
                        connection.settimeout(15)

                        def command(text):
                            channel.write(text.encode() + b'\n')
                            while not (reply := channel.readline().decode().split()) or reply[0] == 'IRQ':
                                self.assertTrue(reply)
                            self.assertEqual(reply[0], 'OK', text)
                            return int(reply[1], 0) if len(reply) > 1 else None

                        def write(address, value):
                            command(f'writew {BASE + address:#x} {value:#x}')

                        def read(address):
                            return command(f'readw {BASE + address:#x}')
                        return self._sequence(command, write, read)
                finally:
                    process.kill()
                    process.communicate()

    @staticmethod
    def _sequence(command, write, read):
        for address, value in ((0xAAA, 0xAA), (0x554, 0x55), (0xAAA, 0x80), (0xAAA, 0xAA), (0x554, 0x55), (0x20000, 0x30)):
            write(address, value)
        command('clock_step 100000')
        write(0x20000, 0xB0)
        suspended = read(0x20000)
        write(0x20000, 0xF0)
        reset = read(0x20000)
        write(0x20000, 0x30)
        command('clock_step 20000000000')
        return suspended, reset, read(0x20000), read(0x30000)

    def test_suspend_is_acknowledged_and_resume_completes(self):
        suspended, reset, erased, other = self._run(2)
        self.assertEqual(suspended & 0x20, 0x20)
        self.assertEqual(reset & 0xE8, 0xC0)
        self.assertEqual((erased, other), (0xFFFF, 0))

    def test_default_device_keeps_dq5_clear(self):
        suspended, _, _, other = self._run(0)
        self.assertEqual((suspended & 0x20, other), (0, 0))


if __name__ == '__main__':
    unittest.main()
