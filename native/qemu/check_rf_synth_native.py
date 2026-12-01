#!/usr/bin/env python3
"""Check RF MMIO ownership and serial lock production without firmware."""
import select
import subprocess
import sys
import tempfile


def check(qemu):
    with tempfile.TemporaryFile() as errors:
        p = subprocess.Popen([
            qemu, '-machine', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,'
            'external-cs09=on,serial-rf-synth=on', '-m', '8M', '-S',
            '-display', 'none', '-monitor', 'none', '-serial', 'none',
            '-qtest', 'stdio'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=errors, text=True, bufsize=1)
        def access(op, address, value=None):
            request = f'{op} {address:#x}' + (f' {value:#x}' if value is not None else '')
            p.stdin.write(request + '\n')
            p.stdin.flush()
            if not select.select([p.stdout], [], [], 5)[0]:
                raise RuntimeError(f'qtest timeout: {request}')
            reply = p.stdout.readline().split()
            if not reply or reply[0] != 'OK':
                errors.seek(0)
                raise RuntimeError(f'qtest error: {request}: {errors.read().decode()}')
            return int(reply[1], 0) if len(reply) > 1 else None
        def lines(value):
            access('writel', 0x09000008, 0xa0000000 | value)
        def frame(reg, value, slave=0x44):
            word = slave << 16 | reg << 8 | value
            lines(0x700)
            lines(0x600)
            lines(0x400)
            lines(0x600)
            for byte in range(3):
                for bit in range(8):
                    data = 0x400 if word & (1 << (23 - byte * 8 - bit)) else 0
                    lines(0x200 | data)
                    lines(data)
                    lines(0x200 | data)
                lines(data)
            lines(0x600)
            lines(0x700)
        try:
            access('writew', 0x03000730, 0xa5a5)
            assert access('readw', 0x03000730) == 0xa5a4
            assert access('readb', 0x03000731) == 0xa5
            for _ in range(32):
                assert access('readw', 0x03000730) == 0xa5a4
            frame(0x0a, 0x10)
            frame(0x12, 1)
            frame(0x13, 0x23)
            frame(0x14, 0x45)
            assert access('readw', 0x03000730) == 0xa5a4
            access('writel', 0x09000000, 0x700)
            frame(0x0a, 0x10)
            frame(0x12, 1)
            frame(0x13, 0x23)
            assert access('readw', 0x03000730) == 0xa5a4
            frame(0x14, 0x45, slave=0x45)
            assert access('readw', 0x03000730) == 0xa5a4
            frame(0x14, 0x45)
            assert access('readw', 0x03000730) == 0xa5a5
            assert access('readl', 0x09000008) == 0xa0000700
            access('writeb', 0x0900000b, 0x5a)
            assert access('readl', 0x09000008) == 0x5a000700
            frame(0x0a, 0x90)
            assert access('readw', 0x03000730) == 0xa5a4
        finally:
            p.terminate()
            p.wait(10)
    print('RF serial MMIO: PASS')


if __name__ == '__main__':
    check(sys.argv[1])
