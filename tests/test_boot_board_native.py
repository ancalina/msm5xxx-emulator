from pathlib import Path
import subprocess
import tempfile
import unittest

from test_protected_nor_native import function


class BootBoardNativeTest(unittest.TestCase):
    def test_inputs_and_word_and_halfword_outputs(self):
        source = (Path(__file__).resolve().parents[1] /
                  'native/qemu/msm5xxx-poc-boot-board.c').read_text()
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define MEMTX_OK 0
#define MEMTX_DECODE_ERROR 1
#define OBJECT(s) (s)
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef int MemTxAttrs;
typedef struct { uint32_t registers[0x80 / 4]; bool enabled; } MSM5xxxBootBoard;
typedef struct { MSM5xxxBootBoard *board; } MSM5xxxPOCMachineState;
static MSM5xxxBootBoard *boot_board_state(MSM5xxxPOCMachineState *s, bool create)
{ (void)create; return s->board; }
''' + '\n'.join(function(source, name) for name in (
            'boot_board_valid', 'boot_board_read', 'boot_board_write',
            'boot_board_reset')) + r'''
int main(void) {
    MSM5xxxBootBoard board = { .enabled = true };
    MSM5xxxPOCMachineState machine = { .board = &board };
    uint64_t value = 0;
    boot_board_reset(&machine);
    assert(boot_board_read(&board, 0x70, &value, 2, 0) == MEMTX_OK && value == 0x10);
    assert(boot_board_write(&board, 0x70, 0, 2, 0) == MEMTX_OK);
    assert(boot_board_read(&board, 0x70, &value, 2, 0) == MEMTX_OK && value == 0x10);
    assert(boot_board_write(&board, 8, 0x12345678, 4, 0) == MEMTX_OK);
    assert(boot_board_write(&board, 10, 0xabcd, 2, 0) == MEMTX_OK);
    assert(boot_board_read(&board, 8, &value, 4, 0) == MEMTX_OK && value == 0xabcd5678);
    for (unsigned reg = 0x20; reg <= 0x2c; reg += 4) {
        assert(boot_board_write(&board, reg, reg + 1, 2, 0) == MEMTX_OK);
        assert(boot_board_read(&board, reg, &value, 2, 0) == MEMTX_OK && value == reg + 1);
        assert(boot_board_read(&board, reg + 2, &value, 2, 0) == MEMTX_DECODE_ERROR);
    }
    assert(boot_board_write(&board, 0x40, 0x123, 1, 0) == MEMTX_OK);
    assert(boot_board_write(&board, 0x44, 0xab, 1, 0) == MEMTX_OK);
    assert(boot_board_read(&board, 0x40, &value, 1, 0) == MEMTX_OK && value == 0x23);
    assert(boot_board_read(&board, 0x44, &value, 1, 0) == MEMTX_OK && value == 0xab);
    assert(boot_board_read(&board, 0x41, &value, 1, 0) == MEMTX_DECODE_ERROR);
    assert(boot_board_read(&board, 0x40, &value, 4, 0) == MEMTX_DECODE_ERROR);
    assert(boot_board_write(&board, 0x70, 0, 1, 0) == MEMTX_OK);
    assert(boot_board_read(&board, 0x70, &value, 1, 0) == MEMTX_OK && value == 0x10);
    boot_board_reset(&machine);
    assert(boot_board_read(&board, 8, &value, 4, 0) == MEMTX_OK && value == 0);
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(code)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-parameter', str(path / 'test.c'),
                            '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)
