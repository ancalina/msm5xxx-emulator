"""Exercise bounded LCD stream draining with synthetic records."""
from native_source import read_native_source
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


def native_function(source, name):
    match = re.search(r'^static bool\s+' + re.escape(name) + r'\([^;]*?\)\n\{',
                      source, re.MULTILINE)
    if match is None:
        raise AssertionError(name)
    end = source.index('{', match.start()) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[match.start():end]


class LCDStreamBackpressureTests(unittest.TestCase):
    def test_full_live_stream_is_drained_before_the_next_record(self):
        native = Path(__file__).resolve().parents[1] / 'native/qemu'
        source = read_native_source(native / 'msm5xxx-poc-display.c')
        function = native_function(source, 'msm5xxx_poc_lcd_stream_append')
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define MSM5XXX_POC_LCD_STREAM_RECORD_SIZE 16
#define MSM5XXX_POC_LCD_STREAM_CAPACITY 131072
#define MSM5XXX_POC_LCD_STREAM_SIZE \
    (MSM5XXX_POC_LCD_STREAM_RECORD_SIZE * MSM5XXX_POC_LCD_STREAM_CAPACITY)
#define MSM5XXX_DISPLAY_MAX_MESSAGE (4u * 1024u * 1024u)
typedef struct { uint8_t *data; size_t len, capacity; } GByteArray;
typedef struct { unsigned writes; size_t bytes; } CharFrontend;
typedef struct {
    bool boot_nand_word;
    void *display_bridge;
    bool verification_lossless;
    bool lcd_trace_overflow;
    uint64_t verification_stream_drops;
    GByteArray *lcd_trace_buffer;
    CharFrontend lcd_trace_chr;
} MSM5xxxPOCMachineState;
static uint8_t sink[MSM5XXX_POC_LCD_STREAM_SIZE];
static bool msm5xxx_display_bridge_record(void *bridge, const uint8_t *record) {
    (void)bridge; (void)record; return false;
}
static void msm5xxx_display_bridge_sent(void *bridge, int count) {
    (void)bridge; assert(count == (int)MSM5XXX_POC_LCD_STREAM_SIZE);
}
static void msm5xxx_poc_backing_write(uint8_t *record, unsigned offset,
                                      uint64_t value, unsigned size) {
    for (unsigned i = 0; i < size; i++) { record[offset + i] = value >> (8 * i); }
}
static int qemu_chr_fe_write_all(CharFrontend *chr, const uint8_t *data, int len) {
    assert(chr && len == (int)MSM5XXX_POC_LCD_STREAM_SIZE);
    memcpy(sink, data, len); chr->writes++; chr->bytes += len; return len;
}
static void g_byte_array_append(GByteArray *array, const uint8_t *data,
                                unsigned len) {
    size_t need = array->len + len;
    if (need > array->capacity) {
        size_t capacity = array->capacity ? array->capacity : 256;
        while (capacity < need) { capacity *= 2; }
        array->data = realloc(array->data, capacity);
        assert(array->data); array->capacity = capacity;
    }
    memcpy(array->data + array->len, data, len); array->len = need;
}
static void g_byte_array_remove_range(GByteArray *array, unsigned index,
                                      unsigned len) {
    assert(index == 0 && len <= array->len);
    memmove(array->data, array->data + len, array->len - len);
    array->len -= len;
}
static void error_report(const char *message) { (void)message; abort(); }
''' + function + r'''
int main(void) {
    GByteArray buffer = {0};
    MSM5xxxPOCMachineState state = { .lcd_trace_buffer = &buffer };
    for (unsigned i = 0; i < MSM5XXX_POC_LCD_STREAM_CAPACITY; i++) {
        assert(msm5xxx_poc_lcd_stream_append(&state, 1, 2, 0x02800002, i, 0));
    }
    assert(buffer.len == MSM5XXX_POC_LCD_STREAM_SIZE);
    assert(msm5xxx_poc_lcd_stream_append(&state, 1, 2, 0x02800002, 0xfeed, 0));
    assert(state.lcd_trace_chr.writes == 1);
    assert(state.lcd_trace_chr.bytes == MSM5XXX_POC_LCD_STREAM_SIZE);
    assert(buffer.len == MSM5XXX_POC_LCD_STREAM_RECORD_SIZE);
    assert(!state.lcd_trace_overflow && state.verification_stream_drops == 0);
    assert(buffer.data[8] == 0xed && buffer.data[9] == 0xfe);
    free(buffer.data);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            c_file = Path(directory) / 'test.c'
            executable = Path(directory) / 'test'
            c_file.write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra',
                            '-Wno-unused-parameter', str(c_file), '-o',
                            str(executable)], check=True)
            subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    unittest.main()
