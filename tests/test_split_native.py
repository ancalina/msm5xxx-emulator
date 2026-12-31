import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'dev-tools'))
from split_native import split, definitions, harness_updates, owner


class SplitTests(unittest.TestCase):
    def test_cross_device_linkage_and_literals(self):
        text = '''#include "qemu/osdep.h"
#define VALUE 7
struct State { int value; };
static int msm5xxx_poc_uart_read(void);
static int msm5xxx_poc_uart_read(void)
{
    const char *text = "{;}"; /* } */
    return VALUE;
}
static int msm5xxx_poc_lcd_read(void)
{
    return msm5xxx_poc_uart_read();
}
'''
        files = split(text)
        self.assertEqual(files, split(text))
        self.assertTrue(all(content.endswith('\n') and not content.endswith('\n\n')
                            for name, content in files.items() if name.endswith('.c')))
        inserted = text.replace('static int msm5xxx_poc_uart_read(void);',
                                'static int msm5xxx_poc_uart_extra(void) { return 8; }\n'
                                'static int msm5xxx_poc_uart_read(void);')
        self.assertEqual(files['msm5xxx-poc-display.c'], split(inserted)['msm5xxx-poc-display.c'])
        self.assertIn('int msm5xxx_poc_uart_read(void);', files['msm5xxx-poc-internal.h'])
        self.assertIn('return msm5xxx_poc_uart_read();', files['msm5xxx-poc-display.c'])
        self.assertNotIn('static int msm5xxx_poc_uart_read', files['msm5xxx-poc-uart.c'])
        self.assertEqual(sum(kind == 'function' for kind, raw in definitions(text)), 2)

class LayoutTests(unittest.TestCase):
    def test_cli_is_idempotent_and_unknown_preprocessing_fails(self):
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'msm5xxx-poc.c'
            source.write_text('static void msm5xxx_poc_reset(void) {}\n')
            tool = Path(__file__).resolve().parents[1] / 'dev-tools/split_native.py'
            command = [sys.executable, str(tool), str(source)]
            subprocess.run(command, check=True, capture_output=True)
            before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}
            subprocess.run(command + ['--output', str(root / 'unused')], check=True, capture_output=True)
            self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()})
        for text in ('#ifdef FEATURE\nstatic int value = 1;\n#endif\n', 'UNKNOWN_PROPERTY(value)\n'):
            with self.assertRaises(ValueError):
                split(text)

    def test_boot_status_nor_ownership(self):
        self.assertEqual(owner('msm5xxx_poc_boot_status_nor_read'), 'flash')
        self.assertEqual(owner('msm5xxx_poc_get_boot_status_nor'), 'flash')
        self.assertEqual(owner('msm5xxx_poc_set_boot_status_nor'), 'flash')
        self.assertEqual(owner('msm5xxx_poc_addr_in_lcd_port'), 'flash')
        self.assertEqual(owner('msm5xxx_poc_lcd_claimed_by_small_nand'), 'flash')
        text = ('#define EXTERNAL_BOOL_PROPERTY(suffix, field) static int get_##suffix(void) { return field; }\n'
                'EXTERNAL_BOOL_PROPERTY(boot_status_nor, boot_status_nor)\n')
        self.assertIn('EXTERNAL_BOOL_PROPERTY(boot_status_nor, boot_status_nor)',
                      split(text)['msm5xxx-poc-properties.c'])

    def test_dsp_port_and_vocoder_blocks_keep_separate_owners(self):
        self.assertEqual(owner('msm5xxx_poc_dsp_port_write'), 'dsp-port')
        self.assertEqual(owner('msm5xxx_poc_qdsp_write'), 'qdsp')
        self.assertEqual(owner('msm5xxx_poc_dmd_program_reset'), 'display')
        files = split('static MSM5xxxPOCBlock dsp_port_block = { 0 };\n'
                      'MSM5XXX_POC_BLOCK(dsp_port_block)\n')
        self.assertIn('MSM5XXX_POC_BLOCK(dsp_port_block)',
                      files['msm5xxx-poc-dsp-port.c'])

    def test_existing_external_function_keeps_local_static(self):
        files = split('int msm5xxx_poc_uart_read(void) { static int calls; return ++calls; }\n'
                      'int msm5xxx_poc_lcd_read(void) { return msm5xxx_poc_uart_read(); }\n')
        self.assertIn('{ static int calls; return ++calls; }', files['msm5xxx-poc-uart.c'])

    def test_external_prototype_without_monolith_definition_stays_shared(self):
        files = split('void msm5xxx_poc_gpio_pad_attach_pin(void);\n'
                      'static int msm5xxx_poc_machine_read(void) { '
                      'msm5xxx_poc_gpio_pad_attach_pin(); return 0; }\n')
        self.assertIn('void msm5xxx_poc_gpio_pad_attach_pin(void);',
                      files['msm5xxx-poc-internal.h'])

    def test_branch_added_harness_readers_follow_the_split(self):
        import tempfile
        text = ('"""Harness."""\nfrom __future__ import annotations\nfrom pathlib import Path\n'
                'SOURCE = Path("native/qemu/msm5xxx-poc.c")\n'
                'label = "é"; source = SOURCE.read_text(encoding="utf-8")\n'
                'other = Path("unrelated.c").read_text()\n')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'test_feature.py'
            path.write_text(text)
            updated = harness_updates(root)[path]
            self.assertIn('source = read_native_source(SOURCE, encoding="utf-8")', updated)
            self.assertIn('other = Path("unrelated.c").read_text()', updated)
            self.assertLess(updated.index('from __future__'), updated.index('from native_source'))
            path.write_text(updated)
            self.assertEqual(harness_updates(root), {})

    def test_nested_harness_reader_is_migrated(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / 'native'
            nested.mkdir()
            path = nested / 'hooks_test.py'
            path.write_text('from pathlib import Path\nSOURCE = Path("msm5xxx-poc.c").read_text()\n')
            updated = harness_updates(root)[path]
            self.assertIn('SOURCE = read_native_source(Path("msm5xxx-poc.c"))', updated)
            path.write_text(updated)
            self.assertEqual(harness_updates(root), {})

    def test_property_macro_undef_stays_after_invocations(self):
        import tempfile
        from native_source import read_native_source
        text = ('#define MA_HW_PATH_PROPERTY(field) static int get_##field(void) { return 7; }\n'
                'MA_HW_PATH_PROPERTY(value)\n#undef MA_HW_PATH_PROPERTY\n'
                'static int msm5xxx_poc_machine_class_init(void) { return get_value(); }\n')
        files = split(text)
        props = files['msm5xxx-poc-properties.c']
        self.assertLess(props.index('MA_HW_PATH_PROPERTY(value)'), props.index('#undef MA_HW_PATH_PROPERTY'))
        self.assertNotIn('#define MA_HW_PATH_PROPERTY', files['msm5xxx-poc-internal.h'])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in files.items():
                (root / name).write_text(content)
            self.assertEqual(read_native_source(root / 'msm5xxx-poc.c'), text)

    def test_chip_layout_macro_undef_stays_after_invocations(self):
        text = ('#define CHIP_LAYOUT_BLOCK_PROP(field) static int get_##field(void) { return 7; }\n'
                'CHIP_LAYOUT_BLOCK_PROP(value)\n#undef CHIP_LAYOUT_BLOCK_PROP\n')
        props = split(text)['msm5xxx-poc-properties.c']
        self.assertLess(props.index('CHIP_LAYOUT_BLOCK_PROP(value)'),
                        props.index('#undef CHIP_LAYOUT_BLOCK_PROP'))
        self.assertIn('#define CHIP_LAYOUT_BLOCK_PROP', props)

    def test_function_local_preprocessing_is_verbatim(self):
        body = 'static void msm5xxx_poc_uart_reset(void) {\n#ifndef _WIN32\n    reset();\n#endif\n}\n'
        self.assertIn(body.rstrip(), split(body)['msm5xxx-poc-uart.c'])

    def test_macros_verbatim_reconstruction_and_edited_body(self):
        import tempfile
        from native_source import read_native_source
        text = '''#define EXTERNAL_BOOL_PROPERTY(suffix, field) \\
static bool get_##suffix(void) { return field; }
EXTERNAL_BOOL_PROPERTY(flag, flag)
static int msm5xxx_poc_uart_read(void) { return 7; }
static int msm5xxx_poc_lcd_read(void) { return msm5xxx_poc_uart_read(); }
'''
        files = split(text)
        self.assertIn('EXTERNAL_BOOL_PROPERTY(flag, flag)', files['msm5xxx-poc-properties.c'])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in files.items():
                (root / name).write_text(content)
            self.assertEqual(read_native_source(root / 'msm5xxx-poc.c'), text)
            uart = root / 'msm5xxx-poc-uart.c'
            uart.write_text(uart.read_text().replace('return 7;', 'return 12345;'))
            self.assertEqual(read_native_source(root / 'msm5xxx-poc.c'), text.replace('return 7;', 'return 12345;'))

    def test_source_reader_does_not_restore_static_twice(self):
        import tempfile
        import json
        from native_source import read_native_source
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'msm5xxx-poc.c').write_text('')
            (root / 'msm5xxx-poc-internal.h').write_text('')
            (root / 'msm5xxx-poc-uart.c').write_text(
                '/* split-source: abc */\nstatic int read(void) { return 7; }\n'
                '/* split-source-end: abc */\n')
            (root / 'msm5xxx-poc-source-map.json').write_text(json.dumps(
                [['msm5xxx-poc-uart.c', 'abc', 'static ']]))
            self.assertEqual(read_native_source(root / 'msm5xxx-poc.c'),
                             'static int read(void) { return 7; }')

    def test_mapped_reader_leaves_later_definitions_in_their_files(self):
        import tempfile
        import json
        from native_source import read_mapped_native_source, read_native_source
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapped = 'static int read(void) { return 7; }\n'
            (root / 'msm5xxx-poc.c').write_text('')
            (root / 'msm5xxx-poc-internal.h').write_text('')
            (root / 'msm5xxx-poc-uart.c').write_text(
                '/* split-source: abc */\n' + mapped + '\n/* split-source-end: abc */\n'
                'static int later(void) { return 8; }\n'
                'MSM5XXX_POC_BLOCK(later_block)\n')
            (root / 'msm5xxx-poc-source-map.json').write_text(json.dumps(
                [['msm5xxx-poc-uart.c', 'abc', '']]))
            self.assertEqual(read_mapped_native_source(root / 'msm5xxx-poc.c'), mapped)
            source = read_native_source(root / 'msm5xxx-poc.c')
            self.assertIn('static int later(void) { return 8; }', source)
            self.assertIn('MSM5XXX_POC_BLOCK(later_block)', source)

    def test_source_reader_places_late_header_types_before_their_use(self):
        import tempfile
        import json
        from native_source import read_native_source
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'msm5xxx-poc.c').write_text('')
            (root / 'msm5xxx-poc-internal.h').write_text(
                'typedef enum Kind {\n KIND_A,\n KIND_B,\n} Kind;\n')
            (root / 'msm5xxx-poc-source-map.json').write_text(json.dumps([
                'typedef struct State {\n Kind kind;\n} State;\n']))
            source = read_native_source(root / 'msm5xxx-poc.c')
            self.assertLess(source.index('typedef enum Kind'),
                            source.index('typedef struct State'))


if __name__ == '__main__':
    unittest.main()
