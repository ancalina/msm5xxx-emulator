import json
import tempfile
import unittest
from pathlib import Path

from native_source import read_native_source


class NativeSourceReaderTests(unittest.TestCase):
    def test_definitions_added_after_the_split_are_visible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'msm5xxx-poc-source-map.json').write_text(json.dumps(['/* head */\n', ['msm5xxx-poc-uart.c', 'a1', None]]))
            (root / 'msm5xxx-poc.c').write_text('#include "msm5xxx-poc-internal.h"\n')
            (root / 'msm5xxx-poc-internal.h').write_text('struct Added {\n    int x;\n};\n')
            (root / 'msm5xxx-poc-uart.c').write_text(
                'static int old_one(void);\n'
                '/* split-source: a1 */\nint old_one(void)\n{\n    return 1;\n}\n/* split-source-end: a1 */\n'
                'static int added_one(void)\n{\n    return 2;\n}\n')
            (root / 'msm5xxx-poc-newblock.c').write_text('const int added_table[] = {\n    3,\n};\n')

            source = read_native_source(root / 'msm5xxx-poc.c')

        self.assertTrue(source.startswith('/* head */\nint old_one(void)'))
        self.assertIn('static int added_one(void)\n{\n    return 2;\n}', source)
        self.assertIn('const int added_table[] = {', source)
        self.assertIn('struct Added {', source)
        self.assertNotIn('static int old_one(void);', source)


if __name__ == '__main__':
    unittest.main()
