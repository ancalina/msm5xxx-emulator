"""The selected profile crosses the app as JSON; tuples come back as lists."""
import importlib.util
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest

RUNTIME = Path(__file__).parents[1] / 'android/app/src/main/python/msm5xxx_android_runtime.py'


class Reached(Exception):
    pass


class AndroidProfileRoundTripTests(unittest.TestCase):
    def test_tuple_fields_survive_json_round_trip(self):
        spec = importlib.util.spec_from_file_location('android_runtime_profile', RUNTIME)
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        profile = {'banks': (1, 2, 3), 'nested': {'shape': (21, 25)}}
        runtime.detect_cached = lambda firmware: SimpleNamespace(diagnostic_config=lambda: profile)

        def reached(*args):
            raise Reached
        runtime._apply_settings = reached
        with tempfile.TemporaryDirectory() as directory:
            firmware, qemu = Path(directory) / 'fw.bin', Path(directory) / 'qemu'
            firmware.write_bytes(b'x'); qemu.write_bytes(b'x')
            request = {'experimental_rex': False, 'firmware': str(firmware), 'qemu': str(qemu),
                       'state': None, 'profile': json.loads(json.dumps(profile))}
            with self.assertRaises(Reached):
                runtime.start_session(json.dumps(request))
            request['profile'] = {'banks': [1, 2, 4], 'nested': {'shape': [21, 25]}}
            with self.assertRaisesRegex(ValueError, 'no longer matches'):
                runtime.start_session(json.dumps(request))


if __name__ == '__main__':
    unittest.main()
