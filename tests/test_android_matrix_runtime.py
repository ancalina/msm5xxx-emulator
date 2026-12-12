"""Synthetic Android matrix bridge regression."""
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from msm5xxx_emulator.backend import session


class AndroidMatrixRuntimeTest(unittest.TestCase):
    def test_key_mapping_default_and_clear(self):
        path = Path(__file__).parents[1] / 'android/app/src/main/python/msm5xxx_android_runtime.py'
        spec = importlib.util.spec_from_file_location('android_key_runtime', path)
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        runtime._session = SimpleNamespace(process=SimpleNamespace(poll=lambda: None))
        runtime._matrix_session = SimpleNamespace(key_default=lambda bit: 0x53 if bit == 1 else None)
        def call(**request):
            return json.loads(runtime.matrix_request(json.dumps(request)))["value"]
        self.assertEqual(call(op='key_default', bit=1), 0x53)
        self.assertIsNone(call(op='key_default', bit=2))
        self.assertIsNone(call(op='set_key_mapping', bit=1, value='0x53', clear_if_default=True))
        self.assertEqual(call(op='set_key_mapping', bit=1, value='0x54', clear_if_default=True), 0x54)
        self.assertEqual(call(op='set_key_mapping', bit=1, value='0x53', clear_if_default=False), 0x53)
        self.assertIsNone(call(op='set_key_mapping', bit=1, value='', clear_if_default=True))

    def test_assignment_refresh_and_contact(self):
        path = Path(__file__).parents[1] / 'android/app/src/main/python/msm5xxx_android_runtime.py'
        spec = importlib.util.spec_from_file_location('android_matrix_runtime', path)
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        edges = []
        transport = SimpleNamespace(
            process=SimpleNamespace(poll=lambda: None),
            matrix_grid=lambda: {'rows': 1, 'columns': 1, 'codes': [[0]]},
            can_set_key=lambda bit, *args: False,
            key_matrix_position=lambda bit, code: None,
            set_matrix_contact=lambda row, column, pressed: edges.append((row, column, pressed)) or True,
            set_key_contact=lambda bit, row, column, pressed: edges.append((bit, row, column, pressed)) or True,
            set_key=lambda bit, pressed, *args: edges.append((bit, pressed)) or True)
        model = session.Session(Path('qemu'), Path('synthetic'))
        model.config = SimpleNamespace(firmware_sha256='a' * 64)
        model.transport = transport
        runtime._session, runtime._matrix_session = transport, model
        with TemporaryDirectory() as directory, patch.object(session, 'LAST_CONFIG', Path(directory) / 'last_config.json'):
            def call(**request):
                return json.loads(runtime.matrix_request(json.dumps(request)))
            initial = call(op='snapshot')
            self.assertEqual(initial['matrix']['codes'], [[0]])
            assigned = call(op='bind', row=0, column=0, bit=1)
            self.assertIn(1, assigned['keys'])
            self.assertEqual(assigned['bindings'][0]['source'], 'user')
            runtime.set_session_key(json.dumps({'bit': 1, 'event_code': None, 'pressed': True}))
            self.assertTrue(call(op='contact', row=0, column=0, pressed=True)['accepted'])
            self.assertEqual(edges, [(1, 0, 0, True), (0, 0, True)])
            self.assertNotIn(1, call(op='reset')['keys'])
