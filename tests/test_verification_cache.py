import tempfile
import threading
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from msm5xxx_emulator.qemu import verification_cache as cache


class VerificationCacheTests(unittest.TestCase):
    def test_prune_removes_least_recently_used_entries_over_budget(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for age, name in enumerate(('old', 'mid', 'new')):
                (root / name).mkdir()
                (root / name / 'snapshot.gz').write_bytes(b'x' * 100)
                os.utime(root / name, (age, age))
            (root / '.launch-staging').mkdir()
            cache.prune(root, budget=200)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['.launch-staging', 'mid', 'new'])

    def test_content_and_configuration_are_part_of_cache_key(self):
        @dataclass
        class Config:
            path: str
            flash_state: str
            secondary_flash_state: str
            setting: int

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            firmware, qemu = root / 'firmware', root / 'qemu'
            firmware.write_bytes(b'one')
            qemu.write_bytes(b'native')
            first = cache.cache_key(firmware, qemu, Config('old', 'old', 'old', 1))
            self.assertEqual(first, cache.cache_key(firmware, qemu, Config('new', 'new', 'new', 1)))
            self.assertNotEqual(first, cache.cache_key(firmware, qemu, Config('old', 'old', 'old', 2)))
            firmware.write_bytes(b'two')
            self.assertNotEqual(first, cache.cache_key(firmware, qemu, Config('old', 'old', 'old', 1)))

    def test_existing_device_state_cannot_use_fresh_launch_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            primary = root / 'primary.json'
            config = SimpleNamespace(flash_state=str(primary), secondary_flash_state=str(root / 'second'),
                                     upper_flash_state='', nand_image=None, secondary_flash_image=None)
            self.assertTrue(cache.fresh_inputs(config, root / 'state'))
            Path(str(primary) + '.eeprom.bin').write_bytes(b'\x01')
            self.assertFalse(cache.fresh_inputs(config, root / 'state'))

    def test_snapshot_restores_fresh_paths_and_seed_and_rejects_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = root / 'cache'
            old_temp = root / 'old-temp'
            old_state = root / 'old-state'
            new_temp = root / 'new-temp'
            new_state = root / 'new-state'
            for path in (old_temp, old_state, new_temp, new_state):
                path.mkdir()
            (old_temp / 'seed.raw').write_bytes(b'\x01\x02')
            (old_state / 'writable.raw').write_bytes(b'\x03')
            lock = threading.Lock()
            state = {'path': str(old_temp / 'seed.raw'), 'lock': lock, 'same': lock}
            cache.save(store, 'key', state, [str(old_state / 'writable.raw')], {},
                       old_temp, old_state, root / 'firmware', root / 'qemu')
            result, argv, _ = cache.load(store, 'key', new_temp, new_state,
                                         root / 'firmware2', root / 'qemu2')
            self.assertEqual(result['path'], str(new_temp / 'seed.raw'))
            self.assertIs(result['lock'], result['same'])
            self.assertEqual(argv, [str(new_state / 'writable.raw')])
            self.assertEqual((new_temp / 'seed.raw').read_bytes(), b'\x01\x02')
            self.assertEqual((new_state / 'writable.raw').read_bytes(), b'\x03')
            with self.assertRaisesRegex(ValueError, 'destination already exists'):
                cache.load(store, 'key', new_temp, new_state,
                           root / 'firmware2', root / 'qemu2')
            self.assertEqual((new_state / 'writable.raw').read_bytes(), b'\x03')
            (store / 'key' / 'temporary' / 'seed.raw').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'invalid verification cache content'):
                cache.load(store, 'key', root / 'another-temp', root / 'another-state',
                           root / 'firmware2', root / 'qemu2')
