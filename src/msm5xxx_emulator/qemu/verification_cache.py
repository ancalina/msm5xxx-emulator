"""Private, content-addressed snapshots for fresh verification launches."""
from __future__ import annotations

import _thread
import dataclasses
import gzip
import hashlib
import json
import os
from pathlib import Path
import pickle
import shutil
import sys
import tempfile
import threading
from functools import lru_cache


@lru_cache(maxsize=1)
def source_fingerprint():
    root = Path(__file__).resolve().parents[3]
    digest = hashlib.sha256()
    for directory in (root / 'src', root / 'native' / 'qemu'):
        for path in sorted(directory.rglob('*')):
            if path.is_file() and path.suffix in ('.py', '.c', '.h', '.sh'):
                digest.update(path.relative_to(root).as_posix().encode() + b'\0')
                digest.update(path.read_bytes())
    return digest.hexdigest()


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def private_root(path):
    root = Path(path)
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = root.lstat()
    if root.is_symlink() or not root.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('verification cache must be a private directory')
    return root


def cache_key(firmware, qemu, config):
    values = dataclasses.asdict(config)
    for name in ('path', 'flash_state', 'secondary_flash_state', 'upper_flash_state'):
        values.pop(name, None)
    payload = json.dumps(values, sort_keys=True, separators=(',', ':'), default=str)
    environment = json.dumps({key: value for key, value in os.environ.items()
                              if (key.startswith('MSM_') or key.startswith('MSM5XXX_'))
                              and key not in ('MSM5XXX_STATE_DIR', 'MSM5XXX_LOG_DIR')},
                             sort_keys=True, separators=(',', ':'))
    digest = hashlib.sha256()
    for value in (file_hash(firmware), source_fingerprint(), file_hash(qemu),
                  payload, environment, sys.version, sys.platform):
        digest.update(value.encode() + b'\0')
    return digest.hexdigest()


def fresh_inputs(config, state_dir):
    if state_dir is None:
        return False
    state = Path(state_dir)
    if state.is_symlink() or (state.exists() and (not state.is_dir() or any(state.iterdir()))):
        return False
    for name in ('flash_state', 'secondary_flash_state', 'upper_flash_state'):
        path = getattr(config, name, None)
        if path and (Path(path).exists() or Path(path).is_symlink()):
            return False
    primary = Path(config.flash_state)
    eeprom = Path(str(primary) + '.eeprom.bin')
    if (eeprom.exists() or eeprom.is_symlink() or
            any(primary.parent.glob(primary.stem + '.lazy-secondary-*.json'))):
        return False
    return not any(getattr(config, name, None) for name in ('nand_image', 'secondary_flash_image'))


_LOCK_TYPES = (type(threading.Lock()), type(threading.RLock()))


class _SnapshotWriter(pickle.Pickler):
    def __init__(self, stream, replacements):
        super().__init__(stream, protocol=5)
        self.replacements = replacements

    def persistent_id(self, value):
        if isinstance(value, _LOCK_TYPES):
            return ('lock', id(value), isinstance(value, type(threading.RLock())))
        if isinstance(value, (str, Path)):
            text = str(value)
            changed = text
            for old, token in self.replacements:
                changed = changed.replace(old, token)
            if changed != text:
                return ('path' if isinstance(value, Path) else 'text', changed)
        return None


class _SnapshotReader(pickle.Unpickler):
    def __init__(self, stream, replacements):
        super().__init__(stream)
        self.replacements = replacements
        self.locks = {}

    def persistent_load(self, value):
        kind, *args = value
        if kind == 'lock':
            identity, reentrant = args
            if identity not in self.locks:
                self.locks[identity] = threading.RLock() if reentrant else threading.Lock()
            return self.locks[identity]
        if kind in ('path', 'text'):
            result, = args
            for token, replacement in self.replacements:
                result = result.replace(token, replacement)
            return Path(result) if kind == 'path' else result
        raise pickle.UnpicklingError('unknown verification snapshot reference')


def _files(directory):
    if not directory.exists():
        return []
    result = []
    for path in sorted(directory.rglob('*')):
        if path.is_symlink():
            raise ValueError('symlink in verification seed files')
        if path.is_file():
            result.append(path.relative_to(directory).as_posix())
        elif not path.is_dir():
            raise ValueError('nonregular verification seed file')
    return result


def save(root, key, state, argv, ports, temp_dir, state_dir, firmware, qemu):
    root = private_root(root)
    target = root / key
    if target.exists():
        return
    with tempfile.TemporaryDirectory(prefix='.launch-', dir=root) as staging_name:
        staging = Path(staging_name)
        replacements = [(str(Path(temp_dir)), '@TEMP@'), (str(Path(state_dir)), '@STATE@'),
                        (str(Path(firmware)), '@FIRMWARE@'), (str(Path(qemu)), '@QEMU@')]
        replacements.sort(key=lambda pair: len(pair[0]), reverse=True)
        try:
            with gzip.open(staging / 'snapshot.gz', 'wb', compresslevel=1) as stream:
                _SnapshotWriter(stream, replacements).dump((state, argv, ports))
            manifest = {}
            for group, source in (('temporary', Path(temp_dir)), ('state', Path(state_dir))):
                for relative in _files(source):
                    src = source / relative
                    dest = staging / group / relative
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, dest)
                    manifest[f'{group}/{relative}'] = file_hash(dest)
            manifest['snapshot.gz'] = file_hash(staging / 'snapshot.gz')
            (staging / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True))
            try:
                os.rename(staging, target)
            except FileExistsError:
                pass
            prune(root)
        except (OSError, TypeError, pickle.PickleError, ValueError):
            return


def prune(root, budget=None):
    """Delete least recently used entries until the cache fits its byte budget."""
    if budget is None:
        budget = int(os.environ.get('MSM5XXX_VERIFY_CACHE_MB', '4096')) << 20
    entries = []
    for entry in Path(root).iterdir():
        if entry.name.startswith('.') or entry.is_symlink() or not entry.is_dir():
            continue
        size = sum(path.stat().st_size for path in entry.rglob('*') if path.is_file())
        entries.append((entry.stat().st_mtime, size, entry))
    total = sum(size for _, size, _ in entries)
    for _, size, entry in sorted(entries):
        if total <= budget:
            break
        shutil.rmtree(entry, ignore_errors=True)
        total -= size


def load(root, key, temp_dir, state_dir, firmware, qemu):
    root = private_root(root)
    source = root / key
    if not source.exists():
        return None
    os.utime(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError('invalid verification cache entry')
    manifest_path = source / 'manifest.json'
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError('invalid verification cache manifest')
    manifest = json.loads(manifest_path.read_text())
    if not isinstance(manifest, dict) or 'snapshot.gz' not in manifest:
        raise ValueError('invalid verification cache manifest')
    for name, digest in manifest.items():
        path = Path(name)
        if (path.is_absolute() or '..' in path.parts or not isinstance(digest, str) or
                (name != 'snapshot.gz' and (len(path.parts) < 2 or path.parts[0] not in ('temporary', 'state'))) or
                len(digest) != 64 or (source / path).is_symlink() or
                not (source / path).is_file() or file_hash(source / path) != digest):
            raise ValueError('invalid verification cache content')
        if any(parent.is_symlink() for parent in (source / path).parents if parent != source and source in parent.parents):
            raise ValueError('invalid verification cache content')
    replacements = [('@TEMP@', str(Path(temp_dir))), ('@STATE@', str(Path(state_dir))),
                    ('@FIRMWARE@', str(Path(firmware))), ('@QEMU@', str(Path(qemu)))]
    with gzip.open(source / 'snapshot.gz', 'rb') as stream:
        snapshot = _SnapshotReader(stream, replacements).load()
    for name in manifest:
        path = Path(name)
        if path.parts[0] not in ('temporary', 'state'):
            continue
        destination = (Path(temp_dir) if path.parts[0] == 'temporary' else Path(state_dir)).joinpath(*path.parts[1:])
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            raise ValueError('verification seed destination already exists')
        with (source / path).open('rb') as src, destination.open('xb') as dst:
            shutil.copyfileobj(src, dst)
    return snapshot
