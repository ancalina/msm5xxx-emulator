import struct
import unittest
from msm5xxx_emulator.detection.devices.rex.tasks import _WAIT, _TICK, _INIT, _BOOTSTRAP, find_task_profile
from msm5xxx_emulator.qemu.rex_tasks import inspect_tasks, task_stall_line


def firmware(delta=102):
    image = bytearray(0x1000)
    wait, tick, base = 0x200, 0x100, 0x1000000
    constructor = wait + delta
    for address, template in ((wait, _WAIT), (tick, _TICK), (constructor, _INIT)):
        struct.pack_into(f'<{len(template)}H', image, address, *template)
    def literal(site, register, value, pool):
        struct.pack_into('<H', image, site, 0x4800 | register << 8 | ((pool - ((site + 4) & ~3)) // 4))
        struct.pack_into('<I', image, pool, value)
    literal(wait + 8, 5, base, 0x400)
    literal(tick + 10, 0, base + 64, 0x404)
    literal(constructor + 88, 1, base + 12, 0x408)
    literal(constructor + 108, 2, base + 12, 0x40c)
    wrapper = constructor - (11 if delta == 102 else 21)
    literal(constructor + 50, 0, wrapper, 0x410)
    literal(constructor + 60, 0, wrapper, 0x414)
    struct.pack_into('<H', image, (wrapper & ~1) - 2, 0xe7fe)
    struct.pack_into(f'<{len(_BOOTSTRAP)}H', image, 0x600, *_BOOTSTRAP)
    literal(0x600, 1, base, 0x6c0)
    literal(0x630, 1, (wrapper & ~1)-1, 0x6c4)
    delta = (constructor-0x63e-4) & 0x7fffff
    struct.pack_into('<2H', image, 0x63e, 0xf000 | delta>>12, 0xf800 | (delta>>1 & 0x7ff))
    return image


class RexTasksTest(unittest.TestCase):
    def test_code_admission_requires_all_owners_and_agreement(self):
        for delta in (102, 112):
            image = firmware(delta)
            profile = find_task_profile(image)
            self.assertIsNotNone(profile)
            self.assertEqual(profile['task_head'], 0x100000c)
            for address in (0x200 + 20, 0x100 + 42, 0x200 + delta + 78, 0x404):
                altered = bytearray(image)
                altered[address] ^= 4
                self.assertIsNone(find_task_profile(altered), hex(address))
            self.assertIsNone(find_task_profile(image[:0x400]))

    def test_waits_timers_and_corrupt_lists(self):
        profile = find_task_profile(firmware())
        memory = bytearray(0x1000)
        base = 0x1000000
        def put(address, *values):
            struct.pack_into(f'<{len(values)}I', memory, address - base, *values)
        def read(address, size):
            if not base <= address <= base + len(memory) - size:
                raise ValueError('outside RAM')
            return memory[address - base:address - base + size]
        task, idle, timer = base + 0x100, profile['idle_tcb'], base + 0x200
        profile['entries'][task] = 0x501
        put(profile['current'], idle)
        put(profile['task_head'] + 24, task)
        put(task, 0, 0, 0, 0x80, 4, 10, idle, profile['task_head'])
        put(idle, 0, 0, 0, 0, 0, 0, 0, task)
        put(profile['timer_head'], timer)
        put(timer, timer + 20, profile['timer_head'], 5, task, 4)
        put(timer + 20, profile['timer_tail'], timer, 2, task, 8)
        put(profile['timer_tail'] + 4, timer + 20)
        tasks = inspect_tasks(profile, read)
        self.assertEqual([t['state'] for t in tasks], ['blocked', 'running'])
        self.assertEqual([t['wakes'] for t in tasks[0]['timers']], [True, False])
        self.assertIn('entry=0x501 wait=0x4 sigs=0x80 timers=0x4:5', task_stall_line(tasks))
        put(task + 12, 4)
        self.assertEqual(inspect_tasks(profile, read)[0]['state'], 'ready')
        for address, value in ((task + 24, task), (timer, timer), (timer + 12, base + 0x900),
                               (idle + 28, 0), (profile['current'], base + 0x900)):
            original = read(address, 4)
            put(address, value)
            with self.assertRaises(ValueError):
                inspect_tasks(profile, read)
            memory[address-base:address-base+4] = original
        put(profile['current'], 0)
        self.assertEqual(inspect_tasks(profile, read), [])


class RexMonitorTest(unittest.TestCase):
    def test_snapshot_restores_run_state_on_read_error(self):
        from pathlib import Path
        import tempfile
        import threading
        from msm5xxx_emulator.qemu.network_control import NetworkMonitor
        monitor = object.__new__(NetworkMonitor)
        monitor.lock = threading.Lock()
        commands = []
        def command(name, arguments=None):
            commands.append(name)
            if name == 'human-monitor-command':
                return 'FlatView #0\n AS "memory", root: system\n 00001000-00001003 (prio 0, ram): main\n'
            return {"running": True} if name == "query-status" else {}
        monitor._command = command
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, 'outside RAM'):
                monitor.read_stopped(lambda read: read(0x2000, 4), Path(temp))
        self.assertEqual(commands, ['query-status', 'stop', 'human-monitor-command', 'cont'])

    def test_snapshot_rejects_mmio_holes_and_preserves_paused_state(self):
        from pathlib import Path
        import tempfile
        import threading
        from msm5xxx_emulator.qemu.network_control import NetworkMonitor
        monitor = object.__new__(NetworkMonitor)
        monitor.lock = threading.Lock()
        commands = []
        tree = ('FlatView #0\n AS "other", root: other\n'
                ' 00001000-00001fff (prio 0, ram): other\n'
                'FlatView #1\n AS "memory", root: system\n'
                ' 00001000-00001003 (prio 0, ram): main\n'
                ' 00001004-00001007 (prio 1, i/o): irq\n'
                ' 00001008-000010ff (prio 0, ram): main\n')
        def command(name, arguments=None):
            commands.append(name)
            if name == 'query-status':
                return {'running': False}
            if name == 'human-monitor-command':
                return tree
            if name == 'pmemsave':
                Path(arguments['filename']).write_bytes(b'abcd')
                return {}
            self.fail(name)
        monitor._command = command
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, 'outside RAM'):
                monitor.read_stopped(lambda read: read(0x1000, 12), Path(temp))
            self.assertNotIn('pmemsave', commands)
            self.assertEqual(monitor.read_stopped(lambda read: read(0x1000, 4), Path(temp)), b'abcd')
            self.assertFalse((Path(temp)/'rex-memory.bin').exists())
        self.assertNotIn('stop', commands)
        self.assertNotIn('cont', commands)

    def test_backend_task_methods_are_registered(self):
        from msm5xxx_emulator.backend.server import METHODS, Backend
        from unittest.mock import Mock
        backend = Backend(None)
        backend.session = Mock()
        backend.session.transport.tasks.return_value = [{'wait_mask': 8}]
        self.assertIn('session.tasks', METHODS)
        self.assertIn('session.task_diagnostics', METHODS)
        self.assertEqual(backend.session_tasks(), [{'wait_mask': 8}])


def callback_firmware():
    from msm5xxx_emulator.detection.devices.rex.callback_tasks import (
        _CALLBACK_WAIT, _CALLBACK_SET, _CALLBACK_TICK, _CALLBACK_INIT, _SELECTOR, _IDLE_BOOTSTRAP, _TASK_WRAPPER)
    image = bytearray(0x1000)
    wait, constructor, base, head = 0x400, 0x46a, 0x1000000, 0x1000074
    for address, template in ((wait, _CALLBACK_WAIT), (0x100, _SELECTOR),
                              (0x200, _CALLBACK_SET), (0x600, _CALLBACK_TICK), (constructor, _CALLBACK_INIT)):
        struct.pack_into(f'<{len(template)}H', image, address, *template)
    def literal(site, register, value, pool):
        struct.pack_into('<H', image, site, 0x4800 | register << 8 | ((pool - ((site + 4) & ~3)) // 4))
        struct.pack_into('<I', image, pool, value)
    def bl(site, target):
        delta = (target - site - 4) & 0x7fffff
        struct.pack_into('<2H', image, site, 0xf000 | delta >> 12, 0xf800 | (delta >> 1 & 0x7ff))
    literal(wait + 8, 5, base, 0x7b0)
    literal(0x102, 1, base, 0x300)
    bl(wait + 26, 0x100)
    bl(wait + 66, 0x200)
    bl(wait + 72, wait)
    for site, register, value, pool in ((constructor+164,0,base+12,0x7c0),
        (constructor+166,2,base+12,0x7c4), (constructor+58,0,constructor-21,0x7c8),
        (constructor+68,0,constructor-21,0x7cc), (0x212,1,head,0x340),
        (0x246,1,head,0x344), (0x602,1,head,0x7e0), (0x64c,1,head,0x7e4)):
        literal(site, register, value, pool)
    struct.pack_into('<H', image, constructor - 24, 0xe7fe)
    struct.pack_into(f'<{len(_IDLE_BOOTSTRAP)}H', image, 0x900, *_IDLE_BOOTSTRAP)
    struct.pack_into(f'<{len(_TASK_WRAPPER)}H', image, 0xa00, *_TASK_WRAPPER)
    literal(0x900, 2, constructor - 23, 0xbc0)
    literal(0x90c, 1, base, 0xbc4)
    struct.pack_into('<H', image, 0x902, 0xa100 | ((0xb00 - 0x904) // 4))
    image[0xb00:0xb0e] = b'REX Idle Task\0'
    bl(0x918, 0xa00)
    bl(0xa36, constructor)
    return image


class RexCallbackTasksTest(unittest.TestCase):
    def test_callback_family_requires_selector_and_timer_list_agreement(self):
        image = callback_firmware()
        profile = find_task_profile(image)
        self.assertEqual(profile['signature'], 'rex-intrusive-callback-v1')
        self.assertEqual(profile['task_next'], 28)
        self.assertEqual(profile['name_offset'], 56)
        for address in (0x100+26, 0x200+42, 0x600+60, 0x7c4, 0x7e4):
            altered = bytearray(image)
            altered[address] ^= 4
            self.assertIsNone(find_task_profile(altered), hex(address))

    def test_callback_readiness_and_unknown_callback_wake_effects(self):
        profile = find_task_profile(callback_firmware())
        base = 0x1000000
        memory = bytearray(0x1000)
        def put(address, *values):
            struct.pack_into(f'<{len(values)}I', memory, address-base, *values)
        def read(address, size):
            return memory[address-base:address-base+size]
        owner, timer, idle = base+0x200, base+0x300, profile['idle_tcb']
        put(profile['current'], idle)
        put(profile['task_head']+28, owner)
        put(owner+16, 4, 10, 0, idle, profile['task_head'])
        put(owner+48, 1)
        memory[owner-base+56:owner-base+59] = b'UI\0'
        put(idle+28, 0, owner)
        put(profile['timer_head'], timer)
        put(timer, profile['timer_tail'], profile['timer_head'], 0, owner, 4, 0x701, 0)
        put(profile['timer_tail']+4, timer)
        tasks = inspect_tasks(profile, read)
        self.assertEqual(tasks[0]['name'], 'UI')
        self.assertEqual(tasks[0]['state'], 'blocked')
        self.assertIsNone(tasks[0]['timers'][0]['wakes'])
        put(owner+24, 1)
        self.assertEqual(inspect_tasks(profile, read)[0]['state'], 'ready')
        profile['callback_overrides_suspend'] = False
        self.assertEqual(inspect_tasks(profile, read)[0]['state'], 'blocked')


class RexDeadlineTasksTest(unittest.TestCase):
    def test_absolute_deadlines_wrap_and_group_validation(self):
        from msm5xxx_emulator.qemu.rex_tasks import _indexed_timers
        base = 0x1000000
        memory = bytearray(0x1000)
        def put(address, *values):
            struct.pack_into(f'<{len(values)}I', memory, address-base, *values)
        def words(address, count):
            if not base <= address <= base+len(memory)-count*4:
                raise ValueError('outside RAM')
            return struct.unpack_from(f'<{count}I', memory, address-base)
        registry, timer, owner = base+0x100, base+0x200, base+0x300
        profile = dict(timer_registry=registry, tick_register=base)
        put(base, 0xfffffff0)
        put(registry, 0xffffff00, timer, timer, 0, registry)
        record = [0]*18
        record[1:4] = [owner, 4, 0]
        record[6:8] = [registry, 0x10]
        put(timer, *record)
        task = dict(tcb=owner, wait_mask=4, timers=[])
        result = _indexed_timers(profile, words, [task])
        self.assertEqual(result[0]['timers'][0]['remaining_ticks'], 32)
        put(base, 0x20)
        task['timers'] = []
        self.assertEqual(_indexed_timers(profile, words, [task])[0]['timers'][0]['remaining_ticks'], 0)
        put(timer+60, timer)
        with self.assertRaises(ValueError):
            _indexed_timers(profile, words, [task])
        put(timer+60, 0)
        put(registry+16, base+0x1000)
        with self.assertRaises(ValueError):
            _indexed_timers(profile, words, [task])

    def test_backend_admission_closes_selector_and_timer_call_graph(self):
        from msm5xxx_emulator.detection.devices.rex.backend_tasks import (
            _BACKEND_WAIT, _BACKEND_SELECTOR, _DEFINE, _NOTIFY, _INITIALIZE,
            _SET, _INSERT, _REMAINING, _COUNTER)
        image = bytearray(0x2000)
        for address, template in ((0x400,_BACKEND_WAIT), (0x100,_BACKEND_SELECTOR),
            (0x200,_DEFINE), (0x800,_NOTIFY), (0xa00,_INITIALIZE), (0xc00,_SET),
            (0x1000,_INSERT), (0x1200,_REMAINING), (0x1300,_COUNTER)):
            struct.pack_into(f'<{len(template)}H', image, address, *template)
        def literal(site, register, value, pool):
            struct.pack_into('<H', image, site, 0x4800 | register << 8 | ((pool - ((site + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, value)
        for site, register, value, pool in ((0x400+46,6,0x30000000,0x700),
            (0x400+76,0,0x30000000,0x704), (0x100+82,0,0x30000000,0x380),
            (0x200+12,1,0x30000200,0x3fc), (0xa00+16,0,0x30000434,0xd00),
            (0xc00+154,0,0x30000434,0xf00), (0x1300,2,0x88004000,0x1400)):
            literal(site, register, value, pool)
        for site,target in ((0x400+80,0x100),(0x200+14,0x800),(0x800+30,0xa00),
            (0xc00+148,0x1000),(0xc00+160,0x1000),(0xc00+126,0x1300),(0x1200+4,0x1300)):
            delta = (target-site-4) & 0x7fffff
            struct.pack_into('<2H', image, site, 0xf000 | delta>>12, 0xf800 | (delta>>1 & 0x7ff))
        profile = find_task_profile(image)
        self.assertEqual(profile['signature'], 'rex-indexed-deadline72-v1')
        self.assertEqual(profile['tick_register'], 0x88004008)
        self.assertEqual(profile['timer_registry'], 0x30000400)
        for address in (0x100+70, 0x800+54, 0xc00+160, 0xf00, 0x1200+4):
            altered = bytearray(image)
            altered[address] ^= 4
            self.assertIsNone(find_task_profile(altered), hex(address))
