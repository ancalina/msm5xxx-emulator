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

    def test_constructor_location_and_idle_binding_are_independent(self):
        image = firmware()
        profile = find_task_profile(image)
        original = profile['constructor']
        image[0x800:0x800+142] = image[original:original+142]
        image[original:original+142] = bytes(142)
        for site, register, value, pool in ((0x832,0,original-11,0x900),
            (0x83c,0,original-11,0x904),(0x858,1,0x100000c,0x908),(0x86c,2,0x100000c,0x90c)):
            struct.pack_into('<H', image, site, 0x4800 | register<<8 | ((pool-((site+4)&~3))//4))
            struct.pack_into('<I', image, pool, value)
        delta = (0x800-0x63e-4) & 0x7fffff
        struct.pack_into('<2H', image, 0x63e, 0xf000 | delta>>12, 0xf800 | (delta>>1&0x7ff))
        moved = find_task_profile(image)
        self.assertEqual(moved['constructor'], 0x800)
        self.assertEqual(moved['idle_pc'], profile['idle_pc'])
        struct.pack_into('<I', image, 0x6c4, 0x501)
        inspected = find_task_profile(image)
        self.assertIsNotNone(inspected)
        self.assertIsNone(inspected['idle_pc'])
        self.assertNotIn('idle_layout', inspected)

    def test_constructor_entry_binding_rejects_clobbers_and_redefinitions(self):
        from msm5xxx_emulator.detection.devices.rex.tasks import _entries
        image = bytearray(0x1000)
        def caller(site, entry):
            pool = 0x600 + (site-0x300)*2
            struct.pack_into('<3H', image, site,
                0x4900 | ((pool-((site+4)&~3))//4), 0x9100,
                0x4800 | ((pool+4-((site+8)&~3))//4))
            struct.pack_into('<2I', image, pool, entry, 0x1000100)
            delta = (0x800-site-10) & 0x7fffff
            struct.pack_into('<2H', image, site+6, 0xf000 | delta>>12, 0xf800 | (delta>>1&0x7ff))
        caller(0x300,0x501)
        self.assertEqual(_entries(image,0x800), {0x1000100:0x501})
        altered = bytearray(image)
        struct.pack_into('<H', altered, 0x300, 0x2100)
        self.assertEqual(_entries(altered,0x800), {})
        caller(0x320,0x601)
        caller(0x340,0x501)
        self.assertEqual(_entries(image,0x800), {})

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
        for address, value in ((task + 24, task), (timer, timer), (timer + 12, base + 0x900), (timer + 12, 0),
                               (idle + 28, 0), (profile['current'], base + 0x900),
                               (profile['current'], profile['task_head'])):
            original = read(address, 4)
            put(address, value)
            with self.assertRaises(ValueError):
                inspect_tasks(profile, read)
            memory[address-base:address-base+4] = original
        put(profile['current'], 0)
        self.assertEqual(inspect_tasks(profile, read), [])

    def test_signal_only_timer_ignores_unused_owner_and_zero_deadline(self):
        profile = dict(current=0x1000, task_head=0x1040, task_next=28,
            task_prev=32, status_byte=48, status_word=36, name_offset=56,
            name_size=12, idle_tcb=None, idle_pc=None, entries={},
            timer_head=0x1080, timer_tail=0x10a0, timer_signal_only=True)
        memory = bytearray(0x1000)
        def put(address, *values):
            struct.pack_into('<%dI' % len(values), memory, address-0x1000, *values)
        def read(address, size):
            return memory[address-0x1000:address-0x1000+size]
        put(0x1000, 0x1100)
        put(0x1040+28, 0x1100)
        put(0x1100+12, 0, 4, 10, 99, 0, 0x1040)
        put(0x1080, 0x1200)
        put(0x1200, 0x1220, 0x1080, 0, 0x1100, 4)
        put(0x1220, 0x10a0, 0x1200, 8, 0, 0)
        put(0x10a4, 0x1220)
        tasks = inspect_tasks(profile, read)
        self.assertEqual(tasks[0]['wait_mask'], 4)
        self.assertEqual(tasks[0]['timers'][0]['remaining_ticks'], 0)
        self.assertNotIn('callbacks', tasks[0])
        put(0x1220+16, 4)
        with self.assertRaises(ValueError):
            inspect_tasks(profile, read)


class RexMonitorTest(unittest.TestCase):
    def test_snapshot_restores_run_state_on_read_error(self):
        from pathlib import Path
        import tempfile
        import threading
        from msm5xxx_emulator.qemu.network_control import NetworkMonitor
        monitor = object.__new__(NetworkMonitor)
        monitor.pause_sequence = 0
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
        commands.clear()
        def failed_stop(name, arguments=None):
            reply = command(name, arguments)
            if name == 'stop':
                raise TimeoutError('stop response lost')
            return reply
        monitor._command = failed_stop
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(TimeoutError, 'stop response lost'):
                monitor.read_stopped(lambda read: self.fail('inspection after failed stop'), Path(temp))
        self.assertEqual(commands, ['query-status', 'stop', 'cont'])

    def test_snapshot_rejects_mmio_holes_and_preserves_paused_state(self):
        from pathlib import Path
        import tempfile
        import threading
        from msm5xxx_emulator.qemu.network_control import NetworkMonitor
        monitor = object.__new__(NetworkMonitor)
        monitor.pause_sequence = 0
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

    def test_debugger_resume_is_serialized_but_breakpoint_wait_is_not(self):
        from msm5xxx_emulator.qemu.gdb_remote import Remote
        class Control:
            held = False
            def __enter__(self):
                self.held = True
            def __exit__(self, *args):
                self.held = False
        control = Control()
        test = self
        class Socket:
            family = None
            incoming = iter(b'+$OK#9a')
            def sendall(self, packet):
                if packet.startswith(b'$'):
                    test.assertTrue(control.held)
            def recv(self, size):
                byte = bytes([next(self.incoming)])
                test.assertEqual(control.held, byte == b'+')
                return byte
        remote = Remote(Socket())
        remote.control_lock = control
        self.assertEqual(remote.command('D'), 'OK')

    def test_ui_idle_observer_retries_only_inspector_interrupts(self):
        import threading
        from types import SimpleNamespace
        from msm5xxx_emulator.qemu.transport import Transport
        for inspection in (False, True):
            transport = object.__new__(Transport)
            monitor = SimpleNamespace(pause_sequence=0)
            transport._network_monitor = monitor
            transport._uis_idle_stop = threading.Event()
            class ObserverRemote:
                calls = 0
                pc = 0x200
                def continue_execution(self):
                    self.calls += 1
                    if self.calls == 1:
                        if inspection:
                            monitor.pause_sequence += 1
                        return 'T02thread:1;'
                    self.pc = 0x400
                    return 'T05thread:1;'
                def command(self, request):
                    return struct.pack('<I', self.pc if request == 'pf' else 42).hex()
            remote = ObserverRemote()
            if inspection:
                self.assertEqual(transport._wait_for_uis_idle(remote, {'pc':15}, 0x400),42)
                self.assertEqual(remote.calls,2)
            else:
                with self.assertRaisesRegex(RuntimeError,'unexpected stop'):
                    transport._wait_for_uis_idle(remote, {'pc':15}, 0x400)
                self.assertEqual(remote.calls,1)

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
        self.assertIn('?0x1000300:0', task_stall_line(tasks))
        put(timer+12, 0)
        self.assertEqual(inspect_tasks(profile, read)[0]['timers'], [])
        put(timer+20, 0)
        with self.assertRaises(ValueError):
            inspect_tasks(profile, read)
        put(timer+20, 0x701)
        put(timer+12, owner)
        put(owner+24, 1)
        self.assertEqual(inspect_tasks(profile, read)[0]['state'], 'ready')
        profile['callback_overrides_suspend'] = False
        self.assertEqual(inspect_tasks(profile, read)[0]['state'], 'blocked')


class RexDeadlineTasksTest(unittest.TestCase):
    def test_absolute_deadlines_wrap_and_group_validation(self):
        from msm5xxx_emulator.qemu.rex_tasks import _deadline_timers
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
        result = _deadline_timers(profile, words, [task])
        self.assertEqual(result[0]['timers'][0]['remaining_ticks'], 32)
        put(timer+4, 0)
        with self.assertRaises(ValueError):
            _deadline_timers(profile, words, [task])
        put(timer+8, 0)
        task['timers'] = []
        self.assertEqual(_deadline_timers(profile, words, [task])[0]['timers'], [])
        put(timer+4, owner)
        put(timer+8, 4)
        put(base, 0x20)
        task['timers'] = []
        self.assertEqual(_deadline_timers(profile, words, [task])[0]['timers'][0]['remaining_ticks'], 0)
        single = dict(profile, timer_words=16, timer_previous=None, timer_group_next=12)
        put(registry+12, registry)
        put(timer+64, 0xdeadbeef)  # Outside the actual 64-byte descriptor.
        task['timers'] = []
        self.assertEqual(_deadline_timers(single, words, [task])[0]['timers'][0]['remaining_ticks'], 0)
        put(timer+64, 0)
        put(registry+12, 0)
        put(timer+60, timer)
        with self.assertRaises(ValueError):
            _deadline_timers(profile, words, [task])
        put(timer+60, 0)
        put(registry+16, base+0x1000)
        with self.assertRaises(ValueError):
            _deadline_timers(profile, words, [task])

    def test_backend_admission_closes_selector_and_timer_call_graph(self):
        from msm5xxx_emulator.detection.devices.rex.backend_tasks import (
            _BACKEND_WAIT, _BACKEND_SELECTOR, _DEFINE, _NOTIFY, _INITIALIZE,
            _SET, _INSERT, _REMAINING, _COUNTER)
        from msm5xxx_emulator.detection.devices.rex.backend_tasks import (
            _INITIALIZE_VERBOSE, _SET_VERBOSE, _NOTIFY_LINES, _INITIALIZE_LINES, _SET_LINES)
        for style in ('plain', 'verbose', 'lines'):
            verbose = style == 'verbose'
            extra = 14 if verbose else 0
            notify_delta = 32 if style == 'lines' else 30
            image = bytearray(0x2000)
            for address, template in ((0x400,_BACKEND_WAIT), (0x100,_BACKEND_SELECTOR),
                (0x200,_DEFINE), (0x800,_NOTIFY_LINES if style == 'lines' else _NOTIFY),
                (0xa00,_INITIALIZE_LINES if style == 'lines' else _INITIALIZE_VERBOSE if verbose else _INITIALIZE),
                (0xc00,_SET_LINES if style == 'lines' else _SET_VERBOSE if verbose else _SET),
                (0x1000,_INSERT), (0x1200,_REMAINING), (0x1300,_COUNTER)):
                struct.pack_into(f'<{len(template)}H', image, address, *template)
            def literal(site, register, value, pool):
                struct.pack_into('<H', image, site, 0x4800 | register << 8 | ((pool - ((site + 4) & ~3)) // 4))
                struct.pack_into('<I', image, pool, value)
            for site, register, value, pool in ((0x400+46,6,0x30000000,0x700),
                (0x400+76,0,0x30000000,0x704), (0x100+82,0,0x30000000,0x380),
                (0x200+12,1,0x30000000-20,0x3fc), (0xa00+16,0,0x30000434,0xd00),
                (0xc00+154+extra,0,0x30000434,0xf00), (0x1300,2,0x88004000,0x1400)):
                literal(site, register, value, pool)
            for site,target in ((0x400+80,0x100),(0x200+14,0x800),(0x800+notify_delta,0xa00),
                (0xc00+148+extra,0x1000),(0xc00+160+extra,0x1000),(0xc00+126+extra,0x1300),(0x1200+4,0x1300)):
                delta = (target-site-4) & 0x7fffff
                struct.pack_into('<2H', image, site, 0xf000 | delta>>12, 0xf800 | (delta>>1 & 0x7ff))
            profile = find_task_profile(image)
            self.assertEqual(profile['signature'], 'rex-indexed-deadline72-v1')
            self.assertEqual(profile['tick_register'], 0x88004008)
            self.assertEqual(profile['timer_registry'], 0x30000400)
            for address in (0x100+70, 0x800+54+notify_delta-30, 0xc00+160+extra, 0xf00, 0x1200+4):
                altered = bytearray(image)
                altered[address] ^= 4
                self.assertIsNone(find_task_profile(altered), hex(address))

            mirrored = image + image
            self.assertEqual(find_task_profile(mirrored)['timer_registry'],0x30000400)
            struct.pack_into('<I',mirrored,0x3400,0x88005000)
            self.assertIsNone(find_task_profile(mirrored))

            for site, veneer, target in ((0x200+14,0x1800,0x800),
                (0xc00+126+extra,0x1810,0x1300),(0x1200+4,0x1820,0x1300)):
                delta=(veneer-((site+4)&~3))&0x7fffff
                struct.pack_into('<2H',image,site,0xf000|delta>>12,0xe800|(delta>>1&0x7ff))
                struct.pack_into('<3I',image,veneer,0xe59fc000,0xe12fff1c,target+1)
            self.assertEqual(find_task_profile(image)['timer_registry'],0x30000400)
            image[0x1804] ^= 4
            self.assertIsNone(find_task_profile(image))


class RexSingleTasksTest(unittest.TestCase):
    def test_import_mapping_and_single_timer_family_are_code_proven(self):
        from msm5xxx_emulator.detection.devices.rex.single_tasks import (
            _WAIT_SINGLE, _SELECT_SINGLE, _NOTIFY_SINGLE, _INIT_SINGLE,
            _SET_SINGLE, _REARM_SINGLE, _COUNTER_SINGLE, _INSERT_SINGLE, _DEFINE)
        image = bytearray(0x2000)
        for address, template in ((0x400,_WAIT_SINGLE),(0x100,_SELECT_SINGLE),
            (0x200,_DEFINE),(0x800,_NOTIFY_SINGLE),(0xa00,_INIT_SINGLE),(0xc00,_SET_SINGLE),
            (0x240,_REARM_SINGLE),(0x1300,_COUNTER_SINGLE),(0x1000,_INSERT_SINGLE)):
            struct.pack_into(f'<{len(template)}H', image, address, *template)
        for site, register, value, pool in ((0x400+48,6,0x1000000,0x700),
            (0x400+80,0,0x1000000,0x704),(0x100+82,0,0x1000000,0x380),
            (0x200+12,1,0x1000200,0x3fc),(0xa00+18,0,0x1000400,0xd00),
            (0xc00+172,0,0x1000400,0xf00),(0x1300,2,0x80001000,0x1400)):
            struct.pack_into('<H', image, site, 0x4800 | register<<8 | ((pool-((site+4)&~3))//4))
            struct.pack_into('<I', image, pool, value)
        for site,target,arm in ((0x400+84,0x100,False),(0x800+30,0xa00,False),
            (0xc00+164,0x1000,False),(0xc00+174,0x1000,False),
            (0x200+14,0x1800,True),(0x240+38,0x1810,True),(0xc00+142,0x1820,True)):
            delta = (target - (((site+4)&~3) if arm else site+4)) & 0x7fffff
            struct.pack_into('<2H', image, site, 0xf000 | delta>>12,
                             (0xe800 if arm else 0xf800) | (delta>>1 & 0x7ff))
        for site,target in ((0x1800,0x800),(0x1810,0xc00),(0x1820,0x1300)):
            struct.pack_into('<3I', image, site, 0xe59fc000, 0xe12fff1c, target-0x200+1)
        profile = find_task_profile(image)
        self.assertEqual(profile['signature'], 'rex-single-deadline64-v1')
        self.assertEqual(profile['rom_bias'], 0x200)
        self.assertEqual(profile['task_next'], 36)
        self.assertEqual(profile['timer_group_next'], 12)
        self.assertEqual(profile['tick_register'], 0x80001034)
        for address in (0x1814, 0x1818, 0xf00, 0x1300+6):
            altered = bytearray(image)
            altered[address] ^= 4
            self.assertIsNone(find_task_profile(altered), hex(address))


class RexDeadlineIdleTest(unittest.TestCase):
    def test_both_deadline_idle_bindings_require_bootstrap_and_constructor(self):
        from msm5xxx_emulator.detection.devices.rex.deadline_idle import (
            _BOOT_INDEX, _BOOT_SINGLE, _CTOR_INDEX, _CTOR_SINGLE, _WRAPPER, find_deadline_idle)
        for single in (False, True):
            image = bytearray(0x1000)
            base, wait, constructor, wrapper, boot = 0x1000000, 0x100, 0x200, 0x400, 0x600
            bias = 0x20 if single else 0
            idle = base+0x300 if single else base+164
            for address, template in ((constructor,_CTOR_SINGLE if single else _CTOR_INDEX),
                (wrapper,_WRAPPER),(boot,_BOOT_SINGLE if single else _BOOT_INDEX)):
                struct.pack_into(f'<{len(template)}H', image, address, *template)
            def literal(site, register, value, pool):
                struct.pack_into('<H', image, site, 0x4800 | register<<8 | ((pool-((site+4)&~3))//4))
                struct.pack_into('<I', image, pool, value)
            idle_file = wait+(108 if single else 104)
            struct.pack_into('<H', image, idle_file, 0xe7fe)
            if single:
                literals = ((boot,0,base,0x7c0),(boot+2,4,idle,0x7c4),(boot+4,1,base,0x7c8),
                    (boot+32,2,(idle_file-bias)|1,0x7cc),
                    (constructor+184,0,base,0x500),(constructor+186,2,idle,0x504))
            else:
                literals = ((boot,1,base,0x7c0),(boot+2,4,base,0x7c4),(boot+18,0,base,0x7c8),
                    (boot+28,2,(idle_file-bias)|1,0x7cc),
                    (constructor+174,0,base,0x500),(constructor+176,2,base,0x504))
            for values in literals:
                literal(*values)
            site = boot+(40 if single else 30)
            struct.pack_into('<H', image, site, 0xa100 | ((0x700-((site+4)&~3))//4))
            image[0x700:0x70e] = b'REX Idle Task\0'
            for site,target in ((boot+(54 if single else 52),wrapper),(wrapper+78,constructor)):
                delta = (target-site-4) & 0x7fffff
                struct.pack_into('<2H', image, site, 0xf000 | delta>>12, 0xf800 | (delta>>1&0x7ff))
            profile = find_deadline_idle(image,base,wait,bias=bias,single=single)
            self.assertEqual(profile['idle_tcb'], idle)
            self.assertEqual(profile['idle_pc'], idle_file-bias)
            self.assertEqual(profile['idle_layout'], 3 if single else 2)
            self.assertEqual(profile['priority_offset'], 20)
            for address in (idle_file, constructor+96, 0x7cc, wrapper+78):
                altered = bytearray(image)
                altered[address] ^= 4
                self.assertEqual(find_deadline_idle(altered,base,wait,bias=bias,single=single), {})


class RexSignalTasksTest(unittest.TestCase):
    def test_signal_timer_family_closes_globals_and_calls(self):
        from msm5xxx_emulator.detection.devices.rex.signal_tasks import (
            _WAIT_SIGNAL, _SELECT_SIGNAL, _SET_SIGNAL, _TICK_SIGNAL, _CTOR_SIGNAL)
        image = bytearray(0x1800)
        wait, base = 0x600, 0x14000000
        for address, template in ((wait,_WAIT_SIGNAL),(0x100,_SELECT_SIGNAL),
            (0x300,_SET_SIGNAL),(wait-80,_TICK_SIGNAL),(0x900,_CTOR_SIGNAL)):
            struct.pack_into('<%dH' % len(template), image, address, *template)
        for site, register, pool in ((wait+8,6,0x800),(wait+38,0,0x804),
            (0x102,1,0x200),(0x312,0,0x500),(wait-76,0,0x810),
            (wait-74,7,0x814),(0x900+170,0,0xc00),(0x900+172,2,0xc04)):
            struct.pack_into('<H', image, site, 0x4800 | register<<8 |
                ((pool-((site+4)&~3))//4))
            struct.pack_into('<I', image, pool, base)
        for site,target in ((wait+42,0x100),(wait+78,0x300),(wait+84,wait),
            (0x300+72,0x1200),(wait-80+52,0x1200)):
            delta=(target-site-4)&0x7fffff
            struct.pack_into('<2H',image,site,0xf000|delta>>12,0xf800|(delta>>1&0x7ff))
        profile=find_task_profile(image)
        self.assertEqual(profile['signature'],'rex-intrusive-signal20-v1')
        self.assertEqual(profile['current'],base+20)
        self.assertTrue(profile['timer_signal_only'])
        for address in (0x100+20,0x300+40,wait-80+38,0xc04):
            altered=bytearray(image)
            altered[address]^=4
            self.assertIsNone(find_task_profile(altered),hex(address))


class RexSuspendTasksTest(unittest.TestCase):
    def test_suspend_only_family_closes_timer_and_task_owners(self):
        from msm5xxx_emulator.detection.devices.rex.suspend_tasks import (
            _SELECT_SUSPEND, _SET_SUSPEND, _TICK_SUSPEND, _CTOR_SUSPEND)
        from msm5xxx_emulator.detection.devices.rex.callback_tasks import _CALLBACK_WAIT
        image=bytearray(0x1800)
        wait,base,head=0x600,0x1000000,0x1000068
        for address,template in ((wait,_CALLBACK_WAIT),(0x100,_SELECT_SUSPEND),
            (0x300,_SET_SUSPEND),(wait-72,_TICK_SUSPEND),(0x900,_CTOR_SUSPEND)):
            struct.pack_into('<%dH'%len(template),image,address,*template)
        for site,register,value,pool in ((wait+8,5,base,0x800),(0x102,1,base,0x200),
            (0x312,1,head,0x500),(wait-68,0,head,0x810),(wait-66,6,head,0x814),
            (0x900+162,0,base+12,0xc00),(0x900+164,2,base+12,0xc04),
            (0x900+194,1,base+12,0xc08)):
            struct.pack_into('<H',image,site,0x4800|register<<8|((pool-((site+4)&~3))//4))
            struct.pack_into('<I',image,pool,value)
        for site,target in ((wait+26,0x100),(wait+68,0x300),(wait+74,wait),
            (0x300+60,0x1200),(wait-72+44,0x1200)):
            delta=(target-site-4)&0x7fffff
            struct.pack_into('<2H',image,site,0xf000|delta>>12,0xf800|(delta>>1&0x7ff))
        profile=find_task_profile(image)
        self.assertEqual(profile['signature'],'rex-intrusive-suspend20-v1')
        self.assertEqual(profile['status_byte'],44)
        self.assertNotIn('callback_count',profile)
        for address in (0x100+14,0x300+38,wait-72+34,0xc08):
            altered=bytearray(image);altered[address]^=4
            self.assertIsNone(find_task_profile(altered),hex(address))
