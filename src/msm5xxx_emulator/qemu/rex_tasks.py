"""Bounded read-only snapshots of code-proven REX lists."""
import struct


def inspect_tasks(profile, read):
    """Read from a stopped guest; reject corrupt or incomplete lists atomically."""
    def exact_read(address, size):
        if not 0 <= address <= 0xFFFFFFFF or not 0 < size <= 0x100000000 - address:
            raise ValueError(f"invalid REX read range {address:#x}")
        raw = read(address, size)
        if len(raw) != size:
            raise ValueError(f"short REX read {address:#x}")
        return raw

    def words(address, count):
        if address & 3:
            raise ValueError(f"unaligned REX pointer {address:#x}")
        raw = exact_read(address, count * 4)
        return struct.unpack(f"<{count}I", raw)

    # shortcut: 256 tasks/4096 timers; raise bounds when a proven firmware exceeds them.
    current, = words(profile['current'], 1)
    if not current:
        return []
    tasks = []
    seen = {profile['task_head']}
    next_offset = profile.get('task_next', 24)
    previous_offset = profile.get('task_prev', 28)
    node, = words(profile['task_head'] + next_offset, 1)
    previous = profile['task_head']
    while node:
        if node in seen or len(tasks) >= 256:
            raise ValueError(f"cyclic/oversized REX task list at {node:#x}")
        seen.add(node)
        record = words(node, (previous_offset + 4) // 4)
        sigs, wait, priority = record[3:6]
        following, back = record[next_offset // 4], record[previous_offset // 4]
        name = None
        extra = {}
        if 'status_byte' in profile:
            suspended = exact_read(node + profile['status_byte'], 1)[0]
            status, = words(node + profile['status_word'], 1)
            extra = dict(suspended=bool(suspended or status))
            if 'callback_count' in profile:
                extra['callbacks'], = words(node + profile['callback_count'], 1)
            if 'name_offset' in profile:
                raw = exact_read(node + profile['name_offset'], profile['name_size'])
                name = raw.split(b'\0', 1)[0].decode('ascii', errors='replace') or None

        if back != previous:
            raise ValueError(f"broken REX task backlink at {node:#x}")
        priority_offset = profile.get('priority_offset', 20)
        priority = record[priority_offset // 4] if priority_offset is not None else None
        blocked = bool(extra.get('suspended') or wait and not sigs & wait)
        if 0 < extra.get('callbacks', 0) < 0x80000000:
            blocked = bool(extra.get('suspended') and not profile.get('callback_overrides_suspend'))
        idle = node == profile['idle_tcb']
        tasks.append(dict(tcb=node, name='idle' if idle else name,
            entry=profile['idle_pc'] | 1 if idle else profile['entries'].get(node),
            state='running' if node == current else 'blocked' if blocked else 'ready',
            sigs=sigs, wait_mask=wait, priority=priority, timers=[], **extra))
        previous, node = node, following
    if current == profile['task_head'] or current not in seen or (
            profile['idle_tcb'] is not None and profile['idle_tcb'] not in seen):
        raise ValueError('REX current/idle task absent from task list')
    if 'timer_registry' in profile:
        return _deadline_timers(profile, words, tasks)
    owners = {task['tcb']: task for task in tasks}
    node, = words(profile['timer_head'], 1)
    previous = profile['timer_head']
    seen = set()
    while node != profile['timer_tail']:
        if not node or node in seen or len(seen) >= 4096:
            raise ValueError(f"invalid REX timer chain at {node:#x}")
        seen.add(node)
        following, back, ticks, owner, sigs = words(node, 5)
        callback = words(node + profile['timer_callback'], 1)[0] if 'timer_callback' in profile else 0
        unused_owner = owner == 0 and ((
            'timer_callback' in profile and (callback or not sigs)) or
            (profile.get('timer_signal_only') and not sigs))
        if back != previous or (owner not in owners and not unused_owner):
            raise ValueError(f"invalid REX timer at {node:#x}")
        if not owner:
            previous, node = node, following
            continue
        task = owners[owner]
        task['timers'].append(dict(address=node, remaining_ticks=ticks, sigs=sigs,
            wakes=bool(sigs & task['wait_mask']) if not callback else None, **(dict(callback=callback) if callback else {})))
        previous, node = node, following
    tail_back, = words(profile['timer_tail'] + 4, 1)
    if tail_back != previous:
        raise ValueError('broken REX timer tail backlink')
    return tasks


def task_stall_line(tasks):
    blocked = [task for task in tasks if task['state'] == 'blocked']
    return 'REX tasks=%d blocked=%d: %s' % (len(tasks), len(blocked), '; '.join(
        '%s wait=%#x sigs=%#x timers=%s' % (
            task['name'] or ('entry=%#x' % task['entry'] if task['entry'] else 'tcb=%#x' % task['tcb']),
            task['wait_mask'], task['sigs'], ','.join(('%#x:%d' % (timer['sigs'], timer['remaining_ticks'])) if timer['wakes']
                else ('?%#x:%d' % (timer['address'], timer['remaining_ticks']))
                for timer in task['timers'] if timer['wakes'] is not False) or 'none') for task in blocked))


def _deadline_timers(profile, words, tasks):
    owners = {task['tcb']: task for task in tasks}
    now, = words(profile['tick_register'], 1)
    registry = profile['timer_registry']
    group_next = profile.get('timer_group_next', 16)
    timer_previous = profile.get('timer_previous', 64)
    group = registry
    groups = set()
    timers = set()
    while group not in groups:
        if not group or len(groups) >= 256:
            raise ValueError(f"invalid REX timer group at {group:#x}")
        groups.add(group)
        header = words(group, (group_next + 4) // 4)
        origin, node = header[:2]
        following_group = header[group_next // 4]
        previous = 0
        while node:
            if node in timers or len(timers) >= 4096:
                raise ValueError(f"cyclic/oversized REX deadline list at {node:#x}")
            timers.add(node)
            record = words(node, profile.get('timer_words', 18))
            owner, sigs, notification = record[1:4]
            if record[6] != group or (timer_previous is not None and record[timer_previous // 4] != previous):
                raise ValueError(f"broken REX deadline timer at {node:#x}")
            if not owner and sigs:
                raise ValueError(f"null REX signal owner at {node:#x}")
            if owner:
                if owner not in owners:
                    raise ValueError(f"unknown REX deadline owner at {node:#x}")
                deadline = record[7]
                remaining = ((deadline - now) & 0xFFFFFFFF) if (
                    (deadline-origin) & 0xFFFFFFFF) >= ((now-origin) & 0xFFFFFFFF) else 0
                task = owners[owner]
                task['timers'].append(dict(address=node, remaining_ticks=remaining, deadline=deadline,
                    sigs=sigs, wakes=bool(sigs & task['wait_mask']) if not notification else None,
                    **(dict(notification_arg=notification) if notification else {})))
            previous, node = node, record[15]
        if timer_previous is not None and header[2] != previous:
            raise ValueError(f"broken REX deadline tail in group {group:#x}")
        group = following_group
    if group != registry:
        raise ValueError(f"cyclic REX timer group chain at {group:#x}")
    return tasks
