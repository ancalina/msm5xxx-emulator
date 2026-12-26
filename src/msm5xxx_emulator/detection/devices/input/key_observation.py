"""Locate a read-only observation point on the selected keypad scanner."""
from __future__ import annotations

from capstone import arm as a

from . import status_port_rows
from .contact_paths import bounded_thumb_cfg, queue_stores_argument
from .halfword_jump_flow import _event_buffer_store
from .mapped_seven_rows_flow import _event_handoff
from .matrix import UNCLASSIFIED, classify_matrix_event_sink
from .sparse_rows import _electrical_loop
from .pair_events import _arg_byte_offset
from .row_clear import _word
from ...facts import CodeAddress, SymbolicValue, facts_for


def _queue(image, target, config):
    if type(target) is not int or target & 1 or not 0 <= target < len(image) - 1:
        return False
    if queue_stores_argument(image, target, config):
        return True
    sink = classify_matrix_event_sink(image, target)
    if sink["family"] != UNCLASSIFIED:
        return True
    # Longer filtered queues spill r0 before testing release and advancing
    # a modulo-32 write cursor. The scanner must also link to this callee.
    features = sink["features"]
    return (sink.get("boundary") == "linear-return" and "compare_0xff" in features
            and all(len(features.get(key, ())) >= 2 for key in
                    ("ring32_lsl27", "ring32_lsr27", "byte_write_index_store")))


def _buffer_write(image, profile):
    """Find the active-column path appending a key to the scanner's byte array."""
    sense = profile.get("sense_site")
    if type(sense) is not int or not 0 <= sense < len(image) - 16:
        return None
    scan = _electrical_loop(image, sense)
    if scan is None:
        return None
    row, slot, rows, end, _, loop, *_ = scan
    if (slot is not None or rows != profile.get("rows") or loop != profile.get("row_loop")
            or profile.get("row_counter") != {"register": row}):
        return None
    facts = facts_for(image)
    stores = []
    for site in range(sense + 10, end, 2):
        ins = facts.decode(CodeAddress(site))
        if (ins is None or ins.id != a.ARM_INS_LDRB or len(ins.operands) != 2
                or ins.operands[1].type != a.ARM_OP_MEM
                or ins.operands[1].mem.index != a.ARM_REG_R0 + row):
            continue
        reg = ins.operands[0].reg
        store = _event_buffer_store(image, site, reg)
        if store is not None and store < end:
            stores.append((store, reg - a.ARM_REG_R0))
    return stores[0] if len(stores) == 1 else None


def _buffer_post(image, store, config):
    """Match the press and release posts of a counted scan buffer."""
    facts = facts_for(image)
    # The scanner reads the SP+4 array it just populated. The same helper
    # receives an unmodified press byte and the released key plus 0x80.
    calls = set()
    releases = set()
    limit = min(len(image) - 4, store + 0x180)
    for pc in range(store + 2, limit, 2):
        if (_word(image, pc) == 0x3080 and _word(image, pc + 2) == 0x0600
                and _word(image, pc + 4) == 0x0e00):
            releases.add(facts.thumb_call_target(pc + 6))
        if _word(image, pc) != 0xa801:  # add r0, sp, #4
            continue
        load = _word(image, pc + 2)
        if load & 0xfe38 != 0x5c00 or load & 7 < 4:  # ldrb saved, [r0, index]
            continue
        move = 0x1c00 | (load & 7) << 3
        for site in range(pc + 4, min(pc + 32, limit), 2):
            if _word(image, site) == move:
                calls.add(facts.thumb_call_target(site + 2))
    targets = [target for target in calls & releases if _queue(image, target, config)]
    return targets[0] if len(targets) == 1 else None


def _debounced_post(image, start, config, *, status_port=False):
    """Find a byte queue receiving both a release and another scanner call."""
    # shortcut: forward Thumb scanner tails only, widen for a proven split routine.
    flow = bounded_thumb_cfg(image, start, min(len(image), start + 0x500))
    if flow is None:
        return None
    instructions, edges = flow
    facts = facts_for(image)
    press, release = set(), set()
    forwarded, repeated = set(), set()
    # When the scanner spills a byte, require the post to read the same
    # stack slot. An unrelated stack value can reach the same helper.
    stack = _word(image, start + 2)
    spill = (stack & 0xf8ff == 0xa800 and _word(image, start) & 0xfe00 == 0x5c00
             and _word(image, start + 4) == 0x7000 | ((stack >> 8 & 7) << 3) | (_word(image, start) & 7))
    for pc, ins in instructions.items():
        if ins.id != a.ARM_INS_BL:
            continue
        target = facts.thumb_call_target(pc)
        previous = pc - 2
        if (_word(image, previous) & 0xf800 == 0x7000  # intervening strb
                and previous in edges.get(pc - 4, ())):
            previous -= 2
        if pc in edges.get(pc - 2, ()) and _word(image, previous) == 0x20ff:
            release.add(target)
        elif not spill:
            press.add(target)
            # The status-port scanner also dispatches the same saved byte
            # from two separate arms before the release path rejoins.
            move = _word(image, pc - 2)
            if status_port and move & 0xffe7 == 0x1c20 and pc in edges.get(pc - 2, ()):
                if (move, target) in forwarded:
                    repeated.add(target)
                forwarded.add((move, target))
        elif _word(image, pc - 2) & 0xffc7 == 0x7800:
            frame = _word(image, pc - 2) >> 3 & 7
            for previous in range(pc - 4, max(start, pc - 24), -2):
                if previous not in instructions:
                    break
                if _word(image, previous) == stack & 0xf8ff | frame << 8:
                    press.add(target)
                    break
                if a.ARM_REG_R0 + frame in instructions[previous].regs_access()[1]:
                    break
    # A press may also branch straight to the BL after MOVS r0, #0xff.
    for site, successors in edges.items():
        for pc in successors:
            if (not spill and pc in instructions and instructions[pc].id == a.ARM_INS_BL
                    and site + 2 != pc and instructions[site].id == a.ARM_INS_B):
                press.add(facts.thumb_call_target(pc))
    targets = [target for target in (press & release) | repeated if _queue(image, target, config)]
    return targets[0] if len(targets) == 1 else None


def _pair_post(facts, pairs):
    """Observe dispatch of byte zero of the common event/mode pair."""
    targets = {pair["consumer_target"] for pair in pairs}
    if len(targets) != 1:
        return None
    entry = CodeAddress(targets.pop())
    body = facts.function(entry, budget=512, symbolic_registers={
        a.ARM_REG_R0: SymbolicValue.arg(0), a.ARM_REG_R1: SymbolicValue.arg(1)})
    if not body.complete or body.truncated or body.unresolved:
        return None
    for site, _ in body.calls:
        value = facts.register_value(body, site, a.ARM_REG_R0)
        if (value and value.kind == "load" and value.operands
                and _arg_byte_offset(value.operands[0]) == 0):
            # Mode 1 posts an immediate press, mode 2 defers it.
            return site.address
    return None


def observation_point(image: bytes, profile: dict, config) -> tuple[int, int] | None:
    """Return guest address and event register. Never derive a code from the ROM grid."""
    if not isinstance(profile, dict):
        return None
    base = config.load_address
    facts = facts_for(image)
    # These detector fields are already guest addresses. The queue proof
    # includes the ring producer, consumer and task that reads it.
    site = profile.get("raw_enqueue_store")
    register = profile.get("raw_enqueue_register")
    if (type(site) is int and not site & 1 and 0 <= site - base < len(image) - 1
            and type(register) is int and 0 <= register <= 7
            and all(type(profile.get(k)) is int for k in ("raw_ring", "raw_dequeue", "raw_task_entry"))):
        ins = facts.decode(CodeAddress(site - base))
        if ins and ins.id == a.ARM_INS_STRB and ins.operands[0].reg == a.ARM_REG_R0 + register:
            return site, register
    sink, call = profile.get("event_sink"), profile.get("event_sink_callsite")
    if (type(sink) is int and type(call) is int and 0 <= call - base < len(image) - 3
            and 0 <= sink - base < len(image) - 1
            and profile.get("event_sink_validation") in (
                "required-queue-features", "validated-raw-enqueue-callsites")
            and facts.thumb_call_target(call - base) == sink - base):
        return sink, 0
    consumer = profile.get("consumer")
    if (isinstance(consumer, dict) and all(type(consumer.get(k)) is int
            for k in ("callback", "ring", "dequeue", "forward"))):
        # The descriptor proof follows the forwarded byte through a
        # registered callback into the same ring as the dequeue.
        return base + consumer["callback"], 0
    if profile.get("event_pair_sources"):
        post = _pair_post(facts, profile["event_pair_sources"])
        return (base + post, 0) if post is not None else None
    producer = profile.get("producer")
    if isinstance(producer, dict) and "event_store" in producer and "dequeue" in producer:
        store = producer["event_store"]
        ins = facts.decode(CodeAddress(store))
        if ins and ins.id == a.ARM_INS_STRB:
            return base + store, ins.operands[0].reg - a.ARM_REG_R0
    # External latches have distinct press and release callsites. Only
    # the press passes zero in the auxiliary argument.
    handlers = profile.get("event_handlers") or ()
    press = [h for h in handlers if h.get("auxiliary_value") == 0]
    if len(press) == 1:
        event = press[0]
        if facts.thumb_call_target(event["call_site"]) == event["handler"]:
            return base + event["call_site"], event["event_register"]
    # Halfword scanner proofs use image-relative code sites.
    queue = profile.get("queue_sink")
    if isinstance(queue, str):
        try:
            target = int(queue, 16)
        except ValueError:
            return None
        if _queue(image, target, config):
            return base + target, 0
    if type(sink) is int and _queue(image, sink, config):
        return base + sink, 0
    if profile.get("event_sink_validation") == "validated-raw-enqueue-callsites":
        target = profile.get("raw_enqueue")
        if type(target) is int and _queue(image, target, config):
            return base + target, 0
    load = profile.get("event_load_site")
    if load is None:
        sense = profile.get("sense_site", (profile.get("released_contact") or {}).get("status_site"))
        if type(sense) is int and 0 <= sense < len(image) - 1:
            post = _debounced_post(image, sense, config)
            if post is not None:
                return base + post, 0
        elif profile.get("end_status_levels"):
            for pattern in (status_port_rows._BYTE_LOOP, status_port_rows._TABLE,
                            status_port_rows._RELOADED_TABLE):
                match = status_port_rows._only(pattern, image)
                if match is not None:
                    post = _debounced_post(image, match.start(), config, status_port=True)
                    return (base + post, 0) if post is not None else None
        write = _buffer_write(image, profile)
        if write is None:
            return None
        post = _buffer_post(image, write[0], config)
        return (base + post, 0) if post is not None else (base + write[0], write[1])
    if type(load) is not int or not 0 <= load < len(image) - 1:
        return None
    ins = facts.decode(CodeAddress(load))
    if not ins or ins.id != a.ARM_INS_LDRB:
        return None
    reg = ins.operands[0].reg
    number = reg - a.ARM_REG_R0
    if not 0 <= number <= 7 or number != profile.get("event_register", number):
        return None
    post = _debounced_post(image, load, config)
    if post is not None:
        return base + post, 0
    # Some scanners prove register preservation across board-specific helpers
    # during detection. Otherwise follow the event to its store or r0 handoff.
    site = profile.get("event_sink_site")
    if site is None:
        site = _event_buffer_store(image, load, reg) or _event_handoff(image, load, reg, 0x300)
    if type(site) is not int or not load < site < len(image) - 1:
        return None
    handoff = facts.decode(CodeAddress(site))
    if not handoff:
        return None
    if handoff.id == a.ARM_INS_STRB and handoff.operands[0].reg == reg:
        return base + site, number
    call = site + handoff.size
    target = facts.thumb_call_target(call)
    if (target is not None and 0 <= target < len(image) - 1
            and profile.get("event_sink_site") == site
            and _word(image, site) == 0x1c00 | number << 3
            and any(_word(image, pc) == 0x20ff and facts.thumb_call_target(pc + 2) == target
                    for pc in range(load + 2, site, 2))):
        # The detector already tracked the press byte to this handoff.
        # The same helper receives the release on the preceding arm.
        return base + target, 0
    return (base + call, 0) if _queue(image, target, config) else None
