"""Six active-low GPIO rows and four sense columns in the legacy driver."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.fact_bodies import thumb_body
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

_SCAN_SIZE = 112
_SCAN_HASH = '017111eddca4bed84319a65d5f5a0d710e00fe92c85bf33d69e3f3a937d6e4b7'
_BOARD_SIZE = 90
_BOARD_HASH = '12eb80cebf488591ab4d675c045c2ed7e7ce6e423e7717d06104ad1b309c1567'
_BOARD_ANCHOR = bytes.fromhex('297b012620231940301c202900d00020')
_BOARD_BASE = bytes.fromhex('c549c54d0a78920992010a7009782970002801d13df1e5f8')

def _hashed_shape(image, entry, size, digest, calls, literals):
    if entry < 0 or entry & 1:
        return None
    body = thumb_body(facts_for(image), entry, size, call_offsets=calls, literal_offsets=tuple(dict(literals)), literal_keep_mask=0)
    if (body is None or body.sha256 != digest or any(target & 1 or not 0 <= target <= len(image)-2 for _, target in body.calls) or {offset: register for offset,
        register, _, _ in body.literals} != dict(literals)):
        return None
    return dict(body.calls), {offset: value for offset, _, value, _ in body.literals}

# Fold (66c bit 5, events 6/8), then headset (664 bit 4 and 66c bit 0, events 71/72)
# behind an enable byte. B is the GPIO base register and T a scratch register.
_GATED_BOARD = (
    (0x7B01, 'B'), (0x2001, 'T8'), 0x2320, 0x4019, (0x1C00, 'T3'), 0x2920, 0xD000, 0x2000,
    'literal1', (0x7008, 'fold'), (0x7809, 'fold'), 0x2006, 0x2900, 0xD100, 0x2008, 0x0600, 0x0E00,
    'call', None, 0x20FF, 'call', None,
    'literal0', (0x2001, 'T8'), (0x1C01, 'near'), (0x3100, 'far'), 0x7809, 0x2901, 0xD105,
    (0x7901, 'B'), 0x0949, 0xD202, (0x7B01, 'B'), 0x0849, 0xD300, (0x2000, 'T8'),
    'literal0', 0x2171, (0x7000, 'headset'), (0x7800, 'headset'), 0x2800, 0xD100, 0x2172, 0x0608, 0x0E00,
    'call', None, 0x20FF, 'call', None)
_GATED_SIZE = 2 * len(_GATED_BOARD)

def _gpio_base_load(facts, board, register):
    """Nearest literal load of the base register, with no other write in between."""
    for at in range(board - 2, max(board - 0x62, -2), -2):
        word = struct.unpack_from('<H', facts.image, at)[0]
        if word >> 8 == 0x48 | register:
            return at if facts.thumb_literal_value(at, register) == 0x03000660 else None
        if word < 0xF000:
            item = facts.decode(CodeAddress(at, 'thumb'))
            if item is None or a.ARM_REG_R0 + register in item.regs_access()[1]:
                return None
    return None

def _gated_board(image, board):
    """Return the GPIO base load and the event sink of a gated fold/headset initializer."""
    if board < 0 or board & 1 or board > len(image) - _GATED_SIZE:
        return None
    facts = facts_for(image)
    words = struct.unpack_from(f'<{len(_GATED_BOARD)}H', image, board)
    base, scratch = words[0] >> 3 & 7, words[1] >> 8 & 7
    if base < 4 or scratch < 4 or base == scratch:
        return None
    fields = {'B': base << 3, 'T8': scratch << 8, 'T3': scratch << 3, 'near': words[24] & 0x1C0,
              'far': words[25] & 0xFF, 'fold': words[9] & 0x7C0, 'headset': words[38] & 0x7C0}
    states, sinks = set(), set()
    for index, (word, rule) in enumerate(zip(words, _GATED_BOARD)):
        at = board + 2 * index
        if rule == 'call':
            sinks.add(facts.thumb_call_target(at))
        elif rule in ('literal0', 'literal1'):
            states.add(facts.thumb_literal_value(at, int(rule[-1])))
        elif isinstance(rule, tuple):
            # The headset level is stored from the scratch register.
            extra = scratch if index == 38 else 0
            if word != rule[0] | fields[rule[1]] | extra:
                return None
        elif rule is not None and word != rule:
            return None
    load = _gpio_base_load(facts, board, base)
    if len(states) != 1 or len(sinks) != 1 or None in states | sinks or load is None:
        return None
    return load, sinks.pop()

def _scanner_board(image, entry):
    """Find the one gated initializer that feeds the event sink the scanner calls."""
    facts = facts_for(image)
    sinks = {facts.thumb_call_target(at) for at in range(entry + _SCAN_SIZE, entry + 0x110, 2)} - {None}
    found = []
    cursor = 0
    while (at := image.find(bytes.fromhex('20231940'), cursor)) >= 0:
        cursor = at + 2
        linked = _gated_board(image, at - 4)
        if linked is not None and linked[1] in sinks:
            found.append((at - 4, *linked))
    return found[0] if len(found) == 1 else None

def find_legacy_six_row_keypad(image):
    candidates= []
    cursor=0
    while (at:=image.find(bytes.fromhex('0126a640f3439b069b0e194311701178'),cursor))>=0:
        cursor=at+2;entry=at-14
        found=_hashed_shape(image,entry,_SCAN_SIZE,_SCAN_HASH,(2,0x2a,0x54,0x6c), ((6,2),(0x22,2),(0x2e,0),(0x3a,1),(0x58,2),(0x64,2)))
        if found is None:
            continue
        calls,values=found
        if (values[0x22]!=0x03000660 or values[0x64]!=0x03000660 or values[0x2e]!=0x03000690 or values[6]!= values[0x58] or calls[2]!=calls[0x54] or calls[0x2a]!=calls[0x6c]):
            continue
        table=values[0x3a]
        if not 24<=table<len(image)-16:
            continue
        senses=(14,13,11,7)
        if[image[table+s] for s in senses]!=list(range(4)):
            continue
        events=list(image[table-24:table])
        if any(events.count(v)!=1 for v in b'123456789*0#'):
            continue
        # The same debounced event producer receives fold6/8 and HFK72/73.
        # Close the actual GPIO base and all call edges, not just literals.
        sink=facts_for(image).thumb_call_target(entry+0x10e)
        board= [];cursor2=0
        while sink is not None and (bp:=image.find(_BOARD_ANCHOR,cursor2))>=0:
            cursor2=bp+2
            shape=_hashed_shape(image,bp,_BOARD_SIZE,_BOARD_HASH,(0x22,0x28,0x50,0x56),((0x10,1),(0x2c,1),(0x3e,1)))
            base=_shape(image,bp-0x5a,_BOARD_BASE,(0x14,),((0,1),(2,5)))
            if (shape is not None and base is not None and base[1][2]==0x03000660 and len(set(shape[1].values()))==1 and all(target==sink for target in shape[0].values())):
                board.append(bp)
        board_spans = [[bp-0x5a,bp-0x5a+len(_BOARD_BASE)] for bp in board] + [[bp,bp+_BOARD_SIZE] for bp in board]
        if not board and (gated := _scanner_board(image, entry)) is not None:
            board, sink = [gated[0]], gated[2]
            board_spans = [[gated[1], gated[0] + _GATED_SIZE]]
        if len(board)!=1:
            continue
        candidates.append(dict(grammar='direct-low-nibble-6-row-v1', signature='legacy-six-row-gpio660-v1', event_sink_family='source-legacy-debounced-key-event',
            sense_site=entry+0x2e,register=0x03000694, row_register=4, row_output=0x03000660,row_mask=0x3f,presence_site=entry-0x20, rows=6,columns=4,
            row_ports=[0x03000660], row_masks=[0x3f], row_wire_order=list(range(6)), row_active_level=0,
            sense_bits=4,no_key=15, single_key_column_sense=list(senses),event_codes=events,event_table=table-24, provisional_mappings={bit:{'event':v,'rule':'ASCII-digit-unique-source-cell'}
            for bit,v in zip(range(11,23),b'123456789*0#')}, board_init=board[0],event_sink=sink, source_intervals= [[entry,entry+ _SCAN_SIZE],[table-24,table+16],*board_spans]))
    return candidates[0] if len(candidates)==1 else None

# Required evidence providers are bound by registry discovery.
from msm5xxx_emulator.detection.contracts import match_thumb_pattern as _shape
