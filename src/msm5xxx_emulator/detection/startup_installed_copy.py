"""Startup copies made by calling a helper that the same routine just installed."""
from __future__ import annotations

from .facts import facts_for
from .startup_aligned_copy import aligned_copy_evidence
from .startup_block_copy import ResetLinkedBlockCopy, _call_registers, _copied_helper_entry
from .startup_block_copy_safety import _path_preserves_copy
from .startup_reset_cfg_records import linked_thumb_cfg_word_copy_records

_INTERNAL_RAM = (0x03800000, 0x03A00000)


def installed_helper_copies(image: bytes, entries, *, nor_end: int, ram_base: int, ram_end: int) -> tuple[ResetLinkedBlockCopy, ...]:
    """Return ROM-to-SDRAM copies whose installer, call arguments and helper body all close.

    ``entries`` are routines that the caller already reached from reset with a proven stack.
    """
    facts, entries = facts_for(image), tuple(entries)
    return facts.memo("startup-installed-helper-copies", (entries, nor_end, ram_base, ram_end),
                      lambda: _copies(facts, image, entries, nor_end, ram_base, ram_end))


def _copies(facts, image, entries, nor_end, ram_base, ram_end):
    found = {}
    for entry in entries:
        function = facts.function(entry, budget=2048)
        if not function.complete or function.truncated or function.unresolved or not function.calls:
            continue
        for installer in linked_thumb_cfg_word_copy_records(facts, function, image, nor_end=nor_end, ram_ranges=(_INTERNAL_RAM,)):
            helper_code = ResetLinkedBlockCopy(installer.source, installer.target, installer.written_size, installer.evidence, installer.written_size)
            effects = {}
            for site, target in sorted(function.calls, key=lambda call: call[0].address):
                arguments, helper = _call_registers(function, site), _copied_helper_entry(facts, function, target, helper_code)
                if arguments is None or helper is None:
                    break
                destination, source, size = arguments
                effects[site] = (destination, size)
                if not _path_preserves_copy(facts, function, installer.loop_exit, site, installer.target, installer.written_size, effects):
                    break
                if (source, destination, size) in found:
                    continue
                # shortcut: the stack address is not known here; pass it on when a helper spills into its own payload.
                body = aligned_copy_evidence(image, helper[0].address | (helper[0].isa == "thumb"), source, destination, size,
                                             code_start=installer.source, code_size=installer.written_size)
                # Any other call could change the installed code, so nothing after it is trusted.
                if body is None or not ram_base <= destination <= ram_end - size or source + size > nor_end:
                    break
                evidence = {(source, size), *installer.evidence, *helper[1], *body["code_spans"]}
                evidence.update((at.address, facts.decode(at).size) for at in function.instructions)
                evidence.update((literal.pool, 4) for literal in function.literals)
                found[source, destination, size] = ResetLinkedBlockCopy(source, destination, size, tuple(sorted(evidence)), size)
    return tuple(found[key] for key in sorted(found))
