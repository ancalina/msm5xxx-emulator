"""Keep an admitted DMD source witness outside a later writable NOR window."""
from .detector import find_dmd5100_profile
from .dual import find_dmd5000_profile


def dmd_source_disjoint_from_nor(original, loaded, nor_profile, families):
    """Fail closed without removing an already admitted DMD property.

    This is only the immutable admission witness, not a proof that every
    external function subsequently executed by the guest is immutable.
    """
    if not families:
        return True
    if not isinstance(original, bytes) or not isinstance(loaded, bytes):
        return False
    try:
        base, size = nor_profile['base'], nor_profile['size']
        end = base + size
        if (type(base) is not int or type(size) is not int or not
                0 <= base < end <= min(len(original), len(loaded))):
            return False
        for family in set(families):
            if family == '5100':
                expected, _ = find_dmd5100_profile(original)
                current, _ = find_dmd5100_profile(loaded)
            elif family == 'dual':
                expected = find_dmd5000_profile(original, source_witness=True)
                current = find_dmd5000_profile(loaded, source_witness=True)
            else:
                return False
            if not expected or expected != current:
                return False
            spans = expected['source_intervals']
            if not spans:
                return False
            for start, stop in spans:
                if (type(start) is not int or type(stop) is not int or not
                        0 <= start < stop <= min(len(original), len(loaded)) or
                        (start < end and base < stop) or
                        original[start:stop] != loaded[start:stop]):
                    return False
    except (KeyError, TypeError, ValueError):
        return False
    return True
