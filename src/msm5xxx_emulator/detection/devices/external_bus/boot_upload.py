"""Closed reset-called external processor upload transaction producers."""
import hashlib

# shortcut: this linked GPIO/reset/upload class; extend after another traced producer.
_SPANS = (
    (0x0, 0x4, '37d145f64a3716b6b3a15cfa172b6943f2546be9d4f909208335da0dc26e814c'),
    (0x1548, 0x1608, '77458b79f72687884ef7740a2cbbcb572f08323a141ce67e9025738bd014c29e'),
    (0x162c, 0x1848, 'b15fe182699f822b577604afae403312bdaef01c4a048e14bc41f8bb4933bb9e'),
    (0x1d3c, 0x1e0c, '310e8060c0926bbe59925d611e086c2c190b4536809455374d4987680ca694d9'),
    (0x1fd4, 0x2054, 'f0f3a2a18a839e1de97ece22a2cda4578e746597a3ebd1eb0d32625540c9b358'),
)


def find_boot_upload(image):
    if any(end > len(image) or hashlib.sha256(image[start:end]).hexdigest() != digest
           for start, end, digest in _SPANS):
        return None
    return [{'span': [start, end - start]} for start, end, _ in _SPANS]
