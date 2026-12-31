"""Hash helpers used by the wire protocol.

The legacy FNV-1 helper remains available for backwards compatibility with
older tooling, but frame integrity uses a truncated SHA-256 digest.
"""

import hashlib

FNV64_OFFSET = 0xCBF29CE484222325
FNV64_PRIME = 0x100000001B3
_UINT64_MASK = 0xFFFFFFFFFFFFFFFF


def fnv1_64(data: bytes) -> int:
    """Return the legacy 64-bit FNV-1 hash of *data*."""
    value = FNV64_OFFSET
    for byte in data:
        value = ((value * FNV64_PRIME) & _UINT64_MASK) ^ byte
    return value


def sha256_64(data: bytes) -> bytes:
    """Return the first 8 bytes of the SHA-256 digest of *data*."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Hash input must be bytes-like")
    return hashlib.sha256(bytes(data)).digest()[:8]
