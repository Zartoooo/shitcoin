FNV64_OFFSET, FNV64_PRIME = 0xCBF29CE484222325, 0x100000001B3

def fnv1_64(data: bytes) -> int:
    h = FNV64_OFFSET
    for byte in data:
        h = (h * FNV64_PRIME) & 0xFFFFFFFFFFFFFFFF
        h ^= byte
    return h