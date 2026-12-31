"""Bech32 wallet address encoding with checksum-based typo detection.

Addresses are encoded without a visible human-readable prefix; the checksum is
still computed with the ``sc`` HIP-173-style HRP so legacy ``sc1...``
addresses from older chain data continue to decode to the same public key.
"""

import unicodedata
from functools import lru_cache

from .constants import COMPRESSED_PUBLIC_KEY_SIZE

ADDRESS_HRP = "sc"
ADDRESS_SEPARATOR = "1"
ADDRESS_DATA_LENGTH = 53
ADDRESS_CHECKSUM_LENGTH = 6
ADDRESS_LENGTH = ADDRESS_DATA_LENGTH + ADDRESS_CHECKSUM_LENGTH
PUBLIC_KEY_SIZE = COMPRESSED_PUBLIC_KEY_SIZE
LEGACY_PREFIX = ADDRESS_HRP + ADDRESS_SEPARATOR

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHARSET_INDEX = {char: index for index, char in enumerate(BECH32_CHARSET)}
_EDIT_CHARS = BECH32_CHARSET + ADDRESS_SEPARATOR
_BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BECH32_CONST = 1


class WalletAddressError(ValueError):
    """Raised when a wallet address is malformed or fails checksum validation."""

    def __init__(self, message: str, suggestion: str | None = None):
        self.suggestion = suggestion
        if suggestion:
            message = f"{message}. Did you mean {suggestion!r}?"
        super().__init__(message)


def _polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GENERATORS[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _verify_checksum(hrp: str, data: list[int]) -> bool:
    return _polymod(_hrp_expand(hrp) + data) == _BECH32_CONST


def _create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = _hrp_expand(hrp) + data + [0] * ADDRESS_CHECKSUM_LENGTH
    polymod = _polymod(values) ^ _BECH32_CONST
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(ADDRESS_CHECKSUM_LENGTH)]


def _convertbits(
    data: list[int] | bytes, frombits: int, tobits: int, pad: bool = True
) -> list[int]:
    acc = 0
    bits = 0
    result: list[int] = []
    max_value = (1 << tobits) - 1

    for value in data:
        if value < 0 or value >> frombits:
            raise ValueError("Invalid value for bit conversion")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            result.append((acc >> bits) & max_value)

    if pad:
        if bits:
            result.append((acc << (tobits - bits)) & max_value)
    elif bits >= frombits or ((acc << (tobits - bits)) & max_value):
        raise ValueError("Invalid padding in bit conversion")

    return result


def _decode_payload(values: list[int], hrp: str) -> bytes:
    """Validate checksum and data values, then return the compressed public key."""
    if not _verify_checksum(hrp, values):
        raise ValueError("Invalid address checksum")

    try:
        payload = bytes(_convertbits(values[:-ADDRESS_CHECKSUM_LENGTH], 5, 8, False))
    except ValueError as exc:
        raise ValueError("Invalid address padding") from exc

    if len(payload) != PUBLIC_KEY_SIZE or payload[0] not in (0x02, 0x03):
        raise ValueError("Invalid address payload")
    return payload


@lru_cache(maxsize=131_072)
def _encode_address_cached(public_key: bytes, hrp: str) -> str:
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError("Public key must be a 33-byte compressed public key")
    if public_key[0] not in (0x02, 0x03):
        raise ValueError("Public key must be compressed (prefix 0x02 or 0x03)")

    data = _convertbits(public_key, 8, 5, True)
    checksum = _create_checksum(hrp, data)
    return "".join(BECH32_CHARSET[value] for value in data + checksum)


def encode_address(public_key: bytes, hrp: str = ADDRESS_HRP) -> str:
    """Encode a 33-byte compressed public key as a prefix-free wallet address."""
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("Public key must be bytes")

    return _encode_address_cached(bytes(public_key), hrp)


def _address_length(hrp: str = ADDRESS_HRP) -> int:
    # 33 bytes -> 53 base32 groups, plus 6 checksum characters.
    return ADDRESS_LENGTH


def _strip_legacy_prefix(text: str, hrp: str = ADDRESS_HRP) -> str:
    prefix = hrp + ADDRESS_SEPARATOR
    if len(text) == len(prefix) + ADDRESS_LENGTH and text.startswith(prefix):
        return text[len(prefix) :]
    return text


def _decode_strict(normalized: str, hrp: str = ADDRESS_HRP) -> bytes:
    body = _strip_legacy_prefix(normalized, hrp)
    if len(body) != ADDRESS_LENGTH:
        raise ValueError("Invalid address format")

    try:
        values = [_CHARSET_INDEX[char] for char in body]
    except KeyError as exc:
        raise ValueError("Invalid address character") from exc

    return _decode_payload(values, hrp)


def _is_valid_strict(normalized: str, hrp: str = ADDRESS_HRP) -> bool:
    try:
        _decode_strict(normalized, hrp)
        return True
    except ValueError, TypeError:
        return False


def _find_single_edit_suggestion(normalized: str, hrp: str = ADDRESS_HRP) -> str | None:
    body = _strip_legacy_prefix(normalized, hrp)
    expected_length = ADDRESS_LENGTH
    length = len(body)

    if length == expected_length:
        chars = list(body)

        # Adjacent character transposition.
        for i in range(expected_length - 1):
            if chars[i] == chars[i + 1]:
                continue
            chars[i], chars[i + 1] = chars[i + 1], chars[i]
            candidate = "".join(chars)
            if _is_valid_strict(candidate, hrp):
                return candidate
            chars[i], chars[i + 1] = chars[i + 1], chars[i]

        # Single-character substitution.
        for i in range(expected_length):
            original = chars[i]
            for char in _EDIT_CHARS:
                if char == original:
                    continue
                chars[i] = char
                candidate = "".join(chars)
                if _is_valid_strict(candidate, hrp):
                    return candidate
            chars[i] = original

    elif length == expected_length - 1:
        # Missing character.
        for i in range(expected_length):
            for char in _EDIT_CHARS:
                candidate = body[:i] + char + body[i:]
                if _is_valid_strict(candidate, hrp):
                    return candidate

    elif length == expected_length + 1:
        # Extra character.
        for i in range(length):
            candidate = body[:i] + body[i + 1 :]
            if _is_valid_strict(candidate, hrp):
                return candidate

    return None


def _normalize(address: str) -> str:
    if not isinstance(address, str):
        raise TypeError("Wallet address must be a string")

    stripped = address.strip()
    if not stripped:
        raise WalletAddressError("Wallet address is empty")

    return "".join(stripped.split()).lower()


@lru_cache(maxsize=131_072)
def _decode_address_cached(address: str, hrp: str) -> bytes:
    text = _normalize(address)

    if not text.isascii():
        normalized = unicodedata.normalize("NFKC", text).lower()
        suggestion = None
        if normalized.isascii():
            if _is_valid_strict(normalized, hrp):
                suggestion = _strip_legacy_prefix(normalized, hrp)
            else:
                suggestion = _find_single_edit_suggestion(normalized, hrp)
        raise WalletAddressError(
            "Wallet address contains full-width or non-ASCII characters",
            suggestion,
        )

    body = _strip_legacy_prefix(text, hrp)
    expected_length = ADDRESS_LENGTH
    if len(body) != expected_length:
        suggestion = _find_single_edit_suggestion(body, hrp)
        raise WalletAddressError(
            f"Wallet address has invalid length ({len(body)}, expected {expected_length})",
            suggestion,
        )

    for index, char in enumerate(body, start=1):
        if char not in _CHARSET_INDEX:
            suggestion = _find_single_edit_suggestion(body, hrp)
            raise WalletAddressError(
                f"Invalid character {char!r} at position {index} in wallet address",
                suggestion,
            )

    values = [_CHARSET_INDEX[char] for char in body]
    if not _verify_checksum(hrp, values):
        raise WalletAddressError(
            "Wallet address checksum failed (possible typo)",
            _find_single_edit_suggestion(body, hrp),
        )

    try:
        payload = bytes(_convertbits(values[:-ADDRESS_CHECKSUM_LENGTH], 5, 8, False))
    except ValueError as exc:
        raise WalletAddressError("Wallet address payload is malformed") from exc

    if len(payload) != PUBLIC_KEY_SIZE:
        raise WalletAddressError("Wallet address payload must be a 33-byte compressed public key")
    if payload[0] not in (0x02, 0x03):
        raise WalletAddressError("Wallet address payload is not a compressed public key")

    return payload


def decode_address(address: str, hrp: str = ADDRESS_HRP) -> bytes:
    """Validate a wallet address and return its 33-byte compressed public key.

    Both prefix-free addresses and legacy ``sc1...`` addresses are accepted.
    Raises WalletAddressError with a corrected suggestion when a single-edit
    typo can be recovered from the checksum.
    """
    if not isinstance(address, str):
        raise TypeError("Wallet address must be a string")

    return _decode_address_cached(address, hrp)


@lru_cache(maxsize=131_072)
def _is_valid_address_cached(address: str) -> bool:
    try:
        decode_address(address)
        return True
    except WalletAddressError:
        return False


def is_valid_address(address: str) -> bool:
    """Return True when *address* is a valid wallet address."""
    if not isinstance(address, str):
        return False
    return _is_valid_address_cached(address)
