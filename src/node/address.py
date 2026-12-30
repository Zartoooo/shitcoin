"""Bech32 wallet address encoding with checksum-based typo detection."""

import unicodedata

ADDRESS_HRP = "sc"
ADDRESS_SEPARATOR = "1"
ADDRESS_LENGTH = 62
PUBLIC_KEY_SIZE = 33

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHARSET_INDEX = {char: index for index, char in enumerate(BECH32_CHARSET)}
_EDIT_CHARS = BECH32_CHARSET + ADDRESS_SEPARATOR
_BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BECH32_CONST = 1


class WalletAddressError(ValueError):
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
    values = _hrp_expand(hrp) + data + [0] * 6
    polymod = _polymod(values) ^ _BECH32_CONST
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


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


def encode_address(public_key: bytes, hrp: str = ADDRESS_HRP) -> str:
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("Public key must be bytes")

    public_key = bytes(public_key)
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError("Public key must be a 33-byte compressed public key")
    if public_key[0] not in (0x02, 0x03):
        raise ValueError("Public key must be compressed (prefix 0x02 or 0x03)")

    data = _convertbits(public_key, 8, 5, True)
    checksum = _create_checksum(hrp, data)
    return hrp + ADDRESS_SEPARATOR + "".join(
        BECH32_CHARSET[value] for value in data + checksum
    )


def _address_length(hrp: str) -> int:
    # 33 bytes -> 53 base32 groups, plus 6 checksum characters and the HRP + "1".
    return len(hrp) + 1 + 53 + 6


def _decode_strict(normalized: str, hrp: str = ADDRESS_HRP) -> bytes:
    prefix = hrp + ADDRESS_SEPARATOR
    if len(normalized) != _address_length(hrp) or not normalized.startswith(prefix):
        raise ValueError("Invalid address format")

    data_part = normalized[len(prefix):]
    try:
        values = [_CHARSET_INDEX[char] for char in data_part]
    except KeyError as exc:
        raise ValueError("Invalid address character") from exc

    if not _verify_checksum(hrp, values):
        raise ValueError("Invalid address checksum")

    try:
        payload = bytes(_convertbits(values[:-6], 5, 8, False))
    except ValueError as exc:
        raise ValueError("Invalid address padding") from exc

    if len(payload) != PUBLIC_KEY_SIZE or payload[0] not in (0x02, 0x03):
        raise ValueError("Invalid address payload")
    return payload


def _is_valid_strict(normalized: str, hrp: str = ADDRESS_HRP) -> bool:
    try:
        _decode_strict(normalized, hrp)
        return True
    except (ValueError, TypeError):
        return False


def _find_single_edit_suggestion(
    normalized: str, hrp: str = ADDRESS_HRP
) -> str | None:
    expected_length = _address_length(hrp)
    length = len(normalized)

    if length == expected_length:
        chars = list(normalized)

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
                candidate = normalized[:i] + char + normalized[i:]
                if _is_valid_strict(candidate, hrp):
                    return candidate

    elif length == expected_length + 1:
        # Extra character.
        for i in range(length):
            candidate = normalized[:i] + normalized[i + 1:]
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


def decode_address(address: str, hrp: str = ADDRESS_HRP) -> bytes:
    """Validate a wallet address and return its 33-byte compressed public key.

    Raises WalletAddressError with a corrected suggestion when a single-edit
    typo can be recovered from the checksum.
    """
    text = _normalize(address)
    prefix = hrp + ADDRESS_SEPARATOR

    if not text.isascii():
        normalized = unicodedata.normalize("NFKC", text).lower()
        suggestion = None
        if normalized.isascii():
            if _is_valid_strict(normalized, hrp):
                suggestion = normalized
            else:
                suggestion = _find_single_edit_suggestion(normalized, hrp)
        raise WalletAddressError(
            "Wallet address contains full-width or non-ASCII characters",
            suggestion,
        )

    if not text.startswith(prefix):
        suggestion = _find_single_edit_suggestion(text, hrp)
        if text.startswith(hrp):
            message = f"Missing {ADDRESS_SEPARATOR!r} separator after {hrp!r} prefix"
        else:
            message = f"Wallet address must start with {prefix!r}"
        raise WalletAddressError(message, suggestion)

    expected_length = _address_length(hrp)
    if len(text) != expected_length:
        suggestion = _find_single_edit_suggestion(text, hrp)
        raise WalletAddressError(
            f"Wallet address has invalid length ({len(text)}, expected {expected_length})",
            suggestion,
        )

    data_part = text[len(prefix):]
    for index, char in enumerate(data_part, start=len(prefix) + 1):
        if char not in _CHARSET_INDEX:
            suggestion = _find_single_edit_suggestion(text, hrp)
            raise WalletAddressError(
                f"Invalid character {char!r} at position {index} in wallet address",
                suggestion,
            )

    values = [_CHARSET_INDEX[char] for char in data_part]
    if not _verify_checksum(hrp, values):
        raise WalletAddressError(
            "Wallet address checksum failed (possible typo)",
            _find_single_edit_suggestion(text, hrp),
        )

    try:
        payload = bytes(_convertbits(values[:-6], 5, 8, False))
    except ValueError as exc:
        raise WalletAddressError("Wallet address payload is malformed") from exc

    if len(payload) != PUBLIC_KEY_SIZE:
        raise WalletAddressError(
            "Wallet address payload must be a 33-byte compressed public key"
        )
    if payload[0] not in (0x02, 0x03):
        raise WalletAddressError(
            "Wallet address payload is not a compressed public key"
        )

    return payload


def is_valid_address(address: str) -> bool:
    try:
        decode_address(address)
        return True
    except (WalletAddressError, TypeError):
        return False
