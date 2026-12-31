"""SECP256K1 wallet keys, addresses and signatures."""

import re
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .address import decode_address, encode_address
from .constants import COMPRESSED_PUBLIC_KEY_SIZE, UNCOMPRESSED_PUBLIC_KEY_SIZE
from .mnemonic import (
    generate_mnemonic,
    mnemonic_to_seed,
    normalize_mnemonic,
    validate_mnemonic,
)

CURVE = ec.SECP256K1()

# Order of the SECP256K1 curve. Valid private keys are in [1, ORDER - 1].
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

PRIVATE_KEY_HEX_LENGTH = 64
PRIVATE_KEY_PATTERN = re.compile(r"[0-9a-fA-F]{64}")
MAX_WALLET_FILE_SIZE = 4096


@lru_cache(maxsize=16_384)
def _decode_public_key(data: bytes) -> ec.EllipticCurvePublicKey:
    if len(data) not in (COMPRESSED_PUBLIC_KEY_SIZE, UNCOMPRESSED_PUBLIC_KEY_SIZE):
        raise ValueError(
            "Invalid public key length: expected 33 (compressed) or 65 (uncompressed) bytes"
        )

    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)
    except ValueError as exc:
        raise ValueError("Invalid public key: not a valid SECP256K1 point") from exc


def _compressed_public_bytes(public: ec.EllipticCurvePublicKey) -> bytes:
    return public.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.CompressedPoint,
    )


def _private_value_from_seed(seed: bytes) -> int:
    value = int.from_bytes(seed[:32], "big")
    if not 1 <= value < SECP256K1_ORDER:
        raise ValueError("Seed phrase does not derive a valid SECP256K1 private key")
    return value


class Wallet:
    """A SECP256K1 key pair, or a public-key-only wallet."""

    def __init__(self) -> None:
        phrase = generate_mnemonic()
        secret = ec.derive_private_key(_private_value_from_seed(mnemonic_to_seed(phrase)), CURVE)
        self.secret: ec.EllipticCurvePrivateKey | None = secret
        self.public: ec.EllipticCurvePublicKey = secret.public_key()
        self._public_bytes = _compressed_public_bytes(self.public)
        self._address: str | None = None
        self._mnemonic: str | None = phrase
        self._mnemonic_passphrase = ""

    @classmethod
    def _from_secret(
        cls,
        secret: ec.EllipticCurvePrivateKey,
        *,
        mnemonic: str | None = None,
        passphrase: str = "",
    ) -> Wallet:
        wallet = cls.__new__(cls)
        wallet.secret = secret
        wallet.public = secret.public_key()
        wallet._public_bytes = _compressed_public_bytes(wallet.public)
        wallet._address = None
        wallet._mnemonic = mnemonic
        wallet._mnemonic_passphrase = passphrase
        return wallet

    @classmethod
    def _from_public(
        cls, public: ec.EllipticCurvePublicKey, public_bytes: bytes | None = None
    ) -> Wallet:
        wallet = cls.__new__(cls)
        wallet.secret = None
        wallet.public = public
        wallet._public_bytes = (
            _compressed_public_bytes(public) if public_bytes is None else public_bytes
        )
        wallet._address = None
        wallet._mnemonic = None
        wallet._mnemonic_passphrase = ""
        return wallet

    @property
    def has_private_key(self) -> bool:
        return self.secret is not None

    @property
    def has_mnemonic(self) -> bool:
        return self._mnemonic is not None

    def get_mnemonic(self) -> str:
        if self._mnemonic is None:
            raise ValueError("Wallet does not contain a seed phrase")
        return self._mnemonic

    def get_secret_string(self) -> str:
        if self.secret is None:
            raise ValueError("Wallet does not contain a private key")

        private_value = self.secret.private_numbers().private_value
        return private_value.to_bytes(32, "big").hex()

    def get_public_bytes(self) -> bytes:
        return self._public_bytes

    def get_address(self) -> str:
        address = self._address
        if address is None:
            address = encode_address(self._public_bytes)
            self._address = address
        return address

    @property
    def address(self) -> str:
        return self.get_address()

    def get_public_string(self) -> str:
        return self.get_address()

    def get_public_key_hex(self) -> str:
        return self.get_public_bytes().hex()

    def __str__(self) -> str:
        return self.get_address()

    def sign(self, message: bytes) -> bytes:
        if self.secret is None:
            raise ValueError("Wallet does not contain a private key")

        return self.secret.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self.public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True

    @classmethod
    def from_private_key(cls, private_key_hex: str) -> Wallet:
        if not isinstance(private_key_hex, str):
            raise TypeError("Private key must be a hex string")

        cleaned = private_key_hex.strip()
        if len(cleaned) != PRIVATE_KEY_HEX_LENGTH:
            raise ValueError("Invalid private key length: expected 64 hex characters")
        if not PRIVATE_KEY_PATTERN.fullmatch(cleaned):
            raise ValueError("Invalid private key: expected only hex characters")

        private_value = int(cleaned, 16)
        if not 1 <= private_value < SECP256K1_ORDER:
            raise ValueError("Invalid private key: value out of range for SECP256K1")

        return cls._from_secret(ec.derive_private_key(private_value, CURVE))

    @classmethod
    def from_mnemonic(cls, phrase: str, passphrase: str = "") -> Wallet:
        if not isinstance(phrase, str):
            raise TypeError("Seed phrase must be a string")
        if not isinstance(passphrase, str):
            raise TypeError("Seed phrase passphrase must be a string")
        normalized = normalize_mnemonic(phrase)
        seed = mnemonic_to_seed(normalized, passphrase)
        private_value = _private_value_from_seed(seed)
        return cls._from_secret(
            ec.derive_private_key(private_value, CURVE),
            mnemonic=normalized,
            passphrase=passphrase,
        )

    @classmethod
    def from_seed_phrase(cls, phrase: str, passphrase: str = "") -> Wallet:
        """Alias for :meth:`from_mnemonic`."""
        return cls.from_mnemonic(phrase, passphrase)

    @classmethod
    def from_private_key_file(cls, path: str) -> Wallet:
        file_path = Path(path)
        if file_path.is_symlink():
            raise ValueError("Wallet file must not be a symbolic link")
        with open(file_path, encoding="utf-8") as file:
            content = file.read(MAX_WALLET_FILE_SIZE + 1)
        if len(content) > MAX_WALLET_FILE_SIZE:
            raise ValueError("Wallet file is too large")
        try:
            return cls.from_private_key(content)
        except TypeError, ValueError:
            if validate_mnemonic(content):
                return cls.from_mnemonic(content)
            raise

    @classmethod
    def from_address(cls, address: str) -> Wallet:
        return cls.from_public_bytes(decode_address(address))

    @classmethod
    def from_public_key(cls, public_key: str) -> Wallet:
        return cls.from_address(public_key)

    @classmethod
    def from_public_bytes(cls, public_key: bytes) -> Wallet:
        if not isinstance(public_key, (bytes, bytearray)):
            raise TypeError("Public key must be bytes")

        data = bytes(public_key)
        public = _decode_public_key(data)
        compressed = data if len(data) == COMPRESSED_PUBLIC_KEY_SIZE else None
        return cls._from_public(public, compressed)
