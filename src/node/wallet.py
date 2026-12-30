import re

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .address import decode_address, encode_address

CURVE = ec.SECP256K1()

# Order of the SECP256K1 curve. Valid private keys are in [1, ORDER - 1].
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

PRIVATE_KEY_HEX_LENGTH = 64
COMPRESSED_PUBLIC_KEY_SIZE = 33
UNCOMPRESSED_PUBLIC_KEY_SIZE = 65
PRIVATE_KEY_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


class Wallet:
    def __init__(self):
        self.secret = ec.generate_private_key(CURVE)
        self.public = self.secret.public_key()

    @property
    def has_private_key(self) -> bool:
        return self.secret is not None

    def get_secret_string(self) -> str:
        if not self.has_private_key:
            raise ValueError("Wallet does not contain a private key")

        private_value = self.secret.private_numbers().private_value
        return private_value.to_bytes(32, "big").hex()

    def get_public_bytes(self) -> bytes:
        return self.public.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )

    def get_address(self) -> str:
        return encode_address(self.get_public_bytes())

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
        if not self.has_private_key:
            raise ValueError("Wallet does not contain a private key")

        return self.secret.sign(
            message,
            ec.ECDSA(hashes.SHA256()),
        )

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self.public.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        except Exception:
            return False

    @classmethod
    def from_private_key(cls, private_key_hex: str) -> "Wallet":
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

        wallet = cls.__new__(cls)
        wallet.secret = ec.derive_private_key(private_value, CURVE)
        wallet.public = wallet.secret.public_key()
        return wallet

    @classmethod
    def from_private_key_file(cls, path: str) -> "Wallet":
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_private_key(f.read())

    @classmethod
    def from_address(cls, address: str) -> "Wallet":
        return cls.from_public_bytes(decode_address(address))

    @classmethod
    def from_public_key(cls, public_key: str) -> "Wallet":
        return cls.from_address(public_key)

    @classmethod
    def from_public_bytes(cls, public_key: bytes) -> "Wallet":
        if not isinstance(public_key, (bytes, bytearray)):
            raise TypeError("Public key must be bytes")

        data = bytes(public_key)
        if len(data) not in (COMPRESSED_PUBLIC_KEY_SIZE, UNCOMPRESSED_PUBLIC_KEY_SIZE):
            raise ValueError(
                "Invalid public key length: expected 33 (compressed) or 65 (uncompressed) bytes"
            )

        try:
            public = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)
        except ValueError as exc:
            raise ValueError("Invalid public key: not a valid SECP256K1 point") from exc

        wallet = cls.__new__(cls)
        wallet.secret = None
        wallet.public = public
        return wallet
