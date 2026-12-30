import math
import struct
from enum import IntEnum

from .wallet import Wallet

TX_VERSION = 1
PUBLIC_KEY_SIZE = 33
BODY_SIZE = 1 + PUBLIC_KEY_SIZE * 2 + 8
SIGNATURE_LENGTH_SIZE = 2


class TX_STATUS(IntEnum):
    INVALID = 0  # keys format invalid / negative balance
    VALID = 100  # keys seems correct, not yet broadcasted
    PROCESSING = 101  # broadcasted
    SUCCESS = 200  # tx got sucessfully put into a valid block
    FAILED = 254  # not enough funds prob idk


class Transaction:
    def __init__(self, sender: Wallet, receiver: Wallet, amount: float) -> None:
        self.sender = sender
        self.receiver = receiver
        self.amount = amount
        self.signature: bytes | None = None
        self.status = TX_STATUS.INVALID
        self.check_validity()

    def _validate_fields(self) -> bool:
        if not isinstance(self.sender, Wallet) or not isinstance(self.receiver, Wallet):
            return False
        if isinstance(self.amount, bool) or not isinstance(self.amount, (int, float)):
            return False
        if not math.isfinite(self.amount) or self.amount <= 0:
            return False

        try:
            self.sender.get_public_bytes()
            self.receiver.get_public_bytes()
        except (TypeError, ValueError):
            return False

        return True

    def unsigned_bytes(self) -> bytes:
        if not self._validate_fields():
            raise ValueError("Transaction fields are invalid")

        return (
            bytes([TX_VERSION])
            + self.sender.get_public_bytes()
            + self.receiver.get_public_bytes()
            + struct.pack("!d", float(self.amount))
        )

    def sign(self) -> bytes:
        if not self.sender.has_private_key:
            raise ValueError("Sender wallet does not contain a private key")

        self.signature = self.sender.sign(self.unsigned_bytes())
        self.check_validity()
        return self.signature

    def verify_signature(self) -> bool:
        if not self.signature:
            return False

        try:
            return self.sender.verify(self.unsigned_bytes(), self.signature)
        except (TypeError, ValueError):
            return False

    def check_validity(self) -> bool:
        valid = self._validate_fields() and self.verify_signature()
        self.status = TX_STATUS.VALID if valid else TX_STATUS.INVALID
        return valid

    def to_bytes(self) -> bytes:
        body = self.unsigned_bytes()
        signature = self.signature or b""
        if len(signature) > 0xFFFF:
            raise ValueError("Signature is too large")

        return body + struct.pack("!H", len(signature)) + signature

    @classmethod
    def from_bytes(cls, data: bytes) -> "Transaction":
        if len(data) < BODY_SIZE + SIGNATURE_LENGTH_SIZE:
            raise ValueError("Transaction data is too short")

        version = data[0]
        if version != TX_VERSION:
            raise ValueError(f"Unsupported transaction version: {version}")

        sender = Wallet.from_public_bytes(data[1:34])
        receiver = Wallet.from_public_bytes(data[34:67])
        amount = struct.unpack("!d", data[67:75])[0]
        signature_size = struct.unpack("!H", data[75:77])[0]

        if len(data) != BODY_SIZE + SIGNATURE_LENGTH_SIZE + signature_size:
            raise ValueError("Transaction signature length does not match data size")

        transaction = cls(sender, receiver, amount)
        transaction.signature = data[77:] or None
        transaction.check_validity()
        return transaction
