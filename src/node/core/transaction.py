"""Signed value-transfer transactions."""

import hashlib
import math
import os
import struct
from concurrent.futures import ThreadPoolExecutor
from enum import IntEnum

from .constants import COMPRESSED_PUBLIC_KEY_SIZE
from .wallet import Wallet

PARALLEL_VERIFY_THRESHOLD = 16
MAX_VERIFY_WORKERS = 32
_FIELD_KEYS = frozenset(("sender", "receiver", "amount", "fee_shittings"))
_SIGNATURE_KEYS = ("signature_valid", "valid", "to_bytes", "hash_bytes", "tx_id")

SHITTINGS_PER_SC = 10_000_000
SHITTING_SC = 1.0 / SHITTINGS_PER_SC  # 0.0000001 SC
MAX_FEE_SHITTINGS = (1 << 53) - 1
MAX_TRANSACTION_AMOUNT = 1_000_000_000_000_000.0  # 1e15 SC

TX_VERSION = 1
FEE_TX_VERSION = 2
PUBLIC_KEY_SIZE = COMPRESSED_PUBLIC_KEY_SIZE
AMOUNT_SIZE = 8
FEE_SIZE = 8
SIGNATURE_LENGTH_SIZE = 2

OFFSET_SENDER = 1
OFFSET_RECEIVER = OFFSET_SENDER + PUBLIC_KEY_SIZE
OFFSET_AMOUNT = OFFSET_RECEIVER + PUBLIC_KEY_SIZE
OFFSET_SIGNATURE_LENGTH = OFFSET_AMOUNT + AMOUNT_SIZE
OFFSET_SIGNATURE = OFFSET_SIGNATURE_LENGTH + SIGNATURE_LENGTH_SIZE
BODY_SIZE = OFFSET_SIGNATURE_LENGTH
OFFSET_FEE = OFFSET_AMOUNT + AMOUNT_SIZE
OFFSET_FEE_SIGNATURE_LENGTH = OFFSET_FEE + FEE_SIZE
OFFSET_FEE_SIGNATURE = OFFSET_FEE_SIGNATURE_LENGTH + SIGNATURE_LENGTH_SIZE
FEE_BODY_SIZE = OFFSET_FEE_SIGNATURE_LENGTH


class TX_STATUS(IntEnum):
    INVALID = 0  # keys format invalid / negative balance
    VALID = 100  # keys seems correct, not yet broadcasted
    PROCESSING = 101  # broadcasted
    SUCCESS = 200  # tx got sucessfully put into a valid block
    FAILED = 254  # not enough funds prob idk


class Transaction:
    def __init__(
        self,
        sender: Wallet,
        receiver: Wallet,
        amount: float,
        fee_shittings: int = 0,
        *,
        fee: int | None = None,
    ) -> None:
        if fee is not None:
            if fee_shittings != 0:
                raise ValueError("Specify either fee or fee_shittings, not both")
            fee_shittings = fee
        object.__setattr__(self, "_cache", {})
        self.sender = sender
        self.receiver = receiver
        self.amount = amount
        self.fee_shittings = fee_shittings
        self.signature: bytes | None = None
        self.status = TX_STATUS.INVALID
        self.check_validity()

    @property
    def fee(self) -> int:
        """Priority fee in shittings (1 shitting = 0.0000001 SC)."""
        return self.fee_shittings

    @fee.setter
    def fee(self, value: int) -> None:
        self.fee_shittings = value

    @property
    def fee_sc(self) -> float:
        """Priority fee converted to SC."""
        return self.fee_shittings / SHITTINGS_PER_SC

    def __setattr__(self, name: str, value: object) -> None:
        if name == "fee" and not isinstance(getattr(type(self), "fee", None), property):
            name = "fee_shittings"
        object.__setattr__(self, name, value)
        cache = self.__dict__.get("_cache")
        if cache is None:
            return
        if name in _FIELD_KEYS or name == "fee":
            cache.clear()
        elif name == "signature":
            for key in _SIGNATURE_KEYS:
                cache.pop(key, None)

    def _validate_fields(self) -> bool:
        cache = self._cache
        if "fields_valid" in cache:
            return cache["fields_valid"]

        valid = False
        if isinstance(self.sender, Wallet) and isinstance(self.receiver, Wallet):
            amount_ok = (
                not isinstance(self.amount, bool)
                and isinstance(self.amount, (int, float))
                and math.isfinite(self.amount)
                and 0 < self.amount <= MAX_TRANSACTION_AMOUNT
            )
            fee_ok = (
                not isinstance(self.fee_shittings, bool)
                and isinstance(self.fee_shittings, int)
                and 0 <= self.fee_shittings <= MAX_FEE_SHITTINGS
            )
            if amount_ok and fee_ok:
                try:
                    self.sender.get_public_bytes()
                    self.receiver.get_public_bytes()
                except TypeError, ValueError:
                    pass
                else:
                    valid = True

        cache["fields_valid"] = valid
        return valid

    def unsigned_bytes(self) -> bytes:
        cache = self._cache
        raw = cache.get("unsigned_bytes")
        if raw is not None:
            return raw
        if not self._validate_fields():
            raise ValueError("Transaction fields are invalid")

        if self.fee_shittings:
            version = FEE_TX_VERSION
            fee_bytes = struct.pack("!Q", self.fee_shittings)
        else:
            version = TX_VERSION
            fee_bytes = b""
        raw = (
            bytes([version])
            + self.sender.get_public_bytes()
            + self.receiver.get_public_bytes()
            + struct.pack("!d", float(self.amount))
            + fee_bytes
        )
        cache["unsigned_bytes"] = raw
        return raw

    def sign(self) -> bytes:
        if not self.sender.has_private_key:
            raise ValueError("Sender wallet does not contain a private key")

        self.signature = self.sender.sign(self.unsigned_bytes())
        self.check_validity()
        return self.signature

    def verify_signature(self) -> bool:
        cache = self._cache
        if "signature_valid" in cache:
            return cache["signature_valid"]
        if not self.signature:
            cache["signature_valid"] = False
            return False

        try:
            valid = self.sender.verify(self.unsigned_bytes(), self.signature)
        except TypeError, ValueError:
            valid = False
        cache["signature_valid"] = valid
        return valid

    def check_validity(self) -> bool:
        cache = self._cache
        if "valid" in cache:
            valid = cache["valid"]
        else:
            valid = self._validate_fields() and self.verify_signature()
            cache["valid"] = valid
        self.status = TX_STATUS.VALID if valid else TX_STATUS.INVALID
        return valid

    def to_bytes(self) -> bytes:
        cache = self._cache
        raw = cache.get("to_bytes")
        if raw is not None:
            return raw
        body = self.unsigned_bytes()
        signature = self.signature or b""
        if len(signature) > 0xFFFF:
            raise ValueError("Signature is too large")

        raw = body + struct.pack("!H", len(signature)) + signature
        cache["to_bytes"] = raw
        return raw

    def _hash_bytes(self) -> bytes:
        cache = self._cache
        digest = cache.get("hash_bytes")
        if digest is None:
            digest = hashlib.sha256(self.to_bytes()).digest()
            cache["hash_bytes"] = digest
        return digest

    @property
    def tx_id(self) -> str:
        """Deterministic transaction identifier (hex SHA-256 of serialized bytes)."""
        cache = self._cache
        tx_id = cache.get("tx_id")
        if tx_id is None:
            tx_id = self._hash_bytes().hex()
            cache["tx_id"] = tx_id
        return tx_id

    @classmethod
    def from_bytes(cls, data: bytes, *, verify: bool = True) -> Transaction:
        if len(data) < OFFSET_SIGNATURE:
            raise ValueError("Transaction data is too short")

        version = data[0]
        if version == TX_VERSION:
            fee_shittings = 0
            signature_length_offset = OFFSET_SIGNATURE_LENGTH
            signature_offset = OFFSET_SIGNATURE
        elif version == FEE_TX_VERSION:
            if len(data) < OFFSET_FEE_SIGNATURE:
                raise ValueError("Transaction data is too short")
            fee_shittings = struct.unpack_from("!Q", data, OFFSET_FEE)[0]
            if fee_shittings > MAX_FEE_SHITTINGS:
                raise ValueError("Transaction fee is out of range")
            signature_length_offset = OFFSET_FEE_SIGNATURE_LENGTH
            signature_offset = OFFSET_FEE_SIGNATURE
        else:
            raise ValueError(f"Unsupported transaction version: {version}")

        sender = Wallet.from_public_bytes(data[OFFSET_SENDER:OFFSET_RECEIVER])
        receiver = Wallet.from_public_bytes(data[OFFSET_RECEIVER:OFFSET_AMOUNT])
        amount = struct.unpack_from("!d", data, OFFSET_AMOUNT)[0]
        signature_size = struct.unpack_from("!H", data, signature_length_offset)[0]

        if len(data) != signature_offset + signature_size:
            raise ValueError("Transaction signature length does not match data size")

        transaction = cls.__new__(cls)
        object.__setattr__(transaction, "_cache", {})
        object.__setattr__(transaction, "sender", sender)
        object.__setattr__(transaction, "receiver", receiver)
        object.__setattr__(transaction, "amount", amount)
        object.__setattr__(transaction, "fee_shittings", fee_shittings)
        object.__setattr__(transaction, "signature", data[signature_offset:] or None)
        object.__setattr__(transaction, "status", TX_STATUS.INVALID)
        if verify:
            transaction.check_validity()
        return transaction


def _preverify_transaction(transaction: Transaction) -> None:
    transaction.verify_signature()


def preverify_transaction_signatures(
    transactions: list[Transaction] | tuple[Transaction, ...],
) -> None:
    """Warm signature caches for large transaction batches using a thread pool."""
    unique: list[Transaction] = []
    seen: set[int] = set()
    for transaction in transactions:
        if not isinstance(transaction, Transaction):
            continue
        identity = id(transaction)
        if identity in seen:
            continue
        seen.add(identity)
        if "signature_valid" in transaction._cache:
            continue
        unique.append(transaction)

    if len(unique) < PARALLEL_VERIFY_THRESHOLD:
        return
    workers = min(MAX_VERIFY_WORKERS, os.cpu_count() or 1, len(unique))
    if workers <= 1:
        return
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sc-verify") as executor:
        list(executor.map(_preverify_transaction, unique))
