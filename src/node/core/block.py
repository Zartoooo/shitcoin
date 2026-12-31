"""Proof-of-work block model and binary serialization."""

import hashlib
import math
import struct
from dataclasses import dataclass, field

from .transaction import Transaction

BLOCK_VERSION = 1
HASH_SIZE = 32
MAX_TARGET = (1 << 256) - 1
MAX_TRANSACTIONS_PER_BLOCK = 1000
MAX_MINER_ADDRESS_BYTES = 1024

_FIXED_HEADER = struct.Struct("!B32sd32s32sH")
_NONCE_AND_TX_COUNT = struct.Struct("!QI")
_TX_LENGTH = struct.Struct("!I")
_BLOCK_LIST_COUNT = struct.Struct("!I")


def difficulty_from_target(target: int) -> float:
    """Return a human-readable difficulty relative to the easiest target."""
    if not 1 <= target <= MAX_TARGET:
        raise ValueError("Target is out of range")
    return MAX_TARGET / target


def _compute_merkle_root(transactions: list[Transaction]) -> bytes:
    if not transactions:
        return b"\x00" * HASH_SIZE

    level = [tx._hash_bytes() for tx in transactions]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0]


@dataclass
class Block:
    previous_hash: str
    timestamp: float
    target: int
    nonce: int = 0
    miner: str = ""
    transactions: list[Transaction] = field(default_factory=list)
    version: int = BLOCK_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.transactions, list):
            raise TypeError("Block transactions must be a list")
        if len(self.transactions) > MAX_TRANSACTIONS_PER_BLOCK:
            raise ValueError("Block has too many transactions")
        object.__setattr__(self, "_cache", {})
        object.__setattr__(self, "_merkle_root", _compute_merkle_root(self.transactions))

    def __setattr__(self, name: str, value: object) -> None:
        object.__setattr__(self, name, value)
        cache = self.__dict__.get("_cache")
        if cache is None:
            return
        if name in (
            "previous_hash",
            "timestamp",
            "target",
            "nonce",
            "miner",
            "transactions",
            "version",
        ):
            cache.clear()
            if name == "transactions":
                object.__setattr__(self, "_merkle_root", _compute_merkle_root(value))

    @property
    def merkle_root(self) -> str:
        cache = self._cache
        value = cache.get("merkle_root")
        if value is None:
            value = self._merkle_root.hex()
            cache["merkle_root"] = value
        return value

    def _validate_header(self) -> None:
        cache = self._cache
        if "header_valid" in cache:
            return
        if isinstance(self.version, bool) or not isinstance(self.version, int):
            raise TypeError("Block version must be an integer")
        if self.version != BLOCK_VERSION:
            raise ValueError(f"Unsupported block version: {self.version}")
        if isinstance(self.nonce, bool) or not isinstance(self.nonce, int):
            raise TypeError("Block nonce must be an integer")
        if not 0 <= self.nonce <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("Block nonce is out of range")
        if isinstance(self.timestamp, bool) or not isinstance(self.timestamp, (int, float)):
            raise TypeError("Block timestamp must be a number")
        if not math.isfinite(self.timestamp):
            raise ValueError("Block timestamp must be finite")
        if isinstance(self.target, bool) or not isinstance(self.target, int):
            raise TypeError("Block target must be an integer")
        if not 1 <= self.target <= MAX_TARGET:
            raise ValueError("Block target is out of range")
        if not isinstance(self.previous_hash, str) or len(self.previous_hash) != HASH_SIZE * 2:
            raise ValueError("Previous block hash must be 32 bytes of hex")
        try:
            previous_bytes = bytes.fromhex(self.previous_hash)
        except ValueError as exc:
            raise ValueError("Previous block hash must be valid hex") from exc
        if len(previous_bytes) != HASH_SIZE or not self.previous_hash.isalnum():
            raise ValueError("Previous block hash must be valid hex")
        if not isinstance(self.miner, str):
            raise TypeError("Block miner must be a string")
        if len(self.miner.encode("utf-8")) > MAX_MINER_ADDRESS_BYTES:
            raise ValueError("Miner address is too long")
        if not isinstance(self.transactions, list):
            raise TypeError("Block transactions must be a list")
        if len(self.transactions) > MAX_TRANSACTIONS_PER_BLOCK:
            raise ValueError("Block has too many transactions")
        cache["previous_hash_bytes"] = previous_bytes
        cache["header_valid"] = True

    def _previous_hash_bytes(self) -> bytes:
        cache = self._cache
        value = cache.get("previous_hash_bytes")
        if value is None:
            value = bytes.fromhex(self.previous_hash)
            cache["previous_hash_bytes"] = value
        return value

    def _target_bytes(self) -> bytes:
        cache = self._cache
        value = cache.get("target_bytes")
        if value is None:
            value = self.target.to_bytes(HASH_SIZE, "big")
            cache["target_bytes"] = value
        return value

    def _miner_bytes(self) -> bytes:
        cache = self._cache
        value = cache.get("miner_bytes")
        if value is not None:
            return value
        if not isinstance(self.miner, str):
            raise TypeError("Block miner must be a string")
        miner_bytes = self.miner.encode("utf-8")
        if len(miner_bytes) > MAX_MINER_ADDRESS_BYTES:
            raise ValueError("Miner address is too long")
        cache["miner_bytes"] = miner_bytes
        return miner_bytes

    def pow_prefix(self) -> bytes:
        """Header bytes before the nonce, used by the mining loop."""
        cache = self._cache
        prefix = cache.get("pow_prefix")
        if prefix is not None:
            return prefix
        self._validate_header()
        miner_bytes = self._miner_bytes()
        prefix = (
            _FIXED_HEADER.pack(
                self.version,
                self._previous_hash_bytes(),
                self.timestamp,
                self._target_bytes(),
                self._merkle_root,
                len(miner_bytes),
            )
            + miner_bytes
        )
        cache["pow_prefix"] = prefix
        return prefix

    @staticmethod
    def digest_for_prefix(prefix: bytes, nonce: int) -> bytes:
        return hashlib.sha256(prefix + struct.pack("!Q", nonce)).digest()

    def header_bytes(self, nonce: int | None = None) -> bytes:
        value = self.nonce if nonce is None else nonce
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("Block nonce must be an integer")
        if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("Block nonce is out of range")
        return self.pow_prefix() + struct.pack("!Q", value)

    def hash_bytes(self, nonce: int | None = None) -> bytes:
        value = self.nonce if nonce is None else nonce
        if nonce is None:
            cache = self._cache
            digest = cache.get("hash_bytes")
            if digest is not None:
                return digest
            digest = self.digest_for_prefix(self.pow_prefix(), value)
            cache["hash_bytes"] = digest
            return digest
        return self.digest_for_prefix(self.pow_prefix(), value)

    def hash_hex(self, nonce: int | None = None) -> str:
        if nonce is None:
            cache = self._cache
            value = cache.get("hash_hex")
            if value is None:
                value = self.hash_bytes().hex()
                cache["hash_hex"] = value
            return value
        return self.hash_bytes(nonce).hex()

    def hash_value(self, nonce: int | None = None) -> int:
        return int.from_bytes(self.hash_bytes(nonce), "big")

    def meets_target(self, nonce: int | None = None) -> bool:
        return self.hash_bytes(nonce) <= self._target_bytes()

    @property
    def difficulty(self) -> float:
        return difficulty_from_target(self.target)

    @property
    def tx_ids(self) -> list[str]:
        cache = self._cache
        ids = cache.get("tx_ids")
        if ids is None:
            ids = tuple(tx.tx_id for tx in self.transactions)
            cache["tx_ids"] = ids
        return list(ids)

    @classmethod
    def create_genesis(
        cls,
        target: int,
        miner: str = "genesis",
        timestamp: float = 0.0,
    ) -> Block:
        return cls(
            previous_hash="00" * HASH_SIZE,
            timestamp=timestamp,
            target=target,
            nonce=0,
            miner=miner,
            transactions=[],
        )

    def to_bytes(self) -> bytes:
        cache = self._cache
        raw = cache.get("to_bytes")
        if raw is not None:
            return raw
        self._validate_header()
        miner_bytes = self._miner_bytes()
        parts = [
            _FIXED_HEADER.pack(
                self.version,
                self._previous_hash_bytes(),
                self.timestamp,
                self._target_bytes(),
                self._merkle_root,
                len(miner_bytes),
            ),
            miner_bytes,
            _NONCE_AND_TX_COUNT.pack(self.nonce, len(self.transactions)),
        ]
        for transaction in self.transactions:
            payload = transaction.to_bytes()
            parts.append(_TX_LENGTH.pack(len(payload)))
            parts.append(payload)
        raw = b"".join(parts)
        cache["to_bytes"] = raw
        return raw

    @classmethod
    def _parse(cls, data: bytes, offset: int = 0, *, verify: bool = True) -> tuple[Block, int]:
        if len(data) - offset < _FIXED_HEADER.size:
            raise ValueError("Block data is too short")

        (
            version,
            previous_hash,
            timestamp,
            target_bytes,
            merkle_root,
            miner_length,
        ) = _FIXED_HEADER.unpack_from(data, offset)
        offset += _FIXED_HEADER.size

        if version != BLOCK_VERSION:
            raise ValueError(f"Unsupported block version: {version}")
        if len(data) - offset < miner_length + _NONCE_AND_TX_COUNT.size:
            raise ValueError("Block data is too short")

        miner_bytes = data[offset : offset + miner_length]
        offset += miner_length
        try:
            miner = miner_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid miner address encoding") from exc

        nonce, tx_count = _NONCE_AND_TX_COUNT.unpack_from(data, offset)
        offset += _NONCE_AND_TX_COUNT.size
        if tx_count > MAX_TRANSACTIONS_PER_BLOCK:
            raise ValueError("Block has too many transactions")

        transactions: list[Transaction] = []
        for _ in range(tx_count):
            if len(data) - offset < _TX_LENGTH.size:
                raise ValueError("Block transaction data is truncated")
            tx_length = _TX_LENGTH.unpack_from(data, offset)[0]
            offset += _TX_LENGTH.size
            if len(data) - offset < tx_length:
                raise ValueError("Block transaction data is truncated")
            transactions.append(
                Transaction.from_bytes(data[offset : offset + tx_length], verify=verify)
            )
            offset += tx_length

        target = int.from_bytes(target_bytes, "big")
        block = cls(
            previous_hash=previous_hash.hex(),
            timestamp=timestamp,
            target=target,
            nonce=nonce,
            miner=miner,
            transactions=transactions,
            version=version,
        )
        if block._merkle_root != merkle_root:
            raise ValueError("Block merkle root does not match transactions")
        block._validate_header()
        return block, offset

    @classmethod
    def from_bytes(cls, data: bytes, *, verify: bool = True) -> Block:
        block, offset = cls._parse(data, verify=verify)
        if offset != len(data):
            raise ValueError("Unexpected trailing block data")
        return block


def encode_blocks(blocks: list[Block]) -> bytes:
    parts = [_BLOCK_LIST_COUNT.pack(len(blocks))]
    for block in blocks:
        raw = block.to_bytes()
        parts.append(_TX_LENGTH.pack(len(raw)))
        parts.append(raw)
    return b"".join(parts)


def decode_blocks(data: bytes, *, verify: bool = True) -> list[Block]:
    if len(data) < _BLOCK_LIST_COUNT.size:
        raise ValueError("Block list data is too short")
    count = _BLOCK_LIST_COUNT.unpack_from(data, 0)[0]
    offset = _BLOCK_LIST_COUNT.size
    if count > 1_000_000:
        raise ValueError("Block list is too large")

    blocks: list[Block] = []
    for _ in range(count):
        if len(data) - offset < _TX_LENGTH.size:
            raise ValueError("Block list data is truncated")
        block_length = _TX_LENGTH.unpack_from(data, offset)[0]
        offset += _TX_LENGTH.size
        if len(data) - offset < block_length:
            raise ValueError("Block list data is truncated")
        block, end = Block._parse(data[offset : offset + block_length], verify=verify)
        if end != block_length:
            raise ValueError("Unexpected trailing block data")
        blocks.append(block)
        offset += block_length

    if offset != len(data):
        raise ValueError("Unexpected trailing block list data")
    return blocks
