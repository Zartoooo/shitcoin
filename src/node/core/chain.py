"""Proof-of-work blockchain with adaptive difficulty and a transaction mempool."""

import contextlib
import json
import math
import os
import struct
import tempfile
import time
from pathlib import Path

from .address import decode_address, encode_address, is_valid_address
from .block import (
    MAX_TARGET,
    MAX_TRANSACTIONS_PER_BLOCK,
    Block,
    decode_blocks,
    difficulty_from_target,
    encode_blocks,
)
from .security import strict_json_loads
from .transaction import Transaction, preverify_transaction_signatures

DEFAULT_TARGET_BLOCK_TIME = 120.0  # two minutes
DEFAULT_ADJUSTMENT_INTERVAL = 5
DEFAULT_INITIAL_DIFFICULTY = 100_000.0
DEFAULT_BLOCK_REWARD = 50.0
MAX_DIFFICULTY = 2**32
MIN_TARGET = max(1, MAX_TARGET // MAX_DIFFICULTY)
MAX_RETARGET_FACTOR = 4.0
BALANCE_EPSILON = 1e-9
MAX_FUTURE_BLOCK_DRIFT = 2 * 60 * 60  # two hours
MAX_MEMPOOL_TRANSACTIONS = 10_000
MAX_PENDING_PER_SENDER = 1_000
MAX_STATE_FILE_SIZE = 512 * 1024 * 1024
STATE_MAGIC = b"SCCHAIN1"
STATE_VERSION = 1
_STATE_LENGTH = struct.Struct("!I")
MAX_STATE_ITEMS = 1_000_000


class BlockchainError(ValueError):
    """Raised when a block or transaction violates consensus rules."""


def _encode_transaction_list(transactions: list[Transaction]) -> bytes:
    parts = [struct.pack("!I", len(transactions))]
    for transaction in transactions:
        raw = transaction.to_bytes()
        parts.append(struct.pack("!I", len(raw)))
        parts.append(raw)
    return b"".join(parts)


def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _decode_transaction_list(data: bytes) -> list[Transaction]:
    if len(data) < _STATE_LENGTH.size:
        raise BlockchainError("Persisted transaction list is truncated")
    count = struct.unpack_from("!I", data, 0)[0]
    if count > MAX_STATE_ITEMS:
        raise BlockchainError("Persisted transaction list is too large")
    offset = _STATE_LENGTH.size
    transactions: list[Transaction] = []
    for _ in range(count):
        if len(data) - offset < _STATE_LENGTH.size:
            raise BlockchainError("Persisted transaction list is truncated")
        size = struct.unpack_from("!I", data, offset)[0]
        offset += _STATE_LENGTH.size
        if len(data) - offset < size:
            raise BlockchainError("Persisted transaction data is truncated")
        try:
            transaction = Transaction.from_bytes(data[offset : offset + size], verify=False)
        except (TypeError, ValueError) as exc:
            raise BlockchainError(f"Invalid persisted transaction: {exc}") from exc
        transactions.append(transaction)
        offset += size
    if offset != len(data):
        raise BlockchainError("Unexpected trailing transaction data")
    return transactions


_MISSING = object()
BalanceKey = bytes | str


def _address_key(address: str) -> BalanceKey:
    if isinstance(address, str):
        try:
            return decode_address(address)
        except TypeError, ValueError:
            return address
    return address


def _key_to_address(key: BalanceKey) -> str:
    if isinstance(key, bytes):
        return encode_address(key)
    return key


def _add_block_balances(
    raw_balances: dict[BalanceKey, float], block: Block, block_reward: float
) -> None:
    miner = _address_key(block.miner)
    raw_balances[miner] = raw_balances.get(miner, 0.0) + block_reward
    for transaction in block.transactions:
        sender = transaction.sender.get_public_bytes()
        receiver = transaction.receiver.get_public_bytes()
        amount = transaction.amount
        fee = transaction.fee_sc
        raw_balances[sender] = raw_balances.get(sender, 0.0) - amount - fee
        raw_balances[receiver] = raw_balances.get(receiver, 0.0) + amount
        raw_balances[miner] = raw_balances.get(miner, 0.0) + fee


class _ChainState:
    """Incremental balances and confirmed transaction index for a chain."""

    __slots__ = (
        "raw_balances",
        "_balance_values",
        "confirmed_tx_ids",
        "tx_index",
        "block_hashes",
        "block_hash_set",
    )

    def __init__(self) -> None:
        self.raw_balances: dict[BalanceKey, float] = {}
        self._balance_values: dict[BalanceKey, float] | None = None
        self.confirmed_tx_ids: set[str] = set()
        self.tx_index: dict[str, int] = {}
        self.block_hashes: list[str] = []
        self.block_hash_set: set[str] = set()

    @property
    def balance_values(self) -> dict[BalanceKey, float]:
        values = self._balance_values
        if values is None:
            values = {
                key: round(amount, 8)
                for key, amount in self.raw_balances.items()
                if abs(amount) > BALANCE_EPSILON
            }
            self._balance_values = values
        return values

    def balances(self) -> dict[str, float]:
        return {_key_to_address(key): amount for key, amount in self.balance_values.items()}

    def clone(self) -> _ChainState:
        clone = _ChainState()
        clone.raw_balances = dict(self.raw_balances)
        clone._balance_values = self._balance_values
        clone.confirmed_tx_ids = set(self.confirmed_tx_ids)
        clone.tx_index = dict(self.tx_index)
        clone.block_hashes = list(self.block_hashes)
        clone.block_hash_set = set(self.block_hash_set)
        return clone

    def apply_block(
        self,
        block: Block,
        height: int,
        block_reward: float,
        *,
        include_balances: bool = True,
        record_undo: bool = False,
    ) -> tuple[dict[BalanceKey, object], list[str], str, bool] | None:
        undo_balances: dict[BalanceKey, object] = {} if record_undo else {}
        added_ids: list[str] = [] if record_undo else []
        raw = self.raw_balances

        def update(key: BalanceKey, delta: float) -> None:
            if record_undo and key not in undo_balances:
                undo_balances[key] = raw.get(key, _MISSING)
            raw[key] = raw.get(key, 0.0) + delta

        if include_balances:
            update(_address_key(block.miner), block_reward)

        for transaction in block.transactions:
            if include_balances:
                sender = transaction.sender.get_public_bytes()
                receiver = transaction.receiver.get_public_bytes()
                amount = transaction.amount
                fee = transaction.fee_sc
                update(sender, -(amount + fee))
                update(receiver, amount)
                if fee:
                    update(_address_key(block.miner), fee)
            tx_id = transaction.tx_id
            self.confirmed_tx_ids.add(tx_id)
            self.tx_index[tx_id] = height
            if record_undo:
                added_ids.append(tx_id)

        block_hash = block.hash_hex()
        self.block_hashes.append(block_hash)
        self.block_hash_set.add(block_hash)
        if include_balances:
            self._balance_values = None
        if record_undo:
            return undo_balances, added_ids, block_hash, include_balances
        return None

    def rollback(self, token: tuple[dict[BalanceKey, object], list[str], str, bool]) -> None:
        undo_balances, added_ids, block_hash, include_balances = token
        for key, old_value in undo_balances.items():
            if old_value is _MISSING:
                self.raw_balances.pop(key, None)
            else:
                self.raw_balances[key] = old_value
        for tx_id in reversed(added_ids):
            self.confirmed_tx_ids.discard(tx_id)
            self.tx_index.pop(tx_id, None)
        if self.block_hashes and self.block_hashes[-1] == block_hash:
            self.block_hashes.pop()
        else:
            with contextlib.suppress(ValueError):
                self.block_hashes.remove(block_hash)
        self.block_hash_set.discard(block_hash)
        if include_balances:
            self._balance_values = None


def target_from_difficulty(difficulty: float) -> int:
    if isinstance(difficulty, bool) or not isinstance(difficulty, (int, float)):
        raise TypeError("Difficulty must be a number")
    if not math.isfinite(difficulty) or difficulty <= 0:
        raise ValueError("Difficulty must be a finite positive number")
    target = int(MAX_TARGET / difficulty)
    return max(MIN_TARGET, min(MAX_TARGET, target))


def expected_hashes(target: int) -> float:
    """Expected number of hashes required to meet *target*."""
    return (1 << 256) / (target + 1)


class Blockchain:
    """In-memory PoW chain with consensus validation and adaptive difficulty."""

    def __init__(
        self,
        *,
        target_block_time: float = DEFAULT_TARGET_BLOCK_TIME,
        adjustment_interval: int = DEFAULT_ADJUSTMENT_INTERVAL,
        initial_difficulty: float = DEFAULT_INITIAL_DIFFICULTY,
        block_reward: float = DEFAULT_BLOCK_REWARD,
        genesis: Block | None = None,
        storage_path: str | os.PathLike[str] | None = None,
    ) -> None:
        if (
            isinstance(target_block_time, bool)
            or not isinstance(target_block_time, (int, float))
            or not math.isfinite(target_block_time)
            or target_block_time <= 0
        ):
            raise ValueError("target_block_time must be a finite positive number")
        if (
            isinstance(adjustment_interval, bool)
            or not isinstance(adjustment_interval, int)
            or adjustment_interval < 2
        ):
            raise ValueError("adjustment_interval must be an integer >= 2")
        if (
            isinstance(block_reward, bool)
            or not isinstance(block_reward, (int, float))
            or not math.isfinite(block_reward)
            or block_reward < 0
        ):
            raise ValueError("block_reward must be a finite non-negative number")

        self.target_block_time = float(target_block_time)
        self.adjustment_interval = adjustment_interval
        self.block_reward = float(block_reward)
        if genesis is None:
            target = target_from_difficulty(initial_difficulty)
            genesis = Block.create_genesis(target=target)
        elif not isinstance(genesis, Block):
            raise TypeError("genesis must be a Block")
        self.blocks: list[Block] = [genesis]
        self.pending: dict[str, Transaction] = {}
        self.storage_path: Path | None = Path(storage_path) if storage_path is not None else None
        self._state = self._build_state(self.blocks)

    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    @property
    def last_block(self) -> Block:
        return self.blocks[-1]

    @property
    def difficulty(self) -> float:
        return difficulty_from_target(self.last_block.target)

    @property
    def next_difficulty(self) -> float:
        return difficulty_from_target(self.next_target())

    def has_block(self, block_hash: str) -> bool:
        if not isinstance(block_hash, str):
            return False
        return block_hash in self._ensure_state().block_hash_set

    def pending_transactions(self) -> list[Transaction]:
        """Return pending transactions in priority-fee order (stable for ties)."""
        indexed = list(enumerate(self.pending.values()))
        indexed.sort(key=lambda item: (-item[1].fee_shittings, item[0]))
        return [transaction for _index, transaction in indexed]

    def save(self, path: str | os.PathLike[str] | None = None) -> Path:
        """Persist blocks and mempool to *path* atomically."""
        target_path = Path(path) if path is not None else self.storage_path
        if target_path is None:
            raise ValueError("No storage path configured")
        metadata = {
            "version": STATE_VERSION,
            "target_block_time": self.target_block_time,
            "adjustment_interval": self.adjustment_interval,
            "block_reward": self.block_reward,
            "genesis_target": self.blocks[0].target,
        }
        header = json.dumps(metadata, separators=(",", ":"), allow_nan=False).encode()
        sections = (
            header,
            encode_blocks(self.blocks),
            _encode_transaction_list(list(self.pending.values())),
        )
        payload = bytearray(STATE_MAGIC)
        for section in sections:
            payload.extend(_STATE_LENGTH.pack(len(section)))
            payload.extend(section)

        target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            dir=str(target_path.parent),
        )
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(payload)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_name, target_path)
            _fsync_directory(target_path.parent)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
            raise
        return target_path

    @classmethod
    def load(
        cls,
        path: str | os.PathLike[str],
        *,
        storage_path: str | os.PathLike[str] | None = None,
    ) -> Blockchain:
        """Load and fully validate persisted blocks and mempool from *path*."""
        state_path = Path(path)
        if state_path.is_symlink():
            raise BlockchainError("Chain state file must not be a symbolic link")
        try:
            file_size = state_path.stat().st_size
        except OSError:
            raise
        if file_size > MAX_STATE_FILE_SIZE:
            raise BlockchainError("Chain state file is too large")
        data = state_path.read_bytes()
        if not data.startswith(STATE_MAGIC):
            raise BlockchainError("Invalid chain state file")
        offset = len(STATE_MAGIC)
        sections: list[bytes] = []
        for _ in range(3):
            if len(data) - offset < _STATE_LENGTH.size:
                raise BlockchainError("Truncated chain state file")
            size = _STATE_LENGTH.unpack_from(data, offset)[0]
            offset += _STATE_LENGTH.size
            if len(data) - offset < size:
                raise BlockchainError("Truncated chain state file")
            sections.append(data[offset : offset + size])
            offset += size
        if offset != len(data):
            raise BlockchainError("Unexpected trailing chain state data")

        try:
            metadata = strict_json_loads(sections[0])
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise BlockchainError("Invalid chain state metadata") from exc
        if not isinstance(metadata, dict):
            raise BlockchainError("Invalid chain state metadata")
        if metadata.get("version") != STATE_VERSION:
            raise BlockchainError("Unsupported chain state version")
        try:
            target_block_time = metadata["target_block_time"]
            adjustment_interval = metadata["adjustment_interval"]
            block_reward = metadata["block_reward"]
            genesis_target = metadata["genesis_target"]
            if isinstance(genesis_target, bool) or not isinstance(genesis_target, int):
                raise ValueError("genesis_target must be an integer")
            if not 1 <= genesis_target <= MAX_TARGET:
                raise ValueError("genesis_target is out of range")
            expected_genesis = Block.create_genesis(target=genesis_target)
            chain = cls(
                target_block_time=target_block_time,
                adjustment_interval=adjustment_interval,
                block_reward=block_reward,
                genesis=expected_genesis,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BlockchainError(f"Invalid chain state metadata: {exc}") from exc

        try:
            blocks = decode_blocks(sections[1], verify=False)
        except (TypeError, ValueError) as exc:
            raise BlockchainError(f"Invalid persisted blocks: {exc}") from exc
        if not blocks:
            raise BlockchainError("Persisted chain is empty")
        if blocks[0].hash_hex() != expected_genesis.hash_hex():
            raise BlockchainError("Persisted genesis block does not match chain configuration")
        validated_state = chain._validate_chain_state(blocks, reuse_prefix=False)
        chain.blocks = list(blocks)
        chain._state = validated_state

        pending: dict[str, Transaction] = {}
        for transaction in _decode_transaction_list(sections[2]):
            try:
                chain.validate_transaction(transaction, pending=pending)
            except BlockchainError as exc:
                raise BlockchainError(f"Invalid persisted mempool transaction: {exc}") from exc
            pending[transaction.tx_id] = transaction
        chain.pending = pending
        chain.storage_path = Path(storage_path) if storage_path is not None else state_path
        return chain

    def _persist(self) -> None:
        if self.storage_path is not None:
            self.save(self.storage_path)

    def _build_state(self, blocks: list[Block], *, stop: int | None = None) -> _ChainState:
        state = _ChainState()
        limit = len(blocks) if stop is None else stop
        if limit >= 1:
            state.apply_block(blocks[0], 0, self.block_reward, include_balances=False)
            for index in range(1, limit):
                state.apply_block(blocks[index], index, self.block_reward)
        return state

    def _ensure_state(self) -> _ChainState:
        state = self._state
        blocks = self.blocks
        if (
            state is None
            or len(state.block_hashes) != len(blocks)
            or (blocks and blocks[-1].hash_hex() != state.block_hashes[-1])
        ):
            state = self._build_state(blocks)
            self._state = state
        return state

    def _state_for_blocks(self, blocks: list[Block]) -> _ChainState:
        if blocks is self.blocks:
            return self._ensure_state()
        return self._build_state(blocks)

    def _tx_ids(self, chain: list[Block] | None = None) -> set[str]:
        blocks = self.blocks if chain is None else chain
        return set(self._state_for_blocks(blocks).confirmed_tx_ids)

    def _balances(self, chain: list[Block] | None = None) -> dict[str, float]:
        blocks = self.blocks if chain is None else chain
        return self._state_for_blocks(blocks).balances()

    @staticmethod
    def balances_for_blocks(blocks: list[Block], block_reward: float) -> dict[str, float]:
        """Compute balances for a chain without instantiating a Blockchain."""
        raw_balances: dict[BalanceKey, float] = {}
        for block in blocks[1:]:
            _add_block_balances(raw_balances, block, block_reward)
        return {
            _key_to_address(key): round(amount, 8)
            for key, amount in raw_balances.items()
            if abs(amount) > BALANCE_EPSILON
        }

    def balances(self) -> dict[str, float]:
        return self._ensure_state().balances()

    def balance(self, address: str) -> float:
        return self._ensure_state().balance_values.get(_address_key(address), 0.0)

    def available_balance(self, address: str) -> float:
        state = self._ensure_state()
        key = _address_key(address)
        available = state.balance_values.get(key, 0.0)
        for transaction in self.pending.values():
            if transaction.sender.get_public_bytes() == key:
                available -= transaction.amount + transaction.fee_sc
        return max(0.0, round(available, 8))

    def _next_target_at(self, blocks: list[Block], next_height: int) -> int:
        last = blocks[next_height - 1]
        if (
            next_height <= self.adjustment_interval
            or (next_height - 1) % self.adjustment_interval != 0
        ):
            return last.target

        first = blocks[next_height - self.adjustment_interval]
        actual = last.timestamp - first.timestamp
        expected = self.target_block_time * (self.adjustment_interval - 1)
        ratio = 1.0 / MAX_RETARGET_FACTOR if actual <= 0 else actual / expected
        ratio = max(1.0 / MAX_RETARGET_FACTOR, min(MAX_RETARGET_FACTOR, ratio))
        return max(MIN_TARGET, min(MAX_TARGET, int(last.target * ratio)))

    def next_target(self, chain: list[Block] | None = None) -> int:
        """Return the target required for the next block."""
        blocks = self.blocks if chain is None else chain
        return self._next_target_at(blocks, len(blocks))

    def _validate_transaction_with_state(
        self,
        transaction: Transaction,
        state: _ChainState,
        pending: dict[str, Transaction] | None,
    ) -> str:
        if not isinstance(transaction, Transaction):
            raise BlockchainError("Expected a Transaction")
        if not transaction.check_validity():
            raise BlockchainError("Transaction signature is invalid")

        tx_id = transaction.tx_id
        if tx_id in state.confirmed_tx_ids:
            raise BlockchainError("Transaction is already confirmed")
        if pending is not None and tx_id in pending:
            raise BlockchainError("Transaction is already pending")

        sender_key = transaction.sender.get_public_bytes()
        available = state.balance_values.get(sender_key, 0.0)
        if pending is not None:
            if len(pending) >= MAX_MEMPOOL_TRANSACTIONS:
                raise BlockchainError("Mempool is full")
            sender_pending = 0
            for other in pending.values():
                if other.sender.get_public_bytes() == sender_key:
                    sender_pending += 1
                    available -= other.amount + other.fee_sc
            if sender_pending >= MAX_PENDING_PER_SENDER:
                raise BlockchainError("Too many pending transactions for sender")
        if transaction.amount + transaction.fee_sc > available + BALANCE_EPSILON:
            raise BlockchainError("Insufficient balance")
        return tx_id

    def validate_transaction(
        self,
        transaction: Transaction,
        *,
        chain: list[Block] | None = None,
        pending: dict[str, Transaction] | None = None,
    ) -> str:
        if not isinstance(transaction, Transaction):
            raise BlockchainError("Expected a Transaction")
        if not transaction.check_validity():
            raise BlockchainError("Transaction signature is invalid")
        blocks = self.blocks if chain is None else chain
        state = self._state_for_blocks(blocks)
        return self._validate_transaction_with_state(transaction, state, pending)

    def add_transaction(self, transaction: Transaction) -> str:
        tx_id = self.validate_transaction(transaction, pending=self.pending)
        self.pending[tx_id] = transaction
        try:
            self._persist()
        except BaseException:
            self.pending.pop(tx_id, None)
            raise
        return tx_id

    def _prune_pending(self) -> None:
        state = self._ensure_state()
        kept: dict[str, Transaction] = {}
        for transaction in self.pending.values():
            try:
                self._validate_transaction_with_state(transaction, state, kept)
            except BlockchainError:
                continue
            kept[transaction.tx_id] = transaction
        self.pending = kept

    def build_block_template(self, miner_address: str, timestamp: float | None = None) -> Block:
        if not isinstance(miner_address, str) or not is_valid_address(miner_address):
            raise BlockchainError("Invalid miner address")

        previous = self.last_block
        if timestamp is None:
            timestamp = max(time.time(), previous.timestamp + 1e-6)
        elif (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or not math.isfinite(timestamp)
        ):
            raise BlockchainError("Block timestamp must be a finite number")
        if timestamp <= previous.timestamp:
            raise BlockchainError("Block timestamp must be after the previous block")
        if timestamp > time.time() + MAX_FUTURE_BLOCK_DRIFT:
            raise BlockchainError("Block timestamp is too far in the future")

        balances = dict(self._ensure_state().balance_values)
        miner = _address_key(miner_address)
        transactions: list[Transaction] = []
        indexed = list(enumerate(self.pending.values()))
        indexed.sort(key=lambda item: (-item[1].fee_shittings, item[0]))
        for _index, transaction in indexed:
            sender = transaction.sender.get_public_bytes()
            receiver = transaction.receiver.get_public_bytes()
            amount = transaction.amount
            fee = transaction.fee_sc
            if amount + fee > balances.get(sender, 0.0) + BALANCE_EPSILON:
                continue
            balances[sender] = balances.get(sender, 0.0) - amount - fee
            balances[receiver] = balances.get(receiver, 0.0) + amount
            if fee:
                balances[miner] = balances.get(miner, 0.0) + fee
            transactions.append(transaction)
            if len(transactions) >= MAX_TRANSACTIONS_PER_BLOCK:
                break

        return Block(
            previous_hash=previous.hash_hex(),
            timestamp=timestamp,
            target=self.next_target(),
            nonce=0,
            miner=miner_address,
            transactions=transactions,
        )

    def _validate_block_header_checks(
        self, block: Block, previous: Block, expected_target: int
    ) -> None:
        if not isinstance(block, Block):
            raise BlockchainError("Expected a Block")
        try:
            block._validate_header()
        except (TypeError, ValueError) as exc:
            raise BlockchainError(str(exc)) from exc

        if block.previous_hash != previous.hash_hex():
            raise BlockchainError("Block does not link to the previous block")
        if block.timestamp <= previous.timestamp:
            raise BlockchainError("Block timestamp must be after the previous block")
        if block.timestamp > time.time() + MAX_FUTURE_BLOCK_DRIFT:
            raise BlockchainError("Block timestamp is too far in the future")
        if block.target != expected_target:
            raise BlockchainError("Block target does not match expected difficulty")
        if not is_valid_address(block.miner):
            raise BlockchainError("Invalid miner address")
        if not block.meets_target():
            raise BlockchainError("Block does not meet proof-of-work target")

    def _validate_block_transactions(self, block: Block, state: _ChainState) -> None:
        transactions = block.transactions
        if isinstance(transactions, (list, tuple)):
            preverify_transaction_signatures(transactions)
        seen_ids: set[str] = set()
        base_balances = state.balance_values
        overlay: dict[BalanceKey, float] = {}
        miner = _address_key(block.miner)

        def current_balance(key: BalanceKey) -> float:
            if key in overlay:
                return overlay[key]
            return base_balances.get(key, 0.0)

        for transaction in transactions:
            if not isinstance(transaction, Transaction):
                raise BlockchainError("Block contains an invalid transaction")
            if not transaction.check_validity():
                raise BlockchainError("Block contains a transaction with an invalid signature")
            tx_id = transaction.tx_id
            if tx_id in state.confirmed_tx_ids or tx_id in seen_ids:
                raise BlockchainError("Block contains a duplicate transaction")
            seen_ids.add(tx_id)

            sender = transaction.sender.get_public_bytes()
            receiver = transaction.receiver.get_public_bytes()
            amount = transaction.amount
            fee = transaction.fee_sc
            if amount + fee > current_balance(sender) + BALANCE_EPSILON:
                raise BlockchainError("Block contains a transaction with insufficient funds")
            overlay[sender] = current_balance(sender) - amount - fee
            overlay[receiver] = current_balance(receiver) + amount
            if fee:
                overlay[miner] = current_balance(miner) + fee

    def _validate_block_with_state(
        self, block: Block, previous: Block, expected_target: int, state: _ChainState
    ) -> None:
        self._validate_block_header_checks(block, previous, expected_target)
        self._validate_block_transactions(block, state)

    def validate_block(self, block: Block, chain: list[Block] | None = None) -> None:
        if not isinstance(block, Block):
            raise BlockchainError("Expected a Block")
        blocks = self.blocks if chain is None else chain
        if not blocks:
            raise BlockchainError("Chain is empty")
        previous = blocks[-1]
        expected_target = self._next_target_at(blocks, len(blocks))
        self._validate_block_header_checks(block, previous, expected_target)
        state = self._state_for_blocks(blocks)
        self._validate_block_transactions(block, state)

    def add_block(self, block: Block) -> str:
        if not isinstance(block, Block):
            raise BlockchainError("Expected a Block")
        block_hash = block.hash_hex()
        if self.has_block(block_hash):
            raise BlockchainError("Block is already known")
        self.validate_block(block)
        state = self._ensure_state()
        old_pending = self.pending
        self.blocks.append(block)
        token = None
        try:
            token = state.apply_block(
                block,
                len(self.blocks) - 1,
                self.block_reward,
                record_undo=True,
            )
            self.pending = dict(old_pending)
            for tx_id in block.tx_ids:
                self.pending.pop(tx_id, None)
            self._prune_pending()
            self._persist()
        except BaseException:
            if token is not None:
                state.rollback(token)
            self.blocks.pop()
            self.pending = old_pending
            raise
        return block_hash

    def _validate_chain_state(
        self, blocks: list[Block], *, reuse_prefix: bool = False
    ) -> _ChainState:
        if not blocks:
            raise BlockchainError("Chain is empty")
        if blocks[0].hash_hex() != self.blocks[0].hash_hex():
            raise BlockchainError("Genesis block does not match")

        start = 1
        if reuse_prefix:
            prefix = 1
            limit = min(len(blocks), len(self.blocks))
            while (
                prefix < limit
                and isinstance(blocks[prefix], Block)
                and blocks[prefix].hash_hex() == self.blocks[prefix].hash_hex()
            ):
                prefix += 1
            if prefix == len(self.blocks):
                state = self._ensure_state().clone()
                start = prefix
            else:
                state = self._build_state(blocks, stop=prefix)
                start = prefix
        else:
            state = self._build_state(blocks, stop=1)

        if start < len(blocks):
            pending_transactions: list[Transaction] = []
            for index in range(start, len(blocks)):
                block = blocks[index]
                if isinstance(block, Block) and isinstance(block.transactions, (list, tuple)):
                    pending_transactions.extend(block.transactions)
            preverify_transaction_signatures(pending_transactions)

        for index in range(start, len(blocks)):
            block = blocks[index]
            previous = blocks[index - 1]
            expected_target = self._next_target_at(blocks, index)
            self._validate_block_with_state(block, previous, expected_target, state)
            state.apply_block(block, index, self.block_reward)
        return state

    def validate_chain(self, blocks: list[Block]) -> None:
        if not isinstance(blocks, (list, tuple)) or not all(isinstance(b, Block) for b in blocks):
            raise BlockchainError("Expected a list of blocks")
        self._validate_chain_state(list(blocks), reuse_prefix=False)

    def replace_chain(self, blocks: list[Block]) -> bool:
        if not isinstance(blocks, (list, tuple)) or not all(isinstance(b, Block) for b in blocks):
            raise BlockchainError("Expected a list of blocks")
        if len(blocks) <= len(self.blocks):
            return False
        old_state = self._ensure_state()
        new_state = self._validate_chain_state(blocks, reuse_prefix=True)
        old_blocks = self.blocks
        old_pending = self.pending
        new_blocks = list(blocks)
        candidates = list(old_pending.values())
        for block in old_blocks[1:]:
            for transaction in block.transactions:
                if transaction.tx_id not in new_state.confirmed_tx_ids:
                    candidates.append(transaction)

        new_pending: dict[str, Transaction] = {}
        for transaction in candidates:
            try:
                tx_id = self._validate_transaction_with_state(transaction, new_state, new_pending)
            except BlockchainError:
                continue
            new_pending[tx_id] = transaction
        self.blocks = new_blocks
        self.pending = new_pending
        self._state = new_state
        try:
            self._persist()
        except BaseException:
            self.blocks = old_blocks
            self.pending = old_pending
            self._state = old_state
            raise
        return True

    def estimated_hashrate(self) -> float:
        """Estimate network hash rate (hashes/second) from recent blocks."""
        if len(self.blocks) < 3:
            return 0.0
        sample = self.blocks[1:]
        window = min(self.adjustment_interval, len(sample))
        sample = sample[-window:]
        if len(sample) < 2:
            return 0.0
        elapsed = sample[-1].timestamp - sample[0].timestamp
        if elapsed <= 0:
            return 0.0
        work = sum(expected_hashes(block.target) for block in sample[1:])
        return work / elapsed

    def info(self) -> dict[str, object]:
        last = self.last_block
        return {
            "height": self.height,
            "last_hash": last.hash_hex(),
            "difficulty": self.difficulty,
            "next_difficulty": self.next_difficulty,
            "estimated_hashrate": self.estimated_hashrate(),
            "target_block_time": self.target_block_time,
            "adjustment_interval": self.adjustment_interval,
            "block_reward": self.block_reward,
            "mempool_count": len(self.pending),
            "total_supply": round(self.height * self.block_reward, 8),
        }
