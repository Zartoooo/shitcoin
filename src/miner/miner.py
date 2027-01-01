"""Proof-of-work miner that requests templates and submits blocks to a node."""

import hashlib
import math
import multiprocessing
import os
import ssl
import struct
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass

from node.core.address import is_valid_address
from node.core.block import Block
from node.core.wallet import Wallet
from node.network.server import DEFAULT_PORT
from node.network.tor import parse_socks_proxy
from testnode.client import DEFAULT_HOST, NodeTestClient

MAX_NONCE = 0xFFFFFFFFFFFFFFFF
HASH_CHECK_INTERVAL = 4096
FAST_PATH_HASHES = 2048
HASH_BATCH = 50_000
_UINT64 = struct.Struct("!Q")


class MiningError(RuntimeError):
    """Raised when mining cannot find a valid nonce."""


def _solve_chunk(
    block: Block,
    start_nonce: int,
    deadline: float,
    *,
    max_hashes: int | None = None,
) -> tuple[bool, int, int]:
    """Search nonces until a solution, *deadline* or *max_hashes* limit is reached.

    Returns ``(solved, hashes, next_nonce)``.
    """
    prefix = block.pow_prefix()
    base_hasher = hashlib.sha256(prefix)
    target_bytes = block.target.to_bytes(32, "big")
    nonce = start_nonce
    hashes = 0
    while nonce <= MAX_NONCE and (max_hashes is None or hashes < max_hashes):
        if hashes % HASH_CHECK_INTERVAL == 0 and time.monotonic() >= deadline:
            break
        hasher = base_hasher.copy()
        hasher.update(_UINT64.pack(nonce))
        digest = hasher.digest()
        hashes += 1
        if digest <= target_bytes:
            block.nonce = nonce
            return True, hashes, nonce + 1
        nonce += 1
    return False, hashes, nonce


def _solve_range_worker(
    prefix: bytes,
    target_bytes: bytes,
    start_nonce: int,
    count: int,
) -> tuple[int | None, int]:
    """Search a contiguous nonce range in a worker process."""
    base_hasher = hashlib.sha256(prefix)
    nonce = start_nonce
    hashes = 0
    while hashes < count and nonce <= MAX_NONCE:
        hasher = base_hasher.copy()
        hasher.update(_UINT64.pack(nonce))
        digest = hasher.digest()
        hashes += 1
        if digest <= target_bytes:
            return nonce, hashes
        nonce += 1
    return None, hashes


def _submit_batches(
    executor: ProcessPoolExecutor,
    in_flight: dict,
    prefix: bytes,
    target_bytes: bytes,
    next_range: int,
    workers: int,
) -> int:
    """Queue nonce batches up to *workers* in flight and return the next range start."""
    while len(in_flight) < workers and next_range <= MAX_NONCE:
        count = min(HASH_BATCH, MAX_NONCE - next_range + 1)
        future = executor.submit(
            _solve_range_worker,
            prefix,
            target_bytes,
            next_range,
            count,
        )
        in_flight[future] = count
        next_range += count
    return next_range


def _work_changed(current: Block, fresh: Block) -> bool:
    """Return True when *fresh* has a new tip or a different transaction set."""
    return (
        current.previous_hash != fresh.previous_hash
        or current.target != fresh.target
        or current.miner != fresh.miner
        or current.tx_ids != fresh.tx_ids
    )


def solve_block(block: Block, *, start_nonce: int = 0) -> tuple[Block, int]:
    """Search nonces until *block* meets its proof-of-work target.

    Returns the solved block and the number of hashes attempted.
    """
    if isinstance(start_nonce, bool) or not isinstance(start_nonce, int):
        raise TypeError("start_nonce must be an integer")
    if not 0 <= start_nonce <= MAX_NONCE:
        raise ValueError("start_nonce is out of range")

    prefix = block.pow_prefix()
    base_hasher = hashlib.sha256(prefix)
    target_bytes = block.target.to_bytes(32, "big")
    nonce = start_nonce
    hashes = 0
    while nonce <= MAX_NONCE:
        hasher = base_hasher.copy()
        hasher.update(_UINT64.pack(nonce))
        digest = hasher.digest()
        hashes += 1
        if digest <= target_bytes:
            block.nonce = nonce
            return block, hashes
        nonce += 1
    raise MiningError("Nonce space exhausted without finding a valid block")


def mine_block(block: Block, *, start_nonce: int = 0) -> Block:
    """Solve *block* in place and return it."""
    solved, _ = solve_block(block, start_nonce=start_nonce)
    return solved


@dataclass
class MiningResult:
    block: Block
    hashes: int
    elapsed: float
    accepted: bool
    message: str

    @property
    def hashrate(self) -> float:
        if self.elapsed <= 0:
            return 0.0
        return self.hashes / self.elapsed


class Miner:
    """Fetches work from a node, solves the PoW and submits the block."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        address: Wallet | str | None = None,
        *,
        timeout: float = 5.0,
        refresh_interval: float = 2.0,
        workers: int | None = None,
        ssl_context: ssl.SSLContext | None = None,
        socks_proxy: object | None = None,
    ) -> None:
        if (
            isinstance(refresh_interval, bool)
            or not isinstance(refresh_interval, (int, float))
            or not math.isfinite(refresh_interval)
            or refresh_interval <= 0
        ):
            raise ValueError("refresh_interval must be a positive finite number")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number")
        if workers is None:
            workers = os.cpu_count() or 1
        if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
            raise ValueError("workers must be a positive integer")
        if address is None:
            wallet = Wallet()
            address = wallet.get_address()
        elif isinstance(address, Wallet):
            address = address.get_address()
        if not isinstance(address, str) or not is_valid_address(address):
            raise ValueError("Invalid miner address")

        self.host = host
        self.port = port
        self.address = address
        self.timeout = timeout
        self.refresh_interval = float(refresh_interval)
        self.workers = workers
        self.ssl_context = ssl_context
        self.socks_proxy = parse_socks_proxy(socks_proxy) if socks_proxy is not None else None

    def _client(self) -> NodeTestClient:
        return NodeTestClient(
            self.host,
            self.port,
            timeout=self.timeout,
            ssl_context=self.ssl_context,
            socks_proxy=self.socks_proxy,
        )

    def fetch_work(self) -> Block:
        with self._client() as client:
            return client.get_work(self.address)

    def submit_block(self, block: Block) -> tuple[bool, str]:
        with self._client() as client:
            return client.submit_block(block)

    def _finish_result(self, block: Block, started: float, total_hashes: int) -> MiningResult:
        elapsed = max(time.monotonic() - started, 1e-9)
        accepted, message = self.submit_block(block)
        return MiningResult(
            block=block,
            hashes=total_hashes,
            elapsed=elapsed,
            accepted=accepted,
            message=message,
        )

    def _mine_single(self, block: Block, started: float) -> MiningResult:
        total_hashes = 0
        nonce = 0
        while True:
            deadline = time.monotonic() + self.refresh_interval
            solved, hashes, next_nonce = _solve_chunk(block, nonce, deadline)
            total_hashes += hashes
            if solved:
                return self._finish_result(block, started, total_hashes)
            if next_nonce > MAX_NONCE:
                raise MiningError("Nonce space exhausted without finding a valid block")
            nonce = next_nonce
            try:
                fresh = self.fetch_work()
            except OSError, ValueError, ConnectionError:
                continue
            if _work_changed(block, fresh):
                block = fresh
                nonce = 0

    def _mine_parallel(self, block: Block, started: float) -> MiningResult:
        total_hashes = 0
        solved, hashes, next_nonce = _solve_chunk(
            block,
            0,
            float("inf"),
            max_hashes=FAST_PATH_HASHES,
        )
        total_hashes += hashes
        while True:
            if solved:
                return self._finish_result(block, started, total_hashes)

            prefix = block.pow_prefix()
            target_bytes = block.target.to_bytes(32, "big")
            next_range = next_nonce
            in_flight: dict = {}
            solution_nonce: int | None = None
            changed_block: Block | None = None
            refresh_at = time.monotonic() + self.refresh_interval
            executor = ProcessPoolExecutor(
                max_workers=self.workers,
                mp_context=multiprocessing.get_context("spawn"),
            )
            try:
                next_range = _submit_batches(
                    executor,
                    in_flight,
                    prefix,
                    target_bytes,
                    next_range,
                    self.workers,
                )
                while in_flight:
                    timeout = max(0.0, refresh_at - time.monotonic())
                    done, _ = wait(
                        in_flight,
                        timeout=timeout,
                        return_when=FIRST_COMPLETED,
                    )
                    if not done:
                        try:
                            fresh = self.fetch_work()
                        except OSError, ValueError, ConnectionError:
                            refresh_at = time.monotonic() + self.refresh_interval
                            continue
                        if _work_changed(block, fresh):
                            changed_block = fresh
                            break
                        refresh_at = time.monotonic() + self.refresh_interval
                        continue

                    for future in done:
                        in_flight.pop(future, None)
                        found, hashes_done = future.result()
                        total_hashes += hashes_done
                        if found is not None:
                            solution_nonce = found
                    if solution_nonce is not None:
                        break
                    if next_range > MAX_NONCE and not in_flight:
                        raise MiningError("Nonce space exhausted without finding a valid block")
                    next_range = _submit_batches(
                        executor,
                        in_flight,
                        prefix,
                        target_bytes,
                        next_range,
                        self.workers,
                    )
            finally:
                executor.shutdown(wait=True, cancel_futures=True)

            if solution_nonce is not None:
                block.nonce = solution_nonce
                return self._finish_result(block, started, total_hashes)
            if changed_block is not None:
                block = changed_block
                solved, hashes, next_nonce = _solve_chunk(
                    block,
                    0,
                    float("inf"),
                    max_hashes=FAST_PATH_HASHES,
                )
                total_hashes += hashes

    def mine_once(self) -> MiningResult:
        block = self.fetch_work()
        started = time.monotonic()
        if self.workers <= 1:
            return self._mine_single(block, started)
        return self._mine_parallel(block, started)

    def run(self, max_blocks: int | None = None, on_result=None) -> int:
        if max_blocks is not None and max_blocks < 0:
            raise ValueError("max_blocks must be non-negative")
        mined = 0
        while max_blocks is None or mined < max_blocks:
            result = self.mine_once()
            if on_result is not None:
                on_result(result)
            if result.accepted:
                mined += 1
        return mined


def format_result(result: MiningResult) -> str:
    status = "accepted" if result.accepted else f"rejected: {result.message}"
    return (
        f"[+] Block {result.block.hash_hex()[:12]} "
        f"txs={len(result.block.transactions)} nonce={result.block.nonce} "
        f"hashes={result.hashes} time={result.elapsed:.2f}s "
        f"rate={result.hashrate:.0f} H/s difficulty={result.block.difficulty:.2f} "
        f"-> {status}"
    )
