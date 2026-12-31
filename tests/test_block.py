import hashlib
import math
import unittest
from unittest import mock

from miner import MiningError, mine_block, solve_block
from node.core.block import (
    BLOCK_VERSION,
    MAX_TARGET,
    Block,
    decode_blocks,
    difficulty_from_target,
    encode_blocks,
)
from node.core.chain import MIN_TARGET, target_from_difficulty
from node.core.transaction import Transaction
from node.core.wallet import Wallet


class BlockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.miner = Wallet()
        self.sender = Wallet()
        self.receiver = Wallet()

    def make_transaction(self, amount: float = 1.5) -> Transaction:
        transaction = Transaction(self.sender, self.receiver, amount)
        transaction.sign()
        return transaction

    def make_block(self, transactions: list[Transaction] | None = None) -> Block:
        return Block(
            previous_hash="ab" * 32,
            timestamp=1234.5,
            target=MAX_TARGET // 16,
            nonce=7,
            miner=self.miner.get_address(),
            transactions=transactions or [],
        )

    def test_genesis_is_deterministic(self) -> None:
        first = Block.create_genesis(target=MAX_TARGET // 4)
        second = Block.create_genesis(target=MAX_TARGET // 4)

        self.assertEqual(first.to_bytes(), second.to_bytes())
        self.assertEqual(first.hash_hex(), second.hash_hex())
        self.assertEqual(first.timestamp, 0.0)
        self.assertEqual(first.previous_hash, "00" * 32)
        self.assertEqual(first.transactions, [])
        self.assertEqual(first.merkle_root, "00" * 32)

    def test_block_round_trip_with_transactions(self) -> None:
        transactions = [self.make_transaction(1.5), self.make_transaction(2.5)]
        block = self.make_block(transactions)

        decoded = Block.from_bytes(block.to_bytes())

        self.assertEqual(decoded.version, BLOCK_VERSION)
        self.assertEqual(decoded.previous_hash, block.previous_hash)
        self.assertEqual(decoded.timestamp, block.timestamp)
        self.assertEqual(decoded.target, block.target)
        self.assertEqual(decoded.nonce, block.nonce)
        self.assertEqual(decoded.miner, block.miner)
        self.assertEqual(decoded.merkle_root, block.merkle_root)
        self.assertEqual(decoded.tx_ids, block.tx_ids)
        self.assertEqual(decoded.hash_hex(), block.hash_hex())
        for original, restored in zip(block.transactions, decoded.transactions, strict=True):
            self.assertTrue(restored.check_validity())
            self.assertEqual(restored.to_bytes(), original.to_bytes())

    def test_merkle_root_changes_with_transactions(self) -> None:
        empty = self.make_block([])
        one = self.make_block([self.make_transaction(1)])
        two = self.make_block([self.make_transaction(1), self.make_transaction(2)])

        self.assertNotEqual(empty.merkle_root, one.merkle_root)
        self.assertNotEqual(one.merkle_root, two.merkle_root)
        self.assertEqual(len(one.merkle_root), 64)

    def test_hash_matches_sha256_of_header(self) -> None:
        block = self.make_block()
        expected = hashlib.sha256(block.header_bytes()).hexdigest()
        self.assertEqual(block.hash_hex(), expected)

    def test_mining_finds_valid_nonce(self) -> None:
        block = self.make_block()
        solved, hashes = solve_block(block)

        self.assertGreaterEqual(hashes, 1)
        self.assertTrue(solved.meets_target())
        self.assertEqual(solved.nonce, block.nonce)
        self.assertEqual(mine_block(self.make_block()).meets_target(), True)

    def test_invalid_block_fields(self) -> None:
        valid = self.make_block()
        invalid_blocks = [
            Block(previous_hash="short", timestamp=1.0, target=MAX_TARGET),
            Block(previous_hash="00" * 32, timestamp=1.0, target=0),
            Block(previous_hash="00" * 32, timestamp=1.0, target=MAX_TARGET + 1),
            Block(previous_hash="00" * 32, timestamp=math.nan, target=MAX_TARGET),
            Block(previous_hash="00" * 32, timestamp=1.0, target=MAX_TARGET, nonce=-1),
            Block(
                previous_hash="00" * 32,
                timestamp=1.0,
                target=MAX_TARGET,
                nonce=1 << 64,
            ),
            Block(previous_hash="00" * 32, timestamp=1.0, target=MAX_TARGET, version=2),
        ]
        for block in invalid_blocks:
            with self.subTest(block=block), self.assertRaises(ValueError):
                block.to_bytes()

        with self.assertRaises(ValueError):
            Block.from_bytes(b"short")
        with self.assertRaises(ValueError):
            Block.from_bytes(valid.to_bytes() + b"x")

    def test_corrupted_merkle_root_is_rejected(self) -> None:
        raw = bytearray(self.make_block().to_bytes())
        # Merkle root sits at bytes 73..105 in the fixed header.
        raw[73] ^= 0x01

        with self.assertRaises(ValueError):
            Block.from_bytes(bytes(raw))

    def test_block_list_round_trip(self) -> None:
        blocks = [
            Block.create_genesis(target=MAX_TARGET),
            self.make_block([self.make_transaction(3)]),
        ]
        encoded = encode_blocks(blocks)
        decoded = decode_blocks(encoded)

        self.assertEqual(len(decoded), 2)
        self.assertEqual([b.hash_hex() for b in decoded], [b.hash_hex() for b in blocks])

        with self.assertRaises(ValueError):
            decode_blocks(b"")
        with self.assertRaises(ValueError):
            decode_blocks(encoded + b"\x00")
        with self.assertRaises(ValueError):
            decode_blocks(encode_blocks(blocks)[:-1])

    def test_cache_invalidation_on_block_mutation(self) -> None:
        transaction = self.make_transaction(1.5)
        block = self.make_block([transaction])
        original_bytes = block.to_bytes()
        original_hash = block.hash_hex()
        original_prefix = block.pow_prefix()
        original_merkle = block.merkle_root

        block.nonce += 1
        self.assertNotEqual(block.hash_hex(), original_hash)
        self.assertNotEqual(block.to_bytes(), original_bytes)
        self.assertEqual(block.pow_prefix(), original_prefix)
        self.assertEqual(block.merkle_root, original_merkle)
        self.assertEqual(
            block.hash_hex(),
            hashlib.sha256(block.header_bytes()).hexdigest(),
        )

        block.previous_hash = "cd" * 32
        self.assertNotEqual(block.pow_prefix(), original_prefix)
        self.assertNotEqual(block.to_bytes(), original_bytes)
        self.assertEqual(
            block.hash_hex(),
            hashlib.sha256(block.header_bytes()).hexdigest(),
        )

        replacement = self.make_transaction(2.5)
        block.transactions = [replacement]
        self.assertNotEqual(block.merkle_root, original_merkle)
        self.assertEqual(block.tx_ids, [replacement.tx_id])
        decoded = Block.from_bytes(block.to_bytes())
        self.assertEqual(decoded.merkle_root, block.merkle_root)

    def test_difficulty_helpers(self) -> None:
        self.assertEqual(difficulty_from_target(MAX_TARGET), 1.0)
        self.assertAlmostEqual(difficulty_from_target(MAX_TARGET // 4), 4.0, places=6)
        self.assertEqual(target_from_difficulty(1.0), MAX_TARGET)
        self.assertEqual(target_from_difficulty(1e30), MIN_TARGET)
        self.assertEqual(target_from_difficulty(4.0), int(MAX_TARGET / 4))

        with self.assertRaises(ValueError):
            difficulty_from_target(0)
        with self.assertRaises(ValueError):
            target_from_difficulty(0)
        with self.assertRaises(ValueError):
            target_from_difficulty(math.nan)
        with self.assertRaises(TypeError):
            target_from_difficulty(True)

    def test_solve_block_exhaustion(self) -> None:
        block = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=1,
            miner=self.miner.get_address(),
        )
        with self.assertRaises(ValueError):
            solve_block(self.make_block(), start_nonce=-1)
        with self.assertRaises(ValueError):
            solve_block(block, start_nonce=1 << 64)
        with (
            mock.patch.object(Block, "digest_for_prefix", return_value=b"\xff" * 32),
            self.assertRaises(MiningError),
        ):
            solve_block(block, start_nonce=(1 << 64) - 1)


if __name__ == "__main__":
    unittest.main()
