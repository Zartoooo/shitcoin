import json
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from miner import mine_block
from node.core import chain as chain_module
from node.core import transaction as transaction_module
from node.core.block import (
    MAX_TARGET,
    Block,
    decode_blocks,
    difficulty_from_target,
    encode_blocks,
)
from node.core.chain import Blockchain, BlockchainError, expected_hashes
from node.core.transaction import Transaction
from node.core.wallet import Wallet


def mine_next(chain: Blockchain, miner: Wallet, timestamp: float | None = None) -> str:
    block = chain.build_block_template(miner.get_address(), timestamp=timestamp)
    mine_block(block)
    return chain.add_block(block)


class BlockchainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.miner = Wallet()
        self.other_miner = Wallet()
        self.sender = Wallet()
        self.receiver = Wallet()

    def make_chain(self, **overrides) -> Blockchain:
        options = {
            "target_block_time": 10.0,
            "adjustment_interval": 3,
            "initial_difficulty": 1.0,
            "block_reward": 50.0,
        }
        options.update(overrides)
        return Blockchain(**options)

    def signed_tx(self, sender: Wallet, receiver: Wallet, amount: float) -> Transaction:
        transaction = Transaction(sender, receiver, amount)
        transaction.sign()
        return transaction

    def test_invalid_constructor_options(self) -> None:
        for kwargs in (
            {"target_block_time": 0},
            {"adjustment_interval": 1},
            {"initial_difficulty": 0},
            {"block_reward": -1},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Blockchain(**kwargs)

    def test_genesis_and_block_rewards(self) -> None:
        chain = self.make_chain()

        self.assertEqual(chain.height, 0)
        self.assertEqual(chain.difficulty, 1.0)
        self.assertEqual(chain.balances(), {})
        self.assertEqual(chain.info()["total_supply"], 0.0)

        block_hash = mine_next(chain, self.miner, timestamp=1.0)
        self.assertEqual(len(block_hash), 64)
        self.assertEqual(chain.height, 1)
        self.assertEqual(chain.balance(self.miner.get_address()), 50.0)
        self.assertEqual(chain.info()["total_supply"], 50.0)

    def test_mempool_transactions_and_balance_accounting(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)

        tx1 = self.signed_tx(self.sender, self.receiver, 30.0)
        tx1_id = chain.add_transaction(tx1)
        self.assertEqual(tx1_id, tx1.tx_id)
        self.assertEqual(chain.available_balance(self.sender.get_address()), 20.0)

        with self.assertRaises(BlockchainError):
            chain.add_transaction(tx1)

        with self.assertRaises(BlockchainError):
            chain.add_transaction(self.signed_tx(self.sender, self.receiver, 25.0))

        tx2 = self.signed_tx(self.sender, self.other_miner, 20.0)
        chain.add_transaction(tx2)
        self.assertEqual(chain.available_balance(self.sender.get_address()), 0.0)

        with self.assertRaises(BlockchainError):
            chain.add_transaction(self.signed_tx(self.sender, self.receiver, 1.0))

        template = chain.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        self.assertEqual(template.tx_ids, [tx1.tx_id, tx2.tx_id])
        mine_block(template)
        chain.add_block(template)

        self.assertEqual(chain.pending, {})
        self.assertEqual(chain.balance(self.sender.get_address()), 0.0)
        self.assertEqual(chain.balance(self.receiver.get_address()), 30.0)
        self.assertEqual(chain.balance(self.other_miner.get_address()), 70.0)

        with self.assertRaises(BlockchainError):
            chain.add_transaction(tx1)

    def test_legacy_prefixed_address_normalizes_to_canonical_balance(self) -> None:
        chain = self.make_chain()
        legacy_miner = "sc1" + self.miner.get_address()
        block = chain.build_block_template(legacy_miner, timestamp=1.0)
        mine_block(block)
        chain.add_block(block)
        self.assertEqual(block.miner, legacy_miner)
        self.assertEqual(chain.balance(self.miner.get_address()), 50.0)
        self.assertEqual(chain.balance(legacy_miner), 50.0)
        self.assertEqual(
            chain.balances(),
            Blockchain.balances_for_blocks(chain.blocks, chain.block_reward),
        )
        self.assertIn(self.miner.get_address(), chain.balances())
        self.assertNotIn(legacy_miner, chain.balances())

    def test_priority_fee_accounting_and_miner_credit(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)
        fee_shittings = 25
        fee_sc = fee_shittings / transaction_module.SHITTINGS_PER_SC
        tx = Transaction(self.sender, self.receiver, 10.0, fee_shittings)
        tx.sign()
        chain.add_transaction(tx)

        self.assertAlmostEqual(
            chain.available_balance(self.sender.get_address()),
            50.0 - 10.0 - fee_sc,
        )
        template = chain.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        self.assertEqual(template.tx_ids, [tx.tx_id])
        mine_block(template)
        chain.add_block(template)

        self.assertAlmostEqual(chain.balance(self.sender.get_address()), 50.0 - 10.0 - fee_sc)
        self.assertEqual(chain.balance(self.receiver.get_address()), 10.0)
        self.assertAlmostEqual(
            chain.balance(self.other_miner.get_address()),
            50.0 + fee_sc,
        )
        self.assertEqual(
            chain.balances(),
            Blockchain.balances_for_blocks(chain.blocks, chain.block_reward),
        )

    def test_insufficient_balance_includes_priority_fee(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)

        too_expensive = Transaction(self.sender, self.receiver, 50.0, 1)
        too_expensive.sign()
        with self.assertRaisesRegex(BlockchainError, "Insufficient balance"):
            chain.add_transaction(too_expensive)

        block = Block(
            previous_hash=chain.last_block.hash_hex(),
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=[too_expensive],
        )
        mine_block(block)
        with self.assertRaisesRegex(BlockchainError, "insufficient funds"):
            chain.validate_block(block)

        exact = Transaction(self.sender, self.receiver, 50.0 - 1e-7, 1)
        exact.sign()
        chain.add_transaction(exact)
        self.assertEqual(chain.available_balance(self.sender.get_address()), 0.0)

        pending_too_expensive = Transaction(self.sender, self.receiver, 1.0, 1)
        pending_too_expensive.sign()
        with self.assertRaisesRegex(BlockchainError, "Insufficient balance"):
            chain.add_transaction(pending_too_expensive)

    def test_mempool_orders_by_priority_fee_and_includes_highest_first(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)

        low = Transaction(self.sender, self.receiver, 1.0, 0)
        high_a = Transaction(self.sender, self.other_miner, 1.0, 100)
        high_b = Transaction(self.sender, self.receiver, 1.0, 100)
        mid = Transaction(self.sender, self.other_miner, 1.0, 50)
        for transaction in (low, high_a, high_b, mid):
            transaction.sign()
            chain.add_transaction(transaction)

        expected = [high_a.tx_id, high_b.tx_id, mid.tx_id, low.tx_id]
        self.assertEqual([tx.tx_id for tx in chain.pending_transactions()], expected)
        template = chain.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        self.assertEqual(template.tx_ids, expected)

    def test_priority_fee_persistence_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chain.dat"
            chain = self.make_chain(storage_path=path)
            mine_next(chain, self.sender, timestamp=1.0)
            tx = Transaction(self.sender, self.receiver, 10.0, 40)
            tx.sign()
            chain.add_transaction(tx)

            loaded = Blockchain.load(path)
            self.assertEqual(loaded.pending[tx.tx_id].fee_shittings, 40)
            self.assertAlmostEqual(
                loaded.available_balance(self.sender.get_address()),
                50.0 - 10.0 - 40 / transaction_module.SHITTINGS_PER_SC,
            )
            block = loaded.build_block_template(self.other_miner.get_address(), timestamp=2.0)
            mine_block(block)
            loaded.add_block(block)

            reloaded = Blockchain.load(path)
            self.assertAlmostEqual(
                reloaded.balance(self.sender.get_address()),
                50.0 - 10.0 - 40 / transaction_module.SHITTINGS_PER_SC,
            )
            self.assertAlmostEqual(
                reloaded.balance(self.other_miner.get_address()),
                50.0 + 40 / transaction_module.SHITTINGS_PER_SC,
            )

    def test_replace_chain_recovers_orphaned_fee_transaction(self) -> None:
        chain_a = self.make_chain()
        mine_next(chain_a, self.sender, timestamp=1.0)
        tx = Transaction(self.sender, self.receiver, 10.0, 30)
        tx.sign()
        chain_a.add_transaction(tx)
        block2 = chain_a.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        mine_block(block2)
        chain_a.add_block(block2)

        chain_b = self.make_chain()
        mine_next(chain_b, self.sender, timestamp=1.0)
        mine_next(chain_b, self.other_miner, timestamp=2.0)
        mine_next(chain_b, self.other_miner, timestamp=3.0)
        self.assertTrue(chain_a.replace_chain(chain_b.blocks))
        self.assertEqual(list(chain_a.pending), [tx.tx_id])
        self.assertAlmostEqual(
            chain_a.available_balance(self.sender.get_address()),
            50.0 - 10.0 - 30 / transaction_module.SHITTINGS_PER_SC,
        )

    def test_pending_transaction_is_pruned_when_balance_is_spent(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)

        pending_tx = self.signed_tx(self.sender, self.receiver, 40.0)
        chain.add_transaction(pending_tx)

        external_tx = self.signed_tx(self.sender, self.other_miner, 30.0)
        block = Block(
            previous_hash=chain.last_block.hash_hex(),
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=[external_tx],
        )
        mine_block(block)
        chain.add_block(block)

        self.assertEqual(chain.pending, {})
        self.assertEqual(chain.balance(self.sender.get_address()), 20.0)
        self.assertEqual(chain.balance(self.receiver.get_address()), 0.0)
        self.assertEqual(chain.balance(self.other_miner.get_address()), 80.0)

    def test_block_validation_errors(self) -> None:
        chain = self.make_chain()
        genesis = chain.last_block
        template = chain.build_block_template(self.miner.get_address(), timestamp=1.0)
        target = template.target

        wrong_previous = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=target,
            miner=self.miner.get_address(),
        )
        wrong_timestamp = Block(
            previous_hash=genesis.hash_hex(),
            timestamp=0.0,
            target=target,
            miner=self.miner.get_address(),
        )
        wrong_target = Block(
            previous_hash=genesis.hash_hex(),
            timestamp=1.0,
            target=target // 2,
            miner=self.miner.get_address(),
        )
        bad_miner = Block(
            previous_hash=genesis.hash_hex(),
            timestamp=1.0,
            target=target,
            miner="not-an-address",
        )
        cases = [
            (wrong_previous, "previous"),
            (wrong_timestamp, "timestamp"),
            (wrong_target, "target"),
            (bad_miner, "miner"),
        ]
        for block, message in cases:
            with self.subTest(message=message):
                mine_block(block)
                with self.assertRaisesRegex(BlockchainError, message):
                    chain.validate_block(block)

        block = chain.build_block_template(self.miner.get_address(), timestamp=1.0)
        mine_block(block)
        chain.add_block(block)
        with self.assertRaisesRegex(BlockchainError, "already known"):
            chain.add_block(block)

    def test_block_must_meet_proof_of_work(self) -> None:
        genesis = Block.create_genesis(target=1 << 240, miner="genesis")
        chain = Blockchain(genesis=genesis)
        block = Block(
            previous_hash=genesis.hash_hex(),
            timestamp=1.0,
            target=genesis.target,
            miner=self.miner.get_address(),
        )
        while block.meets_target():
            block.nonce += 1

        with self.assertRaisesRegex(BlockchainError, "proof-of-work"):
            chain.validate_block(block)

    def test_block_transaction_validation(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)

        tx = self.signed_tx(self.sender, self.receiver, 5.0)
        previous_hash = chain.last_block.hash_hex()

        duplicate_block = Block(
            previous_hash=previous_hash,
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=[tx, tx],
        )
        mine_block(duplicate_block)
        with self.assertRaisesRegex(BlockchainError, "duplicate"):
            chain.validate_block(duplicate_block)

        poor_sender = Wallet()
        unfunded_tx = self.signed_tx(poor_sender, self.receiver, 1.0)
        unfunded_block = Block(
            previous_hash=previous_hash,
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=[unfunded_tx],
        )
        mine_block(unfunded_block)
        with self.assertRaisesRegex(BlockchainError, "insufficient"):
            chain.validate_block(unfunded_block)

        unsigned_tx = Transaction(self.sender, self.receiver, 1.0)
        unsigned_block = Block(
            previous_hash=previous_hash,
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=[unsigned_tx],
        )
        mine_block(unsigned_block)
        with self.assertRaisesRegex(BlockchainError, "invalid signature"):
            chain.validate_block(unsigned_block)

        template = chain.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        mine_block(template)
        chain.add_block(template)
        with self.assertRaisesRegex(BlockchainError, "signature"):
            chain.add_transaction(unsigned_tx)

    def test_difficulty_retargets_only_at_window_boundary(self) -> None:
        chain = self.make_chain()
        initial_target = chain.next_target()

        mine_next(chain, self.miner, timestamp=1.0)
        self.assertEqual(chain.next_target(), initial_target)
        mine_next(chain, self.miner, timestamp=2.0)
        self.assertEqual(chain.next_target(), initial_target)
        mine_next(chain, self.miner, timestamp=3.0)
        self.assertLess(chain.next_target(), initial_target)

    def test_difficulty_increases_when_blocks_are_fast(self) -> None:
        chain = self.make_chain()
        initial_target = chain.next_target()
        for timestamp in (1.0, 1.1, 1.2):
            mine_next(chain, self.miner, timestamp=timestamp)

        expected_target = int(initial_target * 0.25)
        self.assertEqual(chain.next_target(), expected_target)
        self.assertAlmostEqual(chain.next_difficulty, 4.0, places=5)

    def test_difficulty_decreases_and_clamps_when_blocks_are_slow(self) -> None:
        chain = self.make_chain(initial_difficulty=8.0)
        initial_target = chain.next_target()
        for timestamp in (1.0, 1001.0, 2001.0):
            mine_next(chain, self.miner, timestamp=timestamp)

        expected_target = int(initial_target * 4.0)
        self.assertEqual(chain.next_target(), expected_target)
        self.assertAlmostEqual(chain.next_difficulty, 2.0, places=5)

        steady = self.make_chain(initial_difficulty=4.0)
        steady_initial = steady.next_target()
        for timestamp in (1.0, 11.0, 21.0):
            mine_next(steady, self.miner, timestamp=timestamp)
        self.assertEqual(steady.next_target(), steady_initial)

    def test_estimated_hashrate_and_info(self) -> None:
        chain = self.make_chain(initial_difficulty=4.0)
        for timestamp in (1.0, 11.0, 21.0):
            mine_next(chain, self.miner, timestamp=timestamp)

        target = chain.blocks[1].target
        expected_work = 2 * expected_hashes(target)
        self.assertAlmostEqual(
            chain.estimated_hashrate(),
            expected_work / 20.0,
            delta=expected_work * 1e-6,
        )

        info = chain.info()
        self.assertEqual(info["height"], 3)
        self.assertEqual(info["last_hash"], chain.last_block.hash_hex())
        self.assertEqual(info["difficulty"], chain.difficulty)
        self.assertEqual(info["next_difficulty"], chain.next_difficulty)
        self.assertEqual(info["target_block_time"], 10.0)
        self.assertEqual(info["adjustment_interval"], 3)
        self.assertEqual(info["block_reward"], 50.0)
        self.assertEqual(info["mempool_count"], 0)
        self.assertEqual(info["total_supply"], 150.0)

        tx = self.signed_tx(self.miner, self.receiver, 1.0)
        chain.add_transaction(tx)
        self.assertEqual(chain.info()["mempool_count"], 1)

    def test_estimated_hashrate_needs_multiple_blocks(self) -> None:
        chain = self.make_chain()
        self.assertEqual(chain.estimated_hashrate(), 0.0)
        mine_next(chain, self.miner, timestamp=1.0)
        self.assertEqual(chain.estimated_hashrate(), 0.0)
        mine_next(chain, self.miner, timestamp=2.0)
        self.assertGreater(chain.estimated_hashrate(), 0.0)

    def test_replace_chain_with_longer_valid_chain(self) -> None:
        chain_a = self.make_chain()
        chain_b = self.make_chain()
        self.assertEqual(chain_a.last_block.hash_hex(), chain_b.last_block.hash_hex())

        for timestamp in (1.0, 2.0, 3.0):
            mine_next(chain_a, self.miner, timestamp=timestamp)
        mine_next(chain_b, self.other_miner, timestamp=1.0)

        self.assertFalse(chain_a.replace_chain(chain_b.blocks))
        self.assertFalse(chain_b.replace_chain(chain_b.blocks))
        self.assertTrue(chain_b.replace_chain(chain_a.blocks))
        self.assertEqual(chain_b.height, 3)
        self.assertEqual(chain_b.last_block.hash_hex(), chain_a.last_block.hash_hex())

        invalid_chain = self.make_chain()
        for timestamp in (1.0, 2.0, 3.0, 4.0):
            mine_next(invalid_chain, self.other_miner, timestamp=timestamp)
        invalid_chain.blocks[-1].previous_hash = "11" * 32
        with self.assertRaises(BlockchainError):
            chain_b.replace_chain(invalid_chain.blocks)

    def test_validate_chain_rejects_bad_genesis(self) -> None:
        chain = self.make_chain()
        other_genesis = Block.create_genesis(target=MAX_TARGET, miner="other")

        with self.assertRaisesRegex(BlockchainError, "Genesis"):
            chain.validate_chain([other_genesis])

    def test_difficulty_from_target_matches_chain(self) -> None:
        chain = self.make_chain(initial_difficulty=4.0)
        self.assertEqual(chain.difficulty, difficulty_from_target(chain.last_block.target))

    def state_metadata(self, chain: Blockchain) -> dict[str, object]:
        return {
            "version": chain_module.STATE_VERSION,
            "target_block_time": chain.target_block_time,
            "adjustment_interval": chain.adjustment_interval,
            "block_reward": chain.block_reward,
            "genesis_target": chain.blocks[0].target,
        }

    def write_state(
        self,
        path: Path,
        metadata: object,
        blocks: list[Block] | bytes,
        transactions: list[Transaction] | bytes = b"",
    ) -> None:
        header = metadata if isinstance(metadata, bytes) else json.dumps(metadata).encode()
        block_data = blocks if isinstance(blocks, bytes) else encode_blocks(blocks)
        tx_data = (
            transactions
            if isinstance(transactions, bytes)
            else chain_module._encode_transaction_list(transactions)
            if transactions
            else struct.pack("!I", 0)
        )
        payload = bytearray(chain_module.STATE_MAGIC)
        for section in (header, block_data, tx_data):
            payload.extend(struct.pack("!I", len(section)))
            payload.extend(section)
        path.write_bytes(bytes(payload))

    def test_save_and_load_roundtrip_with_pending_transactions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chain.dat"
            chain = self.make_chain(storage_path=path)
            mine_next(chain, self.sender, timestamp=1.0)
            mine_next(chain, self.sender, timestamp=2.0)
            tx1 = self.signed_tx(self.sender, self.receiver, 10.0)
            tx2 = self.signed_tx(self.sender, self.other_miner, 20.0)
            chain.add_transaction(tx1)
            chain.add_transaction(tx2)
            self.assertTrue(path.exists())

            loaded = Blockchain.load(path)
            self.assertEqual(loaded.height, 2)
            self.assertEqual(loaded.target_block_time, chain.target_block_time)
            self.assertEqual(loaded.adjustment_interval, chain.adjustment_interval)
            self.assertEqual(loaded.block_reward, chain.block_reward)
            self.assertEqual(loaded.storage_path, path)
            self.assertEqual(
                [block.hash_hex() for block in loaded.blocks],
                [block.hash_hex() for block in chain.blocks],
            )
            self.assertEqual(list(loaded.pending), [tx1.tx_id, tx2.tx_id])
            self.assertEqual(loaded.balances(), chain.balances())
            self.assertEqual(loaded.available_balance(self.sender.get_address()), 70.0)

            mine_next(loaded, self.other_miner, timestamp=3.0)
            self.assertEqual(loaded.pending, {})
            self.assertEqual(loaded.height, 3)
            reloaded = Blockchain.load(path)
            self.assertEqual(reloaded.height, 3)
            self.assertEqual(reloaded.last_block.hash_hex(), loaded.last_block.hash_hex())
            self.assertEqual(reloaded.pending, {})
            self.assertEqual(reloaded.balance(self.receiver.get_address()), 10.0)
            self.assertEqual(reloaded.balance(self.other_miner.get_address()), 70.0)

    def test_save_requires_storage_path_and_accepts_explicit_path(self) -> None:
        chain = self.make_chain()
        with self.assertRaises(ValueError):
            chain.save()
        with tempfile.TemporaryDirectory() as tmp:
            explicit = Path(tmp) / "nested" / "explicit.dat"
            saved = chain.save(explicit)
            self.assertEqual(saved, explicit)
            self.assertTrue(explicit.exists())
            self.assertEqual(
                Blockchain.load(explicit).last_block.hash_hex(), chain.last_block.hash_hex()
            )

    def test_load_rejects_corrupt_or_invalid_state(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.miner, timestamp=1.0)
        valid_metadata = self.state_metadata(chain)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            valid_path = directory / "valid.dat"
            chain.save(valid_path)
            valid_bytes = valid_path.read_bytes()
            self.assertEqual(Blockchain.load(valid_path).height, 1)

            corrupt_files = {
                "empty": b"",
                "wrong magic": b"BADMAGIC" + valid_bytes[len(chain_module.STATE_MAGIC) :],
                "truncated header": valid_bytes[:10],
                "truncated body": valid_bytes[:-5],
                "trailing": valid_bytes + b"x",
            }
            for label, data in corrupt_files.items():
                path = directory / f"{label}.dat"
                path.write_bytes(data)
                with (
                    self.subTest(case=label),
                    self.assertRaises(BlockchainError),
                ):
                    Blockchain.load(path)

            path = directory / "bad.dat"

            def check_invalid(label: str, metadata, blocks, transactions=b"") -> None:
                self.write_state(path, metadata, blocks, transactions)
                with (
                    self.subTest(case=label),
                    self.assertRaises(BlockchainError) as ctx,
                ):
                    Blockchain.load(path)
                self.assertIsInstance(ctx.exception, BlockchainError)

            check_invalid("bad metadata json", b"{bad", chain.blocks)
            check_invalid("metadata list", [], chain.blocks)
            check_invalid("wrong version", {**valid_metadata, "version": 2}, chain.blocks)
            missing_reward = dict(valid_metadata)
            missing_reward.pop("block_reward")
            check_invalid("missing field", missing_reward, chain.blocks)
            check_invalid(
                "bad genesis target",
                {**valid_metadata, "genesis_target": 0},
                chain.blocks,
            )
            check_invalid(
                "bool genesis target",
                {**valid_metadata, "genesis_target": True},
                chain.blocks,
            )
            check_invalid(
                "wrong block target",
                {**valid_metadata, "genesis_target": chain.blocks[0].target // 2},
                chain.blocks,
            )
            check_invalid("invalid block bytes", valid_metadata, b"garbage")
            check_invalid("empty blocks", valid_metadata, [])
            bad_block = chain.last_block
            bad_block.previous_hash = "11" * 32
            check_invalid("invalid block chain", valid_metadata, chain.blocks)
            bad_block.previous_hash = chain.blocks[0].hash_hex()

            unfunded = self.signed_tx(Wallet(), self.receiver, 1.0)
            check_invalid("invalid pending transaction", valid_metadata, chain.blocks, [unfunded])
            unsigned = Transaction(self.miner, self.receiver, 1.0)
            unsigned.signature = None
            check_invalid("unsigned pending", valid_metadata, chain.blocks, [unsigned])
            check_invalid(
                "combined count too large",
                valid_metadata,
                chain.blocks,
                struct.pack("!I", chain_module.MAX_STATE_ITEMS + 1),
            )

    def test_persistence_failure_rolls_back_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.run_persistence_failure_rollback(Path(tmp) / "chain.dat")

    def run_persistence_failure_rollback(self, storage_path: Path) -> None:
        chain = self.make_chain(storage_path=storage_path)
        mine_next(chain, self.sender, timestamp=1.0)
        tx = self.signed_tx(self.sender, self.receiver, 10.0)

        with (
            mock.patch.object(chain, "save", side_effect=OSError("disk full")),
            self.assertRaises(OSError),
        ):
            chain.add_transaction(tx)
        self.assertEqual(chain.pending, {})
        self.assertEqual(chain.available_balance(self.sender.get_address()), 50.0)

        block = chain.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        mine_block(block)
        with (
            mock.patch.object(chain, "save", side_effect=OSError("disk full")),
            self.assertRaises(OSError),
        ):
            chain.add_block(block)
        self.assertEqual(chain.height, 1)
        self.assertNotEqual(chain.last_block.hash_hex(), block.hash_hex())

        chain.add_transaction(tx)
        fork = self.make_chain()
        for timestamp in (1.0, 2.0, 3.0):
            mine_next(fork, self.other_miner, timestamp=timestamp)
        original_blocks = list(chain.blocks)
        original_pending = dict(chain.pending)
        with (
            mock.patch.object(chain, "save", side_effect=OSError("disk full")),
            self.assertRaises(OSError),
        ):
            chain.replace_chain(fork.blocks)
        self.assertEqual(chain.blocks, original_blocks)
        self.assertEqual(chain.pending, original_pending)

    def test_save_failure_keeps_previous_file_and_removes_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory / "chain.dat"
            chain = self.make_chain(storage_path=path)
            mine_next(chain, self.miner, timestamp=1.0)
            original = path.read_bytes()

            with (
                mock.patch.object(chain_module.os, "replace", side_effect=OSError("boom")),
                self.assertRaises(OSError),
            ):
                chain.save()
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(directory.iterdir()), [path])
            self.assertEqual(Blockchain.load(path).height, 1)

    def test_replace_chain_recovers_orphaned_and_pending_transactions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chain.dat"
            chain_a = self.make_chain(storage_path=path)
            mine_next(chain_a, self.sender, timestamp=1.0)
            tx1 = self.signed_tx(self.sender, self.receiver, 10.0)
            chain_a.add_transaction(tx1)
            block2 = chain_a.build_block_template(self.other_miner.get_address(), timestamp=2.0)
            self.assertEqual(block2.tx_ids, [tx1.tx_id])
            mine_block(block2)
            chain_a.add_block(block2)
            tx2 = self.signed_tx(self.sender, self.other_miner, 20.0)
            chain_a.add_transaction(tx2)

            chain_b = self.make_chain()
            mine_next(chain_b, self.sender, timestamp=1.0)
            mine_next(chain_b, self.other_miner, timestamp=2.0)
            mine_next(chain_b, self.other_miner, timestamp=3.0)
            self.assertTrue(chain_a.replace_chain(chain_b.blocks))

            self.assertEqual(chain_a.height, 3)
            self.assertEqual(list(chain_a.pending), [tx2.tx_id, tx1.tx_id])
            self.assertEqual(chain_a.balance(self.sender.get_address()), 50.0)
            self.assertEqual(chain_a.balance(self.receiver.get_address()), 0.0)
            self.assertEqual(chain_a.available_balance(self.sender.get_address()), 20.0)
            reloaded = Blockchain.load(path)
            self.assertEqual(reloaded.height, 3)
            self.assertEqual(list(reloaded.pending), [tx2.tx_id, tx1.tx_id])

    def test_replace_chain_drops_invalid_orphans_and_excludes_newly_confirmed(self) -> None:
        chain_a = self.make_chain()
        mine_next(chain_a, self.sender, timestamp=1.0)
        tx1 = self.signed_tx(self.sender, self.receiver, 10.0)
        chain_a.add_transaction(tx1)
        block2 = chain_a.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        mine_block(block2)
        chain_a.add_block(block2)
        tx2 = self.signed_tx(self.sender, self.receiver, 1.0)
        tx3 = self.signed_tx(self.sender, self.other_miner, 39.0)
        chain_a.add_transaction(tx2)
        chain_a.add_transaction(tx3)

        chain_b = self.make_chain()
        mine_next(chain_b, self.sender, timestamp=1.0)
        tx_extra = self.signed_tx(self.sender, self.other_miner, 35.0)
        chain_b.add_transaction(tx1)
        chain_b.add_transaction(tx_extra)
        block2b = chain_b.build_block_template(self.other_miner.get_address(), timestamp=2.0)
        self.assertEqual(block2b.tx_ids, [tx1.tx_id, tx_extra.tx_id])
        mine_block(block2b)
        chain_b.add_block(block2b)
        mine_next(chain_b, self.other_miner, timestamp=3.0)

        self.assertTrue(chain_a.replace_chain(chain_b.blocks))
        self.assertEqual(list(chain_a.pending), [tx2.tx_id])
        self.assertEqual(chain_a.balance(self.sender.get_address()), 5.0)
        self.assertEqual(chain_a.balance(self.receiver.get_address()), 10.0)

    def test_incremental_state_matches_full_recomputation(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)
        tx = self.signed_tx(self.sender, self.receiver, 12.5)
        chain.add_transaction(tx)
        mine_next(chain, self.other_miner, timestamp=2.0)
        mine_next(chain, self.other_miner, timestamp=3.0)

        self.assertEqual(
            chain.balances(),
            Blockchain.balances_for_blocks(chain.blocks, chain.block_reward),
        )
        self.assertEqual(chain.balance(self.sender.get_address()), 37.5)
        self.assertEqual(chain.balance(self.receiver.get_address()), 12.5)
        self.assertEqual(chain.balance(self.other_miner.get_address()), 100.0)

    def test_failed_persistence_rolls_back_incremental_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chain.dat"
            chain = self.make_chain(storage_path=path)
            mine_next(chain, self.sender, timestamp=1.0)
            tx = self.signed_tx(self.sender, self.receiver, 10.0)
            chain.add_transaction(tx)
            baseline_balances = chain.balances()
            block = chain.build_block_template(self.other_miner.get_address(), timestamp=2.0)
            self.assertEqual(block.tx_ids, [tx.tx_id])
            mine_block(block)

            with (
                mock.patch.object(chain, "save", side_effect=OSError("disk full")),
                self.assertRaises(OSError),
            ):
                chain.add_block(block)

            self.assertEqual(chain.height, 1)
            self.assertEqual(chain.balances(), baseline_balances)
            self.assertEqual(list(chain.pending), [tx.tx_id])
            self.assertFalse(chain.has_block(block.hash_hex()))
            self.assertEqual(chain.balance(self.sender.get_address()), 50.0)

            chain.add_block(block)
            self.assertTrue(chain.has_block(block.hash_hex()))
            self.assertEqual(chain.pending, {})
            self.assertEqual(chain.balance(self.sender.get_address()), 40.0)
            self.assertEqual(chain.balance(self.receiver.get_address()), 10.0)
            self.assertEqual(chain.balance(self.other_miner.get_address()), 50.0)

    def test_replace_chain_reuses_shared_prefix_state(self) -> None:
        chain_a = self.make_chain()
        for timestamp in (1.0, 2.0, 3.0):
            mine_next(chain_a, self.miner, timestamp=timestamp)
        chain_b = self.make_chain()
        mine_next(chain_b, self.miner, timestamp=1.0)
        self.assertEqual(chain_a.blocks[1].hash_hex(), chain_b.blocks[1].hash_hex())

        with mock.patch.object(
            chain_b,
            "_validate_block_header_checks",
            wraps=chain_b._validate_block_header_checks,
        ) as validate_header:
            self.assertTrue(chain_b.replace_chain(chain_a.blocks))

        self.assertEqual(validate_header.call_count, 2)
        self.assertEqual(chain_b.height, 3)
        self.assertEqual(chain_b.balances(), chain_a.balances())

    def test_block_signature_verified_once_per_transaction(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)
        transactions = [
            self.signed_tx(self.sender, Wallet(), 0.5 + index * 0.01) for index in range(5)
        ]
        block = Block(
            previous_hash=chain.last_block.hash_hex(),
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=transactions,
        )
        mine_block(block)
        decoded = Block.from_bytes(block.to_bytes(), verify=False)
        verify_calls: list[str] = []
        original_verify = Wallet.verify
        lock = threading.Lock()

        def counted_verify(wallet: Wallet, message: bytes, signature: bytes) -> bool:
            with lock:
                verify_calls.append(threading.current_thread().name)
            return original_verify(wallet, message, signature)

        with mock.patch.object(Wallet, "verify", counted_verify):
            chain.validate_block(decoded)

        self.assertEqual(len(verify_calls), len(transactions))

    def test_large_block_verifies_signatures_in_parallel(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)
        transactions = [
            self.signed_tx(self.sender, Wallet(), 0.5 + index * 0.01) for index in range(20)
        ]
        block = Block(
            previous_hash=chain.last_block.hash_hex(),
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=transactions,
        )
        mine_block(block)
        decoded = Block.from_bytes(block.to_bytes(), verify=False)
        verify_calls: list[str] = []
        original_verify = Wallet.verify
        lock = threading.Lock()

        def counted_verify(wallet: Wallet, message: bytes, signature: bytes) -> bool:
            with lock:
                verify_calls.append(threading.current_thread().name)
            return original_verify(wallet, message, signature)

        with (
            mock.patch.object(Wallet, "verify", counted_verify),
            mock.patch.object(transaction_module.os, "cpu_count", return_value=4),
        ):
            chain.validate_block(decoded)

        self.assertEqual(len(verify_calls), len(transactions))
        self.assertTrue(verify_calls)
        self.assertTrue(all(name.startswith("sc-verify") for name in verify_calls))

    def test_decode_blocks_verify_false_defers_signature_checks(self) -> None:
        chain = self.make_chain()
        mine_next(chain, self.sender, timestamp=1.0)
        tx = self.signed_tx(self.sender, self.receiver, 1.0)
        block = Block(
            previous_hash=chain.last_block.hash_hex(),
            timestamp=2.0,
            target=chain.next_target(),
            miner=self.other_miner.get_address(),
            transactions=[tx],
        )
        mine_block(block)
        raw = encode_blocks([chain.blocks[0], block])
        decoded = decode_blocks(raw, verify=False)
        decoded_tx = decoded[1].transactions[0]
        self.assertNotIn("signature_valid", decoded_tx._cache)
        chain.validate_block(decoded[1])
        self.assertIn("signature_valid", decoded_tx._cache)
        self.assertTrue(decoded_tx.check_validity())


if __name__ == "__main__":
    unittest.main()
