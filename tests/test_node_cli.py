import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from miner import mine_block
from node.cli import build_parser, main, open_blockchain
from node.core.transaction import Transaction
from node.core.wallet import Wallet


class NodeCliTests(unittest.TestCase):
    def test_parser_data_dir(self) -> None:
        parser = build_parser()
        self.assertEqual(parser.parse_args([]).data_dir, "sc-data")
        self.assertEqual(parser.parse_args(["--data-dir", "/tmp/x"]).data_dir, "/tmp/x")

    def test_open_blockchain_creates_and_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            chain = open_blockchain(
                data_dir,
                target_block_time=10.0,
                adjustment_interval=3,
                initial_difficulty=1.0,
                block_reward=25.0,
            )
            path = data_dir / "chain.dat"
            self.assertTrue(path.exists())
            self.assertEqual(chain.storage_path, path)

            miner_wallet = Wallet()
            block = chain.build_block_template(miner_wallet.get_address(), timestamp=1.0)
            mine_block(block)
            chain.add_block(block)
            receiver = Wallet()
            tx = Transaction(miner_wallet, receiver, 5.0)
            tx.sign()
            chain.add_transaction(tx)

            reloaded = open_blockchain(
                data_dir,
                target_block_time=999.0,
                adjustment_interval=9,
                initial_difficulty=5000.0,
                block_reward=1.0,
            )
            self.assertEqual(reloaded.height, 1)
            self.assertEqual(reloaded.target_block_time, 10.0)
            self.assertEqual(reloaded.adjustment_interval, 3)
            self.assertEqual(reloaded.block_reward, 25.0)
            self.assertEqual(reloaded.last_block.hash_hex(), block.hash_hex())
            self.assertIn(tx.tx_id, reloaded.pending)
            self.assertEqual(reloaded.storage_path, path)

    def test_main_rejects_corrupt_chain_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "bad"
            data_dir.mkdir()
            (data_dir / "chain.dat").write_bytes(b"not a chain")
            with (
                contextlib.redirect_stderr(io.StringIO()) as stderr,
                self.assertRaises(SystemExit) as ctx,
            ):
                main(["--data-dir", str(data_dir)])
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("Invalid chain state file", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
