import contextlib
import threading
import time
import unittest
from unittest import mock

import miner.miner as miner_module
from miner import Miner, MiningResult, mine_block, solve_block
from miner.cli import build_parser, resolve_miner_address
from miner.miner import format_result
from node.core.block import MAX_TARGET, Block
from node.core.chain import Blockchain
from node.core.transaction import Transaction
from node.core.wallet import Wallet
from node.network.server import NodeServer
from testnode.client import NodeTestClient


def wait_for(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class MinerTests(unittest.TestCase):
    def start_node(self, **blockchain_options) -> NodeServer:
        options = {
            "target_block_time": 10.0,
            "adjustment_interval": 3,
            "initial_difficulty": 1.0,
        }
        options.update(blockchain_options)
        chain = Blockchain(**options)
        server = NodeServer(host="127.0.0.1", port=0, discovery=False, blockchain=chain)
        thread = threading.Thread(target=server.listen, daemon=True)
        thread.start()
        self.assertTrue(wait_for(server.running.is_set), "server did not start")
        self.addCleanup(self.stop_server, server, thread)
        return server

    def stop_server(self, server: NodeServer, thread: threading.Thread) -> None:
        server.shutdown()
        thread.join(timeout=2)
        with contextlib.suppress(OSError):
            server.server.close()
        self.assertFalse(thread.is_alive())

    def test_solve_block_reports_attempts(self) -> None:
        block = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=MAX_TARGET // 8,
            miner=Wallet().get_address(),
        )
        solved, hashes = solve_block(block)
        self.assertEqual(solved, block)
        self.assertTrue(solved.meets_target())
        self.assertEqual(hashes, block.nonce + 1)
        self.assertIs(mine_block(block), block)

    def test_mining_result_hashrate(self) -> None:
        block = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=MAX_TARGET,
            miner=Wallet().get_address(),
        )
        result = MiningResult(block=block, hashes=100, elapsed=2.0, accepted=True, message="")
        self.assertEqual(result.hashrate, 50.0)
        self.assertEqual(MiningResult(block, 1, 0.0, False, "x").hashrate, 0.0)
        text = format_result(result)
        self.assertIn("accepted", text)
        self.assertIn("hashes=100", text)

    def test_solve_chunk_respects_expired_deadline(self) -> None:
        block = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=MAX_TARGET // 1024,
            miner=Wallet().get_address(),
        )
        solved, hashes, next_nonce = miner_module._solve_chunk(
            block,
            0,
            time.monotonic() - 1.0,
        )
        self.assertFalse(solved)
        self.assertEqual(hashes, 0)
        self.assertEqual(next_nonce, 0)

    def test_work_changed_ignores_timestamp_but_detects_transactions(self) -> None:
        miner_address = Wallet().get_address()
        first = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=MAX_TARGET,
            miner=miner_address,
        )
        later_same_work = Block(
            previous_hash="00" * 32,
            timestamp=2.0,
            target=MAX_TARGET,
            miner=miner_address,
        )
        self.assertFalse(miner_module._work_changed(first, later_same_work))

        transaction = Transaction(Wallet(), Wallet(), 1.0)
        transaction.sign()
        with_transaction = Block(
            previous_hash="00" * 32,
            timestamp=2.0,
            target=MAX_TARGET,
            miner=miner_address,
            transactions=[transaction],
        )
        self.assertTrue(miner_module._work_changed(first, with_transaction))

    def test_miner_refreshes_work_when_mempool_changes(self) -> None:
        server = self.start_node()
        miner_wallet = Wallet()
        receiver = Wallet()
        miner = Miner(
            "127.0.0.1",
            server.port,
            miner_wallet,
            timeout=2,
            refresh_interval=30.0,
            workers=1,
        )
        first = miner.mine_once()
        self.assertTrue(first.accepted, first.message)

        transaction = Transaction(miner_wallet, receiver, 10.0)
        transaction.sign()
        original_chunk = miner_module._solve_chunk
        calls = []

        def fake_chunk(block, start_nonce, deadline, **kwargs):
            calls.append((block, start_nonce))
            if len(calls) == 1:
                self.assertEqual(block.transactions, [])
                with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
                    accepted, message = client.submit_transaction(transaction)
                self.assertTrue(accepted, message)
                return False, 10, start_nonce + 10
            return original_chunk(block, start_nonce, deadline, **kwargs)

        with mock.patch.object(miner_module, "_solve_chunk", side_effect=fake_chunk):
            result = miner.mine_once()

        self.assertTrue(result.accepted, result.message)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1], 0)
        self.assertEqual(len(result.block.transactions), 1)
        self.assertEqual(result.block.transactions[0].tx_id, transaction.tx_id)
        self.assertEqual(server.blockchain.height, 2)
        self.assertEqual(server.blockchain.pending, {})
        self.assertEqual(server.blockchain.balance(receiver.get_address()), 10.0)

    def test_miner_mines_and_submits_to_node(self) -> None:
        server = self.start_node()
        miner_wallet = Wallet()
        miner = Miner("127.0.0.1", server.port, miner_wallet, timeout=2)

        result = miner.mine_once()

        self.assertTrue(result.accepted, result.message)
        self.assertTrue(result.block.meets_target())
        self.assertGreaterEqual(result.hashes, 1)
        self.assertGreater(result.elapsed, 0)
        self.assertEqual(server.blockchain.height, 1)
        self.assertEqual(server.blockchain.last_block.hash_hex(), result.block.hash_hex())

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(miner_wallet), 50.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            work = client.get_work(miner_wallet)
            self.assertEqual(work.previous_hash, result.block.hash_hex())
            self.assertEqual(work.miner, miner_wallet.get_address())
            candidate, _ = solve_block(work)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, message = client.submit_block(candidate)
            self.assertTrue(accepted, message)

    def test_miner_run_stops_after_max_blocks(self) -> None:
        server = self.start_node()
        miner = Miner("127.0.0.1", server.port, Wallet(), timeout=2)
        results: list[MiningResult] = []

        mined = miner.run(max_blocks=2, on_result=results.append)

        self.assertEqual(mined, 2)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(result.accepted for result in results))
        self.assertEqual(server.blockchain.height, 2)
        self.assertEqual(server.blockchain.balance(miner.address), 100.0)

        with self.assertRaises(ValueError):
            miner.run(max_blocks=-1)

    def test_miner_rejects_invalid_address(self) -> None:
        with self.assertRaises(ValueError):
            Miner("127.0.0.1", 1, "not-an-address")

        wallet = Wallet()
        miner = Miner("127.0.0.1", 1, wallet)
        self.assertEqual(miner.address, wallet.get_address())
        for bad_interval in (0, -1, float("nan"), float("inf"), True):
            with (
                self.subTest(refresh_interval=bad_interval),
                self.assertRaises(ValueError),
            ):
                Miner("127.0.0.1", 1, wallet, refresh_interval=bad_interval)

    def test_miner_cli_parser_and_address_resolution(self) -> None:
        parser = build_parser()
        wallet = Wallet()
        args = parser.parse_args(["--address", wallet.get_address(), "--max-blocks", "3"])
        self.assertEqual(resolve_miner_address(args, parser), wallet.get_address())
        self.assertEqual(args.max_blocks, 3)
        self.assertEqual(args.workers, 0)
        self.assertEqual(parser.parse_args(["--workers", "4"]).workers, 4)

        generated_args = parser.parse_args([])
        generated = resolve_miner_address(generated_args, parser)
        self.assertEqual(len(generated), 59)
        self.assertFalse(generated.startswith("sc1"))

    def test_miner_workers_validation(self) -> None:
        wallet = Wallet()
        self.assertEqual(Miner("127.0.0.1", 1, wallet).workers, miner_module.os.cpu_count() or 1)
        self.assertEqual(Miner("127.0.0.1", 1, wallet, workers=3).workers, 3)
        for bad_workers in (0, -1, True, "2", 1.5):
            with (
                self.subTest(workers=bad_workers),
                self.assertRaises(ValueError),
            ):
                Miner("127.0.0.1", 1, wallet, workers=bad_workers)

    def test_solve_range_worker_respects_count_and_finds_solution(self) -> None:
        block = Block(
            previous_hash="00" * 32,
            timestamp=1.0,
            target=MAX_TARGET // 16,
            miner=Wallet().get_address(),
        )
        prefix = block.pow_prefix()
        target_bytes = block.target.to_bytes(32, "big")
        solved, hashes = miner_module.solve_block(block)
        nonce = solved.nonce
        self.assertGreaterEqual(nonce, 1)
        found, hashes_done = miner_module._solve_range_worker(prefix, target_bytes, nonce, 5)
        self.assertEqual(found, nonce)
        self.assertEqual(hashes_done, 1)
        missed, hashes_done = miner_module._solve_range_worker(prefix, target_bytes, 0, nonce)
        self.assertIsNone(missed)
        self.assertEqual(hashes_done, nonce)
        found, hashes_done = miner_module._solve_range_worker(prefix, target_bytes, 0, nonce + 1)
        self.assertEqual(found, nonce)
        self.assertEqual(hashes_done, nonce + 1)

    def test_miner_parallel_solves_block(self) -> None:
        server = self.start_node(initial_difficulty=200.0)
        miner = Miner("127.0.0.1", server.port, Wallet(), timeout=5, workers=2)
        with mock.patch.object(miner_module, "FAST_PATH_HASHES", 0):
            result = miner.mine_once()
        self.assertTrue(result.accepted, result.message)
        self.assertTrue(result.block.meets_target())
        self.assertGreaterEqual(result.hashes, 1)
        self.assertEqual(server.blockchain.height, 1)
        self.assertEqual(server.blockchain.last_block.hash_hex(), result.block.hash_hex())


if __name__ == "__main__":
    unittest.main()
