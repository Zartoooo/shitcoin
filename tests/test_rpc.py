import contextlib
import threading
import time
import unittest

from miner import Miner, mine_block
from node.core.block import Block
from node.core.chain import Blockchain
from node.core.transaction import Transaction
from node.core.wallet import Wallet
from node.network.packets import PacketType, peers_payload
from node.network.server import NodeServer
from testnode.client import NodeTestClient


def wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def easy_chain() -> Blockchain:
    return Blockchain(
        target_block_time=10.0,
        adjustment_interval=3,
        initial_difficulty=1.0,
    )


class NodeRpcTests(unittest.TestCase):
    def start_server(self, **kwargs) -> NodeServer:
        options = {"host": "127.0.0.1", "port": 0, "discovery": False}
        options.update(kwargs)
        server = NodeServer(**options)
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

    def connected_peer_server(self, chain: Blockchain) -> NodeServer:
        return self.start_server(
            discovery=True,
            discovery_port=0,
            discovery_broadcast=False,
            broadcast_interval=60,
            peer_refresh_interval=60,
            sync_interval=0,
            blockchain=chain,
        )

    def add_peer(self, server: NodeServer, peer_server: NodeServer, node_id: str) -> None:
        entry = {"host": "127.0.0.1", "port": peer_server.port, "node_id": node_id}
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            client.send_packet(PacketType.PEERS, peers_payload([entry]))
        self.assertTrue(wait_for(lambda: len(server.peers) == 1), "peer was not imported")

    def test_work_block_and_balance_rpc(self) -> None:
        server = self.start_server(blockchain=easy_chain())
        miner = Wallet()
        other = Wallet()

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            work = client.get_work(miner)
            self.assertEqual(work.previous_hash, server.blockchain.last_block.hash_hex())
            self.assertEqual(work.miner, miner.get_address())
            self.assertEqual(work.target, server.blockchain.next_target())
            self.assertEqual(work.tx_ids, [])
            solved = mine_block(work)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, block_hash = client.submit_block(solved)
            self.assertTrue(accepted, block_hash)
            self.assertEqual(block_hash, solved.hash_hex())

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, duplicate_hash = client.submit_block(solved)
            self.assertTrue(accepted, duplicate_hash)
            self.assertEqual(duplicate_hash, block_hash)

        invalid = Block(
            previous_hash="00" * 32,
            timestamp=2.0,
            target=solved.target,
            miner=other.get_address(),
        )
        mine_block(invalid)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, message = client.submit_block(invalid)
            self.assertFalse(accepted)
            self.assertIn("previous", message)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(miner), 50.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(other), 0.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            chain = client.get_chain()
            self.assertEqual(len(chain), 2)
            self.assertEqual(chain[-1].hash_hex(), solved.hash_hex())
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.get_mempool(), [])
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            info = client.get_info()
            self.assertEqual(info["height"], 1)
            self.assertEqual(info["last_hash"], solved.hash_hex())
            self.assertEqual(info["node_id"], server.node_id)
            self.assertEqual(info["peer_count"], 0)
            self.assertEqual(info["protocol_version"], 1)
            self.assertEqual(info["mempool_count"], 0)
            self.assertEqual(info["difficulty"], 1.0)
            self.assertEqual(info["estimated_hashrate"], 0.0)

    def test_invalid_rpc_payloads_return_errors(self) -> None:
        server = self.start_server(blockchain=easy_chain())

        with (
            NodeTestClient("127.0.0.1", server.port, timeout=2) as client,
            self.assertRaisesRegex(ValueError, "Invalid wallet address"),
        ):
            client.get_work("not-an-address")

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            client.send_packet(PacketType.GET_WORK, b"not-an-address")
            response_type, response_payload = client.recv_packet()
        self.assertEqual(response_type, PacketType.ERROR)
        self.assertIn(b"Invalid miner address", response_payload)

        bad_payloads = [
            (PacketType.GET_WORK, b"\xff"),
            (PacketType.GET_BALANCE, b"short"),
            (PacketType.BLOCK, b"not-a-block"),
            (PacketType.TRANSACTION, b"not-a-transaction"),
        ]
        for packet_type, payload in bad_payloads:
            with (
                self.subTest(packet_type=packet_type),
                NodeTestClient("127.0.0.1", server.port, timeout=2) as client,
            ):
                client.send_packet(packet_type, payload)
                response_type, response_payload = client.recv_packet()
                self.assertEqual(response_type, PacketType.ERROR)
                self.assertTrue(response_payload)

    def test_transaction_mempool_and_block_inclusion(self) -> None:
        chain = easy_chain()
        sender = Wallet()
        receiver = Wallet()
        miner_wallet = Wallet()
        funding = chain.build_block_template(sender.get_address(), timestamp=1.0)
        mine_block(funding)
        chain.add_block(funding)
        server = self.start_server(blockchain=chain)

        transaction = Transaction(sender, receiver, 10.0)
        transaction.sign()
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, tx_id = client.submit_transaction(transaction)
            self.assertTrue(accepted, tx_id)
            self.assertEqual(tx_id, transaction.tx_id)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, message = client.submit_transaction(transaction)
            self.assertFalse(accepted)
            self.assertIn("pending", message)

        too_large = Transaction(sender, receiver, 50.0)
        too_large.sign()
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, message = client.submit_transaction(too_large)
            self.assertFalse(accepted)
            self.assertIn("Insufficient balance", message)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            mempool = client.get_mempool()
            self.assertEqual([tx.tx_id for tx in mempool], [tx_id])
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(sender), 50.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.get_info()["mempool_count"], 1)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            work = client.get_work(miner_wallet)
            self.assertEqual(work.tx_ids, [tx_id])
            solved = mine_block(work)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, block_hash = client.submit_block(solved)
            self.assertTrue(accepted, block_hash)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.get_mempool(), [])
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(sender), 40.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(receiver), 10.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.request_balance(miner_wallet), 50.0)
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            last_block = client.get_chain()[-1]
            self.assertEqual(last_block.tx_ids, [tx_id])
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.get_info()["mempool_count"], 0)

    def test_block_and_transaction_broadcast_between_nodes(self) -> None:
        server_a = self.connected_peer_server(easy_chain())
        server_b = self.connected_peer_server(easy_chain())
        self.add_peer(server_a, server_b, "b")
        self.add_peer(server_b, server_a, "a")

        miner_wallet = Wallet()
        receiver = Wallet()
        miner = Miner("127.0.0.1", server_a.port, miner_wallet, timeout=2)

        first = miner.mine_once()
        self.assertTrue(first.accepted, first.message)
        self.assertTrue(
            wait_for(lambda: server_b.blockchain.height == 1),
            "block was not broadcast to peer",
        )
        self.assertEqual(
            server_b.blockchain.last_block.hash_hex(),
            server_a.blockchain.last_block.hash_hex(),
        )

        transaction = Transaction(miner_wallet, receiver, 10.0)
        transaction.sign()
        with NodeTestClient("127.0.0.1", server_b.port, timeout=2) as client:
            accepted, tx_id = client.submit_transaction(transaction)
            self.assertTrue(accepted, tx_id)
        self.assertTrue(
            wait_for(lambda: tx_id in server_a.blockchain.pending),
            "transaction was not broadcast to peer",
        )

        second = miner.mine_once()
        self.assertTrue(second.accepted, second.message)
        self.assertEqual(second.block.tx_ids, [tx_id])
        self.assertTrue(
            wait_for(lambda: server_b.blockchain.height == 2),
            "mined block was not broadcast to peer",
        )
        self.assertEqual(
            server_b.blockchain.last_block.hash_hex(),
            server_a.blockchain.last_block.hash_hex(),
        )
        self.assertEqual(server_b.blockchain.balance(miner_wallet.get_address()), 90.0)
        self.assertEqual(server_b.blockchain.balance(receiver.get_address()), 10.0)

    def test_manual_chain_sync_replaces_shorter_chain(self) -> None:
        server_a = self.connected_peer_server(easy_chain())
        server_b = self.connected_peer_server(easy_chain())
        self.add_peer(server_b, server_a, "a")

        miner = Miner("127.0.0.1", server_a.port, Wallet(), timeout=2)
        self.assertEqual(miner.run(max_blocks=2), 2)
        self.assertEqual(server_a.blockchain.height, 2)
        self.assertEqual(server_b.blockchain.height, 0)

        self.assertTrue(server_b.sync_chain())
        self.assertEqual(server_b.blockchain.height, 2)
        self.assertEqual(
            server_b.blockchain.last_block.hash_hex(),
            server_a.blockchain.last_block.hash_hex(),
        )
        self.assertFalse(server_b.sync_chain())


if __name__ == "__main__":
    unittest.main()
