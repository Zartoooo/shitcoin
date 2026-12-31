import contextlib
import socket
import threading
import time
import unittest

from node.core.transaction import Transaction
from node.core.wallet import Wallet
from node.network.discovery import NodeDiscovery
from node.network.packets import (
    PacketType,
    encode_packet,
    frame_packet,
    peers_payload,
)
from node.network.server import NodeServer
from testnode.client import NodeTestClient


def wait_for(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class NodeServerTests(unittest.TestCase):
    def start_server(self, **kwargs) -> tuple[NodeServer, threading.Thread]:
        server = NodeServer(host="127.0.0.1", port=0, **kwargs)
        thread = threading.Thread(target=server.listen, daemon=True)
        thread.start()
        self.assertTrue(wait_for(server.running.is_set), "server did not start")
        self.addCleanup(self.stop_server, server, thread)
        return server, thread

    def stop_server(self, server: NodeServer, thread: threading.Thread) -> None:
        server.shutdown()
        thread.join(timeout=2)
        with contextlib.suppress(OSError):
            server.server.close()
        self.assertFalse(thread.is_alive(), "server thread did not exit")

    def test_ping_and_peer_query(self) -> None:
        server, _ = self.start_server(discovery=False)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            client.ping(b"nonce")
            self.assertEqual(client.recv_packet(), (PacketType.PONG, b"nonce"))

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.get_peers(), [])

    def test_unfunded_transaction_is_rejected(self) -> None:
        server, _ = self.start_server(discovery=False)
        sender = Wallet()
        receiver = Wallet()
        transaction = Transaction(sender, receiver, 3)
        transaction.sign()

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, message = client.submit_transaction(transaction)
        self.assertFalse(accepted)
        self.assertIn("Insufficient balance", message)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            client.ping()
            self.assertEqual(client.recv_packet(), (PacketType.PONG, b""))

    def test_peers_packet_updates_discovery_and_is_served(self) -> None:
        server, _ = self.start_server(
            discovery=True,
            discovery_port=0,
            discovery_broadcast=False,
            peer_refresh_interval=60,
        )
        entry = {"host": "198.51.100.20", "port": 23456, "node_id": "peer-b"}

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            client.send_packet(PacketType.PEERS, peers_payload([entry]))

        self.assertTrue(wait_for(lambda: len(server.peers) == 1))
        self.assertEqual(server.peers[0].to_dict(), entry)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            self.assertEqual(client.get_peers(), [entry])

    def test_query_peer_against_server(self) -> None:
        server, _ = self.start_server(discovery=False)
        discovery = NodeDiscovery(
            "querier",
            23457,
            broadcast=False,
            verbose=False,
            request_timeout=1,
        )
        self.assertEqual(discovery.query_peer("127.0.0.1", server.port), [])

    def test_invalid_checksum_is_dropped(self) -> None:
        server, _ = self.start_server(discovery=False)
        framed = bytearray(frame_packet(encode_packet(PacketType.PING, b"bad")))
        framed[0] ^= 0xFF

        with socket.create_connection(("127.0.0.1", server.port), timeout=2) as sock:
            sock.sendall(bytes(framed))

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            client.ping(b"ok")
            self.assertEqual(client.recv_packet(), (PacketType.PONG, b"ok"))

    def test_shutdown_closes_active_connections(self) -> None:
        server, thread = self.start_server(discovery=False)
        client_socket = socket.create_connection(("127.0.0.1", server.port), timeout=2)
        self.addCleanup(client_socket.close)

        server.shutdown()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertFalse(server.running.is_set())


if __name__ == "__main__":
    unittest.main()
