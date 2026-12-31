import json
import unittest

from node.network.discovery import DISCOVERY_MAGIC, NodeDiscovery
from node.network.packets import PROTOCOL_VERSION
from node.network.peers import Peer, PeerManager, parse_peer_address


class DummySocket:
    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, address: tuple[str, int]) -> None:
        self.sent.append((data, address))


class PeerTests(unittest.TestCase):
    def test_parse_peer_address(self) -> None:
        self.assertEqual(parse_peer_address("1.2.3.4:5678"), ("1.2.3.4", 5678))
        self.assertEqual(parse_peer_address("example.com:1"), ("example.com", 1))
        self.assertEqual(parse_peer_address("[::1]:1234"), ("::1", 1234))
        self.assertEqual(parse_peer_address(("host", 42)), ("host", 42))
        self.assertEqual(parse_peer_address(["host", 42]), ("host", 42))

        invalid = [
            "no-port",
            ":1234",
            "host:",
            "host:abc",
            "host:0",
            "host:65536",
            "[::1]",
            ("host",),
            ("host", 0),
            ("host", True),
            ("", 1),
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_peer_address(value)  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            parse_peer_address(123)  # type: ignore[arg-type]

    def test_peer_to_dict(self) -> None:
        self.assertEqual(Peer("h", 1).to_dict(), {"host": "h", "port": 1})
        self.assertEqual(
            Peer("h", 1, node_id="n").to_dict(),
            {"host": "h", "port": 1, "node_id": "n"},
        )

    def test_peer_manager(self) -> None:
        manager = PeerManager()
        self.assertEqual(len(manager), 0)
        self.assertTrue(manager.add("h", 1, "n", "manual"))
        self.assertFalse(manager.add("h", 1, "n2", "gossip"))
        self.assertEqual(len(manager), 1)

        peer = manager.peers()[0]
        self.assertEqual(peer.node_id, "n2")
        self.assertEqual(peer.source, "manual")
        self.assertTrue(manager.remove("h", 1))
        self.assertFalse(manager.remove("h", 1))
        self.assertEqual(len(manager), 0)

        with self.assertRaises(ValueError):
            manager.add("", 1)
        with self.assertRaises(ValueError):
            manager.add("h", 0)
        with self.assertRaises(TypeError):
            manager.add("h", 1, node_id=1)  # type: ignore[arg-type]


class NodeDiscoveryTests(unittest.TestCase):
    def make_discovery(self, **kwargs) -> NodeDiscovery:
        defaults = {
            "node_id": "node-a",
            "tcp_port": 7000,
            "broadcast": False,
            "verbose": False,
            "refresh_interval": 60,
        }
        defaults.update(kwargs)
        return NodeDiscovery(**defaults)

    def test_init_validation(self) -> None:
        with self.assertRaises(ValueError):
            NodeDiscovery("", 7000)
        with self.assertRaises(ValueError):
            NodeDiscovery("id", 0)
        with self.assertRaises(ValueError):
            NodeDiscovery("id", True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            NodeDiscovery("id", 7000, broadcast_interval=0)
        with self.assertRaises(ValueError):
            NodeDiscovery("id", 7000, refresh_interval=-1)
        with self.assertRaises(ValueError):
            NodeDiscovery("id", 7000, request_timeout=0)

    def test_parse_targets(self) -> None:
        discovery = self.make_discovery()
        self.assertEqual(discovery._broadcast_targets, [("255.255.255.255", None)])

        discovery = self.make_discovery(broadcast_targets=["127.0.0.1", "host:99", ("a", 1)])
        self.assertEqual(
            discovery._broadcast_targets,
            [("127.0.0.1", None), ("host", 99), ("a", 1)],
        )
        with self.assertRaises(TypeError):
            self.make_discovery(broadcast_targets=[123])

    def test_add_and_import_peers(self) -> None:
        discovery = self.make_discovery()
        self.assertFalse(discovery.add_peer("127.0.0.1", 7000))
        self.assertFalse(discovery.add_peer("10.0.0.1", 9999, node_id="node-a"))
        self.assertTrue(discovery.add_peer("10.0.0.1", 9999, node_id="node-b"))

        entries = [
            {"host": "10.0.0.2", "port": 7001},
            {"host": "10.0.0.2", "port": 7001},
            {"host": "", "port": 1},
            {"host": "10.0.0.3", "port": True},
            {"host": "10.0.0.4", "port": 7002, "node_id": "node-c"},
            {"host": "10.0.0.4", "port": 7002, "node_id": 1},
        ]
        self.assertEqual(discovery.import_peers(entries), 2)
        self.assertEqual(len(discovery.peers()), 3)

    def test_handle_announcement(self) -> None:
        discovery = self.make_discovery()
        payload = {
            "node_id": "node-b",
            "tcp_port": 8000,
            "protocol": PROTOCOL_VERSION,
        }
        data = DISCOVERY_MAGIC + json.dumps(payload).encode()
        discovery._handle_announcement(data, ("192.0.2.10", 12345))
        peers = discovery.peers()
        self.assertEqual(len(peers), 1)
        self.assertEqual(peers[0].host, "192.0.2.10")
        self.assertEqual(peers[0].port, 8000)
        self.assertEqual(peers[0].node_id, "node-b")
        self.assertEqual(peers[0].source, "lan")

        invalid_messages = [
            b"BADMAGIC{}",
            DISCOVERY_MAGIC + b"not json",
            DISCOVERY_MAGIC + json.dumps([]).encode(),
            DISCOVERY_MAGIC + json.dumps({**payload, "protocol": 99}).encode(),
            DISCOVERY_MAGIC + json.dumps({**payload, "node_id": ""}).encode(),
            DISCOVERY_MAGIC + json.dumps({**payload, "node_id": "node-a"}).encode(),
            DISCOVERY_MAGIC + json.dumps({**payload, "tcp_port": True}).encode(),
            DISCOVERY_MAGIC + json.dumps({**payload, "tcp_port": 0}).encode(),
            DISCOVERY_MAGIC + b"\xff",
        ]
        for message in invalid_messages:
            with self.subTest(message=message):
                discovery._handle_announcement(message, ("192.0.2.11", 1))
        self.assertEqual(len(discovery.peers()), 1)

    def test_announce(self) -> None:
        discovery = self.make_discovery(broadcast_targets=[("192.0.2.50", 33333)])
        sock = DummySocket()
        discovery._running.set()
        discovery._udp = sock  # type: ignore[assignment]
        try:
            discovery.announce()
        finally:
            discovery._running.clear()
            discovery._udp = None

        self.assertEqual(len(sock.sent), 1)
        message, address = sock.sent[0]
        self.assertEqual(address, ("192.0.2.50", 33333))
        self.assertTrue(message.startswith(DISCOVERY_MAGIC))
        payload = json.loads(message[len(DISCOVERY_MAGIC) :])
        self.assertEqual(
            payload,
            {"node_id": "node-a", "tcp_port": 7000, "protocol": PROTOCOL_VERSION},
        )

    def test_start_and_stop(self) -> None:
        discovery = self.make_discovery(
            bootstrap_peers=["10.0.0.1:7000", ("10.0.0.2", 7001)],
            refresh_interval=60,
        )
        discovery.start()
        try:
            self.assertTrue(discovery.running)
            self.assertEqual(len(discovery.peers()), 2)
            discovery.start()
            self.assertTrue(discovery.running)
        finally:
            discovery.stop()
        self.assertFalse(discovery.running)
        discovery.stop()


if __name__ == "__main__":
    unittest.main()
