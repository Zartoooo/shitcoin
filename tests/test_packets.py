import json
import math
import socket
import struct
import unittest

from node.core.block import MAX_TARGET, Block, decode_blocks, encode_blocks
from node.core.transaction import Transaction
from node.core.wallet import Wallet
from node.network import packets
from node.network.packets import (
    HEADER_SIZE,
    MAX_PACKET_SIZE,
    PROTOCOL_VERSION,
    PacketType,
)


class PacketEncodingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sender = Wallet()
        self.receiver = Wallet()
        self.transaction = Transaction(self.sender, self.receiver, 5)
        self.transaction.sign()

    def test_encode_and_decode(self) -> None:
        encoded = packets.encode_packet(PacketType.PING, b"abc")
        self.assertEqual(packets.decode_packet(encoded), (PacketType.PING, b"abc"))
        self.assertEqual(packets.decode_packet(bytes([0x7F, 1, 2])), (0x7F, b"\x01\x02"))

        with self.assertRaises(ValueError):
            packets.encode_packet(256)
        with self.assertRaises(ValueError):
            packets.encode_packet(-1)
        with self.assertRaises(TypeError):
            packets.encode_packet(PacketType.PING, "not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            packets.decode_packet(b"")

    def test_frame_and_unpack(self) -> None:
        packet = packets.encode_packet(PacketType.PING, b"abc")
        framed = packets.frame_packet(packet)
        checksum, length = packets.unpack_header(framed[:HEADER_SIZE])

        self.assertEqual(checksum, packets.frame_checksum(packet))
        self.assertEqual(length, len(packet))
        self.assertEqual(framed[HEADER_SIZE:], packet)

        with self.assertRaises(TypeError):
            packets.frame_packet("packet")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            packets.frame_packet(b"x" * (MAX_PACKET_SIZE + 1))
        with self.assertRaises(ValueError):
            packets.unpack_header(b"short")
        with self.assertRaises(ValueError):
            packets.unpack_header(b"0" * 8 + struct.pack("!I", MAX_PACKET_SIZE + 1))

    def test_packet_builders(self) -> None:
        public_key = self.sender.get_public_bytes()
        address = self.sender.get_address()

        cases = [
            (
                packets.handshake_packet(self.sender),
                PacketType.HANDSHAKE,
                bytes([PROTOCOL_VERSION]) + public_key,
            ),
            (
                packets.handshake_ack_packet(address),
                PacketType.HANDSHAKE_ACK,
                bytes([PROTOCOL_VERSION]) + public_key,
            ),
            (packets.ping_packet(b"n"), PacketType.PING, b"n"),
            (packets.pong_packet(b"n"), PacketType.PONG, b"n"),
            (packets.get_balance_packet(public_key), PacketType.GET_BALANCE, public_key),
            (packets.get_peers_packet(), PacketType.GET_PEERS, b""),
        ]
        for encoded, expected_type, expected_payload in cases:
            with self.subTest(expected_type=expected_type):
                self.assertEqual(packets.decode_packet(encoded), (expected_type, expected_payload))

        balance = packets.decode_packet(packets.balance_packet(address, 1.5))
        self.assertEqual(balance[0], PacketType.BALANCE)
        self.assertEqual(balance[1][:33], public_key)
        self.assertEqual(struct.unpack("!d", balance[1][33:])[0], 1.5)

        error = packets.decode_packet(packets.error_packet("oops"))
        self.assertEqual(error, (PacketType.ERROR, b"oops"))

        transaction_packet = packets.decode_packet(packets.transaction_packet(self.transaction))
        self.assertEqual(transaction_packet[0], PacketType.TRANSACTION)
        self.assertEqual(transaction_packet[1], self.transaction.to_bytes())

        block = Block.create_genesis(target=MAX_TARGET, miner=address)
        block_hash = block.hash_hex()
        block_cases = [
            (packets.block_packet(block), PacketType.BLOCK, block.to_bytes()),
            (packets.get_work_packet(address), PacketType.GET_WORK, address.encode()),
            (packets.work_packet(block), PacketType.WORK, block.to_bytes()),
            (
                packets.block_accepted_packet(block_hash),
                PacketType.BLOCK_ACCEPTED,
                bytes.fromhex(block_hash),
            ),
            (
                packets.transaction_accepted_packet(self.transaction.tx_id),
                PacketType.TRANSACTION_ACCEPTED,
                bytes.fromhex(self.transaction.tx_id),
            ),
            (packets.get_chain_packet(), PacketType.GET_CHAIN, b""),
            (packets.get_mempool_packet(), PacketType.GET_MEMPOOL, b""),
            (packets.get_info_packet(), PacketType.GET_INFO, b""),
        ]
        for encoded, expected_type, expected_payload in block_cases:
            with self.subTest(expected_type=expected_type):
                self.assertEqual(packets.decode_packet(encoded), (expected_type, expected_payload))

    def test_chain_mempool_info_and_accepted_payloads(self) -> None:
        block = Block.create_genesis(target=MAX_TARGET, miner=self.sender.get_address())
        chain_type, chain_payload = packets.decode_packet(packets.chain_packet([block]))
        self.assertEqual(chain_type, PacketType.CHAIN)
        self.assertEqual(packets.decode_chain_payload(chain_payload), [block])

        mempool_type, mempool_payload = packets.decode_packet(
            packets.mempool_packet([self.transaction])
        )
        self.assertEqual(mempool_type, PacketType.MEMPOOL)
        decoded_txs = packets.decode_mempool_payload(mempool_payload)
        self.assertEqual([tx.tx_id for tx in decoded_txs], [self.transaction.tx_id])

        info = {"height": 3, "difficulty": 2.5, "node_id": "abc"}
        info_type, info_payload = packets.decode_packet(packets.info_packet(info))
        self.assertEqual(info_type, PacketType.INFO)
        self.assertEqual(packets.decode_info_payload(info_payload), info)

        accepted_hash = packets.decode_packet(packets.block_accepted_packet("ab" * 32))
        self.assertEqual(packets.decode_accepted_hash(accepted_hash[1]), "ab" * 32)

        with self.assertRaises(ValueError):
            packets.decode_accepted_hash(b"short")
        with self.assertRaises(ValueError):
            packets.decode_info_payload(b"not json")
        with self.assertRaises(ValueError):
            packets.decode_info_payload(b"[]")
        with self.assertRaises(ValueError):
            packets.decode_chain_payload(b"")
        with self.assertRaises(ValueError):
            packets.decode_mempool_payload(b"")
        with self.assertRaises(ValueError):
            packets.decode_chain_payload(encode_blocks([block])[:-1])
        with self.assertRaises(ValueError):
            packets.decode_mempool_payload(b"\x00\x00\x00\x01")
        with self.assertRaises(ValueError):
            packets.decode_balance_payload(b"\x00" * 40)

        # Full round-trip through the encode_blocks/decode_blocks helpers.
        raw_blocks = encode_blocks([block])
        self.assertEqual(decode_blocks(raw_blocks)[0].hash_hex(), block.hash_hex())

    def test_new_builder_validation(self) -> None:
        block = Block.create_genesis(target=MAX_TARGET, miner=self.sender.get_address())
        with self.assertRaises(TypeError):
            packets.block_packet(object())  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            packets.work_packet(object())  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            packets.get_work_packet("not-an-address")
        with self.assertRaises(ValueError):
            packets.block_accepted_packet("short")
        with self.assertRaises(ValueError):
            packets.transaction_accepted_packet("zz" * 32)
        with self.assertRaises(TypeError):
            packets.info_packet([])  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            packets.mempool_packet([object()])  # type: ignore[list-item]
        self.assertEqual(packets.decode_packet(packets.chain_packet([block]))[0], PacketType.CHAIN)

    def test_builder_validation(self) -> None:
        with self.assertRaises(TypeError):
            packets.handshake_packet(123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            packets.balance_packet(self.sender, True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            packets.balance_packet(self.sender, -1)
        with self.assertRaises(ValueError):
            packets.balance_packet(self.sender, math.nan)
        with self.assertRaises(TypeError):
            packets.error_packet(1)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            packets.transaction_packet(object())  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            packets.transaction_packet(Transaction(self.sender, self.receiver, 5))

    def test_peers_payload(self) -> None:
        entries = [
            {"host": "1.2.3.4", "port": 6789, "node_id": "abc"},
            {"host": "5.6.7.8", "port": 1234, "node_id": ""},
        ]
        encoded = packets.peers_packet(entries)
        packet_type, payload = packets.decode_packet(encoded)
        self.assertEqual(packet_type, PacketType.PEERS)
        self.assertEqual(
            packets.decode_peers_payload(payload),
            [
                {"host": "1.2.3.4", "port": 6789, "node_id": "abc"},
                {"host": "5.6.7.8", "port": 1234},
            ],
        )

        invalid_payloads = [
            b"not json",
            b"[]",
            json.dumps({"peers": "bad"}).encode(),
            json.dumps({"peers": ["bad"]}).encode(),
            json.dumps({"peers": [{"host": "", "port": 1}]}).encode(),
            json.dumps({"peers": [{"host": "a", "port": True}]}).encode(),
            json.dumps({"peers": [{"host": "a", "port": 0}]}).encode(),
            json.dumps({"peers": [{"host": "a", "port": 70000}]}).encode(),
            json.dumps({"peers": [{"host": "a", "port": 1, "node_id": 1}]}).encode(),
            b"\xff",
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                packets.decode_peers_payload(payload)

    def test_peer_advertisement(self) -> None:
        self.assertEqual(
            packets.get_peers_packet(), packets.encode_packet(PacketType.GET_PEERS)
        )
        self.assertIsNone(packets.decode_peer_advertisement(b""))

        peer = {"host": "abc.onion", "port": 6789, "node_id": "node-a"}
        packet = packets.get_peers_packet(peer)
        packet_type, payload = packets.decode_packet(packet)
        self.assertEqual(packet_type, PacketType.GET_PEERS)
        self.assertEqual(packets.decode_peer_advertisement(payload), peer)

        invalid = [
            b"not json",
            json.dumps([]).encode(),
            json.dumps({"peers": []}).encode(),
            json.dumps({"peer": {"host": "", "port": 1}}).encode(),
            json.dumps({"peer": {"host": "a", "port": True}}).encode(),
            json.dumps({"peer": {"host": "a", "port": 0}}).encode(),
            json.dumps({"peer": {"host": "a", "port": 1, "node_id": 1}}).encode(),
            b"\xff",
        ]
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                packets.decode_peer_advertisement(payload)

    def test_send_and_receive_over_socketpair(self) -> None:
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        sent = packets.send_packet(left, PacketType.PING, b"hello")
        self.assertGreater(sent, 0)
        self.assertEqual(packets.recv_packet(right), (PacketType.PING, b"hello"))

        packets.send_error(left, "boom")
        self.assertEqual(packets.recv_packet(right), (PacketType.ERROR, b"boom"))

        packets.send_peers(left, [{"host": "h", "port": 1}])
        packet_type, payload = packets.recv_packet(right)
        self.assertEqual(packet_type, PacketType.PEERS)
        self.assertEqual(packets.decode_peers_payload(payload), [{"host": "h", "port": 1}])

    def test_recv_packet_errors(self) -> None:
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        packet = packets.encode_packet(PacketType.PING, b"hello")
        framed = bytearray(packets.frame_packet(packet))
        framed[0] ^= 0xFF
        left.sendall(bytes(framed))
        with self.assertRaises(ValueError):
            packets.recv_packet(right)

        left.close()
        with self.assertRaises(ConnectionError):
            packets.recv_packet(right)

    def test_send_helpers(self) -> None:
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        calls = [
            (lambda: packets.send_ping(left, b"n"), PacketType.PING, b"n"),
            (lambda: packets.send_pong(left, b"n"), PacketType.PONG, b"n"),
            (lambda: packets.send_get_peers(left), PacketType.GET_PEERS, b""),
            (lambda: packets.send_error(left, "err"), PacketType.ERROR, b"err"),
        ]
        for send, expected_type, expected_payload in calls:
            self.assertGreater(send(), 0)
            self.assertEqual(packets.recv_packet(right), (expected_type, expected_payload))

        packets.send_handshake(left, self.sender)
        packet_type, payload = packets.recv_packet(right)
        self.assertEqual(packet_type, PacketType.HANDSHAKE)
        self.assertEqual(payload, bytes([PROTOCOL_VERSION]) + self.sender.get_public_bytes())

        packets.send_transaction(left, self.transaction)
        packet_type, payload = packets.recv_packet(right)
        self.assertEqual(packet_type, PacketType.TRANSACTION)
        self.assertEqual(payload, self.transaction.to_bytes())

        block = Block.create_genesis(target=MAX_TARGET, miner=self.sender.get_address())
        calls = [
            (lambda: packets.send_get_work(left, self.sender), PacketType.GET_WORK),
            (lambda: packets.send_block(left, block), PacketType.BLOCK),
            (lambda: packets.send_work(left, block), PacketType.WORK),
            (
                lambda: packets.send_block_accepted(left, block.hash_hex()),
                PacketType.BLOCK_ACCEPTED,
            ),
            (
                lambda: packets.send_transaction_accepted(left, self.transaction.tx_id),
                PacketType.TRANSACTION_ACCEPTED,
            ),
            (lambda: packets.send_get_chain(left), PacketType.GET_CHAIN),
            (lambda: packets.send_chain(left, [block]), PacketType.CHAIN),
            (lambda: packets.send_get_mempool(left), PacketType.GET_MEMPOOL),
            (lambda: packets.send_mempool(left, [self.transaction]), PacketType.MEMPOOL),
            (lambda: packets.send_get_info(left), PacketType.GET_INFO),
            (lambda: packets.send_info(left, {"height": 1}), PacketType.INFO),
            (lambda: packets.send_get_balance(left, self.sender), PacketType.GET_BALANCE),
            (lambda: packets.send_balance(left, self.sender, 2.0), PacketType.BALANCE),
        ]
        for send, expected_type in calls:
            with self.subTest(expected_type=expected_type):
                self.assertGreater(send(), 0)
                actual_type, _ = packets.recv_packet(right)
                self.assertEqual(actual_type, expected_type)

        with self.assertRaises(ValueError):
            packets.send_transaction(left, Transaction(self.sender, self.receiver, 5))


if __name__ == "__main__":
    unittest.main()
