"""Shared packet framing, packet types and send helpers."""

import json
import math
import struct
from enum import IntEnum

from .transaction import Transaction
from .utilities import fnv1_64
from .wallet import Wallet

CHECKSUM_SIZE = 8
LENGTH_SIZE = 4
HEADER_SIZE = CHECKSUM_SIZE + LENGTH_SIZE
MAX_PACKET_SIZE = 1024 * 1024

PROTOCOL_VERSION = 1


class PacketType(IntEnum):
    HANDSHAKE = 0x01
    HANDSHAKE_ACK = 0x02
    PING = 0x03
    PONG = 0x04
    TRANSACTION = 0x10
    GET_BALANCE = 0x11
    BALANCE = 0x12
    GET_PEERS = 0x20
    PEERS = 0x21
    ERROR = 0xFF


def encode_packet(packet_type: PacketType | int, payload: bytes = b"") -> bytes:
    code = int(packet_type)
    if not 0 <= code <= 0xFF:
        raise ValueError("Packet type must fit in one byte (0-255)")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("Packet payload must be bytes")

    return bytes([code]) + bytes(payload)


def decode_packet(packet: bytes) -> tuple[PacketType | int, bytes]:
    if not packet:
        raise ValueError("Packet is empty")

    code = packet[0]
    try:
        packet_type: PacketType | int = PacketType(code)
    except ValueError:
        packet_type = code

    return packet_type, packet[1:]


def frame_packet(packet: bytes) -> bytes:
    """Add the checksum and length header to an encoded packet."""
    if not isinstance(packet, (bytes, bytearray)):
        raise TypeError("Packet must be bytes")
    packet = bytes(packet)
    if len(packet) > MAX_PACKET_SIZE:
        raise ValueError("Packet too large")

    checksum = fnv1_64(packet).to_bytes(CHECKSUM_SIZE, "big")
    length = struct.pack("!I", len(packet))
    return checksum + length + packet


def _recv_exact(sock, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)
    return bytes(data)


def recv_packet(sock) -> tuple[PacketType | int, bytes]:
    """Read, verify and decode one framed packet from a socket."""
    header = _recv_exact(sock, HEADER_SIZE)
    checksum = header[:CHECKSUM_SIZE]
    length = struct.unpack("!I", header[CHECKSUM_SIZE:])[0]
    if length > MAX_PACKET_SIZE:
        raise ValueError("Packet too large")

    packet = _recv_exact(sock, length)
    expected = fnv1_64(packet).to_bytes(CHECKSUM_SIZE, "big")
    if checksum != expected:
        raise ValueError("Invalid packet checksum")

    return decode_packet(packet)


def send_packet(sock, packet_type: PacketType | int, payload: bytes = b"") -> int:
    """Encode, frame and send a packet. Returns the number of bytes sent."""
    framed = frame_packet(encode_packet(packet_type, payload))
    sock.sendall(framed)
    return len(framed)


def _public_key_bytes(public_key: Wallet | str | bytes) -> bytes:
    if isinstance(public_key, Wallet):
        return public_key.get_public_bytes()
    if isinstance(public_key, str):
        return Wallet.from_address(public_key).get_public_bytes()
    if isinstance(public_key, (bytes, bytearray)):
        return Wallet.from_public_bytes(bytes(public_key)).get_public_bytes()

    raise TypeError("Public key must be a Wallet, hex string or bytes")


def _amount_bytes(amount: float) -> bytes:
    if isinstance(amount, bool) or not isinstance(amount, (int, float)):
        raise TypeError("Amount must be a number")
    if not math.isfinite(amount) or amount < 0:
        raise ValueError("Amount must be a finite, non-negative number")
    return struct.pack("!d", float(amount))


def handshake_packet(
    public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION
) -> bytes:
    return encode_packet(
        PacketType.HANDSHAKE,
        bytes([version]) + _public_key_bytes(public_key),
    )


def handshake_ack_packet(
    public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION
) -> bytes:
    return encode_packet(
        PacketType.HANDSHAKE_ACK,
        bytes([version]) + _public_key_bytes(public_key),
    )


def ping_packet(nonce: bytes = b"") -> bytes:
    return encode_packet(PacketType.PING, nonce)


def pong_packet(nonce: bytes = b"") -> bytes:
    return encode_packet(PacketType.PONG, nonce)


def transaction_packet(transaction: Transaction) -> bytes:
    if not isinstance(transaction, Transaction):
        raise TypeError("Expected a Transaction")
    if not transaction.check_validity():
        raise ValueError("Cannot send an invalid transaction")
    return encode_packet(PacketType.TRANSACTION, transaction.to_bytes())


def get_balance_packet(public_key: Wallet | str | bytes) -> bytes:
    return encode_packet(PacketType.GET_BALANCE, _public_key_bytes(public_key))


def balance_packet(public_key: Wallet | str | bytes, amount: float) -> bytes:
    return encode_packet(
        PacketType.BALANCE,
        _public_key_bytes(public_key) + _amount_bytes(amount),
    )


def get_peers_packet() -> bytes:
    return encode_packet(PacketType.GET_PEERS)


def peers_payload(peers: list[dict[str, object]]) -> bytes:
    return json.dumps({"peers": peers}, separators=(",", ":")).encode("utf-8")


def peers_packet(peers: list[dict[str, object]]) -> bytes:
    return encode_packet(PacketType.PEERS, peers_payload(peers))


def decode_peers_payload(payload: bytes) -> list[dict[str, object]]:
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid peer list payload") from exc

    if not isinstance(data, dict) or not isinstance(data.get("peers"), list):
        raise ValueError("Invalid peer list payload")

    peers: list[dict[str, object]] = []
    for entry in data["peers"]:
        if not isinstance(entry, dict):
            raise ValueError("Invalid peer entry")
        host = entry.get("host")
        port = entry.get("port")
        node_id = entry.get("node_id")
        if not isinstance(host, str) or not host:
            raise ValueError("Invalid peer host")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Invalid peer port")
        if node_id is not None and not isinstance(node_id, str):
            raise ValueError("Invalid peer node_id")

        cleaned: dict[str, object] = {"host": host, "port": port}
        if node_id:
            cleaned["node_id"] = node_id
        peers.append(cleaned)

    return peers


def error_packet(message: str) -> bytes:
    if not isinstance(message, str):
        raise TypeError("Error message must be a string")
    return encode_packet(PacketType.ERROR, message.encode("utf-8"))


# Send helpers: frame and transmit a pre-built packet.


def send_ping(sock, nonce: bytes = b"") -> int:
    return send_packet(sock, PacketType.PING, nonce)


def send_pong(sock, nonce: bytes = b"") -> int:
    return send_packet(sock, PacketType.PONG, nonce)


def send_handshake(
    sock, public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION
) -> int:
    return send_packet(
        sock, PacketType.HANDSHAKE, bytes([version]) + _public_key_bytes(public_key)
    )


def send_handshake_ack(
    sock, public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION
) -> int:
    return send_packet(
        sock,
        PacketType.HANDSHAKE_ACK,
        bytes([version]) + _public_key_bytes(public_key),
    )


def send_transaction(sock, transaction: Transaction) -> int:
    if not isinstance(transaction, Transaction):
        raise TypeError("Expected a Transaction")
    if not transaction.check_validity():
        raise ValueError("Cannot send an invalid transaction")
    return send_packet(sock, PacketType.TRANSACTION, transaction.to_bytes())


def send_get_balance(sock, public_key: Wallet | str | bytes) -> int:
    return send_packet(sock, PacketType.GET_BALANCE, _public_key_bytes(public_key))


def send_balance(sock, public_key: Wallet | str | bytes, amount: float) -> int:
    return send_packet(
        sock,
        PacketType.BALANCE,
        _public_key_bytes(public_key) + _amount_bytes(amount),
    )


def send_get_peers(sock) -> int:
    return send_packet(sock, PacketType.GET_PEERS)


def send_peers(sock, peers: list[dict[str, object]]) -> int:
    return send_packet(sock, PacketType.PEERS, peers_payload(peers))


def send_error(sock, message: str) -> int:
    if not isinstance(message, str):
        raise TypeError("Error message must be a string")
    return send_packet(sock, PacketType.ERROR, message.encode("utf-8"))
