"""Shared packet framing, packet types and send helpers."""

import json
import math
import struct
from enum import IntEnum

from ..core.address import is_valid_address
from ..core.block import Block, decode_blocks, encode_blocks
from ..core.hashing import sha256_64
from ..core.security import constant_time_equals, strict_json_loads
from ..core.transaction import Transaction
from ..core.wallet import Wallet
from .peers import validate_host, validate_node_id

CHECKSUM_SIZE = 8
LENGTH_SIZE = 4
HEADER_SIZE = CHECKSUM_SIZE + LENGTH_SIZE
MAX_PACKET_SIZE = 1024 * 1024
MAX_PEERS_PER_PAYLOAD = 256
MAX_ERROR_MESSAGE_SIZE = 4096

PROTOCOL_VERSION = 1


class PacketType(IntEnum):
    HANDSHAKE = 0x01
    HANDSHAKE_ACK = 0x02
    PING = 0x03
    PONG = 0x04
    TRANSACTION = 0x10
    GET_BALANCE = 0x11
    BALANCE = 0x12
    BLOCK = 0x13
    GET_WORK = 0x14
    WORK = 0x15
    BLOCK_ACCEPTED = 0x16
    GET_CHAIN = 0x17
    CHAIN = 0x18
    GET_MEMPOOL = 0x19
    MEMPOOL = 0x1A
    TRANSACTION_ACCEPTED = 0x1B
    GET_INFO = 0x1C
    INFO = 0x1D
    GET_PEERS = 0x20
    PEERS = 0x21
    ERROR = 0xFF


def encode_packet(packet_type: PacketType | int, payload: bytes = b"") -> bytes:
    """Encode a packet type and payload without framing."""
    code = int(packet_type)
    if not 0 <= code <= 0xFF:
        raise ValueError("Packet type must fit in one byte (0-255)")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("Packet payload must be bytes")

    return bytes([code]) + bytes(payload)


def decode_packet(packet: bytes) -> tuple[PacketType | int, bytes]:
    """Decode an unframed packet into its type and payload."""
    if not packet:
        raise ValueError("Packet is empty")

    code = packet[0]
    try:
        packet_type: PacketType | int = PacketType(code)
    except ValueError:
        packet_type = code

    return packet_type, packet[1:]


def frame_checksum(packet: bytes) -> bytes:
    """Return the truncated SHA-256 checksum for an encoded packet."""
    return sha256_64(packet)


def frame_packet(packet: bytes) -> bytes:
    """Add the checksum and length header to an encoded packet."""
    if not isinstance(packet, (bytes, bytearray)):
        raise TypeError("Packet must be bytes")
    packet = bytes(packet)
    if len(packet) > MAX_PACKET_SIZE:
        raise ValueError("Packet too large")

    checksum = frame_checksum(packet)
    length = struct.pack("!I", len(packet))
    return checksum + length + packet


def unpack_header(header: bytes) -> tuple[bytes, int]:
    """Parse a frame header into its checksum and packet length."""
    if len(header) != HEADER_SIZE:
        raise ValueError("Invalid packet header size")

    checksum = bytes(header[:CHECKSUM_SIZE])
    length = struct.unpack("!I", header[CHECKSUM_SIZE:])[0]
    if length < 1:
        raise ValueError("Packet is empty")
    if length > MAX_PACKET_SIZE:
        raise ValueError("Packet too large")
    return checksum, length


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
    checksum, length = unpack_header(header)

    packet = _recv_exact(sock, length)
    if not constant_time_equals(checksum, frame_checksum(packet)):
        raise ValueError("Invalid packet checksum")

    return decode_packet(packet)


def _send_encoded(sock, packet: bytes) -> int:
    """Frame and send an already-encoded packet."""
    framed = frame_packet(packet)
    sock.sendall(framed)
    return len(framed)


def send_packet(sock, packet_type: PacketType | int, payload: bytes = b"") -> int:
    """Encode, frame and send a packet. Returns the number of bytes sent."""
    return _send_encoded(sock, encode_packet(packet_type, payload))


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


def _address_string(address: Wallet | str) -> str:
    if isinstance(address, Wallet):
        address = address.get_address()
    if not isinstance(address, str) or not is_valid_address(address):
        raise ValueError("Invalid wallet address")
    return address


def _hash_bytes(value: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("Hash must be a 64-character hex string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError("Hash must be a 64-character hex string") from exc


def _encode_transactions(transactions: list[Transaction]) -> bytes:
    parts = [struct.pack("!I", len(transactions))]
    for transaction in transactions:
        if not isinstance(transaction, Transaction):
            raise TypeError("Expected Transaction objects")
        raw = transaction.to_bytes()
        parts.append(struct.pack("!I", len(raw)))
        parts.append(raw)
    return b"".join(parts)


def _decode_transactions(payload: bytes, *, verify: bool = True) -> list[Transaction]:
    if len(payload) < 4:
        raise ValueError("Transaction list payload is too short")
    count = struct.unpack_from("!I", payload, 0)[0]
    offset = 4
    if count > 100_000:
        raise ValueError("Transaction list is too large")

    transactions: list[Transaction] = []
    for _ in range(count):
        if len(payload) - offset < 4:
            raise ValueError("Transaction list payload is truncated")
        length = struct.unpack_from("!I", payload, offset)[0]
        offset += 4
        if len(payload) - offset < length:
            raise ValueError("Transaction list payload is truncated")
        transactions.append(
            Transaction.from_bytes(payload[offset : offset + length], verify=verify)
        )
        offset += length
    if offset != len(payload):
        raise ValueError("Unexpected trailing transaction list data")
    return transactions


def handshake_packet(public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION) -> bytes:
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


def decode_balance_payload(payload: bytes) -> tuple[bytes, float]:
    expected_size = 33 + 8
    if len(payload) != expected_size:
        raise ValueError("Invalid balance payload length")
    public_key = payload[:33]
    amount = struct.unpack("!d", payload[33:])[0]
    if not math.isfinite(amount) or amount < 0:
        raise ValueError("Invalid balance amount")
    return public_key, amount


def block_packet(block: Block) -> bytes:
    if not isinstance(block, Block):
        raise TypeError("Expected a Block")
    return encode_packet(PacketType.BLOCK, block.to_bytes())


def get_work_packet(miner: Wallet | str) -> bytes:
    return encode_packet(PacketType.GET_WORK, _address_string(miner).encode("utf-8"))


def work_packet(block: Block) -> bytes:
    if not isinstance(block, Block):
        raise TypeError("Expected a Block")
    return encode_packet(PacketType.WORK, block.to_bytes())


def block_accepted_packet(block_hash: str) -> bytes:
    return encode_packet(PacketType.BLOCK_ACCEPTED, _hash_bytes(block_hash))


def transaction_accepted_packet(tx_id: str) -> bytes:
    return encode_packet(PacketType.TRANSACTION_ACCEPTED, _hash_bytes(tx_id))


def get_chain_packet() -> bytes:
    return encode_packet(PacketType.GET_CHAIN)


def chain_packet(blocks: list[Block]) -> bytes:
    return encode_packet(PacketType.CHAIN, encode_blocks(blocks))


def decode_chain_payload(payload: bytes, *, verify: bool = True) -> list[Block]:
    return decode_blocks(payload, verify=verify)


def get_mempool_packet() -> bytes:
    return encode_packet(PacketType.GET_MEMPOOL)


def mempool_packet(transactions: list[Transaction]) -> bytes:
    return encode_packet(PacketType.MEMPOOL, _encode_transactions(transactions))


def decode_mempool_payload(payload: bytes, *, verify: bool = True) -> list[Transaction]:
    return _decode_transactions(payload, verify=verify)


def get_info_packet() -> bytes:
    return encode_packet(PacketType.GET_INFO)


def info_packet(info: dict[str, object]) -> bytes:
    if not isinstance(info, dict):
        raise TypeError("Info payload must be a dict")
    return encode_packet(
        PacketType.INFO,
        json.dumps(info, separators=(",", ":"), allow_nan=False).encode("utf-8"),
    )


def decode_info_payload(payload: bytes) -> dict[str, object]:
    try:
        data = strict_json_loads(payload)
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise ValueError("Invalid info payload") from exc
    if not isinstance(data, dict):
        raise ValueError("Invalid info payload")
    return data


def decode_accepted_hash(payload: bytes) -> str:
    if len(payload) != 32:
        raise ValueError("Invalid accepted hash payload")
    return payload.hex()


def _decode_peer_entry(entry: object) -> dict[str, object]:
    if not isinstance(entry, dict):
        raise ValueError("Invalid peer entry")
    host = entry.get("host")
    port = entry.get("port")
    node_id = entry.get("node_id")
    if not isinstance(host, str) or not host:
        raise ValueError("Invalid peer host")
    try:
        host = validate_host(host)
    except ValueError as exc:
        raise ValueError("Invalid peer host") from exc
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid peer port")
    try:
        node_id = validate_node_id(node_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid peer node_id") from exc

    cleaned: dict[str, object] = {"host": host, "port": port}
    if node_id:
        cleaned["node_id"] = node_id
    return cleaned


def get_peers_packet(peer: dict[str, object] | None = None) -> bytes:
    if peer is None:
        return encode_packet(PacketType.GET_PEERS)
    advertised = _decode_peer_entry(peer)
    payload = json.dumps({"peer": advertised}, separators=(",", ":")).encode("utf-8")
    return encode_packet(PacketType.GET_PEERS, payload)


def decode_peer_advertisement(payload: bytes) -> dict[str, object] | None:
    """Decode an optional self-advertisement attached to a GET_PEERS request."""
    if not payload:
        return None
    try:
        data = strict_json_loads(payload)
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise ValueError("Invalid peer advertisement") from exc
    if not isinstance(data, dict) or "peer" not in data:
        raise ValueError("Invalid peer advertisement")
    return _decode_peer_entry(data["peer"])


def peers_payload(peers: list[dict[str, object]]) -> bytes:
    return json.dumps({"peers": peers}, separators=(",", ":")).encode("utf-8")


def peers_packet(peers: list[dict[str, object]]) -> bytes:
    return encode_packet(PacketType.PEERS, peers_payload(peers))


def decode_peers_payload(payload: bytes) -> list[dict[str, object]]:
    try:
        data = strict_json_loads(payload)
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise ValueError("Invalid peer list payload") from exc

    if not isinstance(data, dict) or not isinstance(data.get("peers"), list):
        raise ValueError("Invalid peer list payload")
    if len(data["peers"]) > MAX_PEERS_PER_PAYLOAD:
        raise ValueError("Peer list payload is too large")
    return [_decode_peer_entry(entry) for entry in data["peers"]]


def error_packet(message: str) -> bytes:
    if not isinstance(message, str):
        raise TypeError("Error message must be a string")
    payload = message.encode("utf-8")[:MAX_ERROR_MESSAGE_SIZE]
    return encode_packet(PacketType.ERROR, payload)


# Send helpers: frame and transmit a pre-built packet.


def send_ping(sock, nonce: bytes = b"") -> int:
    return _send_encoded(sock, ping_packet(nonce))


def send_pong(sock, nonce: bytes = b"") -> int:
    return _send_encoded(sock, pong_packet(nonce))


def send_handshake(sock, public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION) -> int:
    return _send_encoded(sock, handshake_packet(public_key, version))


def send_handshake_ack(
    sock, public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION
) -> int:
    return _send_encoded(sock, handshake_ack_packet(public_key, version))


def send_transaction(sock, transaction: Transaction) -> int:
    return _send_encoded(sock, transaction_packet(transaction))


def send_get_balance(sock, public_key: Wallet | str | bytes) -> int:
    return _send_encoded(sock, get_balance_packet(public_key))


def send_balance(sock, public_key: Wallet | str | bytes, amount: float) -> int:
    return _send_encoded(sock, balance_packet(public_key, amount))


def send_block(sock, block: Block) -> int:
    return _send_encoded(sock, block_packet(block))


def send_get_work(sock, miner: Wallet | str) -> int:
    return _send_encoded(sock, get_work_packet(miner))


def send_work(sock, block: Block) -> int:
    return _send_encoded(sock, work_packet(block))


def send_block_accepted(sock, block_hash: str) -> int:
    return _send_encoded(sock, block_accepted_packet(block_hash))


def send_transaction_accepted(sock, tx_id: str) -> int:
    return _send_encoded(sock, transaction_accepted_packet(tx_id))


def send_get_chain(sock) -> int:
    return _send_encoded(sock, get_chain_packet())


def send_chain(sock, blocks: list[Block]) -> int:
    return _send_encoded(sock, chain_packet(blocks))


def send_get_mempool(sock) -> int:
    return _send_encoded(sock, get_mempool_packet())


def send_mempool(sock, transactions: list[Transaction]) -> int:
    return _send_encoded(sock, mempool_packet(transactions))


def send_get_info(sock) -> int:
    return _send_encoded(sock, get_info_packet())


def send_info(sock, info: dict[str, object]) -> int:
    return _send_encoded(sock, info_packet(info))


def send_get_peers(sock, peer: dict[str, object] | None = None) -> int:
    return _send_encoded(sock, get_peers_packet(peer))


def send_peers(sock, peers: list[dict[str, object]]) -> int:
    return _send_encoded(sock, peers_packet(peers))


def send_error(sock, message: str) -> int:
    return _send_encoded(sock, error_packet(message))
