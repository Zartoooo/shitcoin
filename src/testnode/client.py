import socket

from node import packets
from node.node import SC_CLIENT_NODE_PORT
from node.packets import PROTOCOL_VERSION, PacketType
from node.transaction import Transaction
from node.wallet import Wallet

DEFAULT_HOST = "127.0.0.1"


class NodeTestClient:
    """Sends custom packets to a NodeServer using its wire format.

    Wire format: 8 byte FNV64 checksum of the packet, 4 byte network order
    packet length, then the packet itself (message code byte + payload).
    The checksum is computed automatically.
    """

    def __init__(self, host: str = DEFAULT_HOST, port: int = SC_CLIENT_NODE_PORT, timeout: float | None = None):
        self.host = host
        self.port = port
        self.client: socket.socket = socket.create_connection((host, port), timeout=timeout)

    def send_raw_packet(self, packet: bytes) -> int:
        framed = packets.frame_packet(packet)
        self.client.sendall(framed)
        return len(framed)

    def send_packet(self, packet_type: PacketType | int, payload: bytes = b"") -> int:
        return packets.send_packet(self.client, packet_type, payload)

    def recv_packet(self) -> tuple[PacketType | int, bytes]:
        return packets.recv_packet(self.client)

    def send_message(self, code: int, message: str | bytes) -> int:
        if not 0 <= code <= 255:
            raise ValueError("Message code must fit in a single byte (0-255)")

        payload = message.encode() if isinstance(message, str) else message
        return self.send_packet(code, payload)

    def handshake(self, public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION) -> int:
        return packets.send_handshake(self.client, public_key, version)

    def handshake_ack(self, public_key: Wallet | str | bytes, version: int = PROTOCOL_VERSION) -> int:
        return packets.send_handshake_ack(self.client, public_key, version)

    def ping(self, nonce: bytes = b"") -> int:
        return packets.send_ping(self.client, nonce)

    def pong(self, nonce: bytes = b"") -> int:
        return packets.send_pong(self.client, nonce)

    def send_transaction(self, transaction: Transaction) -> int:
        return packets.send_transaction(self.client, transaction)

    def get_balance(self, public_key: Wallet | str | bytes) -> int:
        return packets.send_get_balance(self.client, public_key)

    def send_balance(self, public_key: Wallet | str | bytes, amount: float) -> int:
        return packets.send_balance(self.client, public_key, amount)

    def send_error(self, message: str) -> int:
        return packets.send_error(self.client, message)

    def get_peers(self) -> list[dict[str, object]]:
        self.send_packet(PacketType.GET_PEERS)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.PEERS:
            raise ValueError(f"Expected PEERS response, got {packet_type!r}")
        return packets.decode_peers_payload(payload)

    def close(self):
        self.client.close()

    def __enter__(self) -> "NodeTestClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
