import math
import socket
import ssl

from node.core.block import Block
from node.core.transaction import Transaction
from node.core.wallet import Wallet
from node.network import packets
from node.network.packets import PROTOCOL_VERSION, PacketType
from node.network.server import DEFAULT_PORT
from node.network.tor import (
    DEFAULT_TOR_HOST,
    DEFAULT_TOR_SOCKS_PORT,
    is_onion_host,
    parse_socks_proxy,
    socks5_connect,
)

DEFAULT_HOST = "127.0.0.1"


class NodeTestClient:
    """Sends custom packets to a NodeServer using its wire format.

    Wire format: 8 byte truncated SHA-256 checksum of the packet, 4 byte
    network-order packet length, then the packet itself (message code byte +
    payload). The checksum is computed automatically. Pass an ``ssl_context``
    to connect to a TLS-enabled node, or ``socks_proxy`` to connect through a
    SOCKS5/Tor proxy. ``.onion`` hosts automatically use a local Tor SOCKS5
    proxy on 127.0.0.1:9050 unless ``socks_proxy`` is provided.
    """

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        timeout: float | None = None,
        *,
        ssl_context: ssl.SSLContext | None = None,
        socks_proxy: object | None = None,
    ):
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Host must be a non-empty string")
        host = host.strip()
        if any(ord(char) <= 32 or ord(char) == 127 for char in host):
            raise ValueError("Host contains control characters or whitespace")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Port must be an integer between 1 and 65535")
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("Timeout must be a positive finite number")
        if ssl_context is not None and not isinstance(ssl_context, ssl.SSLContext):
            raise TypeError("ssl_context must be an ssl.SSLContext or None")
        proxy: tuple[str, int] | None
        if socks_proxy is not None:
            proxy = parse_socks_proxy(socks_proxy)
        elif is_onion_host(host):
            proxy = (DEFAULT_TOR_HOST, DEFAULT_TOR_SOCKS_PORT)
        else:
            proxy = None
        self.host = host
        self.port = port
        self.socks_proxy = proxy
        if proxy is not None:
            raw_socket = socks5_connect(host, port, proxy=proxy, timeout=timeout)
        else:
            raw_socket = socket.create_connection((host, port), timeout=timeout)
        if ssl_context is not None:
            try:
                self.client: socket.socket = ssl_context.wrap_socket(
                    raw_socket, server_hostname=host
                )
            except BaseException:
                raw_socket.close()
                raise
        else:
            self.client = raw_socket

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

    def handshake(
        self,
        public_key: Wallet | str | bytes,
        version: int = PROTOCOL_VERSION,
    ) -> int:
        return packets.send_handshake(self.client, public_key, version)

    def handshake_ack(
        self,
        public_key: Wallet | str | bytes,
        version: int = PROTOCOL_VERSION,
    ) -> int:
        return packets.send_handshake_ack(self.client, public_key, version)

    def ping(self, nonce: bytes = b"") -> int:
        return packets.send_ping(self.client, nonce)

    def pong(self, nonce: bytes = b"") -> int:
        return packets.send_pong(self.client, nonce)

    def send_transaction(self, transaction: Transaction) -> int:
        return packets.send_transaction(self.client, transaction)

    def submit_transaction(self, transaction: Transaction) -> tuple[bool, str]:
        self.send_transaction(transaction)
        packet_type, payload = self.recv_packet()
        if packet_type == PacketType.TRANSACTION_ACCEPTED:
            return True, packets.decode_accepted_hash(payload)
        if packet_type == PacketType.ERROR:
            return False, payload.decode("utf-8", errors="replace")
        raise ValueError(f"Unexpected response to transaction: {packet_type!r}")

    def get_balance(self, public_key: Wallet | str | bytes) -> int:
        return packets.send_get_balance(self.client, public_key)

    def request_balance(self, public_key: Wallet | str | bytes) -> float:
        self.get_balance(public_key)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.BALANCE:
            raise ValueError(f"Expected BALANCE response, got {packet_type!r}")
        _, amount = packets.decode_balance_payload(payload)
        return amount

    def send_balance(self, public_key: Wallet | str | bytes, amount: float) -> int:
        return packets.send_balance(self.client, public_key, amount)

    def send_block(self, block: Block) -> int:
        return packets.send_block(self.client, block)

    def submit_block(self, block: Block) -> tuple[bool, str]:
        self.send_block(block)
        packet_type, payload = self.recv_packet()
        if packet_type == PacketType.BLOCK_ACCEPTED:
            return True, packets.decode_accepted_hash(payload)
        if packet_type == PacketType.ERROR:
            return False, payload.decode("utf-8", errors="replace")
        raise ValueError(f"Unexpected response to block: {packet_type!r}")

    def get_work(self, miner: Wallet | str) -> Block:
        packets.send_get_work(self.client, miner)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.WORK:
            if packet_type == PacketType.ERROR:
                raise ValueError(payload.decode("utf-8", errors="replace"))
            raise ValueError(f"Expected WORK response, got {packet_type!r}")
        return Block.from_bytes(payload)

    def get_chain(self) -> list[Block]:
        packets.send_get_chain(self.client)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.CHAIN:
            raise ValueError(f"Expected CHAIN response, got {packet_type!r}")
        return packets.decode_chain_payload(payload)

    def get_mempool(self) -> list[Transaction]:
        packets.send_get_mempool(self.client)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.MEMPOOL:
            raise ValueError(f"Expected MEMPOOL response, got {packet_type!r}")
        return packets.decode_mempool_payload(payload)

    def get_info(self) -> dict[str, object]:
        packets.send_get_info(self.client)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.INFO:
            raise ValueError(f"Expected INFO response, got {packet_type!r}")
        return packets.decode_info_payload(payload)

    def send_error(self, message: str) -> int:
        return packets.send_error(self.client, message)

    def get_peers(self) -> list[dict[str, object]]:
        self.send_packet(PacketType.GET_PEERS)
        packet_type, payload = self.recv_packet()
        if packet_type != PacketType.PEERS:
            raise ValueError(f"Expected PEERS response, got {packet_type!r}")
        return packets.decode_peers_payload(payload)

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> NodeTestClient:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
