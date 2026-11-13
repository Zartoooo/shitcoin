import socket
import struct

from node.utilities import fnv1_64
from node.node import SC_CLIENT_NODE_PORT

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

    def send_raw_packet(self, packet: bytes):
        checksum = fnv1_64(packet).to_bytes(8, "big")
        length = struct.pack("!I", len(packet))
        self.client.sendall(checksum + length + packet)

    def send_message(self, code: int, message: str | bytes):
        if not 0 <= code <= 255:
            raise ValueError("Message code must fit in a single byte (0-255)")

        payload = message.encode() if isinstance(message, str) else message
        self.send_raw_packet(bytes([code]) + payload)

    def close(self):
        self.client.close()

    def __enter__(self) -> "NodeTestClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
