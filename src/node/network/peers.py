"""Peer models, address parsing and the thread-safe peer registry."""

import ipaddress
import re
import threading
import time
from dataclasses import dataclass, field

MAX_HOST_LENGTH = 253
MAX_NODE_ID_LENGTH = 128
MAX_PEERS = 4096
_LABEL_PATTERN = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_NODE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]+$")


def validate_host(host: str) -> str:
    """Validate and canonically normalize a peer host (IP literal or hostname)."""
    if not isinstance(host, str) or not host:
        raise ValueError("Invalid peer host")
    if len(host) > MAX_HOST_LENGTH or host != host.strip():
        raise ValueError("Invalid peer host")
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in host):
        raise ValueError("Invalid peer host")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if address.is_unspecified or address.is_multicast:
            raise ValueError("Invalid peer host")
        if isinstance(address, ipaddress.IPv4Address) and address == ipaddress.IPv4Address(
            "255.255.255.255"
        ):
            raise ValueError("Invalid peer host")
        return str(address)

    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > MAX_HOST_LENGTH:
        raise ValueError("Invalid peer host")
    labels = host.split(".")
    if any(not label or len(label) > 63 or not _LABEL_PATTERN.fullmatch(label) for label in labels):
        raise ValueError("Invalid peer host")
    return host


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid peer port")
    return port


def validate_node_id(node_id: object) -> str | None:
    if node_id is None:
        return None
    if not isinstance(node_id, str):
        raise TypeError("Peer node_id must be a string")
    if not node_id:
        return None
    if len(node_id) > MAX_NODE_ID_LENGTH or not _NODE_ID_PATTERN.fullmatch(node_id):
        raise ValueError("Invalid peer node_id")
    return node_id


def parse_peer_address(value: str | tuple[str, int]) -> tuple[str, int]:
    """Parse a ``HOST:PORT`` string or ``(host, port)`` tuple."""
    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            raise ValueError("Peer address tuple must be (host, port)")
        host, port = value
        if not isinstance(host, str) or not host:
            raise ValueError("Invalid peer host")
        return validate_host(host), validate_port(port)

    if not isinstance(value, str):
        raise TypeError("Peer address must be a string or (host, port) tuple")

    value = value.strip()
    if value.startswith("["):
        host, sep, rest = value[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise ValueError("Invalid peer address")
        port_str = rest[1:]
    else:
        host, sep, port_str = value.rpartition(":")
        if not sep:
            raise ValueError("Peer address must be HOST:PORT")

    if not host or not port_str.isdigit():
        raise ValueError("Peer address must be HOST:PORT")
    return validate_host(host), validate_port(int(port_str))


@dataclass
class Peer:
    host: str
    port: int
    node_id: str | None = None
    source: str = "unknown"
    last_seen: float = field(default_factory=time.monotonic)

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {"host": self.host, "port": self.port}
        if self.node_id:
            data["node_id"] = self.node_id
        return data


class PeerManager:
    """Thread-safe registry of known peers keyed by ``(host, port)``."""

    def __init__(self, *, max_peers: int = MAX_PEERS) -> None:
        if isinstance(max_peers, bool) or not isinstance(max_peers, int) or max_peers < 1:
            raise ValueError("max_peers must be a positive integer")
        self._lock = threading.Lock()
        self._peers: dict[tuple[str, int], Peer] = {}
        self._max_peers = max_peers

    def add(
        self,
        host: str,
        port: int,
        node_id: str | None = None,
        source: str = "unknown",
    ) -> bool:
        host = validate_host(host)
        port = validate_port(port)
        node_id = validate_node_id(node_id)
        if not isinstance(source, str) or not source or len(source) > 64:
            raise ValueError("Invalid peer source")

        key = (host, port)
        now = time.monotonic()
        with self._lock:
            existing = self._peers.get(key)
            if existing is not None:
                existing.last_seen = now
                if node_id:
                    existing.node_id = node_id
                return False
            if len(self._peers) >= self._max_peers:
                return False
            self._peers[key] = Peer(host, port, node_id, source, now)
            return True

    def remove(self, host: str, port: int) -> bool:
        with self._lock:
            return self._peers.pop((host, port), None) is not None

    def prune(self, max_age: float) -> int:
        """Remove peers not seen for more than *max_age* seconds."""
        if max_age <= 0:
            return 0
        cutoff = time.monotonic() - max_age
        with self._lock:
            stale = [key for key, peer in self._peers.items() if peer.last_seen < cutoff]
            for key in stale:
                self._peers.pop(key, None)
        return len(stale)

    def peers(self) -> list[Peer]:
        with self._lock:
            return list(self._peers.values())

    def __len__(self) -> int:
        with self._lock:
            return len(self._peers)
