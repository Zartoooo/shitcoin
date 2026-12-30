"""Peer discovery via UDP broadcast and peer exchange."""

import json
import socket
import threading
import time
from dataclasses import dataclass, field

from .packets import (
    PROTOCOL_VERSION,
    PacketType,
    decode_peers_payload,
    recv_packet,
    send_get_peers,
)

DEFAULT_DISCOVERY_PORT = 21843
DEFAULT_BROADCAST_INTERVAL = 5.0
DEFAULT_REFRESH_INTERVAL = 30.0
DEFAULT_REQUEST_TIMEOUT = 2.0
DISCOVERY_MAGIC = b"SCND1"


def parse_peer_address(value: str | tuple[str, int]) -> tuple[str, int]:
    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            raise ValueError("Peer address tuple must be (host, port)")
        host, port = value
        if not isinstance(host, str) or not host:
            raise ValueError("Invalid peer host")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Invalid peer port")
        return host, port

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
    port = int(port_str)
    if not 1 <= port <= 65535:
        raise ValueError("Peer port must be between 1 and 65535")
    return host, port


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
    def __init__(self):
        self._lock = threading.Lock()
        self._peers: dict[tuple[str, int], Peer] = {}

    def add(
        self,
        host: str,
        port: int,
        node_id: str | None = None,
        source: str = "unknown",
    ) -> bool:
        if not isinstance(host, str) or not host:
            raise ValueError("Invalid peer host")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Invalid peer port")
        if node_id is not None and not isinstance(node_id, str):
            raise TypeError("Peer node_id must be a string")

        key = (host, port)
        now = time.monotonic()
        with self._lock:
            existing = self._peers.get(key)
            if existing is not None:
                existing.last_seen = now
                if node_id:
                    existing.node_id = node_id
                return False

            self._peers[key] = Peer(host, port, node_id, source, now)
            return True

    def remove(self, host: str, port: int) -> bool:
        with self._lock:
            return self._peers.pop((host, port), None) is not None

    def peers(self) -> list[Peer]:
        with self._lock:
            return list(self._peers.values())

    def __len__(self) -> int:
        with self._lock:
            return len(self._peers)


def _discover_local_addresses() -> set[str]:
    addresses = {"127.0.0.1", "localhost", "0.0.0.0"}
    hostname = socket.gethostname()
    addresses.add(hostname)
    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            addresses.add(info[4][0])
    except OSError:
        pass
    return addresses


class NodeDiscovery:
    """Discovers peers on the local network and exchanges peer lists over TCP."""

    def __init__(
        self,
        node_id: str,
        tcp_port: int,
        *,
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
        broadcast_interval: float = DEFAULT_BROADCAST_INTERVAL,
        refresh_interval: float = DEFAULT_REFRESH_INTERVAL,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        bootstrap_peers: list[str | tuple[str, int]] | tuple | None = None,
        broadcast: bool = True,
        broadcast_targets: list[str | tuple[str, int]] | None = None,
        bind_host: str = "0.0.0.0",
        verbose: bool = True,
    ):
        if not isinstance(node_id, str) or not node_id:
            raise ValueError("node_id must be a non-empty string")
        if isinstance(tcp_port, bool) or not isinstance(tcp_port, int) or not 1 <= tcp_port <= 65535:
            raise ValueError("tcp_port must be between 1 and 65535")
        if broadcast_interval <= 0 or refresh_interval <= 0 or request_timeout <= 0:
            raise ValueError("Discovery intervals and timeout must be positive")

        self.node_id = node_id
        self.tcp_port = tcp_port
        self.discovery_port = discovery_port
        self.broadcast_interval = broadcast_interval
        self.refresh_interval = refresh_interval
        self.request_timeout = request_timeout
        self.broadcast = broadcast
        self.bind_host = bind_host
        self.verbose = verbose

        self.manager = PeerManager()
        self._bootstrap = [parse_peer_address(p) for p in (bootstrap_peers or [])]
        self._broadcast_targets = self._parse_targets(broadcast_targets)
        self._local_addresses = _discover_local_addresses()

        self._running = threading.Event()
        self._udp: socket.socket | None = None
        self._threads: list[threading.Thread] = []

    def _parse_targets(
        self, targets: list[str | tuple[str, int]] | None
    ) -> list[tuple[str, int | None]]:
        if targets is None:
            return [("255.255.255.255", None)]

        parsed: list[tuple[str, int | None]] = []
        for target in targets:
            if isinstance(target, (tuple, list)):
                host, port = parse_peer_address(target)
                parsed.append((host, port))
            elif isinstance(target, str):
                if ":" in target:
                    host, port = parse_peer_address(target)
                    parsed.append((host, port))
                else:
                    parsed.append((target, None))
            else:
                raise TypeError("Discovery target must be a host or (host, port)")
        return parsed

    @property
    def running(self) -> bool:
        return self._running.is_set()

    def peers(self) -> list[Peer]:
        return self.manager.peers()

    def add_peer(
        self,
        host: str,
        port: int,
        node_id: str | None = None,
        source: str = "manual",
    ) -> bool:
        if self._is_self(host, port, node_id):
            return False
        return self.manager.add(host, port, node_id, source)

    def import_peers(
        self, entries: list[dict[str, object]], source: str = "gossip"
    ) -> int:
        added = 0
        for entry in entries:
            host = entry.get("host")
            port = entry.get("port")
            node_id = entry.get("node_id")
            if not isinstance(host, str) or not host:
                continue
            if isinstance(port, bool) or not isinstance(port, int):
                continue
            if node_id is not None and not isinstance(node_id, str):
                continue
            try:
                if self.add_peer(host, port, node_id, source):
                    added += 1
            except (TypeError, ValueError):
                continue
        return added

    def start(self) -> None:
        if self._running.is_set():
            return

        self._running.set()
        for host, port in self._bootstrap:
            if not self._is_self(host, port):
                self.manager.add(host, port, source="bootstrap")

        if self.broadcast:
            try:
                self._udp = self._open_udp_socket()
            except OSError as exc:
                if self.verbose:
                    print(f"[!] Node discovery UDP disabled: {exc}")
                self._udp = None
            else:
                self._spawn_thread(self._udp_loop, "discovery-udp")

        if self.verbose:
            parts = []
            if self._udp is not None:
                parts.append(f"LAN broadcast on UDP {self.discovery_port}")
            if self._bootstrap:
                parts.append(f"{len(self._bootstrap)} bootstrap peer(s)")
            if parts:
                print("[*] Node discovery: " + ", ".join(parts))

        self._spawn_thread(self._peer_loop, "discovery-peers")

    def stop(self) -> None:
        if not self._running.is_set():
            return

        self._running.clear()
        sock = self._udp
        self._udp = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

        for thread in self._threads:
            if thread is threading.current_thread():
                continue
            thread.join(timeout=self.request_timeout + 1.0)
        self._threads.clear()

    def _spawn_thread(self, target, name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)
        self._threads.append(thread)
        thread.start()

    def _open_udp_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((self.bind_host, self.discovery_port))
        sock.settimeout(0.5)
        if self.discovery_port == 0:
            self.discovery_port = sock.getsockname()[1]
        return sock

    def _is_self(self, host: str, port: int, node_id: str | None = None) -> bool:
        if node_id and node_id == self.node_id:
            return True
        return port == self.tcp_port and host in self._local_addresses

    def announce(self) -> None:
        sock = self._udp
        if sock is None or not self._running.is_set():
            return

        payload = {
            "node_id": self.node_id,
            "tcp_port": self.tcp_port,
            "protocol": PROTOCOL_VERSION,
        }
        message = DISCOVERY_MAGIC + json.dumps(payload, separators=(",", ":")).encode()

        for host, port in self._broadcast_targets:
            target_port = port if port is not None else self.discovery_port
            try:
                sock.sendto(message, (host, target_port))
            except OSError:
                pass

    def _handle_announcement(self, data: bytes, address: tuple[str, int]) -> None:
        if not data.startswith(DISCOVERY_MAGIC):
            return

        try:
            payload = json.loads(data[len(DISCOVERY_MAGIC):].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return
        if not isinstance(payload, dict):
            return

        if payload.get("protocol") != PROTOCOL_VERSION:
            return

        node_id = payload.get("node_id")
        tcp_port = payload.get("tcp_port")
        if not isinstance(node_id, str) or not node_id:
            return
        if isinstance(tcp_port, bool) or not isinstance(tcp_port, int):
            return
        if not 1 <= tcp_port <= 65535:
            return
        if node_id == self.node_id:
            return

        host = address[0]
        if self.add_peer(host, tcp_port, node_id, source="lan") and self.verbose:
            print(f"[*] Discovered node {node_id[:12]} at {host}:{tcp_port}")

    def _udp_loop(self) -> None:
        next_announce = 0.0
        while self._running.is_set():
            sock = self._udp
            if sock is None:
                break

            now = time.monotonic()
            if now >= next_announce:
                self.announce()
                next_announce = now + self.broadcast_interval

            try:
                data, address = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            self._handle_announcement(data, address)

    def query_peer(self, host: str, port: int) -> list[dict[str, object]]:
        with socket.create_connection((host, port), timeout=self.request_timeout) as sock:
            sock.settimeout(self.request_timeout)
            send_get_peers(sock)
            packet_type, payload = recv_packet(sock)

        if packet_type != PacketType.PEERS:
            return []
        return decode_peers_payload(payload)

    def refresh_peers(self) -> None:
        for peer in self.peers():
            if not self._running.is_set():
                break
            if self._is_self(peer.host, peer.port, peer.node_id):
                continue
            try:
                entries = self.query_peer(peer.host, peer.port)
            except (ConnectionError, OSError, ValueError):
                continue

            added = self.import_peers(entries, source="gossip")
            if added and self.verbose:
                print(
                    f"[*] Peer exchange with {peer.host}:{peer.port} "
                    f"added {added} peer(s)"
                )

    def _peer_loop(self) -> None:
        while self._running.is_set():
            self.refresh_peers()
            if self._running.wait(self.refresh_interval):
                break
