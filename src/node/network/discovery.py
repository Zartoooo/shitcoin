"""Peer discovery via UDP broadcast and peer exchange."""

import contextlib
import json
import math
import socket
import threading
import time

from ..core.security import strict_json_loads
from .packets import (
    MAX_PEERS_PER_PAYLOAD,
    PROTOCOL_VERSION,
    PacketType,
    decode_peers_payload,
    recv_packet,
    send_get_peers,
)
from .peers import (
    MAX_NODE_ID_LENGTH,
    Peer,
    PeerManager,
    parse_peer_address,
    validate_node_id,
)
from .tor import connect_tcp, is_onion_host, parse_socks_proxy

DEFAULT_DISCOVERY_PORT = 21843
DEFAULT_BROADCAST_INTERVAL = 5.0
DEFAULT_REFRESH_INTERVAL = 30.0
DEFAULT_REQUEST_TIMEOUT = 2.0
TOR_REQUEST_TIMEOUT = 30.0
DISCOVERY_MAGIC = b"SCND1"
MAX_DISCOVERY_PACKET = 4096

__all__ = [
    "DEFAULT_BROADCAST_INTERVAL",
    "DEFAULT_DISCOVERY_PORT",
    "DEFAULT_REFRESH_INTERVAL",
    "DEFAULT_REQUEST_TIMEOUT",
    "DISCOVERY_MAGIC",
    "NodeDiscovery",
    "Peer",
    "PeerManager",
    "parse_peer_address",
]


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
        ssl_context=None,
        socks_proxy: object | None = None,
        advertise_peer: str | tuple[str, int] | None = None,
    ):
        if not isinstance(node_id, str) or not node_id:
            raise ValueError("node_id must be a non-empty string")
        if (
            isinstance(tcp_port, bool)
            or not isinstance(tcp_port, int)
            or not 1 <= tcp_port <= 65535
        ):
            raise ValueError("tcp_port must be between 1 and 65535")
        for name, value in (
            ("broadcast_interval", broadcast_interval),
            ("refresh_interval", refresh_interval),
            ("request_timeout", request_timeout),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{name} must be a finite positive number")
        validate_node_id(node_id)

        self.node_id = node_id
        self.tcp_port = tcp_port
        self.discovery_port = discovery_port
        self.broadcast_interval = broadcast_interval
        self.refresh_interval = refresh_interval
        self.request_timeout = request_timeout
        self.broadcast = broadcast
        self.bind_host = bind_host
        self.verbose = verbose
        self._ssl_context = ssl_context
        self._socks_proxy = parse_socks_proxy(socks_proxy) if socks_proxy is not None else None
        self._advertised_peer: tuple[str, int] | None = None
        if advertise_peer is not None:
            host, port = parse_peer_address(advertise_peer)
            self._advertised_peer = (host, port)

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

    @property
    def socks_proxy(self) -> tuple[str, int] | None:
        return self._socks_proxy

    @socks_proxy.setter
    def socks_proxy(self, value: object | None) -> None:
        self._socks_proxy = parse_socks_proxy(value) if value is not None else None

    @property
    def advertised_peer(self) -> tuple[str, int] | None:
        return self._advertised_peer

    def set_advertised_peer(self, host: str, port: int) -> None:
        """Advertise this node's reachable address to peers during peer exchange."""
        self._advertised_peer = parse_peer_address((host, port))

    def self_peer_entry(self) -> dict[str, object] | None:
        if self._advertised_peer is None:
            return None
        host, port = self._advertised_peer
        return {"host": host, "port": port, "node_id": self.node_id}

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

    def import_peers(self, entries: list[dict[str, object]], source: str = "gossip") -> int:
        added = 0
        for entry in entries[:MAX_PEERS_PER_PAYLOAD]:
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
            except TypeError, ValueError:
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
            with contextlib.suppress(OSError):
                sock.close()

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
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((self.bind_host, self.discovery_port))
        sock.settimeout(0.5)
        if self.discovery_port == 0:
            self.discovery_port = sock.getsockname()[1]
        return sock

    def _is_self(self, host: str, port: int, node_id: str | None = None) -> bool:
        if node_id and node_id == self.node_id:
            return True
        if self._advertised_peer is not None and (host, port) == self._advertised_peer:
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
            with contextlib.suppress(OSError):
                sock.sendto(message, (host, target_port))

    def _handle_announcement(self, data: bytes, address: tuple[str, int]) -> None:
        if len(data) > MAX_DISCOVERY_PACKET or not data.startswith(DISCOVERY_MAGIC):
            return

        try:
            payload = strict_json_loads(data[len(DISCOVERY_MAGIC) :])
        except UnicodeDecodeError, ValueError, TypeError:
            return
        if not isinstance(payload, dict):
            return

        if payload.get("protocol") != PROTOCOL_VERSION:
            return

        node_id = payload.get("node_id")
        tcp_port = payload.get("tcp_port")
        if not isinstance(node_id, str) or not node_id or len(node_id) > MAX_NODE_ID_LENGTH:
            return
        try:
            validate_node_id(node_id)
        except TypeError, ValueError:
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
            except TimeoutError:
                continue
            except OSError:
                break

            self._handle_announcement(data, address)

    def _request_timeout_for(self, host: str) -> float:
        if self._socks_proxy is not None or is_onion_host(host):
            return max(self.request_timeout, TOR_REQUEST_TIMEOUT)
        return self.request_timeout

    def query_peer(self, host: str, port: int) -> list[dict[str, object]]:
        timeout = self._request_timeout_for(host)
        with connect_tcp(
            host,
            port,
            timeout=timeout,
            socks_proxy=self._socks_proxy,
        ) as raw_sock:
            raw_sock.settimeout(timeout)
            sock = raw_sock
            if self._ssl_context is not None:
                sock = self._ssl_context.wrap_socket(raw_sock, server_hostname=host)
                sock.settimeout(timeout)
            try:
                send_get_peers(sock, self.self_peer_entry())
                packet_type, payload = recv_packet(sock)
            finally:
                if sock is not raw_sock:
                    sock.close()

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
            except ConnectionError, OSError, ValueError:
                continue

            added = self.import_peers(entries, source="gossip")
            if added and self.verbose:
                print(f"[*] Peer exchange with {peer.host}:{peer.port} added {added} peer(s)")

    def _wait_interval(self, interval: float) -> None:
        deadline = time.monotonic() + interval
        while self._running.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self._running.wait(min(remaining, 0.1))

    def _peer_loop(self) -> None:
        while self._running.is_set():
            self.refresh_peers()
            self._wait_interval(self.refresh_interval)
