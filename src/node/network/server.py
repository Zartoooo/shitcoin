"""TCP node server that accepts framed protocol packets."""

from __future__ import annotations

import contextlib
import math
import socket
import ssl
import threading
import time
import uuid

from ..core.block import Block
from ..core.chain import Blockchain
from ..core.security import RateLimiter, constant_time_equals
from ..core.transaction import Transaction
from ..core.wallet import Wallet
from .discovery import (
    DEFAULT_BROADCAST_INTERVAL,
    DEFAULT_DISCOVERY_PORT,
    DEFAULT_REFRESH_INTERVAL,
    NodeDiscovery,
)
from .packets import (
    HEADER_SIZE,
    PROTOCOL_VERSION,
    PacketType,
    balance_packet,
    block_accepted_packet,
    chain_packet,
    decode_chain_payload,
    decode_packet,
    decode_peer_advertisement,
    decode_peers_payload,
    encode_packet,
    error_packet,
    frame_checksum,
    frame_packet,
    info_packet,
    mempool_packet,
    peers_packet,
    pong_packet,
    recv_packet,
    send_get_chain,
    transaction_accepted_packet,
    unpack_header,
    work_packet,
)
from .tls import create_client_ssl_context, create_server_ssl_context
from .tor import connect_tcp, is_onion_host, parse_socks_proxy

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 6789
ACCEPT_TIMEOUT = 0.5
CLIENT_TIMEOUT = 1.0
PACKET_DEADLINE = 10.0
DEFAULT_SYNC_INTERVAL = 5.0
PEER_REQUEST_TIMEOUT = 1.5
TOR_PEER_REQUEST_TIMEOUT = 30.0
MAX_CONNECTIONS = 256
MAX_CONNECTIONS_PER_IP = 16
MAX_BROADCAST_THREADS = 16
REQUEST_BURST = 300.0
REQUEST_REFILL_RATE = 30.0
HEAVY_REQUEST_BURST = 300.0
HEAVY_REQUEST_REFILL_RATE = 30.0
_HEAVY_PACKETS = frozenset(
    {
        PacketType.GET_CHAIN,
        PacketType.GET_MEMPOOL,
        PacketType.GET_WORK,
        PacketType.GET_INFO,
        PacketType.GET_PEERS,
        PacketType.BLOCK,
        PacketType.TRANSACTION,
    }
)


class NodeServer:
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        *,
        node_id: str | None = None,
        blockchain: Blockchain | None = None,
        bootstrap_peers: list | tuple | None = None,
        discovery: bool = True,
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
        discovery_broadcast: bool = True,
        discovery_targets: list | None = None,
        broadcast_interval: float = DEFAULT_BROADCAST_INTERVAL,
        peer_refresh_interval: float = DEFAULT_REFRESH_INTERVAL,
        sync_interval: float = DEFAULT_SYNC_INTERVAL,
        ssl_context: ssl.SSLContext | None = None,
        tls_certfile: str | None = None,
        tls_keyfile: str | None = None,
        tls_ca_file: str | None = None,
        tls_require_client_cert: bool = False,
        socks_proxy: object | None = None,
        advertise_peer: str | tuple[str, int] | None = None,
        max_connections: int = MAX_CONNECTIONS,
        max_connections_per_ip: int = MAX_CONNECTIONS_PER_IP,
    ):
        if isinstance(sync_interval, bool) or not isinstance(sync_interval, (int, float)):
            raise ValueError("sync_interval must be a finite non-negative number")
        if not math.isfinite(sync_interval) or sync_interval < 0:
            raise ValueError("sync_interval must be a finite non-negative number")
        if (
            isinstance(max_connections, bool)
            or not isinstance(max_connections, int)
            or max_connections < 1
        ):
            raise ValueError("max_connections must be a positive integer")
        if (
            isinstance(max_connections_per_ip, bool)
            or not isinstance(max_connections_per_ip, int)
            or max_connections_per_ip < 1
        ):
            raise ValueError("max_connections_per_ip must be a positive integer")
        if ssl_context is not None and (tls_certfile is not None or tls_keyfile is not None):
            raise ValueError("Specify either ssl_context or TLS certificate files, not both")
        if (tls_certfile is None) != (tls_keyfile is None):
            raise ValueError("Both tls_certfile and tls_keyfile are required")
        if tls_require_client_cert and ssl_context is None and tls_certfile is None:
            raise ValueError("tls_require_client_cert requires TLS to be configured")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        self._socks_proxy = parse_socks_proxy(socks_proxy) if socks_proxy is not None else None

        self.host = host
        self.server: socket.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((host, port))
        self.port = self.server.getsockname()[1]
        self.server.listen(16)
        # Timeout so accept() wakes up regularly and Ctrl+C is handled promptly.
        self.server.settimeout(ACCEPT_TIMEOUT)

        if ssl_context is not None:
            self._tls_server_context: ssl.SSLContext | None = ssl_context
        elif tls_certfile is not None and tls_keyfile is not None:
            self._tls_server_context = create_server_ssl_context(
                tls_certfile,
                tls_keyfile,
                ca_file=tls_ca_file,
                require_client_cert=tls_require_client_cert,
            )
        else:
            self._tls_server_context = None
        if self._tls_server_context is not None:
            self._tls_client_context = create_client_ssl_context(
                ca_file=tls_ca_file,
                certfile=tls_certfile,
                keyfile=tls_keyfile,
            )
        else:
            self._tls_client_context = None

        self.node_id = node_id or uuid.uuid4().hex
        self.blockchain = blockchain or Blockchain()
        self.sync_interval = float(sync_interval)
        self._sync_thread: threading.Thread | None = None
        self.max_connections = max_connections
        self.max_connections_per_ip = max_connections_per_ip
        self._request_limiter = RateLimiter(capacity=REQUEST_BURST, refill_rate=REQUEST_REFILL_RATE)
        self._heavy_limiter = RateLimiter(
            capacity=HEAVY_REQUEST_BURST, refill_rate=HEAVY_REQUEST_REFILL_RATE
        )
        self._broadcast_slots = threading.BoundedSemaphore(MAX_BROADCAST_THREADS)

        self.discovery: NodeDiscovery | None = None
        if discovery:
            self.discovery = NodeDiscovery(
                self.node_id,
                self.port,
                discovery_port=discovery_port,
                broadcast_interval=broadcast_interval,
                refresh_interval=peer_refresh_interval,
                bootstrap_peers=bootstrap_peers,
                broadcast=discovery_broadcast,
                broadcast_targets=discovery_targets,
                bind_host=host,
                ssl_context=self._tls_client_context,
                socks_proxy=self._socks_proxy,
                advertise_peer=advertise_peer,
            )

        self.running = threading.Event()
        self.lock = threading.Lock()
        self.chain_lock = threading.RLock()
        self.clients: set[socket.socket] = set()
        self.threads: list[threading.Thread] = []
        self._connections_by_ip: dict[str, int] = {}

    @property
    def tls_enabled(self) -> bool:
        return self._tls_server_context is not None

    @property
    def socks_proxy(self) -> tuple[str, int] | None:
        return self._socks_proxy

    @socks_proxy.setter
    def socks_proxy(self, value: object | None) -> None:
        self._socks_proxy = parse_socks_proxy(value) if value is not None else None
        if self.discovery is not None:
            self.discovery.socks_proxy = self._socks_proxy

    def set_advertised_peer(self, host: str, port: int) -> None:
        """Advertise this node's reachable address to peers during peer exchange."""
        if self.discovery is None:
            return
        self.discovery.set_advertised_peer(host, port)

    @property
    def peers(self):
        if self.discovery is None:
            return []
        return self.discovery.peers()

    def recv_exact(
        self,
        client: socket.socket,
        size: int,
        *,
        deadline: float | None = None,
    ) -> bytes:
        data = bytearray()
        if deadline is None:
            deadline = time.monotonic() + PACKET_DEADLINE

        while len(data) < size:
            if not self.running.is_set():
                raise ConnectionError("Server shutting down")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ConnectionError("Connection timed out while reading packet")

            client.settimeout(min(CLIENT_TIMEOUT, max(0.01, remaining)))
            try:
                chunk = client.recv(size - len(data))
            except TimeoutError:
                continue

            if not chunk:
                raise ConnectionError("Connection closed")

            data.extend(chunk)

        return bytes(data)

    def _allow_connection_locked(self, ip: str) -> bool:
        if len(self.clients) >= self.max_connections:
            return False
        return self._connections_by_ip.get(ip, 0) < self.max_connections_per_ip

    def listen(self) -> None:
        print(f"[+] Node server listening on {self.host}:{self.port}")
        if self._tls_server_context is not None:
            print("[+] TLS transport security is enabled")
        print("[+] Press Ctrl+C to stop")

        self.running.set()
        if self.discovery is not None:
            self.discovery.start()
            if self.sync_interval > 0:
                self._sync_thread = threading.Thread(
                    target=self._sync_loop,
                    name="chain-sync",
                    daemon=True,
                )
                self._sync_thread.start()

        try:
            while self.running.is_set():
                try:
                    client, address = self.server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break

                peer = f"{address[0]}:{address[1]}"
                client.settimeout(CLIENT_TIMEOUT)
                with contextlib.suppress(OSError):
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

                with self.lock:
                    if not self._allow_connection_locked(address[0]):
                        client.close()
                        continue
                    self.clients.add(client)
                    self._connections_by_ip[address[0]] = (
                        self._connections_by_ip.get(address[0], 0) + 1
                    )
                    thread = threading.Thread(
                        target=self.handle_incoming_connection,
                        args=(client, peer),
                        name=f"conn-{peer}",
                        daemon=True,
                    )
                    self.threads.append(thread)

                thread.start()
        except KeyboardInterrupt:
            print("\n[!] KeyboardInterrupt received")
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        was_running = self.running.is_set()
        self.running.clear()
        if was_running:
            print("[*] Shutting down, closing all threads...")

        if self.discovery is not None:
            self.discovery.stop()

        with contextlib.suppress(OSError):
            self.server.close()

        with self.lock:
            clients = list(self.clients)
            threads = list(self.threads)

        for client in clients:
            with contextlib.suppress(OSError):
                client.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                client.close()

        with self.lock:
            self.clients.clear()
            self._connections_by_ip.clear()

        if self._sync_thread is not None:
            if self._sync_thread is not threading.current_thread():
                self._sync_thread.join(timeout=PEER_REQUEST_TIMEOUT + 0.5)
            self._sync_thread = None

        for thread in threads:
            if thread is threading.current_thread():
                continue
            thread.join(timeout=CLIENT_TIMEOUT * 5)
            if thread.is_alive():
                print(f"[!] Thread {thread.name} did not exit cleanly")

        with self.lock:
            self.threads.clear()

        if was_running:
            print("[+] All threads closed, goodbye")

    def _wait_interval(self, interval: float) -> None:
        deadline = time.monotonic() + interval
        while self.running.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self.running.wait(min(remaining, 0.1))

    def _sync_loop(self) -> None:
        while self.running.is_set():
            self.sync_chain()
            self._wait_interval(self.sync_interval)

    def _peer_timeout_for(self, host: str) -> float:
        if self._socks_proxy is not None or is_onion_host(host):
            return TOR_PEER_REQUEST_TIMEOUT
        return PEER_REQUEST_TIMEOUT

    def _connect_peer(self, host: str, port: int, timeout: float | None = None) -> socket.socket:
        if timeout is None:
            timeout = self._peer_timeout_for(host)
        sock = connect_tcp(
            host,
            port,
            timeout=timeout,
            socks_proxy=self._socks_proxy,
        )
        sock.settimeout(timeout)
        if self._tls_client_context is None:
            return sock
        try:
            return self._tls_client_context.wrap_socket(sock, server_hostname=host)
        except BaseException:
            with contextlib.suppress(OSError):
                sock.close()
            raise

    def sync_chain(self) -> bool:
        """Request the chain from known peers and adopt a longer valid chain."""
        for peer in list(self.peers):
            if not self.running.is_set():
                break
            try:
                with self._connect_peer(peer.host, peer.port) as sock:
                    send_get_chain(sock)
                    packet_type, payload = recv_packet(sock)
                if packet_type != PacketType.CHAIN:
                    continue
                blocks = decode_chain_payload(payload, verify=False)
                with self.chain_lock:
                    replaced = self.blockchain.replace_chain(blocks)
                    height = self.blockchain.height
                if replaced:
                    print(f"[*] Synced chain from {peer.host}:{peer.port} (height {height})")
                    return True
            except ConnectionError, OSError, ValueError, TypeError, ssl.SSLError:
                continue
        return False

    def _broadcast_encoded(self, encoded_packet: bytes) -> None:
        peers = list(self.peers)
        if not peers or not self._broadcast_slots.acquire(blocking=False):
            return
        thread = threading.Thread(
            target=self._broadcast_worker,
            args=(peers, encoded_packet),
            name="broadcast",
            daemon=True,
        )
        try:
            thread.start()
        except BaseException:
            self._broadcast_slots.release()
            raise

    def _broadcast_worker(self, peers, encoded_packet: bytes) -> None:
        try:
            framed = frame_packet(encoded_packet)
            for peer in peers:
                try:
                    with self._connect_peer(peer.host, peer.port) as sock:
                        sock.sendall(framed)
                except OSError, ssl.SSLError:
                    continue
        finally:
            self._broadcast_slots.release()

    def handle_incoming_connection(self, client: socket.socket, peer: str = "unknown") -> None:
        raw_client = client
        peer_ip = peer.rpartition(":")[0] or peer
        try:
            print(f"[<] {peer} connected")
            if self._tls_server_context is not None:
                client = self._tls_server_context.wrap_socket(client, server_side=True)
                client.settimeout(CLIENT_TIMEOUT)

            deadline = time.monotonic() + PACKET_DEADLINE
            header = self.recv_exact(client, HEADER_SIZE, deadline=deadline)
            checksum, length = unpack_header(header)
            print(f"[<] {peer} header: packet length = {length} bytes")

            packet = self.recv_exact(client, length, deadline=deadline)
            expected_checksum = frame_checksum(packet)

            if not constant_time_equals(checksum, expected_checksum):
                print(
                    f"[!] {peer} invalid checksum, packet dropped "
                    f"(expected {expected_checksum.hex()}, got {checksum.hex()})"
                )
                return

            print(f"[<] {peer} packet received: {length} bytes, checksum OK")

            response = self.handle_raw_packet(packet, peer, peer_ip)
            if response:
                try:
                    framed_response = frame_packet(response)
                except ValueError:
                    framed_response = frame_packet(error_packet("Response exceeds maximum size"))
                try:
                    client.sendall(framed_response)
                except OSError:
                    if self.running.is_set():
                        print(f"[!] {peer} failed to send response")

        except (ConnectionError, ValueError, TypeError, OSError, ssl.SSLError) as exc:
            if self.running.is_set():
                print(f"[!] {peer} connection error: {exc}")

        finally:
            with self.lock:
                self.clients.discard(raw_client)
                count = self._connections_by_ip.get(peer_ip, 0)
                if count <= 1:
                    self._connections_by_ip.pop(peer_ip, None)
                else:
                    self._connections_by_ip[peer_ip] = count - 1
                current_thread = threading.current_thread()
                with contextlib.suppress(ValueError):
                    self.threads.remove(current_thread)

            if client is not raw_client:
                with contextlib.suppress(OSError):
                    client.close()
            with contextlib.suppress(OSError):
                raw_client.close()

            if self.running.is_set():
                print(f"[-] {peer} disconnected")

    def handle_raw_packet(
        self, packet: bytes, peer: str = "unknown", peer_ip: str | None = None
    ) -> bytes | None:
        if not packet:
            print(f"[!] {peer} empty packet")
            return None

        packet_type, message = decode_packet(packet)
        if peer_ip is None:
            peer_ip = peer.rpartition(":")[0] or peer
        if not self._request_limiter.allow(peer_ip):
            return error_packet("Rate limit exceeded")
        if (
            isinstance(packet_type, PacketType)
            and packet_type in _HEAVY_PACKETS
            and not self._heavy_limiter.allow(peer_ip)
        ):
            return error_packet("Rate limit exceeded")
        self._log_packet(peer, packet_type, message)

        try:
            return self._dispatch_packet(packet_type, message, peer)
        except (ValueError, TypeError, OverflowError) as exc:
            print(f"[!] {peer} invalid packet payload: {exc}")
            return error_packet(str(exc))
        except Exception as exc:  # pragma: no cover - defensive last resort
            print(f"[!] {peer} internal packet error: {type(exc).__name__}")
            return error_packet("Internal server error")

    def _dispatch_packet(
        self, packet_type: PacketType | int, message: bytes, peer: str
    ) -> bytes | None:
        if packet_type == PacketType.PING:
            return pong_packet(message)

        if packet_type == PacketType.GET_BALANCE:
            if len(message) != 33:
                raise ValueError("Invalid public key length")
            wallet = Wallet.from_public_bytes(message)
            with self.chain_lock:
                amount = self.blockchain.balance(wallet.get_address())
            print(f"    -> balance {amount} for {wallet.get_address()[:16]}...")
            return balance_packet(wallet, amount)

        if packet_type == PacketType.TRANSACTION:
            transaction = Transaction.from_bytes(message, verify=False)
            with self.chain_lock:
                tx_id = self.blockchain.add_transaction(transaction)
            print(f"    -> accepted transaction {tx_id[:12]}")
            self._broadcast_encoded(encode_packet(PacketType.TRANSACTION, transaction.to_bytes()))
            return transaction_accepted_packet(tx_id)

        if packet_type == PacketType.BLOCK:
            block = Block.from_bytes(message, verify=False)
            block_hash = block.hash_hex()
            with self.chain_lock:
                if self.blockchain.has_block(block_hash):
                    return block_accepted_packet(block_hash)
                self.blockchain.add_block(block)
                height = self.blockchain.height
            print(f"    -> accepted block {block_hash[:12]} (height {height})")
            self._broadcast_encoded(encode_packet(PacketType.BLOCK, block.to_bytes()))
            return block_accepted_packet(block_hash)

        if packet_type == PacketType.GET_WORK:
            try:
                miner_address = message.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("Invalid miner address encoding") from exc
            with self.chain_lock:
                template = self.blockchain.build_block_template(miner_address)
                height = self.blockchain.height + 1
            print(f"    -> work template height {height}, difficulty {template.difficulty:.2f}")
            return work_packet(template)

        if packet_type == PacketType.GET_CHAIN:
            with self.chain_lock:
                blocks = list(self.blockchain.blocks)
            return chain_packet(blocks)

        if packet_type == PacketType.GET_MEMPOOL:
            with self.chain_lock:
                transactions = self.blockchain.pending_transactions()
            return mempool_packet(transactions)

        if packet_type == PacketType.GET_INFO:
            with self.chain_lock:
                info = dict(self.blockchain.info())
            info["node_id"] = self.node_id
            info["peer_count"] = len(self.peers)
            info["protocol_version"] = PROTOCOL_VERSION
            info["tls"] = self.tls_enabled
            return info_packet(info)

        if packet_type == PacketType.GET_PEERS:
            advertisement = decode_peer_advertisement(message)
            if advertisement is not None and self.discovery is not None:
                added = self.discovery.import_peers([advertisement], source="exchange")
                if added:
                    print(
                        f"    -> learned peer {advertisement['host']}:"
                        f"{advertisement['port']}"
                    )
            entries = [peer_entry.to_dict() for peer_entry in self.peers]
            own = self.discovery.self_peer_entry() if self.discovery is not None else None
            if own is not None:
                entries = [own] + [
                    entry
                    for entry in entries
                    if (entry.get("host"), entry.get("port"))
                    != (own.get("host"), own.get("port"))
                ]
            print(f"    -> returning {len(entries)} peer(s)")
            return peers_packet(entries)

        if packet_type == PacketType.PEERS:
            entries = decode_peers_payload(message)
            if self.discovery is not None:
                added = self.discovery.import_peers(entries, source="packet")
                print(f"    -> imported {added} peer(s)")
            return None

        return None

    def _log_packet(self, peer: str, packet_type: PacketType | int, message: bytes) -> None:
        if isinstance(packet_type, PacketType):
            type_label = f"{packet_type.name} ({int(packet_type)}, 0x{int(packet_type):02x})"
        else:
            type_label = f"UNKNOWN ({packet_type}, 0x{packet_type:02x})"

        print(f"[<] {peer} message received:")
        print(f"    type -> {type_label}")
        print(f"    size -> {len(message)} bytes")
        preview = message[:64].hex()
        if len(message) > 64:
            preview += "..."
        print(f"    hex  -> {preview or '<empty>'}")

        try:
            text = message[:64].decode("utf-8")
        except UnicodeDecodeError:
            print("    text -> <not valid utf-8>")
        else:
            suffix = "..." if len(message) > 64 else ""
            print(f"    text -> {text!r}{suffix}")
