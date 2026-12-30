import socket
import struct
import threading
import uuid

from .discovery import (
    DEFAULT_BROADCAST_INTERVAL,
    DEFAULT_DISCOVERY_PORT,
    DEFAULT_REFRESH_INTERVAL,
    NodeDiscovery,
)
from .packets import (
    MAX_PACKET_SIZE,
    PacketType,
    decode_packet,
    decode_peers_payload,
    frame_packet,
    peers_packet,
    pong_packet,
)
from .utilities import fnv1_64

SC_CLIENT_NODE_PORT = 6789
ACCEPT_TIMEOUT = 0.5
CLIENT_TIMEOUT = 1.0


class NodeServer:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = SC_CLIENT_NODE_PORT,
        *,
        node_id: str | None = None,
        bootstrap_peers: list | tuple | None = None,
        discovery: bool = True,
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
        discovery_broadcast: bool = True,
        discovery_targets: list | None = None,
        broadcast_interval: float = DEFAULT_BROADCAST_INTERVAL,
        peer_refresh_interval: float = DEFAULT_REFRESH_INTERVAL,
    ):
        self.host = host
        self.server: socket.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((host, port))
        self.port = self.server.getsockname()[1]
        self.server.listen(16)
        # Timeout so accept() wakes up regularly and Ctrl+C is handled promptly.
        self.server.settimeout(ACCEPT_TIMEOUT)

        self.node_id = node_id or uuid.uuid4().hex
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
            )

        self.running = threading.Event()
        self.lock = threading.Lock()
        self.clients: set[socket.socket] = set()
        self.threads: list[threading.Thread] = []

    @property
    def peers(self):
        if self.discovery is None:
            return []
        return self.discovery.peers()

    def recv_exact(self, client: socket.socket, size: int) -> bytes:
        data = bytearray()

        while len(data) < size:
            if not self.running.is_set():
                raise ConnectionError("Server shutting down")

            try:
                chunk = client.recv(size - len(data))
            except socket.timeout:
                continue

            if not chunk:
                raise ConnectionError("Connection closed")

            data.extend(chunk)

        return bytes(data)

    def listen(self):
        print(f"[+] Node server listening on {self.host}:{self.port}")
        print("[+] Press Ctrl+C to stop")

        self.running.set()
        if self.discovery is not None:
            self.discovery.start()

        try:
            while self.running.is_set():
                try:
                    client, address = self.server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                peer = f"{address[0]}:{address[1]}"
                client.settimeout(CLIENT_TIMEOUT)

                with self.lock:
                    self.clients.add(client)

                thread = threading.Thread(
                    target=self.handle_incoming_connection,
                    args=(client, peer),
                    name=f"conn-{peer}",
                    daemon=True,
                )

                with self.lock:
                    self.threads.append(thread)

                thread.start()
        except KeyboardInterrupt:
            print("\n[!] KeyboardInterrupt received")
        finally:
            self.shutdown()

    def shutdown(self):
        if not self.running.is_set():
            return

        self.running.clear()
        print("[*] Shutting down, closing all threads...")

        if self.discovery is not None:
            self.discovery.stop()

        try:
            self.server.close()
        except OSError:
            pass

        with self.lock:
            clients = list(self.clients)
            threads = list(self.threads)

        for client in clients:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                client.close()
            except OSError:
                pass

        with self.lock:
            self.clients.clear()

        for thread in threads:
            thread.join(timeout=CLIENT_TIMEOUT * 5)

            if thread.is_alive():
                print(f"[!] Thread {thread.name} did not exit cleanly")

        with self.lock:
            self.threads.clear()

        print("[+] All threads closed, goodbye")

    def handle_incoming_connection(self, client: socket.socket, peer: str = "unknown"):
        try:
            print(f"[<] {peer} connected")

            checksum = self.recv_exact(client, 8)

            length = struct.unpack("!I", self.recv_exact(client, 4))[0]
            print(f"[<] {peer} header: packet length = {length} bytes")

            if length > MAX_PACKET_SIZE:
                raise ValueError("Packet too large")

            packet = self.recv_exact(client, length)

            packet_hash = fnv1_64(packet).to_bytes(8, "big")

            if checksum != packet_hash:
                print(
                    f"[!] {peer} invalid checksum, packet dropped "
                    f"(expected {packet_hash.hex()}, got {checksum.hex()})"
                )
                return

            print(f"[<] {peer} packet received: {length} bytes, checksum OK")

            response = self.handle_raw_packet(packet, peer)
            if response:
                try:
                    client.sendall(frame_packet(response))
                except OSError:
                    if self.running.is_set():
                        print(f"[!] {peer} failed to send response")

        except (ConnectionError, ValueError, OSError) as e:
            if self.running.is_set():
                print(f"[!] {peer} connection error: {e}")

        finally:
            with self.lock:
                self.clients.discard(client)
                try:
                    self.threads.remove(threading.current_thread())
                except ValueError:
                    pass

            try:
                client.close()
            except OSError:
                pass

            if self.running.is_set():
                print(f"[-] {peer} disconnected")

    def handle_raw_packet(self, packet: bytes, peer: str = "unknown") -> bytes | None:
        if not packet:
            print(f"[!] {peer} empty packet")
            return None

        packet_type, message = decode_packet(packet)
        if isinstance(packet_type, PacketType):
            type_label = f"{packet_type.name} ({int(packet_type)}, 0x{int(packet_type):02x})"
        else:
            type_label = f"UNKNOWN ({packet_type}, 0x{packet_type:02x})"

        print(f"[<] {peer} message received:")
        print(f"    type -> {type_label}")
        print(f"    size -> {len(message)} bytes")
        print(f"    hex  -> {message.hex() or '<empty>'}")

        try:
            text = message.decode("utf-8")
        except UnicodeDecodeError:
            print("    text -> <not valid utf-8>")
        else:
            print(f"    text -> {text!r}")

        try:
            if packet_type == PacketType.PING:
                return pong_packet(message)

            if packet_type == PacketType.GET_PEERS:
                entries = [p.to_dict() for p in self.peers]
                print(f"    -> returning {len(entries)} peer(s)")
                return peers_packet(entries)

            if packet_type == PacketType.PEERS:
                entries = decode_peers_payload(message)
                if self.discovery is not None:
                    added = self.discovery.import_peers(entries, source="packet")
                    print(f"    -> imported {added} peer(s)")
                return None
        except ValueError as exc:
            print(f"[!] {peer} invalid packet payload: {exc}")

        return None
