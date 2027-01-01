import contextlib
import io
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from miner import Miner
from miner.cli import build_parser as build_miner_parser
from miner.cli import main as miner_main
from node.cli import build_parser as build_node_parser
from node.core.chain import Blockchain
from node.core.wallet import Wallet
from node.network.server import NodeServer
from node.network.tor import (
    TorClientProxy,
    TorError,
    TorOnionService,
    _probe_socks,
    find_tor_binary,
    is_onion_host,
    parse_socks_proxy,
    write_tor_config,
)
from testnode.__main__ import build_parser as build_testnode_parser
from testnode.client import NodeTestClient


def wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def read_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data.extend(chunk)
    return bytes(data)


class FakeSocks5Proxy:
    """Minimal SOCKS5 CONNECT proxy for integration tests."""

    def __init__(self, *, target_host: str = "127.0.0.1", status: int = 0) -> None:
        self.target_host = target_host
        self.status = status
        self.requests: list[tuple[str, int]] = []
        self._stop = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self._listener.settimeout(0.2)
        self.host, self.port = self._listener.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._listener.close()
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(connection,), daemon=True).start()

    def _handle(self, connection: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            header = read_exact(connection, 2)
            if header[0] != 5:
                return
            read_exact(connection, header[1])
            connection.sendall(b"\x05\x00")
            request = read_exact(connection, 4)
            if request[0] != 5 or request[1] != 1:
                return
            address_type = request[3]
            if address_type == 1:
                host = socket.inet_ntoa(read_exact(connection, 4))
            elif address_type == 3:
                length = read_exact(connection, 1)[0]
                host = read_exact(connection, length).decode("ascii")
            elif address_type == 4:
                host = socket.inet_ntop(socket.AF_INET6, read_exact(connection, 16))
            else:
                return
            port = struct.unpack("!H", read_exact(connection, 2))[0]
            self.requests.append((host, port))
            if self.status != 0:
                connection.sendall(bytes((5, self.status, 0, 1, 0, 0, 0, 0, 0, 0)))
                return
            target = self.target_host if host.endswith(".onion") else host
            upstream = socket.create_connection((target, port), timeout=3)
            connection.sendall(
                b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port)
            )
            self._relay(connection, upstream)
        except OSError, ValueError:
            pass
        finally:
            if upstream is not None:
                with contextlib.suppress(OSError):
                    upstream.close()
            with contextlib.suppress(OSError):
                connection.close()

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        import select

        sockets = [client, upstream]
        while not self._stop.is_set():
            readable, _, _ = select.select(sockets, [], [], 0.2)
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                destination = upstream if source is client else client
                destination.sendall(data)


class TorTransportTests(unittest.TestCase):
    def start_node(self) -> NodeServer:
        chain = Blockchain(
            target_block_time=10.0,
            adjustment_interval=3,
            initial_difficulty=1.0,
        )
        server = NodeServer(host="127.0.0.1", port=0, discovery=False, blockchain=chain)
        thread = threading.Thread(target=server.listen, daemon=True)
        thread.start()
        self.assertTrue(wait_for(server.running.is_set), "node did not start")

        def stop() -> None:
            server.shutdown()
            thread.join(timeout=2)
            with contextlib.suppress(OSError):
                server.server.close()

        self.addCleanup(stop)
        return server

    def test_socks5_client_miner_and_cli_roundtrip(self) -> None:
        server = self.start_node()
        proxy = FakeSocks5Proxy()
        proxy.start()
        self.addCleanup(proxy.close)
        wallet = Wallet()

        with NodeTestClient(
            "fake.onion",
            server.port,
            timeout=3,
            socks_proxy=(proxy.host, proxy.port),
        ) as client:
            info = client.get_info()
            self.assertEqual(info["height"], 0)
        with NodeTestClient(
            "fake.onion",
            server.port,
            timeout=3,
            socks_proxy=(proxy.host, proxy.port),
        ) as client:
            work = client.get_work(wallet)
            self.assertEqual(work.miner, wallet.get_address())
        self.assertEqual(proxy.requests[0], ("fake.onion", server.port))

        miner = Miner(
            "fake.onion",
            server.port,
            wallet,
            timeout=3,
            workers=1,
            socks_proxy=(proxy.host, proxy.port),
        )
        result = miner.mine_once()
        self.assertTrue(result.accepted, result.message)
        self.assertEqual(server.blockchain.height, 1)

        other = Wallet()
        with contextlib.redirect_stdout(io.StringIO()):
            code = miner_main(
                [
                    "--host",
                    "fake.onion",
                    "--port",
                    str(server.port),
                    "--address",
                    other.get_address(),
                    "--socks-proxy",
                    f"{proxy.host}:{proxy.port}",
                    "--max-blocks",
                    "1",
                    "--workers",
                    "1",
                    "--timeout",
                    "3",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(server.blockchain.height, 2)
        self.assertGreaterEqual(len(proxy.requests), 3)

    def test_node_bootstraps_and_syncs_over_socks5(self) -> None:
        source = self.start_node()
        proxy = FakeSocks5Proxy()
        proxy.start()
        self.addCleanup(proxy.close)

        chain = Blockchain(
            target_block_time=10.0,
            adjustment_interval=3,
            initial_difficulty=1.0,
        )
        follower = NodeServer(
            host="127.0.0.1",
            port=0,
            discovery=True,
            discovery_port=0,
            discovery_broadcast=False,
            bootstrap_peers=[("fake.onion", source.port)],
            sync_interval=0.05,
            blockchain=chain,
            socks_proxy=(proxy.host, proxy.port),
        )
        thread = threading.Thread(target=follower.listen, daemon=True)
        thread.start()
        self.assertTrue(wait_for(follower.running.is_set), "follower did not start")

        def stop_follower() -> None:
            follower.shutdown()
            thread.join(timeout=2)
            with contextlib.suppress(OSError):
                follower.server.close()

        self.addCleanup(stop_follower)

        miner = Miner(
            "fake.onion",
            source.port,
            Wallet(),
            timeout=3,
            workers=1,
            socks_proxy=(proxy.host, proxy.port),
        )
        result = miner.mine_once()
        self.assertTrue(result.accepted, result.message)

        self.assertTrue(
            wait_for(lambda: follower.blockchain.height == 1, timeout=5.0),
            "follower did not sync the chain over Tor",
        )
        self.assertIn(("fake.onion", source.port), proxy.requests)
        self.assertEqual(follower.socks_proxy, (proxy.host, proxy.port))

    def test_peer_exchange_learns_both_onion_addresses(self) -> None:
        proxy = FakeSocks5Proxy()
        proxy.start()
        self.addCleanup(proxy.close)

        def start_advertised(advertise_host: str, **kwargs) -> NodeServer:
            server = NodeServer(
                host="127.0.0.1",
                port=0,
                discovery=True,
                discovery_port=0,
                discovery_broadcast=False,
                sync_interval=0,
                blockchain=Blockchain(
                    target_block_time=10.0,
                    adjustment_interval=3,
                    initial_difficulty=1.0,
                ),
                socks_proxy=(proxy.host, proxy.port),
                **kwargs,
            )
            server.set_advertised_peer(advertise_host, server.port)
            thread = threading.Thread(target=server.listen, daemon=True)
            thread.start()
            self.assertTrue(wait_for(server.running.is_set), "node did not start")

            def stop() -> None:
                server.shutdown()
                thread.join(timeout=2)
                with contextlib.suppress(OSError):
                    server.server.close()

            self.addCleanup(stop)
            return server

        alpha = start_advertised("alpha.onion", peer_refresh_interval=0.1)
        beta = start_advertised(
            "beta.onion",
            bootstrap_peers=[("alpha.onion", alpha.port)],
            peer_refresh_interval=0.1,
        )

        self.assertTrue(
            wait_for(
                lambda: any(peer.host == "beta.onion" for peer in alpha.peers),
                timeout=5.0,
            ),
            "alpha did not learn beta via peer advertisement",
        )
        self.assertTrue(
            wait_for(
                lambda: any(peer.host == "alpha.onion" for peer in beta.peers),
                timeout=5.0,
            ),
            "beta did not learn alpha via peer advertisement",
        )
        self.assertEqual(
            [peer.host for peer in alpha.peers].count("alpha.onion"),
            0,
            "node recorded its own advertisement as a peer",
        )

    def test_onion_host_uses_default_tor_proxy(self) -> None:
        server = self.start_node()
        captured: dict[str, object] = {}

        def fake_connect(host, port, *, proxy, timeout=None):
            captured.update(host=host, port=port, proxy=proxy, timeout=timeout)
            return socket.create_connection(("127.0.0.1", port), timeout=timeout)

        with (
            mock.patch("testnode.client.socks5_connect", side_effect=fake_connect),
            NodeTestClient("exampleexampleexampleexampleexampleexample.onion", server.port, 2),
        ):
            pass
        self.assertEqual(captured["host"], "exampleexampleexampleexampleexampleexample.onion")
        self.assertEqual(captured["proxy"], ("127.0.0.1", 9050))

    def test_socks5_error_and_proxy_parsing(self) -> None:
        self.assertEqual(parse_socks_proxy("127.0.0.1:9050"), ("127.0.0.1", 9050))
        self.assertEqual(parse_socks_proxy("[::1]:9150"), ("::1", 9150))
        self.assertEqual(parse_socks_proxy(("localhost", 9050)), ("localhost", 9050))
        for bad in ("", "host", "host:", ":9050", "host:0", "host:65536", "host:abc", ("h", 0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_socks_proxy(bad)
        with self.assertRaises(TypeError):
            parse_socks_proxy(123)

        server = self.start_node()
        proxy = FakeSocks5Proxy(status=5)
        proxy.start()
        self.addCleanup(proxy.close)
        with self.assertRaisesRegex(TorError, "connection refused"):
            NodeTestClient(
                "fake.onion",
                server.port,
                timeout=2,
                socks_proxy=(proxy.host, proxy.port),
            )

        self.assertTrue(is_onion_host("abc.onion"))
        self.assertTrue(is_onion_host("abc.onion."))
        self.assertFalse(is_onion_host("example.com"))

    def test_tor_config_generation_and_binary_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = write_tor_config(
                root / "service",
                hidden_service_port=6789,
                target_port=12345,
            )
            text = service.config_path.read_text(encoding="utf-8")
            self.assertIn("SocksPort 0", text)
            self.assertIn("HiddenServicePort 6789 127.0.0.1:12345", text)
            self.assertIsNotNone(service.onion_dir)
            self.assertTrue(service.data_dir.is_dir())
            client = write_tor_config(root / "client", socks_port=9050)
            client_text = client.config_path.read_text(encoding="utf-8")
            self.assertIn("SocksPort 127.0.0.1:9050", client_text)
            self.assertNotIn("HiddenService", client_text)
            with self.assertRaisesRegex(TorError, "does not exist"):
                find_tor_binary(root / "missing-tor")

            fake_tor = root / "tor"
            fake_tor.write_text("", encoding="utf-8")
            self.assertEqual(find_tor_binary(fake_tor), str(fake_tor))

    def test_onion_service_process_and_explicit_client_proxy(self) -> None:
        class FakeProcess:
            def __init__(self) -> None:
                self.terminated = False

            def poll(self) -> int | None:
                return 0 if self.terminated else None

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout=None) -> int:
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_tor = root / "tor"
            fake_tor.write_text("", encoding="utf-8")
            processes: list[tuple[list[str], FakeProcess]] = []
            hostname = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz.onion"

            def fake_popen(command, **kwargs):
                process = FakeProcess()
                processes.append((command, process))
                config_text = Path(command[2]).read_text(encoding="utf-8")
                for line in config_text.splitlines():
                    if line.startswith("HiddenServiceDir "):
                        onion_dir = Path(line.split(" ", 1)[1].strip('"'))
                        onion_dir.mkdir(parents=True, exist_ok=True)
                        (onion_dir / "hostname").write_text(hostname + "\n", encoding="utf-8")
                return process

            with mock.patch("node.network.tor.subprocess.Popen", side_effect=fake_popen):
                onion = TorOnionService(
                    6789,
                    onion_port=6789,
                    base_dir=root / "service",
                    tor_binary=fake_tor,
                    startup_timeout=2,
                )
                self.assertEqual(onion.start(), hostname)
                self.assertEqual(onion.start(), hostname)
                onion.stop()
            self.assertEqual(len(processes), 1)
            self.assertTrue(processes[0][1].terminated)
            command = processes[0][0]
            self.assertEqual(command[0], str(fake_tor))

            proxy = TorClientProxy("127.0.0.1:9123", base_dir=root / "client")
            self.assertEqual(proxy.start(), ("127.0.0.1", 9123))
            proxy.stop()

    def test_probe_socks_and_isolated_auto_client_instances(self) -> None:
        proxy = FakeSocks5Proxy()
        proxy.start()
        self.addCleanup(proxy.close)
        self.assertTrue(_probe_socks(proxy.host, proxy.port))

        class FakeProcess:
            def __init__(self) -> None:
                self.terminated = False

            def poll(self) -> int | None:
                return 0 if self.terminated else None

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout=None) -> int:
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_tor = root / "tor"
            fake_tor.write_text("", encoding="utf-8")
            processes = [FakeProcess(), FakeProcess()]

            with (
                mock.patch("node.network.tor._find_local_tor_proxy", return_value=None),
                mock.patch("node.network.tor._probe_socks", return_value=True),
                mock.patch("node.network.tor._find_free_port", side_effect=[9101, 9102]),
                mock.patch("node.network.tor.subprocess.Popen", side_effect=processes),
            ):
                first = TorClientProxy(base_dir=root / "client", tor_binary=fake_tor)
                second = TorClientProxy(base_dir=root / "client", tor_binary=fake_tor)
                first.start()
                second.start()
                self.assertIsNotNone(first.instance_dir)
                self.assertIsNotNone(second.instance_dir)
                assert first.instance_dir is not None
                assert second.instance_dir is not None
                self.assertNotEqual(first.instance_dir, second.instance_dir)
                self.assertNotEqual(first.proxy, second.proxy)
                first_dir = first.instance_dir
                second_dir = second.instance_dir
                first.stop()
                second.stop()
                self.assertFalse(first_dir.exists())
                self.assertFalse(second_dir.exists())
                self.assertTrue(all(process.terminated for process in processes))

    def test_cli_tor_flags(self) -> None:
        node_args = build_node_parser().parse_args(
            ["--tor", "--tor-dir", "/tmp/tor", "--tor-binary", "/tmp/tor-bin"]
        )
        self.assertTrue(node_args.tor)
        self.assertEqual(node_args.tor_dir, "/tmp/tor")
        self.assertEqual(node_args.tor_binary, "/tmp/tor-bin")
        proxy_node_args = build_node_parser().parse_args(
            [
                "--bootstrap",
                "abc.onion:6789",
                "--socks-proxy",
                "127.0.0.1:9050",
                "--tor-client-dir",
                "/tmp/client",
            ]
        )
        self.assertEqual(proxy_node_args.socks_proxy, "127.0.0.1:9050")
        self.assertEqual(proxy_node_args.tor_client_dir, "/tmp/client")

        miner_parser = build_miner_parser()
        miner_args = miner_parser.parse_args(["--tor", "--tor-dir", "/tmp/client"])
        self.assertTrue(miner_args.tor)
        self.assertEqual(miner_args.tor_dir, "/tmp/client")
        proxy_args = miner_parser.parse_args(["--socks-proxy", "127.0.0.1:9050"])
        self.assertEqual(proxy_args.socks_proxy, "127.0.0.1:9050")
        with self.assertRaises(SystemExit):
            miner_parser.parse_args(["--tor", "--socks-proxy", "127.0.0.1:9050"])

        testnode_parser = build_testnode_parser()
        testnode_args = testnode_parser.parse_args(["--code", "3", "--message", "hi", "--tor"])
        self.assertTrue(testnode_args.tor)


if __name__ == "__main__":
    unittest.main()
