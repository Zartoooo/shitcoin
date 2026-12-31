import contextlib
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import create_dashboard_server
from node.core.chain import Blockchain
from node.core.keystore import KeystoreError, decrypt_wallet, encrypt_wallet
from node.core.security import RateLimiter, constant_time_equals, strict_json_loads
from node.core.wallet import Wallet
from node.network import packets
from node.network.server import NodeServer
from node.network.tls import create_client_ssl_context, create_server_ssl_context
from testnode.client import NodeTestClient


def wait_for(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, response_headers, data
    finally:
        connection.close()


def raw_http_request(port: int, request: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(request)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def write_self_signed_cert(directory: Path) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "server.crt"
    key_path = directory / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return str(cert_path), str(key_path)


class SecurityPrimitiveTests(unittest.TestCase):
    def test_frame_checksum_is_sha256_prefix_and_rejects_tampering(self) -> None:
        packet = packets.encode_packet(packets.PacketType.PING, b"nonce")
        expected = hashlib.sha256(packet).digest()[:8]
        self.assertEqual(packets.frame_checksum(packet), expected)

        framed = bytearray(packets.frame_packet(packet))
        framed[0] ^= 0xFF

        class FakeSocket:
            def __init__(self, data: bytes) -> None:
                self.data = data

            def recv(self, size: int) -> bytes:
                if not self.data:
                    return b""
                result = self.data[:size]
                self.data = self.data[size:]
                return result

        with self.assertRaisesRegex(ValueError, "checksum"):
            packets.recv_packet(FakeSocket(bytes(framed)))

    def test_strict_json_and_rate_limiter(self) -> None:
        with self.assertRaises(ValueError):
            strict_json_loads(b'{"amount": NaN}')
        with self.assertRaises(ValueError):
            strict_json_loads(b'{"amount": Infinity}')
        self.assertTrue(constant_time_equals(b"abc", b"abc"))
        self.assertFalse(constant_time_equals(b"abc", b"abd"))

        now = [0.0]
        limiter = RateLimiter(capacity=2.0, refill_rate=1.0, clock=lambda: now[0])
        self.assertTrue(limiter.allow("client"))
        self.assertTrue(limiter.allow("client"))
        self.assertFalse(limiter.allow("client"))
        self.assertTrue(limiter.allow("other"))
        now[0] = 1.0
        self.assertTrue(limiter.allow("client"))


class KeystoreAndWalletHardeningTests(unittest.TestCase):
    def test_keystore_scrypt_defaults_and_strict_json(self) -> None:
        wallet = Wallet()
        keystore = encrypt_wallet(wallet, "passphrase")
        params = keystore["crypto"]["kdfparams"]
        self.assertEqual(params["n"], 2**17)
        self.assertEqual(params["r"], 8)
        self.assertEqual(params["p"], 1)
        with self.assertRaisesRegex(KeystoreError, "Invalid keystore JSON"):
            decrypt_wallet('{"version": 1, "value": NaN}', "passphrase")

    def test_wallet_file_rejects_symlinks_and_oversized_files(self) -> None:
        wallet = Wallet()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "wallet.scw"
            real.write_text(wallet.get_secret_string(), encoding="utf-8")
            link = root / "link.scw"
            link.symlink_to(real)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                Wallet.from_private_key_file(str(link))

            oversized = root / "large.scw"
            oversized.write_text("a" * 5000, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "too large"):
                Wallet.from_private_key_file(str(oversized))


class DashboardHardeningTests(unittest.TestCase):
    def start_dashboard(self, **kwargs) -> object:
        dashboard = create_dashboard_server("127.0.0.1", 0, node_port=1, **kwargs)
        thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.stop_dashboard, dashboard, thread)
        return dashboard

    def stop_dashboard(self, dashboard, thread: threading.Thread) -> None:
        dashboard.shutdown()
        dashboard.server_close()
        thread.join(timeout=2)

    def test_auth_headers_csrf_and_request_validation(self) -> None:
        dashboard = self.start_dashboard(auth_token="s3cret-token")
        port = dashboard.server_port

        status, headers, _ = http_request(port, "GET", "/health")
        self.assertEqual(status, 401)
        self.assertIn("Bearer", headers.get("www-authenticate", ""))

        status, _, _ = http_request(
            port, "GET", "/health", headers={"Authorization": "Bearer wrong"}
        )
        self.assertEqual(status, 401)

        auth = {"Authorization": "Bearer s3cret-token"}
        status, headers, body = http_request(port, "GET", "/", headers=auth)
        self.assertEqual(status, 200)
        self.assertIn("SC Network Explorer", body.decode("utf-8"))
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertIn("no-store", headers.get("cache-control", ""))
        self.assertIn("default-src 'none'", headers.get("content-security-policy", ""))

        header_blob = http_request(port, "GET", "/health", headers=auth)[1]
        self.assertIn("nonce-", header_blob.get("content-security-policy", ""))

        status, _, _ = http_request(
            port,
            "POST",
            "/api/wallets",
            headers={**auth, "Origin": "http://evil.example"},
        )
        self.assertEqual(status, 403)
        status, _, _ = http_request(
            port,
            "POST",
            "/api/wallets",
            headers={**auth, "Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(status, 403)
        status, _, _ = http_request(
            port,
            "POST",
            "/api/wallets",
            headers={
                **auth,
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(status, 200)

        status, _, body = http_request(
            port,
            "POST",
            "/api/send",
            headers={**auth, "Transfer-Encoding": "chunked"},
            body=b"{}",
        )
        self.assertEqual(status, 400)
        self.assertIn("Transfer-Encoding", json.loads(body)["error"])

        response = raw_http_request(
            port,
            (
                b"GET /health HTTP/1.0\r\n"
                b"Host: evil.example\r\n"
                b"Authorization: Bearer s3cret-token\r\n\r\n"
            ),
        )
        self.assertIn(b" 403 ", response)

        response = raw_http_request(
            port,
            (
                "POST /api/send HTTP/1.0\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                "Authorization: Bearer s3cret-token\r\n"
                "Content-Length: 99999999\r\n\r\n"
            ).encode(),
        )
        self.assertIn(b" 400 ", response)

    def test_non_loopback_requires_token_and_wallet_hardening(self) -> None:
        with self.assertRaisesRegex(ValueError, "non-loopback"):
            create_dashboard_server("0.0.0.0", 0, node_port=1)
        with self.assertRaisesRegex(ValueError, "non-empty"):
            create_dashboard_server("127.0.0.1", 0, node_port=1, auth_token="")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wallet_dir = root / "wallets"
            wallet_dir.mkdir(mode=0o755)

            wallet = Wallet()
            save_path = wallet_dir / f"{wallet.get_address()}.scw"
            save_path.write_text(wallet.get_secret_string(), encoding="utf-8")
            dashboard = create_dashboard_server("127.0.0.1", 0, node_port=1, wallet_dir=wallet_dir)
            try:
                self.assertEqual(stat.S_IMODE(os.stat(wallet_dir).st_mode), 0o700)
            finally:
                dashboard.server_close()

            symlink_dir = root / "symlink-wallets"
            symlink_dir.mkdir()
            (symlink_dir / "link.scw").symlink_to(save_path)
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                create_dashboard_server("127.0.0.1", 0, node_port=1, wallet_dir=symlink_dir)


class TLSHardeningTests(unittest.TestCase):
    def test_tls_node_client_and_dashboard_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path = write_self_signed_cert(Path(tmp))
            chain = Blockchain(
                target_block_time=10.0,
                adjustment_interval=3,
                initial_difficulty=1.0,
            )
            server = NodeServer(
                host="127.0.0.1",
                port=0,
                discovery=False,
                blockchain=chain,
                tls_certfile=cert_path,
                tls_keyfile=key_path,
            )
            node_thread = threading.Thread(target=server.listen, daemon=True)
            node_thread.start()
            self.assertTrue(wait_for(server.running.is_set), "TLS node did not start")

            def stop_node() -> None:
                server.shutdown()
                node_thread.join(timeout=2)
                with contextlib.suppress(OSError):
                    server.server.close()

            self.addCleanup(stop_node)

            client_context = create_client_ssl_context(ca_file=cert_path)
            with NodeTestClient(
                "127.0.0.1", server.port, timeout=2, ssl_context=client_context
            ) as client:
                info = client.get_info()
            self.assertTrue(info["tls"])

            with (
                self.assertRaises(ssl.SSLCertVerificationError),
                NodeTestClient(
                    "127.0.0.1",
                    server.port,
                    timeout=2,
                    ssl_context=ssl.create_default_context(),
                ),
            ):
                pass

            server_context = create_server_ssl_context(cert_path, key_path)
            dashboard = create_dashboard_server(
                "127.0.0.1",
                0,
                node_host="127.0.0.1",
                node_port=server.port,
                node_ssl_context=client_context,
                server_ssl_context=server_context,
            )
            app_thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
            app_thread.start()
            self.addCleanup(self.stop_dashboard, dashboard, app_thread)
            connection = http.client.HTTPSConnection(
                "127.0.0.1", dashboard.server_port, timeout=3, context=client_context
            )
            try:
                connection.request("GET", "/api/network")
                response = connection.getresponse()
                payload = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertTrue(payload["online"])
            finally:
                connection.close()

    def stop_dashboard(self, dashboard, thread: threading.Thread) -> None:
        dashboard.shutdown()
        dashboard.server_close()
        thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
