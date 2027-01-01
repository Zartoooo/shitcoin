import contextlib
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path

from miner import mine_block
from node.core.chain import Blockchain
from node.core.keystore import decrypt_wallet
from node.core.wallet import Wallet
from node.network.server import NodeServer
from testnode.client import NodeTestClient
from tests.test_tor import FakeSocks5Proxy
from wallet_app import WalletService, WalletServiceError
from wallet_app.cli import build_parser, initialise_wallet
from wallet_app.gui import WalletWindow


def wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class WalletServiceTests(unittest.TestCase):
    def start_node(self, *, fund: Wallet | None = None) -> NodeServer:
        chain = Blockchain(
            target_block_time=10.0,
            adjustment_interval=3,
            initial_difficulty=1.0,
        )
        if fund is not None:
            block = chain.build_block_template(fund.get_address(), timestamp=1.0)
            mine_block(block)
            chain.add_block(block)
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

    def test_create_save_load_import_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wallets = root / "wallets"
            service = WalletService(port=1, wallet_dir=wallets)
            wallet = service.create_wallet(save=True)
            address = wallet.get_address()
            self.assertEqual(service.address, address)
            self.assertTrue(service.wallet_source and service.wallet_source.exists())
            mode = stat.S_IMODE(os.stat(service.wallet_source).st_mode)
            self.assertEqual(mode, 0o600)

            other = WalletService(port=1, wallet_dir=wallets)
            loaded = other.load_wallet_file(service.wallet_source)
            self.assertEqual(loaded.get_address(), address)
            self.assertEqual(other.get_secret(), wallet.get_secret_string())
            with self.assertRaises(ValueError):
                other.get_mnemonic()

            backup = root / "backup.scw"
            service.export_scw(backup)
            self.assertEqual(backup.read_text(encoding="utf-8"), wallet.get_secret_string())
            self.assertEqual(stat.S_IMODE(os.stat(backup).st_mode), 0o600)

            keystore_path = root / "backup.json"
            service.export_keystore(keystore_path, "correct horse")
            restored = WalletService(port=1)
            restored.load_wallet_file(keystore_path, "correct horse")
            self.assertEqual(restored.address, address)
            with self.assertRaises(ValueError):
                restored.load_wallet_file(keystore_path, "wrong")
            decrypted = decrypt_wallet(keystore_path.read_text(), "correct horse")
            self.assertEqual(decrypted.get_address(), address)

            imported = WalletService(port=1)
            imported.import_wallet_content(wallet.get_mnemonic())
            self.assertEqual(imported.address, address)
            imported.import_wallet_content(wallet.get_secret_string())
            self.assertEqual(imported.address, address)
            imported.import_wallet_content(keystore_path.read_text(), "correct horse")
            self.assertEqual(imported.address, address)

            link = root / "link.scw"
            link.symlink_to(backup)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                restored.load_wallet_file(link)
            with self.assertRaises(ValueError):
                service.import_wallet_content("")
            with self.assertRaises(ValueError):
                service.import_wallet_content("not a wallet")

            fresh = WalletService(port=1, wallet_dir=root / "fresh")
            first = initialise_wallet(fresh, None)
            self.assertEqual(fresh.address, first.get_address())
            second_service = WalletService(port=1, wallet_dir=root / "fresh")
            second = initialise_wallet(second_service, None)
            self.assertEqual(second.get_address(), first.get_address())

    def test_fetch_send_and_history_against_node(self) -> None:
        wallet = Wallet()
        receiver = Wallet()
        server = self.start_node(fund=wallet)
        with tempfile.TemporaryDirectory() as tmp:
            service = WalletService(
                host="127.0.0.1",
                port=server.port,
                timeout=2,
                wallet_dir=Path(tmp) / "wallets",
            )
            service.wallet = wallet
            state = service.fetch_wallet_state()
            self.assertEqual(state["balance"], 50.0)
            self.assertEqual(state["transactions"], [])
            self.assertEqual(service.get_node_info()["height"], 1)

            accepted, tx_id = service.send_transaction(receiver.get_address(), 5.0, 100)
            self.assertTrue(accepted)
            self.assertEqual(len(tx_id), 64)
            pending_state = service.fetch_wallet_state()
            self.assertEqual(pending_state["balance"], 50.0)
            self.assertAlmostEqual(pending_state["available"], 44.99999, places=8)
            self.assertAlmostEqual(pending_state["pending_out"], 5.00001, places=8)
            self.assertEqual(pending_state["transactions"][0]["status"], "pending")
            self.assertEqual(pending_state["transactions"][0]["direction"], "sent")

            with server.chain_lock:
                block = server.blockchain.build_block_template(wallet.get_address())
                mine_block(block)
                server.blockchain.add_block(block)
            confirmed = service.fetch_wallet_state()
            self.assertEqual(confirmed["balance"], 95.0)
            self.assertEqual(confirmed["transactions"][0]["status"], "confirmed")
            self.assertEqual(confirmed["transactions"][0]["tx_id"], tx_id)
            with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
                self.assertEqual(client.request_balance(receiver), 5.0)

            for recipient, amount, fee in (
                ("bad-address", 1.0, 0),
                (receiver.get_address(), 0.0, 0),
                (receiver.get_address(), 1.0, -1),
                (receiver.get_address(), 1.0, True),
            ):
                with (
                    self.subTest(recipient=recipient, amount=amount, fee=fee),
                    self.assertRaises(ValueError),
                ):
                    service.send_transaction(recipient, amount, fee)

            with self.assertRaises(WalletServiceError):
                WalletService(port=1, timeout=0.2).fetch_wallet_state()

    def test_wallet_service_over_socks_proxy(self) -> None:
        wallet = Wallet()
        server = self.start_node(fund=wallet)
        proxy = FakeSocks5Proxy()
        proxy.start()
        self.addCleanup(proxy.close)
        service = WalletService(
            host="fake.onion",
            port=server.port,
            timeout=3,
            socks_proxy=(proxy.host, proxy.port),
        )
        service.wallet = wallet
        state = service.fetch_wallet_state()
        self.assertEqual(state["balance"], 50.0)
        self.assertTrue(any(host == "fake.onion" for host, _port in proxy.requests))

    def test_cli_parser_and_gui_import(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "--host",
                "example.onion",
                "--port",
                "6789",
                "--tor",
                "--wallet-file",
                "w.scw",
                "--wallet-dir",
                "/tmp/wallets",
                "--timeout",
                "30",
            ]
        )
        self.assertEqual(args.host, "example.onion")
        self.assertTrue(args.tor)
        self.assertEqual(args.wallet_file, "w.scw")
        self.assertEqual(args.wallet_dir, "/tmp/wallets")
        self.assertEqual(args.timeout, 30.0)
        self.assertEqual(parser.parse_args([]).wallet_dir, "sc-wallets")
        self.assertTrue(hasattr(WalletWindow, "send_transaction"))
        self.assertTrue(hasattr(WalletWindow, "refresh_async"))


if __name__ == "__main__":
    unittest.main()
