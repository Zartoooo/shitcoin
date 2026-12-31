import contextlib
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from app import create_dashboard_server, fetch_snapshot
from app.cli import build_parser as build_app_parser
from app.explorer import fetch_explorer_address
from miner import Miner
from node.core.chain import Blockchain
from node.core.keystore import decrypt_wallet, encrypt_wallet, save_wallet_file
from node.core.transaction import Transaction
from node.core.wallet import Wallet
from node.network.server import NodeServer
from testnode.client import NodeTestClient


def wait_for(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class AppTests(unittest.TestCase):
    def start_node(self) -> NodeServer:
        chain = Blockchain(
            target_block_time=10.0,
            adjustment_interval=3,
            initial_difficulty=1.0,
        )
        server = NodeServer(host="127.0.0.1", port=0, discovery=False, blockchain=chain)
        thread = threading.Thread(target=server.listen, daemon=True)
        thread.start()
        self.assertTrue(wait_for(server.running.is_set), "server did not start")
        self.addCleanup(self.stop_server, server, thread)
        return server

    def stop_server(self, server: NodeServer, thread: threading.Thread) -> None:
        server.shutdown()
        thread.join(timeout=2)
        with contextlib.suppress(OSError):
            server.server.close()
        self.assertFalse(thread.is_alive())

    def start_dashboard(
        self,
        node_port: int,
        wallet_files: list[str] | None = None,
        wallet_dir: str | Path | None = None,
    ) -> tuple:
        dashboard = create_dashboard_server(
            "127.0.0.1",
            0,
            node_host="127.0.0.1",
            node_port=node_port,
            wallet_files=wallet_files,
            wallet_dir=wallet_dir,
        )
        thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.stop_dashboard, dashboard, thread)
        return dashboard, thread

    def stop_dashboard(self, dashboard, thread: threading.Thread) -> None:
        dashboard.shutdown()
        dashboard.server_close()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def write_wallet_file(self, wallet: Wallet) -> str:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = Path(temp_dir.name) / f"{wallet.get_address()}.scw"
        path.write_text(wallet.get_secret_string(), encoding="utf-8")
        return str(path)

    def test_fetch_snapshot_and_dashboard_endpoints(self) -> None:
        server = self.start_node()
        miner_wallet = Wallet()
        receiver = Wallet()
        miner = Miner("127.0.0.1", server.port, miner_wallet, timeout=2)

        first = miner.mine_once()
        self.assertTrue(first.accepted, first.message)

        transaction = Transaction(miner_wallet, receiver, 5.0)
        transaction.sign()
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, tx_id = client.submit_transaction(transaction)
        self.assertTrue(accepted, tx_id)
        self.assertEqual(tx_id, transaction.tx_id)

        pending_snapshot = fetch_snapshot("127.0.0.1", server.port, timeout=2)
        self.assertTrue(pending_snapshot["online"])
        self.assertEqual(pending_snapshot["info"]["height"], 1)
        self.assertEqual([b["height"] for b in pending_snapshot["blocks"]], [1, 0])
        self.assertEqual(len(pending_snapshot["mempool"]), 1)
        self.assertEqual(pending_snapshot["mempool"][0]["tx_id"], tx_id)
        self.assertEqual(pending_snapshot["mempool"][0]["sender"], miner_wallet.get_address())
        self.assertEqual(pending_snapshot["mempool"][0]["receiver"], receiver.get_address())
        self.assertEqual(pending_snapshot["mempool"][0]["amount"], 5.0)
        self.assertEqual(
            pending_snapshot["balances"],
            [{"address": miner_wallet.get_address(), "balance": 50.0}],
        )
        self.assertEqual(pending_snapshot["peers"], [])
        self.assertEqual(pending_snapshot["wallets"], [])

        second = miner.mine_once()
        self.assertTrue(second.accepted, second.message)
        self.assertEqual(len(second.block.transactions), 1)

        confirmed_snapshot = fetch_snapshot("127.0.0.1", server.port, timeout=2)
        self.assertTrue(confirmed_snapshot["online"])
        self.assertEqual(confirmed_snapshot["info"]["height"], 2)
        self.assertEqual([b["height"] for b in confirmed_snapshot["blocks"]], [2, 1, 0])
        self.assertEqual(confirmed_snapshot["blocks"][0]["tx_count"], 1)
        block_transactions = confirmed_snapshot["blocks"][0]["transactions"]
        self.assertEqual(len(block_transactions), 1)
        self.assertEqual(block_transactions[0]["sender"], miner_wallet.get_address())
        self.assertEqual(block_transactions[0]["receiver"], receiver.get_address())
        self.assertEqual(block_transactions[0]["amount"], 5.0)
        self.assertEqual(confirmed_snapshot["mempool"], [])
        balances = {entry["address"]: entry["balance"] for entry in confirmed_snapshot["balances"]}
        self.assertEqual(balances[miner_wallet.get_address()], 95.0)
        self.assertEqual(balances[receiver.get_address()], 5.0)

        dashboard, _ = self.start_dashboard(server.port)
        base = f"http://127.0.0.1:{dashboard.server_port}"

        with urllib.request.urlopen(f"{base}/", timeout=3) as response:
            html = response.read().decode("utf-8")
            self.assertEqual(response.status, 200)
        self.assertIn("SC Network Explorer", html)
        self.assertIn("/api/network", html)

        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            payload = json.loads(response.read())
            self.assertEqual(response.status, 200)
        self.assertTrue(payload["online"])
        self.assertEqual(payload["info"]["height"], 2)
        self.assertEqual(payload["info"]["node_id"], server.node_id)
        self.assertEqual(len(payload["blocks"]), 3)
        self.assertEqual(payload["blocks"][0]["tx_count"], 1)
        self.assertEqual(payload["mempool"], [])

        with urllib.request.urlopen(f"{base}/health", timeout=3) as response:
            self.assertEqual(json.loads(response.read()), {"status": "ok"})

        with (
            self.assertRaises(urllib.error.HTTPError) as context,
            urllib.request.urlopen(f"{base}/missing", timeout=3),
        ):
            pass
        self.assertEqual(context.exception.code, 404)
        context.exception.close()

    def test_fetch_snapshot_offline_node(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]

        snapshot = fetch_snapshot("127.0.0.1", unused_port, timeout=0.5)

        self.assertFalse(snapshot["online"])
        self.assertIn("error", snapshot)
        self.assertIn("fetched_at", snapshot)

    def test_send_endpoint_loaded_wallet_and_graph_data(self) -> None:
        server = self.start_node()
        miner_wallet = Wallet()
        receiver = Wallet()
        miner = Miner("127.0.0.1", server.port, miner_wallet, timeout=2)
        self.assertTrue(miner.mine_once().accepted)

        wallet_path = self.write_wallet_file(miner_wallet)
        dashboard, _ = self.start_dashboard(server.port, wallet_files=[wallet_path])
        base = f"http://127.0.0.1:{dashboard.server_port}"

        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            snapshot = json.loads(response.read())
        self.assertEqual(snapshot["wallets"], [miner_wallet.get_address()])

        with urllib.request.urlopen(f"{base}/", timeout=3) as response:
            html = response.read().decode("utf-8")
        self.assertIn('id="graph"', html)
        self.assertIn('id="send-form"', html)
        self.assertIn("Address Graph", html)
        self.assertIn("Drag nodes to move", html)
        self.assertIn("nodeDrag", html)

        with urllib.request.urlopen(
            urllib.request.Request(f"{base}/api/wallets", method="POST"), timeout=3
        ) as response:
            generated = json.loads(response.read())
        self.assertEqual(len(generated["address"]), 59)
        self.assertFalse(generated["address"].startswith("sc1"))
        self.assertEqual(len(generated["secret"]), 64)
        self.assertEqual(len(generated["mnemonic"].split()), 12)

        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            snapshot = json.loads(response.read())
        self.assertIn(generated["address"], snapshot["wallets"])

        payload = {
            "sender": miner_wallet.get_address(),
            "recipient": receiver.get_address(),
            "amount": 12.5,
        }
        request = urllib.request.Request(
            f"{base}/api/send",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=3) as response:
            result = json.loads(response.read())
        self.assertTrue(result["accepted"])
        self.assertEqual(len(result["tx_id"]), 64)

        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            pending = client.get_mempool()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].sender.get_address(), miner_wallet.get_address())
        self.assertEqual(pending[0].receiver.get_address(), receiver.get_address())
        self.assertEqual(pending[0].amount, 12.5)

        mined = miner.mine_once()
        self.assertTrue(mined.accepted, mined.message)
        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            snapshot = json.loads(response.read())
        latest = snapshot["blocks"][0]
        self.assertEqual(latest["transactions"][0]["amount"], 12.5)
        balances = {entry["address"]: entry["balance"] for entry in snapshot["balances"]}
        self.assertEqual(balances[receiver.get_address()], 12.5)
        self.assertEqual(balances[miner_wallet.get_address()], 87.5)

    def test_send_endpoint_validation_errors(self) -> None:
        server = self.start_node()
        miner_wallet = Wallet()
        receiver = Wallet()
        miner = Miner("127.0.0.1", server.port, miner_wallet, timeout=2)
        self.assertTrue(miner.mine_once().accepted)

        dashboard, _ = self.start_dashboard(
            server.port,
            wallet_files=[self.write_wallet_file(miner_wallet)],
        )
        base = f"http://127.0.0.1:{dashboard.server_port}"

        def post(path: str, data: bytes) -> tuple[int, dict]:
            request = urllib.request.Request(
                f"{base}{path}",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=3) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as exc:
                with exc:
                    return exc.code, json.loads(exc.read())

        cases = [
            (b"{bad", "Invalid JSON"),
            (b"{}", "Invalid sender"),
            (
                json.dumps(
                    {
                        "sender": "bad",
                        "recipient": receiver.get_address(),
                        "amount": 1,
                    }
                ).encode(),
                "Invalid sender",
            ),
            (
                json.dumps(
                    {
                        "sender": miner_wallet.get_address(),
                        "recipient": "bad",
                        "amount": 1,
                    }
                ).encode(),
                "Invalid recipient",
            ),
            (
                json.dumps(
                    {
                        "sender": miner_wallet.get_address(),
                        "recipient": receiver.get_address(),
                        "amount": -1,
                    }
                ).encode(),
                "positive",
            ),
            (
                json.dumps(
                    {
                        "sender": receiver.get_address(),
                        "recipient": miner_wallet.get_address(),
                        "amount": 1,
                    }
                ).encode(),
                "No signing key",
            ),
            (
                json.dumps(
                    {
                        "sender": miner_wallet.get_address(),
                        "recipient": receiver.get_address(),
                        "amount": 1000,
                    }
                ).encode(),
                "Insufficient balance",
            ),
        ]
        for body, expected in cases:
            with self.subTest(expected=expected):
                status, result = post("/api/send", body)
                self.assertEqual(status, 400)
                self.assertFalse(result["accepted"])
                self.assertIn(expected, result["error"])

        status, result = post("/api/unknown", b"{}")
        self.assertEqual(status, 404)
        self.assertIn("error", result)

    def test_send_with_priority_fee_and_explorer_fields(self) -> None:
        server = self.start_node()
        sender_wallet = Wallet()
        reward_wallet = Wallet()
        receiver = Wallet()
        sender_miner = Miner("127.0.0.1", server.port, sender_wallet, timeout=2)
        self.assertTrue(sender_miner.mine_once().accepted)

        dashboard, _ = self.start_dashboard(
            server.port,
            wallet_files=[self.write_wallet_file(sender_wallet)],
        )
        base = f"http://127.0.0.1:{dashboard.server_port}"
        with urllib.request.urlopen(f"{base}/", timeout=3) as response:
            html = response.read().decode("utf-8")
        self.assertIn('id="fee-shittings"', html)
        self.assertIn("Priority fee (shittings)", html)

        fee_shittings = 50
        fee_sc = fee_shittings / 10_000_000
        status, result = self.request_json(
            base,
            "/api/send",
            method="POST",
            payload={
                "sender": sender_wallet.get_address(),
                "recipient": receiver.get_address(),
                "amount": 10.0,
                "fee_shittings": fee_shittings,
            },
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["fee_shittings"], fee_shittings)
        self.assertAlmostEqual(result["fee_sc"], fee_sc)
        tx_id = result["tx_id"]

        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            snapshot = json.loads(response.read())
        mempool_tx = snapshot["mempool"][0]
        self.assertEqual(mempool_tx["fee_shittings"], fee_shittings)
        self.assertEqual(mempool_tx["fee"], fee_shittings)
        self.assertAlmostEqual(mempool_tx["fee_sc"], fee_sc)

        reward_miner = Miner("127.0.0.1", server.port, reward_wallet, timeout=2)
        mined = reward_miner.mine_once()
        self.assertTrue(mined.accepted, mined.message)

        with urllib.request.urlopen(f"{base}/api/explorer/tx/{tx_id}", timeout=3) as response:
            tx_data = json.loads(response.read())["transaction"]
        self.assertEqual(tx_data["status"], "confirmed")
        self.assertEqual(tx_data["fee_shittings"], fee_shittings)
        self.assertEqual(tx_data["fee"], fee_shittings)
        self.assertAlmostEqual(tx_data["fee_sc"], fee_sc)

        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            snapshot = json.loads(response.read())
        balances = {entry["address"]: entry["balance"] for entry in snapshot["balances"]}
        self.assertAlmostEqual(
            balances[sender_wallet.get_address()],
            50.0 - 10.0 - fee_sc,
            places=8,
        )
        self.assertEqual(balances[receiver.get_address()], 10.0)
        self.assertAlmostEqual(
            balances[reward_wallet.get_address()],
            50.0 + fee_sc,
            places=8,
        )

        with urllib.request.urlopen(
            f"{base}/api/explorer/address/{sender_wallet.get_address()}",
            timeout=3,
        ) as response:
            address_data = json.loads(response.read())
        self.assertAlmostEqual(address_data["total_fees"], fee_sc, places=8)
        self.assertEqual(address_data["total_fees_shittings"], fee_shittings)

    def test_self_transfer_fee_accounting_and_legacy_address_routes(self) -> None:
        server = self.start_node()
        wallet = Wallet()
        reward_wallet = Wallet()
        setup_miner = Miner("127.0.0.1", server.port, wallet, timeout=2)
        self.assertTrue(setup_miner.mine_once().accepted)
        dashboard, _ = self.start_dashboard(
            server.port,
            wallet_files=[self.write_wallet_file(wallet)],
        )
        base = f"http://127.0.0.1:{dashboard.server_port}"
        fee_shittings = 30
        fee_sc = fee_shittings / 10_000_000

        status, result = self.request_json(
            base,
            "/api/send",
            method="POST",
            payload={
                "sender": wallet.get_address(),
                "recipient": wallet.get_address(),
                "amount": 5.0,
                "priority_fee_shittings": fee_shittings,
            },
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["accepted"])

        legacy_address = "sc1" + wallet.get_address()
        status, pending = self.request_json(
            base,
            f"/api/explorer/address/{legacy_address}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(pending["address"], wallet.get_address())
        self.assertTrue(pending["loaded"])
        self.assertAlmostEqual(pending["pending_in"], 5.0, places=8)
        self.assertAlmostEqual(pending["pending_out"], 5.0 + fee_sc, places=8)
        self.assertAlmostEqual(pending["pending_fees"], fee_sc, places=8)
        self.assertAlmostEqual(pending["pending_net"], -fee_sc, places=8)
        self.assertEqual(pending["pending_fees_shittings"], fee_shittings)
        self.assertAlmostEqual(pending["available"], 50.0 - 5.0 - fee_sc, places=8)
        self.assertEqual(pending["transactions"][0]["direction"], "self")

        status, exported = self.request_json(
            base,
            "/api/wallets/export",
            method="POST",
            payload={"address": legacy_address},
        )
        self.assertEqual(status, 200)
        self.assertEqual(exported["address"], wallet.get_address())
        self.assertEqual(exported["secret"], wallet.get_secret_string())
        with urllib.request.urlopen(
            f"{base}/api/wallets/{legacy_address}/export",
            timeout=3,
        ) as response:
            self.assertEqual(response.read().decode("utf-8"), wallet.get_secret_string())
            self.assertIn(
                f'filename="{wallet.get_address()}.scw"', response.headers["Content-Disposition"]
            )

        reward_miner = Miner("127.0.0.1", server.port, reward_wallet, timeout=2)
        mined = reward_miner.mine_once()
        self.assertTrue(mined.accepted, mined.message)

        status, confirmed = self.request_json(
            base,
            f"/api/explorer/address/{wallet.get_address()}",
        )
        self.assertEqual(status, 200)
        self.assertAlmostEqual(confirmed["balance"], 50.0 - fee_sc, places=8)
        self.assertAlmostEqual(confirmed["pending_net"], 0.0, places=8)
        self.assertAlmostEqual(confirmed["total_received"], 5.0, places=8)
        self.assertAlmostEqual(confirmed["total_sent"], 5.0 + fee_sc, places=8)
        self.assertAlmostEqual(confirmed["total_fees"], fee_sc, places=8)
        self.assertEqual(confirmed["total_fees_shittings"], fee_shittings)
        self.assertEqual(confirmed["transactions"][0]["direction"], "self")

        status, reward_data = self.request_json(
            base,
            f"/api/explorer/address/{reward_wallet.get_address()}",
        )
        self.assertEqual(status, 200)
        self.assertAlmostEqual(reward_data["fees_earned"], fee_sc, places=8)
        self.assertAlmostEqual(reward_data["balance"], 50.0 + fee_sc, places=8)

    def test_send_rejects_invalid_priority_fees(self) -> None:
        server = self.start_node()
        wallet = Wallet()
        receiver = Wallet()
        miner = Miner("127.0.0.1", server.port, wallet, timeout=2)
        self.assertTrue(miner.mine_once().accepted)
        dashboard, _ = self.start_dashboard(
            server.port,
            wallet_files=[self.write_wallet_file(wallet)],
        )
        base = f"http://127.0.0.1:{dashboard.server_port}"
        for fee in (-1, 1.5, True, "5", 1 << 53):
            with self.subTest(fee=fee):
                status, result = self.request_json(
                    base,
                    "/api/send",
                    method="POST",
                    payload={
                        "sender": wallet.get_address(),
                        "recipient": receiver.get_address(),
                        "amount": 1,
                        "fee_shittings": fee,
                    },
                )
                self.assertEqual(status, 400)
                self.assertFalse(result["accepted"])
                self.assertIn("Priority fee", result["error"])

    def test_import_and_export_seed_phrase_wallet(self) -> None:
        from node.core.mnemonic import generate_mnemonic

        server = self.start_node()
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        wallet_dir = Path(temp_dir.name) / "wallets"
        dashboard, _ = self.start_dashboard(server.port, wallet_dir=wallet_dir)
        base = f"http://127.0.0.1:{dashboard.server_port}"
        phrase = generate_mnemonic()
        expected = Wallet.from_mnemonic(phrase)
        status, imported = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            payload={"content": phrase},
        )
        self.assertEqual(status, 200, imported)
        self.assertEqual(imported["address"], expected.get_address())
        self.assertTrue(imported["persisted"])

        status, exported = self.request_json(
            base,
            "/api/wallets/export",
            method="POST",
            payload={"address": expected.get_address()},
        )
        self.assertEqual(status, 200)
        self.assertEqual(exported["secret"], expected.get_secret_string())
        self.assertEqual(exported["mnemonic"], phrase)

        status, error = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            payload={"content": "abandon " * 12},
        )
        self.assertEqual(status, 400)
        self.assertIn("checksum", error["error"].lower())

    def test_send_endpoint_offline_node(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        wallet = Wallet()
        dashboard, _ = self.start_dashboard(
            unused_port,
            wallet_files=[self.write_wallet_file(wallet)],
        )
        base = f"http://127.0.0.1:{dashboard.server_port}"
        body = json.dumps(
            {
                "sender": wallet.get_address(),
                "recipient": Wallet().get_address(),
                "amount": 1,
            }
        ).encode()
        request = urllib.request.Request(
            f"{base}/api/send",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=3)
        status = context.exception.code
        with context.exception:
            result = json.loads(context.exception.read())
        self.assertEqual(status, 502)
        self.assertIn("Node error", result["error"])

    def test_app_cli_wallet_files(self) -> None:
        parser = build_app_parser()
        args = parser.parse_args(["--wallet-file", "one.scw", "--wallet-file", "two.scw"])
        self.assertEqual(args.wallet_file, ["one.scw", "two.scw"])
        self.assertEqual(parser.parse_args([]).wallet_dir, "sc-wallets")
        self.assertEqual(
            parser.parse_args(["--wallet-dir", "/tmp/wallets"]).wallet_dir,
            "/tmp/wallets",
        )

    def request_json(
        self,
        base: str,
        path: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        raw: bytes | None = None,
    ) -> tuple[int, dict]:
        data = (
            raw
            if raw is not None
            else (json.dumps(payload).encode("utf-8") if payload is not None else None)
        )
        headers = {"Content-Type": "application/json"} if data is not None else {}
        request = urllib.request.Request(
            f"{base}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read())

    def test_explorer_pages_and_api(self) -> None:
        server = self.start_node()
        miner_wallet = Wallet()
        receiver = Wallet()
        miner = Miner("127.0.0.1", server.port, miner_wallet, timeout=2)
        self.assertTrue(miner.mine_once().accepted)

        transaction = Transaction(miner_wallet, receiver, 5.0)
        transaction.sign()
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, tx_id = client.submit_transaction(transaction)
        self.assertTrue(accepted, tx_id)
        self.assertTrue(miner.mine_once().accepted)

        pending_tx = Transaction(miner_wallet, receiver, 3.0)
        pending_tx.sign()
        with NodeTestClient("127.0.0.1", server.port, timeout=2) as client:
            accepted, pending_id = client.submit_transaction(pending_tx)
        self.assertTrue(accepted, pending_id)

        block_hash = server.blockchain.last_block.hash_hex()
        dashboard, _ = self.start_dashboard(server.port)
        base = f"http://127.0.0.1:{dashboard.server_port}"

        for path in (
            "/",
            "/explorer",
            "/explorer/",
            "/explorer/block/2",
            f"/explorer/block/{block_hash}",
            f"/explorer/tx/{tx_id}",
            f"/explorer/address/{miner_wallet.get_address()}",
        ):
            with (
                self.subTest(path=path),
                urllib.request.urlopen(f"{base}{path}", timeout=3) as resp,
            ):
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn('id="explorer-view"', html)
                self.assertIn('id="tab-explorer"', html)
        status, _missing = self.request_json(base, "/explorer/unknown")
        self.assertEqual(status, 404)

        with urllib.request.urlopen(f"{base}/api/explorer", timeout=3) as response:
            overview = json.loads(response.read())
        self.assertTrue(overview["online"])
        self.assertEqual(overview["info"]["height"], 2)
        self.assertEqual(overview["chain_height"], 2)
        self.assertEqual([block["height"] for block in overview["blocks"]], [2, 1, 0])
        self.assertEqual(overview["stats"]["total_transactions"], 1)
        self.assertEqual(overview["stats"]["mempool_count"], 1)
        self.assertEqual(overview["stats"]["latest_block_height"], 2)
        self.assertEqual(overview["transactions"][0]["tx_id"], tx_id)
        self.assertEqual(overview["transactions"][0]["status"], "confirmed")
        self.assertEqual(overview["transactions"][0]["height"], 2)
        self.assertEqual(overview["pending_transactions"][0]["tx_id"], pending_id)
        self.assertEqual(overview["pending_transactions"][0]["status"], "pending")
        self.assertEqual(
            overview["accounts"],
            [
                {"address": miner_wallet.get_address(), "balance": 95.0},
                {"address": receiver.get_address(), "balance": 5.0},
            ],
        )

        block2 = server.blockchain.blocks[2]
        status, by_height = self.request_json(base, "/api/explorer/block/2")
        self.assertEqual(status, 200)
        block = by_height["block"]
        self.assertEqual(block["height"], 2)
        self.assertEqual(block["hash"], block2.hash_hex())
        self.assertEqual(block["previous_hash"], server.blockchain.blocks[1].hash_hex())
        self.assertEqual(block["confirmations"], 1)
        self.assertEqual(block["tx_count"], 1)
        self.assertEqual(block["transactions"][0]["tx_id"], tx_id)
        self.assertIsNone(block["next_hash"])
        self.assertEqual(block["block_reward"], 50.0)

        status, by_hash = self.request_json(
            base,
            f"/api/explorer/block/{block2.hash_hex()}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(by_hash["block"]["height"], 2)

        status, genesis = self.request_json(base, "/api/explorer/block/0")
        self.assertEqual(status, 200)
        self.assertEqual(genesis["block"]["height"], 0)
        self.assertIsNone(genesis["block"]["previous_height"])
        self.assertEqual(genesis["block"]["next_height"], 1)
        self.assertEqual(genesis["block"]["block_reward"], 0.0)

        for missing_path in (
            "/api/explorer/block/999",
            "/api/explorer/block/" + "0" * 64,
        ):
            status, error = self.request_json(base, missing_path)
            self.assertEqual(status, 404)
            self.assertIn("not found", error["error"].lower())

        status, confirmed_tx = self.request_json(base, f"/api/explorer/tx/{tx_id}")
        self.assertEqual(status, 200)
        tx_data = confirmed_tx["transaction"]
        self.assertEqual(tx_data["status"], "confirmed")
        self.assertEqual(tx_data["height"], 2)
        self.assertEqual(tx_data["block_hash"], block2.hash_hex())
        self.assertEqual(tx_data["sender"], miner_wallet.get_address())
        self.assertEqual(tx_data["receiver"], receiver.get_address())
        self.assertEqual(tx_data["amount"], 5.0)
        self.assertEqual(tx_data["confirmations"], 1)

        status, pending_data = self.request_json(base, f"/api/explorer/tx/{pending_id}")
        self.assertEqual(status, 200)
        self.assertEqual(pending_data["transaction"]["status"], "pending")
        self.assertIsNone(pending_data["transaction"]["height"])
        self.assertIsNone(pending_data["transaction"]["block_hash"])
        self.assertEqual(pending_data["transaction"]["confirmations"], 0)

        status, _ = self.request_json(base, "/api/explorer/tx/" + "1" * 64)
        self.assertEqual(status, 404)

        status, address_data = self.request_json(
            base,
            f"/api/explorer/address/{miner_wallet.get_address()}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(address_data["balance"], 95.0)
        self.assertEqual(address_data["available"], 92.0)
        self.assertEqual(address_data["pending_out"], 3.0)
        self.assertEqual(address_data["pending_in"], 0.0)
        self.assertEqual(address_data["pending_net"], -3.0)
        self.assertEqual(address_data["total_sent"], 5.0)
        self.assertEqual(address_data["total_received"], 0.0)
        self.assertEqual(address_data["tx_count"], 2)
        self.assertEqual(address_data["confirmed_tx_count"], 1)
        self.assertEqual(address_data["pending_tx_count"], 1)
        self.assertEqual(address_data["blocks_mined_count"], 2)
        self.assertEqual(address_data["mining_rewards"], 100.0)
        self.assertEqual([b["height"] for b in address_data["blocks_mined"]], [2, 1])
        self.assertEqual(address_data["transactions"][0]["status"], "pending")
        self.assertEqual(address_data["transactions"][0]["direction"], "sent")
        self.assertEqual(address_data["transactions"][1]["tx_id"], tx_id)
        self.assertFalse(address_data["loaded"])

        status, receiver_data = self.request_json(
            base,
            f"/api/explorer/address/{receiver.get_address()}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(receiver_data["balance"], 5.0)
        self.assertEqual(receiver_data["total_received"], 5.0)
        self.assertEqual(receiver_data["transactions"][0]["direction"], "received")
        self.assertEqual(receiver_data["blocks_mined"], [])

        status, error = self.request_json(base, "/api/explorer/address/not-an-address")
        self.assertEqual(status, 400)
        self.assertIn("Invalid address", error["error"])

        search_cases = [
            ("2", "block", "/explorer/block/2"),
            (block_hash, "block", f"/explorer/block/{block_hash}"),
            (tx_id, "tx", f"/explorer/tx/{tx_id}"),
            (pending_id, "tx", f"/explorer/tx/{pending_id}"),
            (
                miner_wallet.get_address(),
                "address",
                f"/explorer/address/{miner_wallet.get_address()}",
            ),
        ]
        for query, kind, url in search_cases:
            status, result = self.request_json(base, f"/api/search?q={query}")
            self.assertEqual(status, 200, query)
            self.assertTrue(result["found"], query)
            self.assertEqual(result["kind"], kind)
            self.assertEqual(result["url"], url)
        for query in ("999", "0" * 64):
            status, result = self.request_json(base, f"/api/search?q={query}")
            self.assertEqual(status, 200)
            self.assertFalse(result["found"])
        status, _ = self.request_json(base, "/api/search")
        self.assertEqual(status, 400)
        self.assertEqual(
            fetch_explorer_address("127.0.0.1", server.port, miner_wallet.get_address())["balance"],
            95.0,
        )

    def test_explorer_offline_responses(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        dashboard, _ = self.start_dashboard(unused_port)
        base = f"http://127.0.0.1:{dashboard.server_port}"

        with urllib.request.urlopen(f"{base}/api/explorer", timeout=3) as response:
            overview = json.loads(response.read())
        self.assertFalse(overview["online"])
        self.assertIn("error", overview)

        status, error = self.request_json(base, "/api/explorer/block/0")
        self.assertEqual(status, 502)
        self.assertIn("Node error", error["error"])
        status, _ = self.request_json(base, "/api/search?q=1")
        self.assertEqual(status, 502)

    def test_wallet_persistence_export_import(self) -> None:
        server = self.start_node()
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        wallet_dir = Path(temp_dir.name) / "wallets"

        existing_wallet = Wallet()
        save_wallet_file(existing_wallet, wallet_dir)
        miner = Miner("127.0.0.1", server.port, existing_wallet, timeout=2)
        self.assertTrue(miner.mine_once().accepted)

        dashboard, _ = self.start_dashboard(server.port, wallet_dir=wallet_dir)
        base = f"http://127.0.0.1:{dashboard.server_port}"

        status, listed = self.request_json(base, "/api/wallets")
        self.assertEqual(status, 200)
        self.assertEqual(
            listed["wallets"],
            [
                {
                    "address": existing_wallet.get_address(),
                    "persisted": True,
                    "filename": f"{existing_wallet.get_address()}.scw",
                }
            ],
        )

        export_url = f"{base}/api/wallets/{existing_wallet.get_address()}/export"
        with urllib.request.urlopen(export_url, timeout=3) as response:
            exported = response.read().decode("utf-8")
            disposition = response.headers["Content-Disposition"]
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(exported, existing_wallet.get_secret_string())
        self.assertIn(f'filename="{existing_wallet.get_address()}.scw"', disposition)

        status, _ = self.request_json(base, "/api/wallets/not-an-address/export")
        self.assertEqual(status, 400)
        status, _ = self.request_json(
            base,
            f"/api/wallets/{Wallet().get_address()}/export",
        )
        self.assertEqual(status, 404)

        status, generated = self.request_json(base, "/api/wallets", method="POST")
        self.assertEqual(status, 200)
        self.assertEqual(len(generated["address"]), 59)
        self.assertFalse(generated["address"].startswith("sc1"))
        self.assertEqual(len(generated["mnemonic"].split()), 12)
        self.assertTrue(generated["persisted"])
        self.assertEqual(generated["filename"], f"{generated['address']}.scw")
        generated_file = wallet_dir / generated["filename"]
        self.assertTrue(generated_file.is_file())
        self.assertEqual(generated_file.read_text(encoding="utf-8"), generated["secret"])

        status, listed = self.request_json(base, "/api/wallets")
        self.assertEqual(status, 200)
        self.assertIn(
            generated["address"],
            [entry["address"] for entry in listed["wallets"]],
        )
        with urllib.request.urlopen(f"{base}/api/network", timeout=3) as response:
            snapshot = json.loads(response.read())
        self.assertIn(generated["address"], snapshot["wallets"])
        self.assertIn(existing_wallet.get_address(), snapshot["wallets"])

        secret_wallet = Wallet()
        status, imported_secret = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            payload={"secret": secret_wallet.get_secret_string()},
        )
        self.assertEqual(status, 200)
        self.assertTrue(imported_secret["imported"])
        self.assertTrue(imported_secret["persisted"])
        self.assertEqual(imported_secret["address"], secret_wallet.get_address())
        self.assertEqual(
            (wallet_dir / imported_secret["filename"]).read_text(encoding="utf-8"),
            secret_wallet.get_secret_string(),
        )

        scw_wallet = Wallet()
        status, imported_scw = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            payload={"content": scw_wallet.get_secret_string()},
        )
        self.assertEqual(status, 200)
        self.assertEqual(imported_scw["address"], scw_wallet.get_address())
        self.assertTrue(imported_scw["persisted"])

        keystore_wallet = Wallet()
        keystore = encrypt_wallet(keystore_wallet, "correct horse")
        status, imported_keystore = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            payload={"content": json.dumps(keystore), "passphrase": "correct horse"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(imported_keystore["address"], keystore_wallet.get_address())
        self.assertEqual(
            (wallet_dir / imported_keystore["filename"]).read_text(encoding="utf-8"),
            keystore_wallet.get_secret_string(),
        )

        keystore_wallet2 = Wallet()
        keystore2 = encrypt_wallet(keystore_wallet2, "second pass")
        status, imported_keystore2 = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            payload={"keystore": keystore2, "passphrase": "second pass"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(imported_keystore2["address"], keystore_wallet2.get_address())

        import_errors = [
            (
                {"content": json.dumps(keystore), "passphrase": "wrong"},
                "Invalid passphrase",
            ),
            ({"content": json.dumps(keystore)}, "Passphrase"),
            ({}, "Provide"),
            ({"content": "   "}, "empty"),
            ({"content": "not a secret"}, "Invalid private key"),
            ({"content": 42}, "must be a string"),
        ]
        for payload, expected in import_errors:
            with self.subTest(expected=expected, payload=payload):
                status, result = self.request_json(
                    base,
                    "/api/wallets/import",
                    method="POST",
                    payload=payload,
                )
                self.assertEqual(status, 400)
                self.assertIn(expected, result["error"])
        status, result = self.request_json(
            base,
            "/api/wallets/import",
            method="POST",
            raw=b"{bad",
        )
        self.assertEqual(status, 400)
        self.assertIn("Invalid JSON", result["error"])

        status, plain_export = self.request_json(
            base,
            "/api/wallets/export",
            method="POST",
            payload={"address": existing_wallet.get_address()},
        )
        self.assertEqual(status, 200)
        self.assertEqual(plain_export["format"], "scw")
        self.assertEqual(plain_export["filename"], f"{existing_wallet.get_address()}.scw")
        self.assertEqual(plain_export["secret"], existing_wallet.get_secret_string())

        status, encrypted_export = self.request_json(
            base,
            "/api/wallets/export",
            method="POST",
            payload={"address": existing_wallet.get_address(), "passphrase": "vault"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(encrypted_export["format"], "keystore")
        self.assertEqual(
            encrypted_export["filename"],
            f"{existing_wallet.get_address()}.keystore.json",
        )
        decrypted = decrypt_wallet(encrypted_export["keystore"], "vault")
        self.assertEqual(decrypted.get_address(), existing_wallet.get_address())
        self.assertEqual(decrypted.get_secret_string(), existing_wallet.get_secret_string())

        export_errors = [
            ({"address": "bad"}, 400, "Invalid wallet address"),
            ({"address": existing_wallet.get_address(), "passphrase": 5}, 400, "Passphrase"),
            ({"address": Wallet().get_address(), "passphrase": "x"}, 404, "Wallet not loaded"),
        ]
        for payload, expected_status, expected_error in export_errors:
            status, result = self.request_json(
                base,
                "/api/wallets/export",
                method="POST",
                payload=payload,
            )
            self.assertEqual(status, expected_status)
            self.assertIn(expected_error, result["error"])

        status, address_data = self.request_json(
            base,
            f"/api/explorer/address/{existing_wallet.get_address()}",
        )
        self.assertEqual(status, 200)
        self.assertTrue(address_data["loaded"])
        self.assertEqual(address_data["balance"], 50.0)

        status, sent = self.request_json(
            base,
            "/api/send",
            method="POST",
            payload={
                "sender": existing_wallet.get_address(),
                "recipient": scw_wallet.get_address(),
                "amount": 2.0,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(sent["accepted"])

        restarted, _ = self.start_dashboard(server.port, wallet_dir=wallet_dir)
        restart_base = f"http://127.0.0.1:{restarted.server_port}"
        status, reloaded_list = self.request_json(restart_base, "/api/wallets")
        self.assertEqual(status, 200)
        reloaded_addresses = {entry["address"] for entry in reloaded_list["wallets"]}
        expected_addresses = {
            existing_wallet.get_address(),
            generated["address"],
            secret_wallet.get_address(),
            scw_wallet.get_address(),
            keystore_wallet.get_address(),
            keystore_wallet2.get_address(),
        }
        self.assertTrue(expected_addresses.issubset(reloaded_addresses))

    def test_wallet_dir_loads_custom_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wallet_dir = Path(tmp) / "wallets"
            custom_wallet = Wallet()
            save_wallet_file(custom_wallet, wallet_dir)
            renamed = wallet_dir / "my-miner.scw"
            (wallet_dir / f"{custom_wallet.get_address()}.scw").rename(renamed)

            dashboard, _ = self.start_dashboard(1, wallet_dir=wallet_dir)
            base = f"http://127.0.0.1:{dashboard.server_port}"
            status, listed = self.request_json(base, "/api/wallets")
            self.assertEqual(status, 200)
            self.assertEqual(
                listed["wallets"],
                [
                    {
                        "address": custom_wallet.get_address(),
                        "persisted": True,
                        "filename": "my-miner.scw",
                    }
                ],
            )

    def test_dashboard_rejects_invalid_wallet_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            file_path = Path(tmp) / "not-a-dir"
            file_path.write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a directory"):
                create_dashboard_server("127.0.0.1", 0, wallet_dir=file_path)

            bad_dir = Path(tmp) / "bad-wallets"
            bad_dir.mkdir()
            (bad_dir / "broken.scw").write_text("not-a-secret", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Invalid wallet file"):
                create_dashboard_server("127.0.0.1", 0, wallet_dir=bad_dir)


if __name__ == "__main__":
    unittest.main()
