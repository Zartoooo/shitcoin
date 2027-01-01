"""Command-line entry point for running a node."""

import argparse
from pathlib import Path

from .core.chain import (
    DEFAULT_ADJUSTMENT_INTERVAL,
    DEFAULT_BLOCK_REWARD,
    DEFAULT_INITIAL_DIFFICULTY,
    DEFAULT_TARGET_BLOCK_TIME,
    Blockchain,
)
from .core.keystore import save_wallet_file
from .core.wallet import Wallet
from .network.discovery import DEFAULT_DISCOVERY_PORT
from .network.peers import parse_peer_address
from .network.server import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_SYNC_INTERVAL, NodeServer
from .network.tor import (
    DEFAULT_TOR_CLIENT_DIR,
    TorClientProxy,
    TorOnionService,
    is_onion_host,
    parse_socks_proxy,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="node",
        description="Run a SC blockchain node",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="TCP listen host (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="TCP listen port (default: %(default)s)",
    )
    parser.add_argument(
        "--discovery",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable peer discovery (default: enabled)",
    )
    parser.add_argument(
        "--discovery-port",
        type=int,
        default=DEFAULT_DISCOVERY_PORT,
        help="UDP discovery port (default: %(default)s)",
    )
    parser.add_argument(
        "--no-broadcast",
        dest="discovery_broadcast",
        action="store_false",
        default=True,
        help="Disable UDP LAN broadcasting (bootstrap and peer exchange still work)",
    )
    parser.add_argument(
        "--bootstrap",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="Bootstrap peer address (repeatable)",
    )
    parser.add_argument(
        "--block-time",
        type=float,
        default=DEFAULT_TARGET_BLOCK_TIME,
        help="Target seconds between blocks (default: %(default)s)",
    )
    parser.add_argument(
        "--difficulty-window",
        type=int,
        default=DEFAULT_ADJUSTMENT_INTERVAL,
        help="Blocks between difficulty retargets (default: %(default)s)",
    )
    parser.add_argument(
        "--initial-difficulty",
        type=float,
        default=DEFAULT_INITIAL_DIFFICULTY,
        help="Initial mining difficulty for the genesis target (default: %(default)s)",
    )
    parser.add_argument(
        "--block-reward",
        type=float,
        default=DEFAULT_BLOCK_REWARD,
        help="Coins rewarded to the miner per block (default: %(default)s)",
    )
    parser.add_argument(
        "--sync-interval",
        type=float,
        default=DEFAULT_SYNC_INTERVAL,
        help="Seconds between peer chain sync attempts (default: %(default)s)",
    )
    parser.add_argument(
        "--data-dir",
        default="sc-data",
        metavar="DIR",
        help="Directory for persisted chain state (default: %(default)s)",
    )
    parser.add_argument("--tls-cert", metavar="PATH", help="TLS server certificate (PEM)")
    parser.add_argument("--tls-key", metavar="PATH", help="TLS server private key (PEM)")
    parser.add_argument("--tls-ca", metavar="PATH", help="CA bundle for peer/client verification")
    parser.add_argument(
        "--tls-require-client-cert",
        action="store_true",
        help="Require clients and peers to present a trusted TLS certificate",
    )
    parser.add_argument(
        "--tor",
        action="store_true",
        help=(
            "Expose this node as a Tor onion service and route outbound peer "
            "connections through the same Tor process (requires tor)"
        ),
    )
    parser.add_argument(
        "--tor-dir",
        default="sc-tor",
        metavar="DIR",
        help="Tor data directory for onion service keys/config (default: %(default)s)",
    )
    parser.add_argument(
        "--socks-proxy",
        metavar="HOST:PORT",
        help="Route outbound peer connections through an existing SOCKS5 proxy",
    )
    parser.add_argument(
        "--tor-client-dir",
        default=DEFAULT_TOR_CLIENT_DIR,
        metavar="DIR",
        help=(
            "Data directory for an auto-started Tor client when bootstrapping "
            "to .onion peers without --tor (default: %(default)s)"
        ),
    )
    parser.add_argument(
        "--tor-binary",
        metavar="PATH",
        help="Path to the tor executable (auto-detected by default)",
    )
    return parser


def open_blockchain(data_dir: Path | str, **options) -> Blockchain:
    """Load ``<data_dir>/chain.dat`` if present, otherwise create and save a new chain."""
    chain_path = Path(data_dir) / "chain.dat"
    if chain_path.exists():
        blockchain = Blockchain.load(chain_path)
        print(f"[*] Loaded chain from {chain_path} (height {blockchain.height})")
        return blockchain
    blockchain = Blockchain(**options)
    blockchain.storage_path = chain_path
    blockchain.save()
    print(f"[*] Created chain state at {chain_path}")
    return blockchain


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if (args.tls_cert is None) != (args.tls_key is None):
        parser.error("--tls-cert and --tls-key must be provided together")
    if args.tls_require_client_cert and args.tls_cert is None:
        parser.error("--tls-require-client-cert requires --tls-cert and --tls-key")
    socks_proxy: tuple[str, int] | None = None
    if args.socks_proxy:
        try:
            socks_proxy = parse_socks_proxy(args.socks_proxy)
        except (TypeError, ValueError) as exc:
            parser.error(str(exc))

    try:
        bootstrap_peers = [parse_peer_address(entry) for entry in args.bootstrap]
        blockchain = open_blockchain(
            args.data_dir,
            target_block_time=args.block_time,
            adjustment_interval=args.difficulty_window,
            initial_difficulty=args.initial_difficulty,
            block_reward=args.block_reward,
        )
    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    wallet = Wallet()

    print(f"address -> {wallet.get_address()}")
    print(f"mnemonic -> {wallet.get_mnemonic()}")
    print(f"secret -> {wallet.get_secret_string()}")
    save_wallet_file(wallet)

    tor_client: TorClientProxy | None = None
    if (
        socks_proxy is None
        and not args.tor
        and any(is_onion_host(host) for host, _ in bootstrap_peers)
    ):
        try:
            tor_client = TorClientProxy(
                base_dir=args.tor_client_dir,
                tor_binary=args.tor_binary,
            )
            socks_proxy = tor_client.start()
        except (OSError, ValueError, TypeError) as exc:
            if tor_client is not None:
                tor_client.stop()
            parser.error(str(exc))
        print(f"[*] Outbound Tor proxy: {socks_proxy[0]}:{socks_proxy[1]}")

    try:
        server = NodeServer(
            host=args.host,
            port=args.port,
            node_id=wallet.get_address(),
            blockchain=blockchain,
            bootstrap_peers=bootstrap_peers,
            discovery=args.discovery,
            discovery_port=args.discovery_port,
            discovery_broadcast=args.discovery_broadcast,
            sync_interval=args.sync_interval,
            tls_certfile=args.tls_cert,
            tls_keyfile=args.tls_key,
            tls_ca_file=args.tls_ca,
            tls_require_client_cert=args.tls_require_client_cert,
            socks_proxy=socks_proxy,
        )
    except (OSError, ValueError) as exc:
        if tor_client is not None:
            tor_client.stop()
        parser.error(str(exc))

    tor_service = None
    if args.tor:
        onion_port = args.port if args.port != 0 else DEFAULT_PORT
        try:
            tor_service = TorOnionService(
                server.port,
                onion_port=onion_port,
                base_dir=args.tor_dir,
                tor_binary=args.tor_binary,
            )
            onion_host = tor_service.start()
            server.socks_proxy = tor_service.socks_proxy
            server.set_advertised_peer(onion_host, onion_port)
        except (OSError, ValueError, TypeError) as exc:
            if tor_service is not None:
                tor_service.stop()
            if tor_client is not None:
                tor_client.stop()
            server.shutdown()
            parser.error(str(exc))
        print(f"[+] Tor onion service: {onion_host}")
        print(
            f"[*] Remote miner: uv run miner --tor --host {onion_host} "
            f"--port {onion_port} --address <SC-address>"
        )
        print(f"[*] Outbound Tor proxy: {tor_service.socks_proxy[0]}:{tor_service.socks_proxy[1]}")
    try:
        server.listen()
    finally:
        if tor_service is not None:
            tor_service.stop()
        if tor_client is not None:
            tor_client.stop()
