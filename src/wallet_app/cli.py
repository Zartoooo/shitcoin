"""Command-line launcher for the SC Core Wallet Tkinter app."""

import argparse
import getpass
from pathlib import Path

from node.network.tls import create_client_ssl_context
from node.network.tor import TorClientProxy, is_onion_host, parse_socks_proxy

from .service import (
    DEFAULT_WALLET_DIR,
    DEFAULT_WALLET_HOST,
    DEFAULT_WALLET_PORT,
    WalletService,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallet",
        description="Run the SC Core Wallet desktop app",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_WALLET_HOST,
        help="Node host (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_WALLET_PORT,
        help="Node port (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Node request timeout seconds (default: 5, or 30 with Tor)",
    )
    parser.add_argument(
        "--wallet-file",
        metavar="PATH",
        help="Wallet .scw, seed phrase or keystore JSON to open on startup",
    )
    parser.add_argument(
        "--wallet-dir",
        default=DEFAULT_WALLET_DIR,
        metavar="DIR",
        help="Directory for saved wallet .scw files (default: %(default)s)",
    )
    tor_group = parser.add_mutually_exclusive_group()
    tor_group.add_argument(
        "--tor",
        action="store_true",
        help="Connect to the node through Tor (reuses local Tor or starts one)",
    )
    tor_group.add_argument(
        "--socks-proxy",
        metavar="HOST:PORT",
        help="Connect through an existing SOCKS5 proxy (e.g. 127.0.0.1:9050)",
    )
    parser.add_argument(
        "--tor-dir",
        default="sc-tor-client",
        metavar="DIR",
        help="Data directory for an auto-started Tor client (default: %(default)s)",
    )
    parser.add_argument(
        "--tor-binary",
        metavar="PATH",
        help="Path to the tor executable (auto-detected by default)",
    )
    parser.add_argument("--tls-ca", metavar="PATH", help="CA bundle for verifying a TLS node")
    parser.add_argument("--tls-cert", metavar="PATH", help="Client certificate for mutual TLS")
    parser.add_argument("--tls-key", metavar="PATH", help="Client private key for mutual TLS")
    return parser


def initialise_wallet(service: WalletService, wallet_file: str | None):
    """Open an explicit wallet file, reuse a saved wallet, or create a new one."""
    if wallet_file:
        path = Path(wallet_file).expanduser()
        passphrase = ""
        if path.suffix.lower() == ".json":
            passphrase = getpass.getpass("Wallet passphrase: ")
        return service.load_wallet_file(path, passphrase)
    wallet_dir = service.wallet_dir
    if wallet_dir is not None and wallet_dir.is_dir():
        candidates = sorted(
            path for path in wallet_dir.glob("*.scw") if path.is_file() and not path.is_symlink()
        )
        if candidates:
            return service.load_wallet_file(candidates[0])
    return service.create_wallet(save=True)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be > 0")

    use_tor = bool(args.tor or args.socks_proxy or is_onion_host(args.host))
    socks_proxy: tuple[str, int] | None = None
    if args.socks_proxy:
        try:
            socks_proxy = parse_socks_proxy(args.socks_proxy)
        except (TypeError, ValueError) as exc:
            parser.error(str(exc))
    ssl_context = None
    if args.tls_ca or args.tls_cert or args.tls_key:
        try:
            ssl_context = create_client_ssl_context(
                ca_file=args.tls_ca,
                certfile=args.tls_cert,
                keyfile=args.tls_key,
            )
        except (OSError, ValueError) as exc:
            parser.error(str(exc))

    tor_proxy: TorClientProxy | None = None
    if use_tor and socks_proxy is None:
        try:
            tor_proxy = TorClientProxy(
                base_dir=args.tor_dir,
                tor_binary=args.tor_binary,
            )
            socks_proxy = tor_proxy.start()
        except (OSError, ValueError, TypeError) as exc:
            if tor_proxy is not None:
                tor_proxy.stop()
            parser.error(str(exc))

    timeout = args.timeout if args.timeout is not None else (30.0 if use_tor else 5.0)
    try:
        service = WalletService(
            host=args.host,
            port=args.port,
            timeout=timeout,
            ssl_context=ssl_context,
            socks_proxy=socks_proxy,
            wallet_dir=args.wallet_dir,
        )
        initialise_wallet(service, args.wallet_file)
        from .gui import run_gui

        return run_gui(service)
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"[!] Wallet error: {exc}")
        return 1
    finally:
        if tor_proxy is not None:
            tor_proxy.stop()
