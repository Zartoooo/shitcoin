"""Command-line entry point for the miner."""

import argparse
import os

from node.core.address import is_valid_address
from node.core.wallet import Wallet
from node.network.server import DEFAULT_PORT
from node.network.tls import create_client_ssl_context
from node.network.tor import TorClientProxy, is_onion_host, parse_socks_proxy
from testnode.client import DEFAULT_HOST

from .miner import Miner, format_result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="miner",
        description="Mine SC blocks against a running node",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Node host (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="Node port (default: %(default)s)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--address", help="Wallet address to receive block rewards")
    group.add_argument("--wallet-file", help="Path to a .scw private key file")
    parser.add_argument(
        "--max-blocks",
        type=int,
        default=0,
        help="Stop after mining this many blocks (0 = unlimited)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Node request timeout seconds (default: 5, or 30 with Tor)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=0,
        help="Hash worker processes (0 = all CPUs, 1 = single process)",
    )
    tor_group = parser.add_mutually_exclusive_group()
    tor_group.add_argument(
        "--tor",
        action="store_true",
        help="Connect through Tor (reuses local Tor or starts one automatically)",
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


def resolve_miner_address(args, parser: argparse.ArgumentParser) -> str:
    if args.wallet_file:
        try:
            return Wallet.from_private_key_file(args.wallet_file).get_address()
        except (OSError, ValueError, TypeError) as exc:
            parser.error(str(exc))
    if args.address:
        if not is_valid_address(args.address):
            parser.error("Invalid --address value")
        return args.address

    wallet = Wallet()
    address = wallet.get_address()
    print(f"[*] Generated miner wallet address: {address}")
    print(f"[*] Miner wallet secret: {wallet.get_secret_string()}")
    return address


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_blocks < 0:
        parser.error("--max-blocks must be >= 0")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.workers < 0:
        parser.error("--workers must be >= 0")

    use_tor = bool(args.tor or args.socks_proxy or is_onion_host(args.host))
    socks_proxy: tuple[str, int] | None = None
    if args.socks_proxy:
        try:
            socks_proxy = parse_socks_proxy(args.socks_proxy)
        except (TypeError, ValueError) as exc:
            parser.error(str(exc))

    address = resolve_miner_address(args, parser)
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
    workers = args.workers or (os.cpu_count() or 1)
    miner = Miner(
        host=args.host,
        port=args.port,
        address=address,
        timeout=timeout,
        workers=workers,
        ssl_context=ssl_context,
        socks_proxy=socks_proxy,
    )
    print(f"[*] Mining for {address} on {args.host}:{args.port}")
    if socks_proxy is not None:
        print(f"[*] Routing through SOCKS5 proxy {socks_proxy[0]}:{socks_proxy[1]}")

    try:
        miner.run(
            max_blocks=args.max_blocks or None,
            on_result=lambda result: print(format_result(result), flush=True),
        )
    except KeyboardInterrupt:
        print("\n[!] Miner stopped")
    except (ConnectionError, OSError, ValueError) as exc:
        print(f"[!] Miner error: {exc}")
        return 1
    finally:
        if tor_proxy is not None:
            tor_proxy.stop()
    return 0
