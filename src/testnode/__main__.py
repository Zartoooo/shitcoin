import argparse

from node.network.server import DEFAULT_PORT
from node.network.tor import TorClientProxy, is_onion_host, parse_socks_proxy

from .client import DEFAULT_HOST, NodeTestClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="testnode",
        description="Send a custom test packet to the NodeServer",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="NodeServer host (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="NodeServer port (default: %(default)s)",
    )
    parser.add_argument("--code", type=int, required=True, help="Message code (0-255)")
    parser.add_argument("--message", required=True, help="Message payload")
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Request timeout seconds (default: 5, or 30 with Tor)",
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
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 0 <= args.code <= 255:
        parser.error("--code must be between 0 and 255")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be > 0")

    tor_proxy: TorClientProxy | None = None
    socks_proxy: tuple[str, int] | None = None
    use_tor = bool(args.tor or args.socks_proxy or is_onion_host(args.host))
    if args.socks_proxy:
        try:
            socks_proxy = parse_socks_proxy(args.socks_proxy)
        except (TypeError, ValueError) as exc:
            parser.error(str(exc))
    elif use_tor:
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
        with NodeTestClient(
            args.host,
            args.port,
            timeout=timeout,
            socks_proxy=socks_proxy,
        ) as client:
            client.send_message(args.code, args.message)
    finally:
        if tor_proxy is not None:
            tor_proxy.stop()

    via = f" via {socks_proxy[0]}:{socks_proxy[1]}" if socks_proxy else ""
    print(f"[+] Sent message code {args.code} -> {args.message!r} to {args.host}:{args.port}{via}")


if __name__ == "__main__":
    main()
