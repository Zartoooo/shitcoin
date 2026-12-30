import argparse

from .discovery import DEFAULT_DISCOVERY_PORT, parse_peer_address
from .node import SC_CLIENT_NODE_PORT, NodeServer
from .wallet import Wallet


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        prog="node",
        description="Run a SC blockchain node",
    )
    parser.add_argument("--host", default="0.0.0.0", help="TCP listen host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=SC_CLIENT_NODE_PORT, help="TCP listen port (default: %(default)s)")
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
    args = parser.parse_args(argv)

    try:
        bootstrap_peers = [parse_peer_address(entry) for entry in args.bootstrap]
    except ValueError as exc:
        parser.error(str(exc))

    w = Wallet()

    print(f"address -> {w.get_address()}")
    print(f"secret -> {w.get_secret_string()}")

    with open(w.get_address() + ".scw", "w") as f:
        f.write(w.get_secret_string())

    server = NodeServer(
        host=args.host,
        port=args.port,
        node_id=w.get_address(),
        bootstrap_peers=bootstrap_peers,
        discovery=args.discovery,
        discovery_port=args.discovery_port,
        discovery_broadcast=args.discovery_broadcast,
    )
    server.listen()


if __name__ == "__main__":
    main()
