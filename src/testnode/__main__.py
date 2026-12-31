import argparse

from node.network.server import DEFAULT_PORT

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
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 0 <= args.code <= 255:
        parser.error("--code must be between 0 and 255")

    with NodeTestClient(args.host, args.port) as client:
        client.send_message(args.code, args.message)

    print(f"[+] Sent message code {args.code} -> {args.message!r} to {args.host}:{args.port}")


if __name__ == "__main__":
    main()
