import argparse

from node.node import SC_CLIENT_NODE_PORT
from .client import DEFAULT_HOST, NodeTestClient


def main():
    parser = argparse.ArgumentParser(
        prog="testnode",
        description="Send a custom test packet to the NodeServer",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="NodeServer host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=SC_CLIENT_NODE_PORT, help="NodeServer port (default: %(default)s)")
    parser.add_argument("--code", type=int, required=True, help="Message code (0-255)")
    parser.add_argument("--message", required=True, help="Message payload")
    args = parser.parse_args()

    with NodeTestClient(args.host, args.port) as client:
        client.send_message(args.code, args.message)

    print(f"[+] Sent message code {args.code} -> {args.message!r} to {args.host}:{args.port}")


if __name__ == "__main__":
    main()
