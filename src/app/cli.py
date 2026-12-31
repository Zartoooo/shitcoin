"""Command-line entry point for the network showcase dashboard."""

import argparse

from node.network.server import DEFAULT_PORT
from node.network.tls import create_client_ssl_context, create_server_ssl_context

from .dashboard import create_dashboard_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="app",
        description="Run the SC network showcase dashboard",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Node host to query (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="Node port to query (default: %(default)s)",
    )
    parser.add_argument(
        "--listen-host",
        default="127.0.0.1",
        help="Dashboard HTTP listen host (default: %(default)s)",
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=8080,
        help="Dashboard HTTP listen port (default: %(default)s)",
    )
    parser.add_argument(
        "--wallet-file",
        action="append",
        default=[],
        metavar="PATH",
        help="Wallet .scw file to enable sending coins (repeatable)",
    )
    parser.add_argument(
        "--wallet-dir",
        default="sc-wallets",
        metavar="DIR",
        help="Directory for saved/imported wallet .scw files (default: %(default)s)",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        metavar="TOKEN",
        help="Require Bearer token authentication (or set SC_DASHBOARD_TOKEN)",
    )
    parser.add_argument(
        "--tls-cert",
        metavar="PATH",
        help="Dashboard HTTPS server certificate (PEM)",
    )
    parser.add_argument(
        "--tls-key",
        metavar="PATH",
        help="Dashboard HTTPS server private key (PEM)",
    )
    parser.add_argument(
        "--tls-ca",
        metavar="PATH",
        help="CA bundle for dashboard client certificate verification",
    )
    parser.add_argument(
        "--tls-require-client-cert",
        action="store_true",
        help="Require dashboard clients to present a trusted TLS certificate",
    )
    parser.add_argument(
        "--node-tls-ca",
        metavar="PATH",
        help="CA bundle for verifying a TLS-enabled node",
    )
    parser.add_argument(
        "--node-tls-cert",
        metavar="PATH",
        help="Client certificate for a mutual-TLS node",
    )
    parser.add_argument(
        "--node-tls-key",
        metavar="PATH",
        help="Client private key for a mutual-TLS node",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if (args.tls_cert is None) != (args.tls_key is None):
        parser.error("--tls-cert and --tls-key must be provided together")
    if args.tls_require_client_cert and args.tls_cert is None:
        parser.error("--tls-require-client-cert requires --tls-cert and --tls-key")
    server_ssl_context = None
    node_ssl_context = None
    try:
        if args.tls_cert is not None and args.tls_key is not None:
            server_ssl_context = create_server_ssl_context(
                args.tls_cert,
                args.tls_key,
                ca_file=args.tls_ca,
                require_client_cert=args.tls_require_client_cert,
            )
        if args.node_tls_ca or args.node_tls_cert or args.node_tls_key:
            node_ssl_context = create_client_ssl_context(
                ca_file=args.node_tls_ca,
                certfile=args.node_tls_cert,
                keyfile=args.node_tls_key,
            )
        server = create_dashboard_server(
            args.listen_host,
            args.listen_port,
            node_host=args.host,
            node_port=args.port,
            wallet_files=args.wallet_file,
            wallet_dir=args.wallet_dir,
            auth_token=args.auth_token,
            node_ssl_context=node_ssl_context,
            server_ssl_context=server_ssl_context,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"[!] App error: {exc}")
        return 1
    scheme = "https" if server_ssl_context is not None else "http"
    print(f"[+] Showcase dashboard listening on {scheme}://{args.listen_host}:{server.server_port}")
    print(f"[*] Viewing node at {args.host}:{args.port}")
    print(f"[*] Wallet directory: {args.wallet_dir}")
    if getattr(server, "auth_token", None):
        print("[*] Bearer token authentication enabled")
    loaded_wallets = len(server.signing_wallets)
    if loaded_wallets:
        print(f"[*] Loaded {loaded_wallets} signing wallet(s)")
    print("[+] Press Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Dashboard stopped")
    finally:
        server.shutdown()
        server.server_close()
    return 0
