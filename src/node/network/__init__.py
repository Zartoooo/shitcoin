"""Networking layer: protocol packets, peer discovery and the TCP server."""

from .discovery import NodeDiscovery
from .packets import PacketType
from .peers import Peer, PeerManager, parse_peer_address
from .server import DEFAULT_HOST, DEFAULT_PORT, NodeServer
from .tor import (
    TorClientProxy,
    TorError,
    TorOnionService,
    connect_tcp,
    is_onion_host,
    parse_socks_proxy,
    socks5_connect,
    write_tor_config,
)

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "NodeDiscovery",
    "NodeServer",
    "PacketType",
    "Peer",
    "PeerManager",
    "TorClientProxy",
    "TorError",
    "TorOnionService",
    "connect_tcp",
    "is_onion_host",
    "parse_peer_address",
    "parse_socks_proxy",
    "socks5_connect",
    "write_tor_config",
]
