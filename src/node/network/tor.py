"""Cross-platform Tor onion-service and SOCKS5 client helpers.

This module is pure Python on the client side (SOCKS5 is implemented directly)
and launches the system ``tor`` executable when an onion service or an
automatic client proxy is requested.  It avoids platform-specific wrappers such
as torsocks/proxychains and works on macOS, Linux and Windows.
"""

from __future__ import annotations

import contextlib
import ipaddress
import math
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TOR_HOST = "127.0.0.1"
DEFAULT_TOR_SOCKS_PORT = 9050
DEFAULT_TOR_BROWSER_SOCKS_PORT = 9150
DEFAULT_ONION_PORT = 6789
DEFAULT_TOR_SERVICE_DIR = "sc-tor"
DEFAULT_TOR_CLIENT_DIR = "sc-tor-client"
DEFAULT_ONION_START_TIMEOUT = 120.0
DEFAULT_TOR_CLIENT_START_TIMEOUT = 60.0
_TOR_LOG_TAIL_BYTES = 4096
_SOCKS5_VERSION = 0x05
_SOCKS5_CONNECT = 0x01
_SOCKS5_ATYP_IPV4 = 0x01
_SOCKS5_ATYP_DOMAIN = 0x03
_SOCKS5_ATYP_IPV6 = 0x04
_SOCKS5_ERRORS = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class TorError(OSError):
    """Raised when Tor configuration, startup or SOCKS5 transport fails."""


@dataclass
class TorConfig:
    base_dir: Path
    config_path: Path
    data_dir: Path
    log_path: Path
    onion_dir: Path | None = None


def is_onion_host(host: str) -> bool:
    """Return True for a ``*.onion`` hostname (with or without trailing dot)."""
    return isinstance(host, str) and host.strip().rstrip(".").lower().endswith(".onion")


def parse_socks_proxy(value: object) -> tuple[str, int]:
    """Validate and parse a proxy value such as ``127.0.0.1:9050``.

    Accepts ``"host:port"``, ``"[ipv6]:port"`` or a ``(host, port)`` pair.
    """
    if isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) > 512:
            raise ValueError("SOCKS5 proxy must be in HOST:PORT form")
        if any(ord(char) <= 32 or ord(char) == 127 for char in raw):
            raise ValueError("SOCKS5 proxy contains whitespace or control characters")
        if raw.startswith("["):
            end = raw.find("]")
            if end == -1 or raw[end + 1 : end + 2] != ":":
                raise ValueError("SOCKS5 proxy must be in HOST:PORT form")
            host = raw[1:end]
            port_text = raw[end + 2 :]
        else:
            if raw.count(":") != 1:
                raise ValueError("SOCKS5 proxy must be in HOST:PORT form")
            host, port_text = raw.rsplit(":", 1)
        if not port_text.isdigit() or len(port_text) > 5:
            raise ValueError("SOCKS5 proxy port must be an integer between 1 and 65535")
        port = int(port_text)
    elif isinstance(value, (tuple, list)) and len(value) == 2:
        host, port = value
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("SOCKS5 proxy port must be an integer between 1 and 65535")
    else:
        raise TypeError("SOCKS5 proxy must be a 'host:port' string or (host, port) tuple")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("SOCKS5 proxy host must be a non-empty string")
    host = host.strip()
    if len(host) > 253 or any(ord(char) <= 32 or ord(char) == 127 for char in host):
        raise ValueError("Invalid SOCKS5 proxy host")
    if not 1 <= port <= 65535:
        raise ValueError("SOCKS5 proxy port must be between 1 and 65535")
    return host, port


def _validate_target(host: str, port: int) -> tuple[str, int]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host must be a non-empty string")
    host = host.strip()
    if any(ord(char) <= 32 or ord(char) == 127 for char in host):
        raise ValueError("Host contains control characters or whitespace")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Port must be an integer between 1 and 65535")
    return host, port


def _encode_target(host: str) -> bytes:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            encoded = host.encode("idna")
        except UnicodeError as exc:
            raise ValueError(f"Invalid destination host: {host!r}") from exc
        if not 1 <= len(encoded) <= 255:
            raise ValueError("Destination hostname is too long for SOCKS5") from None
        return bytes((_SOCKS5_ATYP_DOMAIN, len(encoded))) + encoded
    if address.version == 4:
        return bytes((_SOCKS5_ATYP_IPV4,)) + address.packed
    return bytes((_SOCKS5_ATYP_IPV6,)) + address.packed


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise TorError("SOCKS5 proxy closed the connection")
        data.extend(chunk)
    return bytes(data)


def socks5_connect(
    host: str,
    port: int,
    *,
    proxy: object,
    timeout: float | None = None,
) -> socket.socket:
    """Connect to ``host:port`` through a SOCKS5 proxy (no authentication).

    Domain names are sent to the proxy for remote resolution, so ``.onion``
    addresses work without local DNS.
    """
    host, port = _validate_target(host, port)
    proxy_host, proxy_port = parse_socks_proxy(proxy)
    if timeout is not None and (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Timeout must be a positive finite number")
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except OSError as exc:
        raise TorError(
            f"Could not connect to SOCKS5 proxy {proxy_host}:{proxy_port}: {exc}"
        ) from exc
    try:
        sock.sendall(bytes((_SOCKS5_VERSION, 1, 0x00)))
        method_reply = _recv_exact(sock, 2)
        if method_reply != bytes((_SOCKS5_VERSION, 0x00)):
            raise TorError("SOCKS5 proxy rejected the unauthenticated method")
        request = (
            bytes((_SOCKS5_VERSION, _SOCKS5_CONNECT, 0x00))
            + _encode_target(host)
            + struct.pack("!H", port)
        )
        sock.sendall(request)
        reply = _recv_exact(sock, 4)
        if reply[0] != _SOCKS5_VERSION:
            raise TorError("Invalid SOCKS5 reply version")
        status = reply[1]
        address_type = reply[3]
        if address_type == _SOCKS5_ATYP_IPV4:
            _recv_exact(sock, 4)
        elif address_type == _SOCKS5_ATYP_IPV6:
            _recv_exact(sock, 16)
        elif address_type == _SOCKS5_ATYP_DOMAIN:
            length = _recv_exact(sock, 1)[0]
            _recv_exact(sock, length)
        else:
            raise TorError(f"Unsupported SOCKS5 reply address type: {address_type}")
        _recv_exact(sock, 2)
        if status != 0:
            reason = _SOCKS5_ERRORS.get(status, f"error code {status}")
            raise TorError(f"SOCKS5 proxy could not connect to {host}:{port}: {reason}")
        return sock
    except (TorError, OSError, TimeoutError) as exc:
        with contextlib.suppress(OSError):
            sock.close()
        if isinstance(exc, TorError):
            raise
        raise TorError(f"SOCKS5 handshake with {proxy_host}:{proxy_port} failed: {exc}") from exc


def connect_tcp(
    host: str,
    port: int,
    *,
    timeout: float | None = None,
    socks_proxy: object | None = None,
) -> socket.socket:
    """Open a TCP connection directly or through SOCKS5 when required.

    An explicit ``socks_proxy`` routes every connection through the proxy.
    Without one, ``*.onion`` hosts use the default local Tor SOCKS port.
    """
    proxy = parse_socks_proxy(socks_proxy) if socks_proxy is not None else None
    if proxy is None and is_onion_host(host):
        proxy = (DEFAULT_TOR_HOST, DEFAULT_TOR_SOCKS_PORT)
    if proxy is not None:
        return socks5_connect(host, port, proxy=proxy, timeout=timeout)
    return socket.create_connection((host, port), timeout=timeout)


def find_tor_binary(explicit: str | os.PathLike[str] | None = None) -> str:
    """Locate a Tor executable using an explicit path, PATH or common bundles."""
    if explicit is not None:
        candidate = Path(explicit).expanduser()
        if not candidate.is_file():
            raise TorError(f"Tor binary does not exist or is not a file: {candidate}")
        return str(candidate)

    found = shutil.which("tor")
    if found:
        return found

    candidates: list[Path] = []
    home = Path.home()
    if sys.platform == "darwin":
        candidates.extend(
            [
                Path("/Applications/Tor Browser.app/Contents/MacOS/Tor/tor"),
                home / "Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
                Path("/opt/homebrew/bin/tor"),
                Path("/usr/local/bin/tor"),
            ]
        )
    elif sys.platform.startswith("win"):
        for env_name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env_name)
            if not base:
                continue
            base_path = Path(base)
            candidates.extend(
                [
                    base_path / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
                    base_path / "Tor" / "tor.exe",
                ]
            )
    else:
        candidates.extend(
            [
                Path("/usr/bin/tor"),
                Path("/usr/local/bin/tor"),
                Path("/snap/bin/tor"),
                Path("/usr/sbin/tor"),
            ]
        )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise TorError(
        "Tor binary not found. Install Tor or Tor Browser, put 'tor' on PATH, "
        "or pass --tor-binary PATH."
    )


def _secure_directory(path: Path) -> Path:
    if path.is_symlink():
        raise TorError(f"Tor directory must not be a symbolic link: {path}")
    if path.exists() and not path.is_dir():
        raise TorError(f"Tor path is not a directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        path.chmod(0o700)
    return path


def _torrc_value(value: str) -> str:
    if any(char.isspace() for char in value) or '"' in value:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def write_tor_config(
    base_dir: str | os.PathLike[str] = DEFAULT_TOR_SERVICE_DIR,
    *,
    socks_port: int | None = None,
    hidden_service_port: int | None = None,
    target_host: str = "127.0.0.1",
    target_port: int | None = None,
    data_dir: str | os.PathLike[str] | None = None,
    onion_dir: str | os.PathLike[str] | None = None,
    log_path: str | os.PathLike[str] | None = None,
    config_path: str | os.PathLike[str] | None = None,
) -> TorConfig:
    """Create a minimal cross-platform torrc for a service or client proxy."""
    if socks_port is not None and (
        isinstance(socks_port, bool)
        or not isinstance(socks_port, int)
        or not 1 <= socks_port <= 65535
    ):
        raise ValueError("SOCKS port must be between 1 and 65535")
    if hidden_service_port is not None:
        if (
            isinstance(hidden_service_port, bool)
            or not isinstance(hidden_service_port, int)
            or not 1 <= hidden_service_port <= 65535
        ):
            raise ValueError("Hidden service port must be between 1 and 65535")
        if target_port is None:
            target_port = hidden_service_port
        if (
            isinstance(target_port, bool)
            or not isinstance(target_port, int)
            or not 1 <= target_port <= 65535
        ):
            raise ValueError("Hidden service target port must be between 1 and 65535")
        host, _ = _validate_target(target_host, target_port)

    base = Path(base_dir).expanduser()
    if str(base).strip() == "":
        raise TorError("Tor directory must not be empty")
    base = _secure_directory(base)
    data = _secure_directory(Path(data_dir).expanduser() if data_dir is not None else base / "data")
    log = Path(log_path).expanduser() if log_path is not None else base / "tor.log"
    config_file = Path(config_path).expanduser() if config_path is not None else base / "torrc"
    _secure_directory(log.parent)
    _secure_directory(config_file.parent)
    lines = [
        f"DataDirectory {_torrc_value(str(data.resolve()))}",
        f"Log notice file {_torrc_value(str(log.resolve()))}",
    ]
    onion: Path | None = None
    if socks_port is None:
        lines.append("SocksPort 0")
    else:
        lines.append(f"SocksPort {DEFAULT_TOR_HOST}:{socks_port}")
    if hidden_service_port is not None and target_port is not None:
        onion = _secure_directory(
            Path(onion_dir).expanduser() if onion_dir is not None else base / "onion"
        )
        lines.append(f"HiddenServiceDir {_torrc_value(str(onion.resolve()))}")
        lines.append(f"HiddenServicePort {hidden_service_port} {target_host}:{target_port}")
    config_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return TorConfig(
        base_dir=base,
        config_path=config_file,
        data_dir=data,
        log_path=log,
        onion_dir=onion,
    )


def _log_tail(log_path: Path) -> str:
    try:
        with open(log_path, "rb") as file:
            file.seek(0, os.SEEK_END)
            size = file.tell()
            file.seek(max(0, size - _TOR_LOG_TAIL_BYTES))
            return file.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


class _TorProcess:
    def __init__(
        self,
        *,
        base_dir: str | os.PathLike[str],
        tor_binary: str | os.PathLike[str] | None,
        startup_timeout: float,
    ) -> None:
        if (
            isinstance(startup_timeout, bool)
            or not isinstance(startup_timeout, (int, float))
            or not math.isfinite(startup_timeout)
            or startup_timeout <= 0
        ):
            raise ValueError("Tor startup timeout must be a positive finite number")
        self.base_dir = base_dir
        self.tor_binary = tor_binary
        self.startup_timeout = float(startup_timeout)
        self.process: subprocess.Popen[bytes] | None = None
        self._log_file = None

    def _spawn(self, config: TorConfig) -> None:
        binary = find_tor_binary(self.tor_binary)
        self._log_file = config.log_path.open("ab")
        try:
            self.process = subprocess.Popen(
                [binary, "-f", str(config.config_path)],
                stdin=subprocess.DEVNULL,
                stdout=self._log_file,
                stderr=subprocess.STDOUT,
            )
        except OSError as exc:
            self._log_file.close()
            self._log_file = None
            raise TorError(f"Could not start Tor: {exc}") from exc

    def _check_process(self, log_path: Path) -> None:
        if self.process is not None and self.process.poll() is not None:
            code = self.process.returncode
            tail = _log_tail(log_path)
            detail = f": {tail}" if tail else ""
            raise TorError(f"Tor exited early (code {code}){detail}")

    def stop(self) -> None:
        process = self.process
        self.process = None
        if process is not None:
            with contextlib.suppress(OSError):
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    process.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    process.wait(timeout=2)
        if self._log_file is not None:
            with contextlib.suppress(OSError):
                self._log_file.close()
            self._log_file = None


class TorOnionService(_TorProcess):
    """Run a local ``tor`` process exposing a TCP port as an onion service.

    Example::

        with TorOnionService(6789) as onion:
            print(onion.onion_host)
    """

    def __init__(
        self,
        target_port: int,
        *,
        onion_port: int | None = None,
        target_host: str = "127.0.0.1",
        base_dir: str | os.PathLike[str] = DEFAULT_TOR_SERVICE_DIR,
        tor_binary: str | os.PathLike[str] | None = None,
        startup_timeout: float = DEFAULT_ONION_START_TIMEOUT,
    ) -> None:
        super().__init__(
            base_dir=base_dir,
            tor_binary=tor_binary,
            startup_timeout=startup_timeout,
        )
        if (
            isinstance(target_port, bool)
            or not isinstance(target_port, int)
            or not 1 <= target_port <= 65535
        ):
            raise ValueError("Target port must be an integer between 1 and 65535")
        self.target_host = target_host
        self.target_port = target_port
        self.onion_port = target_port if onion_port is None else onion_port
        if (
            isinstance(self.onion_port, bool)
            or not isinstance(self.onion_port, int)
            or not 1 <= self.onion_port <= 65535
        ):
            raise ValueError("Onion port must be an integer between 1 and 65535")
        self.onion_host: str | None = None
        self.socks_proxy: tuple[str, int] | None = None
        self.config: TorConfig | None = None
        self.instance_dir: Path | None = None

    def start(self) -> str:
        if self.onion_host is not None:
            return self.onion_host
        base = Path(self.base_dir).expanduser()
        instance_dir = base / f"run-{os.getpid()}-{secrets.token_hex(3)}"
        self.instance_dir = instance_dir
        socks_port = _find_free_port()
        config = write_tor_config(
            base,
            socks_port=socks_port,
            hidden_service_port=self.onion_port,
            target_host=self.target_host,
            target_port=self.target_port,
            data_dir=instance_dir / "data",
            log_path=instance_dir / "tor.log",
            config_path=instance_dir / "torrc",
            onion_dir=base / "onion",
        )
        self.config = config
        hostname_path = config.onion_dir / "hostname" if config.onion_dir else None
        if hostname_path is None:
            raise TorError("Tor onion directory was not created")
        with contextlib.suppress(FileNotFoundError):
            hostname_path.unlink()
        self._spawn(config)
        deadline = time.monotonic() + self.startup_timeout
        try:
            while time.monotonic() < deadline:
                self._check_process(config.log_path)
                if hostname_path.exists():
                    try:
                        hostname = hostname_path.read_text(encoding="utf-8").strip()
                    except OSError:
                        hostname = ""
                    if hostname.endswith(".onion"):
                        self.onion_host = hostname
                        self.socks_proxy = (DEFAULT_TOR_HOST, socks_port)
                        return hostname
                time.sleep(0.2)
            tail = _log_tail(config.log_path)
            detail = f": {tail}" if tail else ""
            raise TorError(f"Timed out waiting for Tor to create the onion service{detail}")
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        super().stop()
        self.socks_proxy = None
        instance_dir = self.instance_dir
        self.instance_dir = None
        if instance_dir is not None and self.onion_host is not None:
            shutil.rmtree(instance_dir, ignore_errors=True)

    def __enter__(self) -> TorOnionService:
        self.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.stop()


def _probe_socks(host: str, port: int, timeout: float = 0.5) -> bool:
    """Return True when a SOCKS5 proxy answers the unauthenticated method greeting."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(bytes((_SOCKS5_VERSION, 1, 0x00)))
            reply = _recv_exact(sock, 2)
            return reply == bytes((_SOCKS5_VERSION, 0x00))
    except OSError, TorError:
        return False


def _find_local_tor_proxy() -> tuple[str, int] | None:
    for port in (DEFAULT_TOR_SOCKS_PORT, DEFAULT_TOR_BROWSER_SOCKS_PORT):
        if _probe_socks(DEFAULT_TOR_HOST, port):
            return DEFAULT_TOR_HOST, port
    return None


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((DEFAULT_TOR_HOST, 0))
        return sock.getsockname()[1]


class TorClientProxy(_TorProcess):
    """Provide a local SOCKS5 proxy, reusing Tor or starting it if necessary.

    If ``proxy`` is provided it is used as-is.  Otherwise an already-running Tor
    on ports 9050 or 9150 is reused; if neither is available, a temporary Tor
    process is started for the duration of this context.
    """

    def __init__(
        self,
        proxy: object | None = None,
        *,
        base_dir: str | os.PathLike[str] = DEFAULT_TOR_CLIENT_DIR,
        tor_binary: str | os.PathLike[str] | None = None,
        startup_timeout: float = DEFAULT_TOR_CLIENT_START_TIMEOUT,
    ) -> None:
        super().__init__(
            base_dir=base_dir,
            tor_binary=tor_binary,
            startup_timeout=startup_timeout,
        )
        self.explicit_proxy = parse_socks_proxy(proxy) if proxy is not None else None
        self.proxy: tuple[str, int] | None = None
        self.config: TorConfig | None = None
        self.instance_dir: Path | None = None

    def start(self) -> tuple[str, int]:
        if self.proxy is not None:
            return self.proxy
        if self.explicit_proxy is not None:
            self.proxy = self.explicit_proxy
            return self.proxy
        existing = _find_local_tor_proxy()
        if existing is not None:
            self.proxy = existing
            return self.proxy
        port = _find_free_port()
        base = Path(self.base_dir).expanduser()
        instance_dir = base / f"run-{os.getpid()}-{secrets.token_hex(3)}"
        self.instance_dir = instance_dir
        config = write_tor_config(
            instance_dir,
            socks_port=port,
            hidden_service_port=None,
        )
        self.config = config
        self._spawn(config)
        deadline = time.monotonic() + self.startup_timeout
        try:
            while time.monotonic() < deadline:
                self._check_process(config.log_path)
                if _probe_socks(DEFAULT_TOR_HOST, port):
                    self.proxy = (DEFAULT_TOR_HOST, port)
                    return self.proxy
                time.sleep(0.2)
            tail = _log_tail(config.log_path)
            detail = f": {tail}" if tail else ""
            raise TorError(f"Timed out waiting for Tor SOCKS5 proxy{detail}")
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        super().stop()
        instance_dir = self.instance_dir
        self.instance_dir = None
        if instance_dir is not None and self.proxy is not None:
            shutil.rmtree(instance_dir, ignore_errors=True)

    def __enter__(self) -> TorClientProxy:
        self.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.stop()
