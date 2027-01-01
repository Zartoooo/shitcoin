"""Headless wallet service used by the Tkinter wallet GUI and tests."""

from __future__ import annotations

import contextlib
import json
import math
import os
import tempfile
from pathlib import Path

from app.explorer import ExplorerNodeError, fetch_explorer_address
from node.core.keystore import decrypt_wallet, encrypt_wallet, save_wallet_file
from node.core.transaction import MAX_FEE_SHITTINGS, SHITTINGS_PER_SC, Transaction
from node.core.wallet import Wallet
from node.network.tor import parse_socks_proxy
from testnode.client import NodeTestClient

DEFAULT_WALLET_HOST = "127.0.0.1"
DEFAULT_WALLET_PORT = 6789
DEFAULT_WALLET_DIR = "sc-wallets"
DEFAULT_WALLET_TIMEOUT = 5.0
MAX_IMPORT_FILE_SIZE = 1024 * 1024


class WalletServiceError(RuntimeError):
    """Raised when a wallet or node operation fails in a user-facing way."""


def _atomic_private_write(path: Path, content: str) -> Path:
    file_path = Path(path).expanduser()
    if file_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symbolic link: {file_path}")
    parent = file_path.parent
    if parent.is_symlink():
        raise ValueError(f"Destination directory must not be a symbolic link: {parent}")
    if file_path.exists() and not file_path.is_file():
        raise ValueError(f"Destination is not a regular file: {file_path}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{file_path.name}.",
        suffix=".tmp",
        dir=str(parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            with contextlib.suppress(OSError):
                os.fchmod(file.fileno(), 0o600)
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_name, file_path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp_name)
        raise
    return file_path


class WalletService:
    """Wallet operations and node queries without any GUI dependency."""

    def __init__(
        self,
        host: str = DEFAULT_WALLET_HOST,
        port: int = DEFAULT_WALLET_PORT,
        timeout: float = DEFAULT_WALLET_TIMEOUT,
        *,
        ssl_context=None,
        socks_proxy: object | None = None,
        wallet_dir: str | Path | None = DEFAULT_WALLET_DIR,
    ) -> None:
        self.wallet: Wallet | None = None
        self.wallet_source: Path | None = None
        self.wallet_dir = Path(wallet_dir).expanduser() if wallet_dir is not None else None
        self.ssl_context = ssl_context
        self.socks_proxy = parse_socks_proxy(socks_proxy) if socks_proxy is not None else None
        self.set_network(host, port, timeout)

    def set_network(self, host: str, port: int, timeout: float | None = None) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Node host must be a non-empty string")
        host = host.strip()
        if any(ord(char) <= 32 or ord(char) == 127 for char in host):
            raise ValueError("Node host contains invalid whitespace or control characters")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Node port must be an integer between 1 and 65535")
        if timeout is not None:
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout)
                or timeout <= 0
            ):
                raise ValueError("Node timeout must be a positive finite number")
            self.timeout = float(timeout)
        elif not hasattr(self, "timeout"):
            self.timeout = DEFAULT_WALLET_TIMEOUT
        self.host = host
        self.port = port

    @property
    def address(self) -> str | None:
        return self.wallet.get_address() if self.wallet is not None else None

    @property
    def has_wallet(self) -> bool:
        return self.wallet is not None and self.wallet.has_private_key

    def require_wallet(self) -> Wallet:
        if not self.has_wallet:
            raise WalletServiceError("No private-key wallet is loaded")
        assert self.wallet is not None
        return self.wallet

    def create_wallet(self, *, save: bool = False) -> Wallet:
        wallet = Wallet()
        self.wallet = wallet
        self.wallet_source = None
        if save and self.wallet_dir is not None:
            self.wallet_source = save_wallet_file(wallet, self.wallet_dir)
        return wallet

    def import_wallet_content(self, content: object, passphrase: str = "") -> Wallet:
        if not isinstance(passphrase, str):
            raise ValueError("Passphrase must be a string")
        wallet: Wallet
        if isinstance(content, dict):
            wallet = decrypt_wallet(content, passphrase)
        elif isinstance(content, list) and all(isinstance(word, str) for word in content):
            wallet = Wallet.from_mnemonic(" ".join(content), passphrase)
        elif isinstance(content, str):
            stripped = content.strip()
            if not stripped:
                raise ValueError("Wallet content is empty")
            if stripped.startswith("{"):
                wallet = decrypt_wallet(stripped, passphrase)
            elif len(stripped.split()) in (12, 15, 18, 21, 24):
                wallet = Wallet.from_mnemonic(stripped, passphrase)
            else:
                wallet = Wallet.from_private_key(stripped)
        else:
            raise ValueError("Wallet content must be text, a seed phrase, or keystore JSON")
        if not wallet.has_private_key:
            raise ValueError("Wallet does not contain a private key")
        self.wallet = wallet
        self.wallet_source = None
        return wallet

    def load_wallet_file(self, path: str | os.PathLike[str], passphrase: str = "") -> Wallet:
        file_path = Path(path).expanduser()
        if file_path.is_symlink():
            raise ValueError("Wallet file must not be a symbolic link")
        if not file_path.is_file():
            raise ValueError(f"Wallet file does not exist or is not a file: {file_path}")
        if file_path.stat().st_size > MAX_IMPORT_FILE_SIZE:
            raise ValueError("Wallet file is too large")
        try:
            content = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Wallet file is not valid UTF-8") from exc
        wallet = self.import_wallet_content(content, passphrase)
        self.wallet_source = file_path
        return wallet

    def save_wallet(self, directory: str | os.PathLike[str] | None = None) -> Path:
        wallet = self.require_wallet()
        target = Path(directory).expanduser() if directory is not None else self.wallet_dir
        if target is None:
            raise WalletServiceError("No wallet directory configured")
        path = save_wallet_file(wallet, target)
        self.wallet_dir = target
        self.wallet_source = path
        return path

    def export_scw(self, path: str | os.PathLike[str]) -> Path:
        wallet = self.require_wallet()
        return _atomic_private_write(Path(path), wallet.get_secret_string())

    def export_keystore(self, path: str | os.PathLike[str], passphrase: str) -> Path:
        wallet = self.require_wallet()
        keystore = encrypt_wallet(wallet, passphrase)
        body = json.dumps(keystore, indent=2, allow_nan=False) + "\n"
        return _atomic_private_write(Path(path), body)

    def get_mnemonic(self) -> str:
        wallet = self.require_wallet()
        return wallet.get_mnemonic()

    def get_secret(self) -> str:
        wallet = self.require_wallet()
        return wallet.get_secret_string()

    def get_node_info(self) -> dict[str, object]:
        try:
            with NodeTestClient(
                self.host,
                self.port,
                timeout=self.timeout,
                ssl_context=self.ssl_context,
                socks_proxy=self.socks_proxy,
            ) as client:
                return client.get_info()
        except (OSError, ValueError, ConnectionError) as exc:
            raise WalletServiceError(f"Node error: {exc}") from exc

    def fetch_wallet_state(self) -> dict[str, object]:
        address = self.address
        if address is None:
            raise WalletServiceError("No wallet loaded")
        try:
            return fetch_explorer_address(
                self.host,
                self.port,
                address,
                timeout=self.timeout,
                ssl_context=self.ssl_context,
                socks_proxy=self.socks_proxy,
            )
        except ExplorerNodeError as exc:
            raise WalletServiceError(f"Node error: {exc}") from exc
        except ValueError as exc:
            raise WalletServiceError(str(exc)) from exc

    def send_transaction(
        self,
        recipient: str,
        amount: float,
        fee_shittings: int = 0,
    ) -> tuple[bool, str]:
        wallet = self.require_wallet()
        if not isinstance(recipient, str) or not recipient.strip():
            raise ValueError("Recipient address is required")
        try:
            receiver = Wallet.from_address(recipient.strip())
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid recipient address: {exc}") from exc
        if (
            isinstance(amount, bool)
            or not isinstance(amount, (int, float))
            or not math.isfinite(amount)
            or amount <= 0
        ):
            raise ValueError("Amount must be a positive finite number")
        if (
            isinstance(fee_shittings, bool)
            or not isinstance(fee_shittings, int)
            or fee_shittings < 0
            or fee_shittings > MAX_FEE_SHITTINGS
        ):
            raise ValueError("Priority fee must be a non-negative integer number of shittings")
        transaction = Transaction(wallet, receiver, float(amount), fee_shittings)
        transaction.sign()
        try:
            with NodeTestClient(
                self.host,
                self.port,
                timeout=self.timeout,
                ssl_context=self.ssl_context,
                socks_proxy=self.socks_proxy,
            ) as client:
                accepted, message = client.submit_transaction(transaction)
        except (OSError, ValueError, ConnectionError) as exc:
            raise WalletServiceError(f"Node error: {exc}") from exc
        if not accepted:
            raise WalletServiceError(message)
        return True, message

    @staticmethod
    def fee_sc(fee_shittings: int) -> float:
        return fee_shittings / SHITTINGS_PER_SC
