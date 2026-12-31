"""Wallet file helpers and passphrase-encrypted keystore support."""

import base64
import contextlib
import hashlib
import os
import secrets
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .address import decode_address
from .security import strict_json_loads
from .wallet import Wallet

KEYSTORE_VERSION = 1
# OWASP-aligned scrypt work factor (128 MiB, r=8, p=1).
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_SIZE = 16
NONCE_SIZE = 12
MAX_SCRYPT_MEMORY = 256 * 1024 * 1024
MAX_PASSPHRASE_LENGTH = 1024
MAX_KEYSTORE_JSON_SIZE = 1024 * 1024


class KeystoreError(ValueError):
    """Raised when a wallet keystore cannot be encrypted or decrypted."""


def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def save_wallet_file(wallet: Wallet, directory: Path | str = ".") -> Path:
    """Atomically write a wallet key to a ``.scw`` file readable only by its owner."""
    if not isinstance(wallet, Wallet) or not wallet.has_private_key:
        raise ValueError("Wallet does not contain a private key")
    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    file_path = path / f"{wallet.get_address()}.scw"
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{file_path.name}.",
        suffix=".tmp",
        dir=str(path),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(wallet.get_secret_string())
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_name, file_path)
        _fsync_directory(path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp_name)
        raise
    return file_path


def _derive_key(passphrase: str, salt: bytes, *, n: int, r: int, p: int) -> bytes:
    memory = max(64 * 1024 * 1024, 128 * n * r + 1024 * 1024)
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=SCRYPT_DKLEN,
        maxmem=min(MAX_SCRYPT_MEMORY + 16 * 1024 * 1024, memory),
    )


def _aad(address: str) -> bytes:
    return f"SC-KEYSTORE-v{KEYSTORE_VERSION}:{address}".encode()


def encrypt_wallet(wallet: Wallet, passphrase: str) -> dict[str, object]:
    """Return a JSON-serializable, passphrase-encrypted keystore for *wallet*."""
    if not isinstance(wallet, Wallet) or not wallet.has_private_key:
        raise KeystoreError("Wallet does not contain a private key")
    if not isinstance(passphrase, str) or not passphrase:
        raise KeystoreError("Passphrase must be a non-empty string")
    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        raise KeystoreError("Passphrase is too long")

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = _derive_key(passphrase, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    address = wallet.get_address()
    ciphertext = AESGCM(key).encrypt(
        nonce, wallet.get_secret_string().encode("utf-8"), _aad(address)
    )
    return {
        "version": KEYSTORE_VERSION,
        "address": address,
        "crypto": {
            "kdf": "scrypt",
            "kdfparams": {
                "n": SCRYPT_N,
                "r": SCRYPT_R,
                "p": SCRYPT_P,
                "dklen": SCRYPT_DKLEN,
                "salt": base64.b64encode(salt).decode("ascii"),
            },
            "cipher": "aes-256-gcm",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        },
    }


def _decode_b64(value: object, name: str) -> bytes:
    if not isinstance(value, str):
        raise KeystoreError(f"Invalid keystore {name}")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise KeystoreError(f"Invalid keystore {name}") from exc


def decrypt_wallet(keystore: dict[str, object] | str, passphrase: str) -> Wallet:
    """Decrypt a keystore dict or JSON string into a private-key *Wallet*."""
    if isinstance(keystore, str):
        if len(keystore) > MAX_KEYSTORE_JSON_SIZE:
            raise KeystoreError("Keystore JSON is too large")
        try:
            keystore = strict_json_loads(keystore)
        except (ValueError, TypeError) as exc:
            raise KeystoreError("Invalid keystore JSON") from exc
    if not isinstance(keystore, dict):
        raise KeystoreError("Keystore must be a JSON object")
    if not isinstance(passphrase, str) or not passphrase:
        raise KeystoreError("Passphrase must be a non-empty string")
    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        raise KeystoreError("Passphrase is too long")
    if keystore.get("version") != KEYSTORE_VERSION:
        raise KeystoreError("Unsupported keystore version")
    address = keystore.get("address")
    if not isinstance(address, str):
        raise KeystoreError("Invalid keystore address")
    crypto = keystore.get("crypto")
    if not isinstance(crypto, dict):
        raise KeystoreError("Invalid keystore crypto section")
    if crypto.get("kdf") != "scrypt" or crypto.get("cipher") != "aes-256-gcm":
        raise KeystoreError("Unsupported keystore encryption")
    params = crypto.get("kdfparams")
    if not isinstance(params, dict):
        raise KeystoreError("Invalid keystore KDF parameters")
    try:
        n = params["n"]
        r = params["r"]
        p = params["p"]
        dklen = params["dklen"]
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (n, r, p, dklen)):
            raise ValueError
        if (
            n < 2**10
            or n > 2**18
            or n & (n - 1)
            or not 1 <= r <= 16
            or not 1 <= p <= 8
            or 128 * n * r > MAX_SCRYPT_MEMORY
        ):
            raise ValueError
        if dklen != SCRYPT_DKLEN:
            raise ValueError
    except (KeyError, ValueError) as exc:
        raise KeystoreError("Invalid keystore KDF parameters") from exc

    salt = _decode_b64(params.get("salt"), "salt")
    nonce = _decode_b64(crypto.get("nonce"), "nonce")
    ciphertext = _decode_b64(crypto.get("ciphertext"), "ciphertext")
    if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise KeystoreError("Invalid keystore cryptographic parameters")
    key = _derive_key(passphrase, salt, n=n, r=r, p=p)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, _aad(address))
        secret = plaintext.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise KeystoreError("Invalid passphrase or corrupted keystore") from exc
    try:
        wallet = Wallet.from_private_key(secret)
    except (ValueError, TypeError) as exc:
        raise KeystoreError("Keystore does not contain a valid private key") from exc
    try:
        matches_address = (
            address == wallet.get_address() or decode_address(address) == wallet.get_public_bytes()
        )
    except ValueError, TypeError:
        matches_address = False
    if not matches_address:
        raise KeystoreError("Keystore address does not match private key")
    return wallet
