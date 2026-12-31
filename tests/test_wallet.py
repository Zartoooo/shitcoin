import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from node.core.address import decode_address
from node.core.constants import COMPRESSED_PUBLIC_KEY_SIZE, UNCOMPRESSED_PUBLIC_KEY_SIZE
from node.core.wallet import SECP256K1_ORDER, Wallet

PRIVATE_KEY = "01" * 32


class WalletTests(unittest.TestCase):
    def test_generate_wallet(self) -> None:
        wallet = Wallet()
        secret = wallet.get_secret_string()
        public = wallet.get_public_bytes()

        self.assertTrue(wallet.has_private_key)
        self.assertEqual(len(secret), 64)
        self.assertEqual(len(public), COMPRESSED_PUBLIC_KEY_SIZE)
        self.assertIn(public[0], (0x02, 0x03))
        self.assertEqual(decode_address(wallet.get_address()), public)
        self.assertEqual(wallet.address, wallet.get_address())
        self.assertEqual(wallet.get_public_string(), wallet.get_address())
        self.assertEqual(wallet.get_public_key_hex(), public.hex())
        self.assertEqual(str(wallet), wallet.get_address())
        self.assertEqual(Wallet.from_private_key(secret).get_address(), wallet.get_address())

    def test_sign_and_verify(self) -> None:
        wallet = Wallet()
        message = b"hello"
        signature = wallet.sign(message)

        self.assertTrue(wallet.verify(message, signature))
        self.assertFalse(wallet.verify(b"other", signature))
        self.assertFalse(wallet.verify(message, b"invalid signature"))

    def test_from_private_key_normalizes_whitespace(self) -> None:
        wallet = Wallet.from_private_key(f"  {PRIVATE_KEY.upper()}\n")
        self.assertEqual(wallet.get_secret_string(), PRIVATE_KEY)

    def test_from_private_key_errors(self) -> None:
        with self.assertRaises(TypeError):
            Wallet.from_private_key(b"00" * 32)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Wallet.from_private_key("ab")
        with self.assertRaises(ValueError):
            Wallet.from_private_key("zz" * 32)
        with self.assertRaises(ValueError):
            Wallet.from_private_key("00" * 32)
        with self.assertRaises(ValueError):
            Wallet.from_private_key(f"{SECP256K1_ORDER:064x}")

    def test_from_private_key_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wallet.scw"
            path.write_text(PRIVATE_KEY, encoding="utf-8")
            wallet = Wallet.from_private_key_file(str(path))
        self.assertEqual(wallet.get_secret_string(), PRIVATE_KEY)

    def test_public_only_wallet(self) -> None:
        wallet = Wallet()
        public = Wallet.from_public_bytes(wallet.get_public_bytes())
        uncompressed = wallet.public.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

        self.assertFalse(public.has_private_key)
        self.assertEqual(public.get_address(), wallet.get_address())
        self.assertEqual(
            Wallet.from_address(wallet.get_address()).get_address(), wallet.get_address()
        )
        self.assertEqual(
            Wallet.from_public_key(wallet.get_address()).get_address(), wallet.get_address()
        )
        self.assertEqual(len(uncompressed), UNCOMPRESSED_PUBLIC_KEY_SIZE)
        self.assertEqual(
            Wallet.from_public_bytes(uncompressed).get_address(),
            wallet.get_address(),
        )
        self.assertTrue(public.verify(b"message", wallet.sign(b"message")))

        with self.assertRaises(ValueError):
            public.get_secret_string()
        with self.assertRaises(ValueError):
            public.sign(b"message")

    def test_from_public_bytes_errors(self) -> None:
        with self.assertRaises(TypeError):
            Wallet.from_public_bytes("not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Wallet.from_public_bytes(b"short")
        with self.assertRaises(ValueError):
            Wallet.from_public_bytes(bytes([0x04]) + bytes(64))
        with self.assertRaises(ValueError):
            Wallet.from_public_bytes(bytes([0x02]) + b"\xff" * 32)


if __name__ == "__main__":
    unittest.main()
