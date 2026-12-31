import copy
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from node.core.keystore import (
    KeystoreError,
    decrypt_wallet,
    encrypt_wallet,
    save_wallet_file,
)
from node.core.wallet import Wallet


class KeystoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wallet = Wallet()
        self.address = self.wallet.get_address()

    def test_save_wallet_file_roundtrip_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "wallets"
            path = save_wallet_file(self.wallet, directory)

            self.assertEqual(path.name, f"{self.address}.scw")
            self.assertEqual(path.parent, directory)
            self.assertEqual(path.read_text(encoding="utf-8"), self.wallet.get_secret_string())
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            loaded = Wallet.from_private_key_file(str(path))
            self.assertEqual(loaded.get_address(), self.address)
            self.assertEqual(loaded.get_secret_string(), self.wallet.get_secret_string())

            again = save_wallet_file(self.wallet, directory)
            self.assertEqual(again, path)

    def test_save_wallet_file_rejects_public_only_wallet(self) -> None:
        public_only = Wallet.from_address(self.address)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            save_wallet_file(public_only, tmp)
        with self.assertRaises(ValueError):
            save_wallet_file(public_only, ".")

    def test_encrypt_decrypt_roundtrip(self) -> None:
        keystore = encrypt_wallet(self.wallet, "correct horse battery staple")
        self.assertEqual(keystore["version"], 1)
        self.assertEqual(keystore["address"], self.address)
        encoded = json.dumps(keystore)
        self.assertNotIn(self.wallet.get_secret_string(), encoded)

        decrypted = decrypt_wallet(keystore, "correct horse battery staple")
        self.assertEqual(decrypted.get_address(), self.address)
        self.assertEqual(decrypted.get_secret_string(), self.wallet.get_secret_string())

        from_json = decrypt_wallet(encoded, "correct horse battery staple")
        self.assertEqual(from_json.get_address(), self.address)

        second = encrypt_wallet(self.wallet, "correct horse battery staple")
        self.assertNotEqual(
            second["crypto"]["kdfparams"]["salt"], keystore["crypto"]["kdfparams"]["salt"]
        )
        self.assertNotEqual(
            second["crypto"]["ciphertext"],
            keystore["crypto"]["ciphertext"],
        )

    def test_encrypt_rejects_invalid_wallet_or_passphrase(self) -> None:
        public_only = Wallet.from_address(self.address)
        with self.assertRaises(KeystoreError):
            encrypt_wallet(public_only, "passphrase")
        for bad_passphrase in ("", None, 123):
            with (
                self.subTest(passphrase=bad_passphrase),
                self.assertRaises(KeystoreError),
            ):
                encrypt_wallet(self.wallet, bad_passphrase)

    def test_decrypt_rejects_wrong_passphrase(self) -> None:
        keystore = encrypt_wallet(self.wallet, "right")
        with self.assertRaisesRegex(KeystoreError, "Invalid passphrase"):
            decrypt_wallet(keystore, "wrong")
        for bad_passphrase in ("", None):
            with (
                self.subTest(passphrase=bad_passphrase),
                self.assertRaises(KeystoreError),
            ):
                decrypt_wallet(keystore, bad_passphrase)

    def test_decrypt_rejects_tampering(self) -> None:
        keystore = encrypt_wallet(self.wallet, "secret")

        tampered_crypto = copy.deepcopy(keystore)
        ciphertext = tampered_crypto["crypto"]["ciphertext"]
        tampered_crypto["crypto"]["ciphertext"] = (
            "B" if ciphertext[0] == "A" else "A"
        ) + ciphertext[1:]
        with self.assertRaisesRegex(KeystoreError, "corrupted"):
            decrypt_wallet(tampered_crypto, "secret")

        tampered_address = copy.deepcopy(keystore)
        tampered_address["address"] = Wallet().get_address()
        with self.assertRaisesRegex(KeystoreError, "corrupted"):
            decrypt_wallet(tampered_address, "secret")

        tampered_nonce = copy.deepcopy(keystore)
        nonce = tampered_nonce["crypto"]["nonce"]
        tampered_nonce["crypto"]["nonce"] = ("B" if nonce[0] == "A" else "A") + nonce[1:]
        with self.assertRaisesRegex(KeystoreError, "corrupted"):
            decrypt_wallet(tampered_nonce, "secret")

    def test_decrypt_rejects_malformed_keystores(self) -> None:
        base = encrypt_wallet(self.wallet, "secret")
        cases: list[tuple[str, object]] = [
            ("json", "{not json"),
            ("list", []),
            ("wrong version", {**base, "version": 2}),
            ("bad address", {**base, "address": 42}),
            ("bad crypto", {**base, "crypto": []}),
            ("bad kdf", {**base, "crypto": {**base["crypto"], "kdf": "pbkdf2"}}),
            ("bad cipher", {**base, "crypto": {**base["crypto"], "cipher": "aes-256-cbc"}}),
            ("bad kdfparams", {**base, "crypto": {**base["crypto"], "kdfparams": []}}),
            (
                "bad salt",
                {
                    **base,
                    "crypto": {
                        **base["crypto"],
                        "kdfparams": {**base["crypto"]["kdfparams"], "salt": "!!!"},
                    },
                },
            ),
            (
                "short salt",
                {
                    **base,
                    "crypto": {
                        **base["crypto"],
                        "kdfparams": {**base["crypto"]["kdfparams"], "salt": "AAAA"},
                    },
                },
            ),
            (
                "short nonce",
                {**base, "crypto": {**base["crypto"], "nonce": "AAAA"}},
            ),
            (
                "bad ciphertext",
                {**base, "crypto": {**base["crypto"], "ciphertext": "!!!"}},
            ),
        ]
        for label, keystore in cases:
            with (
                self.subTest(case=label),
                self.assertRaises(KeystoreError),
            ):
                decrypt_wallet(keystore, "secret")

        params = base["crypto"]["kdfparams"]
        bad_params = [
            {**params, "n": 0},
            {**params, "n": 3000},
            {**params, "n": 2**30},
            {**params, "r": 0},
            {**params, "p": 0},
            {**params, "dklen": 16},
            {**params, "n": True},
            {**params, "r": "8"},
            {**params, "p": 17},
        ]
        for bad_param in bad_params:
            with (
                self.subTest(kdfparams=bad_param),
                self.assertRaisesRegex(KeystoreError, "KDF parameters"),
            ):
                decrypt_wallet(
                    {**base, "crypto": {**base["crypto"], "kdfparams": bad_param}},
                    "secret",
                )

        for missing in ("n", "r", "p", "dklen", "salt"):
            params_without = dict(params)
            params_without.pop(missing)
            with (
                self.subTest(missing=missing),
                self.assertRaises(KeystoreError),
            ):
                decrypt_wallet(
                    {**base, "crypto": {**base["crypto"], "kdfparams": params_without}},
                    "secret",
                )


if __name__ == "__main__":
    unittest.main()
