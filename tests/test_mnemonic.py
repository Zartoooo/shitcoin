import tempfile
import unittest
from pathlib import Path

from node.core.mnemonic import (
    ENGLISH_WORDLIST,
    MnemonicError,
    entropy_to_mnemonic,
    generate_mnemonic,
    mnemonic_to_entropy,
    mnemonic_to_seed,
    normalize_mnemonic,
    validate_mnemonic,
)
from node.core.wallet import Wallet

VECTOR_PHRASE = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)


class MnemonicTests(unittest.TestCase):
    def test_bip39_test_vector(self) -> None:
        self.assertTrue(validate_mnemonic(VECTOR_PHRASE))
        self.assertEqual(mnemonic_to_entropy(VECTOR_PHRASE), b"\x00" * 16)
        seed = mnemonic_to_seed(VECTOR_PHRASE)
        self.assertEqual(len(seed), 64)
        self.assertTrue(seed.hex().startswith("5eb00bbddcf06908"))
        self.assertEqual(entropy_to_mnemonic(b"\x00" * 16), VECTOR_PHRASE)
        self.assertEqual(mnemonic_to_seed(VECTOR_PHRASE, "TREZOR").hex()[:16], "c55257c360c07c72")

    def test_generate_twelve_word_phrase(self) -> None:
        for _ in range(5):
            phrase = generate_mnemonic()
            words = phrase.split()
            self.assertEqual(len(words), 12)
            self.assertTrue(all(word in ENGLISH_WORDLIST for word in words))
            self.assertTrue(validate_mnemonic(phrase))
            self.assertTrue(validate_mnemonic(phrase.upper()))
            self.assertTrue(validate_mnemonic(f"  {phrase.replace(' ', '   ')}  "))

    def test_normalize_and_invalid_phrases(self) -> None:
        self.assertEqual(normalize_mnemonic("  ABANDON\t" * 12), ("abandon " * 11) + "abandon")
        self.assertFalse(validate_mnemonic("abandon " * 11))
        self.assertFalse(validate_mnemonic("abandon " * 12))
        self.assertFalse(validate_mnemonic("notaword " * 12))
        with self.assertRaises(MnemonicError):
            mnemonic_to_entropy("abandon " * 11)
        with self.assertRaises(MnemonicError):
            mnemonic_to_entropy("abandon " * 12)
        with self.assertRaises(TypeError):
            mnemonic_to_entropy(None)  # type: ignore[arg-type]

    def test_wallet_from_mnemonic_is_deterministic(self) -> None:
        first = Wallet.from_mnemonic(VECTOR_PHRASE)
        second = Wallet.from_seed_phrase(f"  {VECTOR_PHRASE.upper()}  ")
        self.assertEqual(first.get_mnemonic(), VECTOR_PHRASE)
        self.assertTrue(first.has_mnemonic)
        self.assertEqual(first.get_secret_string(), second.get_secret_string())
        self.assertEqual(first.get_address(), second.get_address())

        passphrased = Wallet.from_mnemonic(VECTOR_PHRASE, "TREZOR")
        self.assertNotEqual(passphrased.get_secret_string(), first.get_secret_string())
        self.assertEqual(passphrased.get_mnemonic(), VECTOR_PHRASE)

        self.assertFalse(Wallet.from_private_key(first.get_secret_string()).has_mnemonic)
        with self.assertRaises(ValueError):
            Wallet.from_private_key(first.get_secret_string()).get_mnemonic()

    def test_generated_wallet_has_seed_phrase(self) -> None:
        wallet = Wallet()
        phrase = wallet.get_mnemonic()
        self.assertEqual(len(phrase.split()), 12)
        self.assertTrue(validate_mnemonic(phrase))
        restored = Wallet.from_mnemonic(phrase)
        self.assertEqual(restored.get_secret_string(), wallet.get_secret_string())
        self.assertEqual(restored.get_address(), wallet.get_address())

    def test_wallet_file_accepts_seed_phrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wallet.scw"
            path.write_text(VECTOR_PHRASE, encoding="utf-8")
            wallet = Wallet.from_private_key_file(str(path))
        self.assertEqual(wallet.get_mnemonic(), VECTOR_PHRASE)
        self.assertEqual(
            wallet.get_secret_string(),
            Wallet.from_mnemonic(VECTOR_PHRASE).get_secret_string(),
        )


if __name__ == "__main__":
    unittest.main()
