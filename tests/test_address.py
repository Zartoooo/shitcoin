import unicodedata
import unittest

from node.core.address import (
    BECH32_CHARSET,
    WalletAddressError,
    decode_address,
    encode_address,
    is_valid_address,
)

PUBLIC_KEY = bytes([0x02]) + bytes(range(1, 33))


class AddressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.address = encode_address(PUBLIC_KEY)

    def test_encode_and_decode_round_trip(self) -> None:
        self.assertEqual(len(self.address), 59)
        self.assertFalse(self.address.startswith("sc1"))
        self.assertEqual(decode_address(self.address), PUBLIC_KEY)
        self.assertEqual(decode_address(self.address.upper()), PUBLIC_KEY)
        self.assertEqual(decode_address(f"  {self.address[:10]} {self.address[10:]}  "), PUBLIC_KEY)
        legacy = "sc1" + self.address
        self.assertTrue(is_valid_address(legacy))
        self.assertEqual(decode_address(legacy), PUBLIC_KEY)
        self.assertEqual(decode_address(legacy.upper()), PUBLIC_KEY)

    def test_encode_rejects_bad_public_keys(self) -> None:
        with self.assertRaises(TypeError):
            encode_address("not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            encode_address(PUBLIC_KEY[:-1])
        with self.assertRaises(ValueError):
            encode_address(bytes([0x04]) + PUBLIC_KEY[1:])

    def test_custom_hrp(self) -> None:
        address = encode_address(PUBLIC_KEY, hrp="test")
        self.assertNotIn("1", address)
        self.assertEqual(decode_address(address, hrp="test"), PUBLIC_KEY)
        with self.assertRaises(WalletAddressError):
            decode_address(address)
        self.assertEqual(decode_address("test1" + address, hrp="test"), PUBLIC_KEY)

    def test_single_substitution_suggests_original(self) -> None:
        index = 10
        original_char = self.address[index]
        replacement = next(c for c in BECH32_CHARSET if c != original_char)
        typo = self.address[:index] + replacement + self.address[index + 1 :]

        with self.assertRaises(WalletAddressError) as ctx:
            decode_address(typo)
        self.assertEqual(ctx.exception.suggestion, self.address)

    def test_transposition_suggests_original(self) -> None:
        index = next(
            i for i in range(len(self.address) - 1) if self.address[i] != self.address[i + 1]
        )
        typo = (
            self.address[:index]
            + self.address[index + 1]
            + self.address[index]
            + self.address[index + 2 :]
        )

        with self.assertRaises(WalletAddressError) as ctx:
            decode_address(typo)
        self.assertEqual(ctx.exception.suggestion, self.address)

    def test_missing_and_extra_character_suggest_original(self) -> None:
        missing = self.address[:5] + self.address[6:]
        with self.assertRaises(WalletAddressError) as ctx:
            decode_address(missing)
        self.assertEqual(ctx.exception.suggestion, self.address)

        extra = self.address[:5] + "q" + self.address[5:]
        with self.assertRaises(WalletAddressError) as ctx:
            decode_address(extra)
        self.assertEqual(ctx.exception.suggestion, self.address)

    def test_full_width_characters_suggest_normalized_address(self) -> None:
        full_width = "".join(
            chr(ord(char) + 0xFEE0) if 33 <= ord(char) <= 126 else char for char in self.address
        )
        self.assertEqual(unicodedata.normalize("NFKC", full_width), self.address)

        with self.assertRaises(WalletAddressError) as ctx:
            decode_address(full_width)
        self.assertEqual(ctx.exception.suggestion, self.address)

        with self.assertRaises(WalletAddressError) as ctx:
            decode_address("sc1😀")
        self.assertIsNone(ctx.exception.suggestion)

    def test_format_errors(self) -> None:
        cases = [
            "",
            "   ",
            "tb1" + self.address[3:],
            self.address[:2] + self.address[3:],
            self.address[:-1],
            self.address + "q",
            self.address[:10] + "b" + self.address[11:],
        ]
        for candidate in cases:
            with self.subTest(candidate=candidate), self.assertRaises(WalletAddressError):
                decode_address(candidate)

        with self.assertRaises(TypeError):
            decode_address(None)  # type: ignore[arg-type]

    def test_checksum_failure_without_single_edit_suggestion(self) -> None:
        chars = list(self.address)
        chars[10] = next(c for c in BECH32_CHARSET if c != chars[10])
        chars[11] = next(c for c in BECH32_CHARSET if c != chars[11])
        with self.assertRaises(WalletAddressError) as ctx:
            decode_address("".join(chars))
        self.assertIsNone(ctx.exception.suggestion)

    def test_is_valid_address(self) -> None:
        self.assertTrue(is_valid_address(self.address))
        self.assertFalse(is_valid_address("not-an-address"))
        self.assertFalse(is_valid_address(None))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
