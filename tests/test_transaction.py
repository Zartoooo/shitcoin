import math
import struct
import unittest

from node.core.transaction import (
    FEE_TX_VERSION,
    MAX_FEE_SHITTINGS,
    OFFSET_AMOUNT,
    OFFSET_SIGNATURE,
    SHITTINGS_PER_SC,
    TX_STATUS,
    TX_VERSION,
    Transaction,
)
from node.core.wallet import Wallet


class TransactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sender = Wallet()
        self.receiver = Wallet()

    def test_unsigned_transaction_is_invalid(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 10)
        self.assertFalse(transaction.check_validity())
        self.assertEqual(transaction.status, TX_STATUS.INVALID)
        self.assertFalse(transaction.verify_signature())

    def test_sign_and_round_trip(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 12.5)
        signature = transaction.sign()

        self.assertEqual(signature, transaction.signature)
        self.assertTrue(transaction.check_validity())
        self.assertEqual(transaction.status, TX_STATUS.VALID)
        self.assertTrue(transaction.verify_signature())

        decoded = Transaction.from_bytes(transaction.to_bytes())
        self.assertEqual(decoded.sender.get_address(), self.sender.get_address())
        self.assertEqual(decoded.receiver.get_address(), self.receiver.get_address())
        self.assertEqual(decoded.amount, 12.5)
        self.assertEqual(decoded.signature, signature)
        self.assertTrue(decoded.check_validity())
        self.assertEqual(decoded.status, TX_STATUS.VALID)

    def test_unsigned_round_trip(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 1)
        decoded = Transaction.from_bytes(transaction.to_bytes())
        self.assertIsNone(decoded.signature)
        self.assertFalse(decoded.check_validity())

    def test_zero_fee_stays_v1_and_priority_fee_round_trips(self) -> None:
        zero_fee = Transaction(self.sender, self.receiver, 2)
        zero_fee.sign()
        self.assertEqual(zero_fee.to_bytes()[0], TX_VERSION)
        self.assertEqual(Transaction.from_bytes(zero_fee.to_bytes()).fee_shittings, 0)

        paid = Transaction(self.sender, self.receiver, 2, 25)
        self.assertEqual(paid.fee, 25)
        self.assertEqual(paid.fee_shittings, 25)
        self.assertAlmostEqual(paid.fee_sc, 25 / SHITTINGS_PER_SC)
        paid.sign()
        raw = paid.to_bytes()
        self.assertEqual(raw[0], FEE_TX_VERSION)
        decoded = Transaction.from_bytes(raw)
        self.assertEqual(decoded.fee_shittings, 25)
        self.assertEqual(decoded.fee, 25)
        self.assertAlmostEqual(decoded.fee_sc, 2.5e-6)
        self.assertTrue(decoded.check_validity())
        self.assertEqual(decoded.tx_id, paid.tx_id)

        keyword_fee = Transaction(self.sender, self.receiver, 2, fee=25)
        self.assertEqual(keyword_fee.fee_shittings, 25)
        with self.assertRaises(ValueError):
            Transaction(self.sender, self.receiver, 2, 5, fee=5)

    def test_signature_covers_priority_fee(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 2, 10)
        transaction.sign()
        raw = bytearray(transaction.to_bytes())
        struct.pack_into("!Q", raw, 75, 11)
        tampered = Transaction.from_bytes(bytes(raw))
        self.assertEqual(tampered.fee_shittings, 11)
        self.assertFalse(tampered.check_validity())
        self.assertEqual(tampered.status, TX_STATUS.INVALID)

    def test_invalid_priority_fees(self) -> None:
        for fee in (-1, 1.5, True, "5", MAX_FEE_SHITTINGS + 1):
            with self.subTest(fee=fee):
                transaction = Transaction(self.sender, self.receiver, 1, fee)  # type: ignore[arg-type]
                self.assertFalse(transaction.check_validity())
                with self.assertRaises(ValueError):
                    transaction.unsigned_bytes()

    def test_fee_mutation_invalidates_cache_and_signature(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 1, 5)
        signature = transaction.sign()
        original_bytes = transaction.to_bytes()
        original_id = transaction.tx_id

        transaction.fee_shittings = 6
        self.assertNotEqual(transaction.to_bytes(), original_bytes)
        self.assertNotEqual(transaction.tx_id, original_id)
        self.assertFalse(transaction.check_validity())

        transaction.fee = 5
        transaction.signature = signature
        self.assertTrue(transaction.check_validity())
        self.assertEqual(transaction.tx_id, original_id)
        self.assertEqual(transaction.to_bytes(), original_bytes)

    def test_invalid_amounts(self) -> None:
        for amount in (0, -1, math.nan, math.inf, -math.inf, True, "1"):
            with self.subTest(amount=amount):
                transaction = Transaction(self.sender, self.receiver, amount)  # type: ignore[arg-type]
                self.assertFalse(transaction.check_validity())
                with self.assertRaises(ValueError):
                    transaction.unsigned_bytes()

    def test_invalid_participants(self) -> None:
        transaction = Transaction(self.sender, "receiver", 1)  # type: ignore[arg-type]
        self.assertFalse(transaction.check_validity())

    def test_sender_without_private_key_cannot_sign(self) -> None:
        sender = Wallet.from_address(self.sender.get_address())
        transaction = Transaction(sender, self.receiver, 1)
        with self.assertRaises(ValueError):
            transaction.sign()

    def test_tampering_invalidates_transaction(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 5)
        transaction.sign()
        data = bytearray(transaction.to_bytes())

        struct.pack_into("!d", data, OFFSET_AMOUNT, 500.0)
        tampered = Transaction.from_bytes(bytes(data))
        self.assertFalse(tampered.check_validity())
        self.assertEqual(tampered.status, TX_STATUS.INVALID)

        data = bytearray(transaction.to_bytes())
        data[OFFSET_SIGNATURE] ^= 0xFF
        tampered_signature = Transaction.from_bytes(bytes(data))
        self.assertFalse(tampered_signature.check_validity())

    def test_from_bytes_validation(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 1)
        transaction.sign()
        data = transaction.to_bytes()

        with self.assertRaises(ValueError):
            Transaction.from_bytes(data[:-1])
        with self.assertRaises(ValueError):
            Transaction.from_bytes(b"")
        with self.assertRaises(ValueError):
            Transaction.from_bytes(bytes([2]) + data[1:])

        bad_signature_length = bytearray(data)
        struct.pack_into("!H", bad_signature_length, 75, 0)
        with self.assertRaises(ValueError):
            Transaction.from_bytes(bytes(bad_signature_length))

    def test_oversized_signature_rejected(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 1)
        transaction.signature = b"x" * 0x10000
        with self.assertRaises(ValueError):
            transaction.to_bytes()

    def test_cache_invalidation_on_mutation(self) -> None:
        transaction = Transaction(self.sender, self.receiver, 5)
        signature = transaction.sign()
        original_bytes = transaction.to_bytes()
        original_id = transaction.tx_id
        self.assertTrue(transaction.check_validity())
        self.assertEqual(transaction.to_bytes(), original_bytes)
        self.assertEqual(transaction.tx_id, original_id)

        transaction.signature = b"x" * 0x10000
        with self.assertRaises(ValueError):
            transaction.to_bytes()
        transaction.signature = signature
        self.assertTrue(transaction.check_validity())
        self.assertEqual(transaction.to_bytes(), original_bytes)

        transaction.amount = 6
        self.assertNotEqual(transaction.to_bytes(), original_bytes)
        self.assertNotEqual(transaction.tx_id, original_id)
        self.assertFalse(transaction.check_validity())

        transaction.amount = 5
        transaction.signature = signature
        self.assertTrue(transaction.check_validity())
        self.assertEqual(transaction.tx_id, original_id)

        transaction.sender = Wallet()
        self.assertFalse(transaction.check_validity())
        self.assertFalse(transaction.verify_signature())


if __name__ == "__main__":
    unittest.main()
