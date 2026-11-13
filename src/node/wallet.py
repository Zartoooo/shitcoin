
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

class Wallet:
    def __init__(self):
        self.secret = ec.generate_private_key(ec.SECP256K1())
        self.public = self.secret.public_key()

    def get_secret_string(self):
        return self.secret.private_numbers().private_value.to_bytes(32, "big").hex()

    def get_public_string(self):
        return self.public.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint
        ).hex()

    def sign(self, message: bytes):
        return self.secret.sign(
            message,
            ec.ECDSA(hashes.SHA256())
        )

    def verify(self, message: bytes, signature: bytes):
        try:
            self.public.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256())
            )
            return True
        except Exception:
            return False


    @classmethod
    def from_private_key(cls, private_key_hex: str):
        if len(private_key_hex) != 64:
            raise ValueError("Invalid private key length")

        wallet = cls.__new__(cls)

        private_value = int(private_key_hex, 16)

        wallet.secret = ec.derive_private_key(
            private_value,
            ec.SECP256K1()
        )

        wallet.public = wallet.secret.public_key()

        return wallet