"""SC Core Wallet: a local Tkinter wallet application for the SC network."""

from .service import WalletService, WalletServiceError

__all__ = ["WalletService", "WalletServiceError"]
