from .wallet import Wallet

class TX_STATUS:
    INVALID = 0 # keys format invalid / negative balance
    VALID = 100 # keys seems correct, not yet broadcasted
    PROCESSING = 101 # broadcasted
    SUCCESS = 200 # tx got sucessfully put into a valid block
    FAILED = 254 # not enough funds prob idk

class Transaction:
    sender: Wallet = None
    receiver: Wallet = None
    ammount = None;

    def __init__(self: Transaction, sender: Wallet, receiver: Wallet, ammount: float) -> Transaction:
        self.sender = sender
        self.receiver = receiver
        self.ammount = ammount
        self.status = TX_STATUS.PROCESSING

    def check_validity(self):
        pass