from .node import NodeServer
from .wallet import Wallet


def main():
    w = Wallet()

    print(f"public -> {w.get_public_string()}")
    print(f"secret -> {w.get_secret_string()}")

    with open(w.get_public_string()+".scw", "w") as f:
        f.write(w.get_secret_string())

    server = NodeServer()
    server.listen()


if __name__ == "__main__":
    main()
