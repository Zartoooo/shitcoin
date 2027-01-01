"""Read-only explorer data helpers backed by a live SC node."""

import ssl
import time

from node.core.address import is_valid_address
from node.core.block import Block
from node.core.chain import Blockchain
from node.core.transaction import Transaction
from node.core.wallet import Wallet
from testnode.client import NodeTestClient

DEFAULT_LATEST_BLOCKS = 20
DEFAULT_LATEST_TRANSACTIONS = 25
DEFAULT_TOP_ACCOUNTS = 10


class ExplorerNodeError(RuntimeError):
    """Raised when the explorer cannot query the node."""


def fetch_node_state(
    node_host: str,
    node_port: int,
    timeout: float = 2.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
    socks_proxy: object | None = None,
) -> tuple[dict[str, object], list[Block], list[Transaction], list[dict[str, object]]]:
    """Fetch info, blocks, mempool and peers from a node."""
    try:
        with NodeTestClient(
            node_host,
            node_port,
            timeout=timeout,
            ssl_context=ssl_context,
            socks_proxy=socks_proxy,
        ) as client:
            info = client.get_info()
        with NodeTestClient(
            node_host,
            node_port,
            timeout=timeout,
            ssl_context=ssl_context,
            socks_proxy=socks_proxy,
        ) as client:
            blocks = client.get_chain()
        with NodeTestClient(
            node_host,
            node_port,
            timeout=timeout,
            ssl_context=ssl_context,
            socks_proxy=socks_proxy,
        ) as client:
            mempool = client.get_mempool()
        with NodeTestClient(
            node_host,
            node_port,
            timeout=timeout,
            ssl_context=ssl_context,
            socks_proxy=socks_proxy,
        ) as client:
            peers = client.get_peers()
    except (OSError, ValueError, ConnectionError) as exc:
        raise ExplorerNodeError(str(exc)) from exc
    return info, blocks, mempool, peers


def tx_summary(transaction: Transaction) -> dict[str, object]:
    return {
        "tx_id": transaction.tx_id,
        "sender": transaction.sender.get_address(),
        "receiver": transaction.receiver.get_address(),
        "amount": transaction.amount,
        "fee_shittings": transaction.fee_shittings,
        "fee": transaction.fee_shittings,
        "fee_sc": transaction.fee_sc,
    }


def _canonical_address(address: str) -> str:
    try:
        return Wallet.from_address(address).get_address()
    except TypeError, ValueError:
        return address


def block_summary(
    height: int,
    block: Block,
    *,
    include_transactions: bool = True,
) -> dict[str, object]:
    summary: dict[str, object] = {
        "height": height,
        "hash": block.hash_hex(),
        "previous_hash": block.previous_hash,
        "merkle_root": block.merkle_root,
        "timestamp": block.timestamp,
        "nonce": block.nonce,
        "miner": _canonical_address(block.miner),
        "target": f"{block.target:064x}",
        "difficulty": block.difficulty,
        "tx_count": len(block.transactions),
        "size": len(block.to_bytes()),
        "total_fees_shittings": sum(tx.fee_shittings for tx in block.transactions),
        "total_fees_sc": round(sum(tx.fee_sc for tx in block.transactions), 8),
    }
    if include_transactions:
        summary["transactions"] = [tx_summary(tx) for tx in block.transactions]
    return summary


def _block_reward(info: dict[str, object]) -> float:
    reward = info.get("block_reward", 0.0)
    if isinstance(reward, bool) or not isinstance(reward, (int, float)):
        return 0.0
    return float(reward)


def fetch_explorer_overview(
    node_host: str,
    node_port: int,
    timeout: float = 2.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
    socks_proxy: object | None = None,
) -> dict[str, object]:
    """Return live overview data for the explorer landing page."""
    try:
        info, blocks, mempool, peers = fetch_node_state(
            node_host,
            node_port,
            timeout,
            ssl_context=ssl_context,
            socks_proxy=socks_proxy,
        )
    except ExplorerNodeError as exc:
        return {
            "online": False,
            "error": str(exc),
            "fetched_at": time.time(),
        }

    block_reward = _block_reward(info)
    balances = Blockchain.balances_for_blocks(blocks, block_reward)
    top_accounts = sorted(balances.items(), key=lambda item: item[1], reverse=True)
    accounts = [
        {"address": address, "balance": balance}
        for address, balance in top_accounts[:DEFAULT_TOP_ACCOUNTS]
    ]

    total_transactions = 0
    latest_transactions: list[dict[str, object]] = []
    for height in range(len(blocks) - 1, -1, -1):
        block = blocks[height]
        total_transactions += len(block.transactions)
        for transaction in reversed(block.transactions):
            if len(latest_transactions) >= DEFAULT_LATEST_TRANSACTIONS:
                break
            latest_transactions.append(
                {
                    **tx_summary(transaction),
                    "status": "confirmed",
                    "height": height,
                    "block_hash": block.hash_hex(),
                    "timestamp": block.timestamp,
                    "confirmations": len(blocks) - height,
                }
            )
        if len(latest_transactions) >= DEFAULT_LATEST_TRANSACTIONS:
            break

    pending_transactions = [
        {
            **tx_summary(transaction),
            "status": "pending",
            "height": None,
            "block_hash": None,
            "timestamp": None,
            "confirmations": 0,
        }
        for transaction in reversed(mempool)
    ][:DEFAULT_LATEST_TRANSACTIONS]

    latest_blocks = [
        block_summary(height, block, include_transactions=False)
        for height, block in enumerate(
            blocks[-DEFAULT_LATEST_BLOCKS:],
            start=max(0, len(blocks) - DEFAULT_LATEST_BLOCKS),
        )
    ]
    latest_blocks.reverse()

    height_value = info.get("height", len(blocks) - 1)
    return {
        "online": True,
        "fetched_at": time.time(),
        "info": info,
        "chain_height": height_value,
        "block_reward": block_reward,
        "stats": {
            "height": height_value,
            "total_transactions": total_transactions,
            "mempool_count": len(mempool),
            "peers": len(peers),
            "total_supply": info.get(
                "total_supply", round(max(len(blocks) - 1, 0) * block_reward, 8)
            ),
            "difficulty": info.get("difficulty"),
            "next_difficulty": info.get("next_difficulty"),
            "estimated_hashrate": info.get("estimated_hashrate"),
            "target_block_time": info.get("target_block_time"),
            "block_reward": block_reward,
            "latest_block_height": latest_blocks[0]["height"] if latest_blocks else None,
            "latest_block_timestamp": latest_blocks[0]["timestamp"] if latest_blocks else None,
        },
        "blocks": latest_blocks,
        "transactions": latest_transactions,
        "pending_transactions": pending_transactions,
        "accounts": accounts,
    }


def _latest_first_blocks(blocks: list[Block]) -> list[tuple[int, Block]]:
    return list(enumerate(blocks))[::-1]


def _is_hex_hash(value: str) -> bool:
    return len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def fetch_explorer_block(
    node_host: str,
    node_port: int,
    identifier: str,
    timeout: float = 2.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
    socks_proxy: object | None = None,
) -> dict[str, object]:
    """Return a block by height or hash."""
    info, blocks, _mempool, _peers = fetch_node_state(
        node_host,
        node_port,
        timeout,
        ssl_context=ssl_context,
        socks_proxy=socks_proxy,
    )
    value = identifier.strip()
    if not value:
        raise LookupError("Block not found")
    height: int | None = None
    lowered = value.lower()
    if _is_hex_hash(lowered):
        for index, block in enumerate(blocks):
            if block.hash_hex() == lowered:
                height = index
                break
    elif value.isdigit():
        candidate = int(value)
        if 0 <= candidate < len(blocks):
            height = candidate
    if height is None:
        raise LookupError("Block not found")

    block = blocks[height]
    summary = block_summary(height, block)
    summary["confirmations"] = len(blocks) - height
    summary["previous_height"] = height - 1 if height > 0 else None
    summary["next_height"] = height + 1 if height + 1 < len(blocks) else None
    summary["next_hash"] = blocks[height + 1].hash_hex() if height + 1 < len(blocks) else None
    summary["block_reward"] = 0.0 if height == 0 else _block_reward(info)
    return {
        "online": True,
        "fetched_at": time.time(),
        "block": summary,
        "chain_height": len(blocks) - 1,
    }


def _find_transaction(
    blocks: list[Block],
    mempool: list[Transaction],
    tx_id: str,
) -> tuple[Transaction, int | None, Block | None]:
    lowered = tx_id.lower()
    for transaction in mempool:
        if transaction.tx_id == lowered:
            return transaction, None, None
    for height, block in _latest_first_blocks(blocks):
        for transaction in block.transactions:
            if transaction.tx_id == lowered:
                return transaction, height, block
    raise LookupError("Transaction not found")


def fetch_explorer_tx(
    node_host: str,
    node_port: int,
    tx_id: str,
    timeout: float = 2.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
    socks_proxy: object | None = None,
) -> dict[str, object]:
    """Return a confirmed or pending transaction by id."""
    _info, blocks, mempool, _peers = fetch_node_state(
        node_host,
        node_port,
        timeout,
        ssl_context=ssl_context,
        socks_proxy=socks_proxy,
    )
    value = tx_id.strip()
    if not value:
        raise LookupError("Transaction not found")
    transaction, height, block = _find_transaction(blocks, mempool, value)
    summary = tx_summary(transaction)
    if height is None or block is None:
        summary.update(
            {
                "status": "pending",
                "height": None,
                "block_hash": None,
                "timestamp": None,
                "confirmations": 0,
            }
        )
    else:
        summary.update(
            {
                "status": "confirmed",
                "height": height,
                "block_hash": block.hash_hex(),
                "timestamp": block.timestamp,
                "confirmations": len(blocks) - height,
            }
        )
    return {
        "online": True,
        "fetched_at": time.time(),
        "transaction": summary,
        "chain_height": len(blocks) - 1,
    }


def _direction(address: str, transaction: Transaction) -> str:
    sender = transaction.sender.get_address()
    receiver = transaction.receiver.get_address()
    if sender == address and receiver == address:
        return "self"
    if sender == address:
        return "sent"
    if receiver == address:
        return "received"
    return "other"


def fetch_explorer_address(
    node_host: str,
    node_port: int,
    address: str,
    timeout: float = 2.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
    socks_proxy: object | None = None,
) -> dict[str, object]:
    """Return balance, transaction history and mining activity for an address."""
    if not is_valid_address(address):
        raise ValueError("Invalid address")
    address = Wallet.from_address(address).get_address()
    info, blocks, mempool, _peers = fetch_node_state(
        node_host,
        node_port,
        timeout,
        ssl_context=ssl_context,
        socks_proxy=socks_proxy,
    )
    block_reward = _block_reward(info)
    balances = Blockchain.balances_for_blocks(blocks, block_reward)
    balance = balances.get(address, 0.0)

    pending_in = 0.0
    pending_out = 0.0
    pending_fees = 0.0
    transactions: list[dict[str, object]] = []
    for transaction in reversed(mempool):
        direction = _direction(address, transaction)
        if direction == "other":
            continue
        if direction in ("received", "self"):
            pending_in += transaction.amount
        if direction in ("sent", "self"):
            pending_out += transaction.amount + transaction.fee_sc
            pending_fees += transaction.fee_sc
        transactions.append(
            {
                **tx_summary(transaction),
                "status": "pending",
                "height": None,
                "block_hash": None,
                "timestamp": None,
                "confirmations": 0,
                "direction": direction,
            }
        )

    total_received = 0.0
    total_sent = 0.0
    total_fees = 0.0
    confirmed_tx_count = 0
    for height in range(len(blocks) - 1, -1, -1):
        block = blocks[height]
        for transaction in reversed(block.transactions):
            direction = _direction(address, transaction)
            if direction == "other":
                continue
            confirmed_tx_count += 1
            if direction in ("received", "self"):
                total_received += transaction.amount
            if direction in ("sent", "self"):
                total_sent += transaction.amount + transaction.fee_sc
                total_fees += transaction.fee_sc
            transactions.append(
                {
                    **tx_summary(transaction),
                    "status": "confirmed",
                    "height": height,
                    "block_hash": block.hash_hex(),
                    "timestamp": block.timestamp,
                    "confirmations": len(blocks) - height,
                    "direction": direction,
                }
            )

    blocks_mined: list[dict[str, object]] = []
    fees_earned = 0.0
    for height in range(len(blocks) - 1, 0, -1):
        block = blocks[height]
        if block.miner == address:
            block_fees = sum(tx.fee_sc for tx in block.transactions)
            fees_earned += block_fees
            blocks_mined.append(
                {
                    "height": height,
                    "hash": block.hash_hex(),
                    "timestamp": block.timestamp,
                    "tx_count": len(block.transactions),
                    "reward": block_reward,
                    "fees": round(block_fees, 8),
                    "fees_shittings": sum(tx.fee_shittings for tx in block.transactions),
                }
            )
    pending_out_total = round(pending_out, 8)
    available = max(0.0, round(balance - pending_out_total, 8))
    return {
        "online": True,
        "fetched_at": time.time(),
        "address": address,
        "balance": balance,
        "available": available,
        "pending_in": round(pending_in, 8),
        "pending_out": pending_out_total,
        "pending_fees": round(pending_fees, 8),
        "pending_fees_shittings": sum(
            tx.fee_shittings for tx in mempool if _direction(address, tx) in ("sent", "self")
        ),
        "pending_net": round(pending_in - pending_out, 8),
        "total_received": round(total_received, 8),
        "total_sent": round(total_sent, 8),
        "total_fees": round(total_fees, 8),
        "total_fees_shittings": sum(
            tx.fee_shittings
            for block in blocks[1:]
            for tx in block.transactions
            if tx.sender.get_address() == address
        ),
        "tx_count": len(transactions),
        "confirmed_tx_count": confirmed_tx_count,
        "pending_tx_count": len(transactions) - confirmed_tx_count,
        "blocks_mined": blocks_mined,
        "blocks_mined_count": len(blocks_mined),
        "fees_earned": round(fees_earned, 8),
        "mining_rewards": round(len(blocks_mined) * block_reward + fees_earned, 8),
        "block_reward": block_reward,
        "transactions": transactions,
        "chain_height": len(blocks) - 1,
    }


def search_explorer(
    node_host: str,
    node_port: int,
    query: str,
    timeout: float = 2.0,
    *,
    ssl_context: ssl.SSLContext | None = None,
    socks_proxy: object | None = None,
) -> dict[str, object]:
    """Resolve a block height/hash, transaction id, or address to an explorer URL."""
    value = query.strip()
    if not value:
        raise ValueError("Search query is empty")
    _info, blocks, mempool, _peers = fetch_node_state(
        node_host,
        node_port,
        timeout,
        ssl_context=ssl_context,
        socks_proxy=socks_proxy,
    )

    def result(kind: str, url: str, label: str) -> dict[str, object]:
        return {
            "found": True,
            "kind": kind,
            "url": url,
            "label": label,
            "query": value,
        }

    if is_valid_address(value):
        canonical = _canonical_address(value)
        return result(
            "address",
            f"/explorer/address/{canonical}",
            f"Address {canonical[:14]}...",
        )
    lowered = value.lower()
    if _is_hex_hash(lowered):
        for index, block in enumerate(blocks):
            if block.hash_hex() == lowered:
                return result("block", f"/explorer/block/{lowered}", f"Block #{index}")
        try:
            _find_transaction(blocks, mempool, lowered)
        except LookupError:
            return {"found": False, "query": value}
        return result("tx", f"/explorer/tx/{lowered}", f"Transaction {lowered[:14]}...")
    if value.isdigit():
        height = int(value)
        if 0 <= height < len(blocks):
            return result("block", f"/explorer/block/{height}", f"Block #{height}")
        return {"found": False, "query": value}
    return {"found": False, "query": value}
