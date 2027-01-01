# SC Network

A Python implementation of the SC proof-of-work cryptocurrency, including a full node, a
standalone miner package, and a network showcase dashboard.

## Features

- SECP256K1 wallets with 12-word BIP39 seed phrases and prefix-free Bech32 addresses
  with typo suggestions (legacy `sc1...` addresses still validate and decode)
- Signed transactions with binary serialization, deterministic transaction IDs and optional
  priority fees denominated in shittings (`1 shitting = 0.0000001 SC`)
- Priority-fee-ordered mempool inclusion and fee rewards credited to the block miner
- SHA-256 proof-of-work blocks with Merkle roots, binary serialization and block rewards
- Adaptive difficulty targeting a new block every 2 minutes by default
- Persistent blockchain and mempool state with atomic writes and full validation on reload,
  including backwards-compatible loading of v1 zero-fee transactions and legacy addresses
- Framed TCP packet protocol with block, work, chain, mempool and network info messages,
  truncated SHA-256 frame checksums, strict JSON parsing and bounded payloads
- Optional TLS 1.2+ transport for nodes, miners, discovery and the dashboard, with CA
  verification and optional mutual TLS
- Hardened dashboard: loopback-only by default, optional Bearer-token authentication,
  Host/Origin/Sec-Fetch checks, per-client rate limits, connection limits, strict request
  parsing, CSP/nonce and security headers, bounded wallet-file loading and owner-only files
- LAN peer discovery over UDP broadcast, peer exchange over TCP, and periodic chain sync
- Standalone `miner` package for requesting work, searching nonces and submitting blocks,
  with a prehashed fast path and multiprocessing parallel nonce search across CPU cores
- Standalone `app` package providing a live network dashboard, Solscan-style explorer
  (blocks, transactions, addresses), and wallet management (generate, save, import, export,
  passphrase-encrypted keystores)
- Cross-platform Tor support: one-flag onion service hosting, native SOCKS5 client (no
  torsocks/proxychains needed), automatic `.onion` handling and auto-started local Tor
- Bitcoin Core-style Tkinter desktop wallet (`wallet`) with Overview/Send/Receive/Transactions
  tabs, local key generation/import, encrypted backups, transaction signing and Tor support
- A `testnode` client for sending custom packets to a running node

## Project Structure

```text
src/
  node/
    __init__.py            Public package exports
    __main__.py            `python -m node`
    cli.py                 Node command-line entry point
    core/
      address.py           Bech32 address encoding/decoding
      block.py             Proof-of-work block model and serialization
      chain.py             Blockchain consensus, difficulty retargeting and mempool
      constants.py         Shared key constants
      hashing.py           SHA-256 helpers and legacy FNV-1 64-bit checksum
      keystore.py          Wallet .scw files and scrypt + AES-GCM keystores
      mnemonic.py          BIP39 12-word seed phrases, validation and key derivation
      security.py          Constant-time compare, strict JSON and rate limiting
      transaction.py       Transaction model, priority fees and serialization
      wallet.py            SECP256K1 keys, seed-phrase wallets and signatures
    network/
      discovery.py         UDP announcements and peer exchange
      packets.py           Packet types, framing and send/receive helpers
      peers.py             Peer model, address parsing and peer registry
      server.py            TCP `NodeServer`
      tls.py               Hardened TLS client/server context helpers
      tor.py               Cross-platform Tor onion service, SOCKS5 client and helpers
  miner/
    miner.py               Mining loop, solver and `Miner` client
    cli.py                 `miner` command-line entry point
  app/
    dashboard.py           HTTP dashboard, explorer/wallet API and HTML/JS UI
    explorer.py            Read-only explorer data helpers backed by a live node
    cli.py                 `app` command-line entry point
  wallet_app/
    service.py             Headless wallet, node RPC and import/export logic
    gui.py                 Bitcoin Core-style Tkinter desktop wallet UI
    cli.py                 `wallet` command-line launcher
  testnode/
    __init__.py
    __main__.py            `testnode` command-line entry point
    client.py              `NodeTestClient`
tests/                     Unit and integration tests
```

## Requirements

- Python 3.14+
- [uv](https://docs.astral.sh/uv/) for dependency management

## Setup

```bash
uv sync
```

## Usage

### Run a node

```bash
uv run node
```

On startup the node generates a new wallet backed by a random 12-word BIP39 seed phrase,
prints its prefix-free address, seed phrase and private key, and writes the private key to
`<address>.scw` in the current directory with owner-only permissions. The chain and mempool are
persisted to `<data-dir>/chain.dat` (default `sc-data/chain.dat`); existing v1 chain files with
zero-fee transactions and legacy `sc1...` addresses remain loadable.

If a state file already exists, the node validates and reloads it, preserving the chain
parameters (target block time, difficulty window, block reward and genesis target) stored in
the file. State is written atomically via a temporary file, `fsync` and `os.replace` after
every accepted block or transaction; failed writes roll back the in-memory mutation. When a
longer chain replaces the current one, pending transactions and transactions from orphaned
blocks are revalidated and re-added to the mempool when still valid.

Node options:

```text
--host HOST                 TCP listen host (default: 0.0.0.0)
--port PORT                 TCP listen port (default: 6789)
--discovery / --no-discovery
--discovery-port PORT       UDP discovery port (default: 21843)
--no-broadcast              Disable UDP LAN broadcasts
--bootstrap HOST:PORT       Bootstrap peer (repeatable)
--block-time SECONDS        Target time between blocks (default: 120)
--difficulty-window N       Blocks between difficulty retargets (default: 5)
--initial-difficulty N      Initial mining difficulty (default: 100000)
--block-reward COINS        Reward paid to the block miner (default: 50)
--sync-interval SECONDS     Seconds between peer chain sync attempts (default: 5)
--data-dir DIR              Chain/mempool state directory (default: sc-data)
--tls-cert PATH             TLS server certificate (PEM)
--tls-key PATH              TLS server private key (PEM)
--tls-ca PATH               CA bundle for peer/client verification
--tls-require-client-cert   Require trusted client certificates (mTLS)
--tor                       Expose this node as a Tor onion service and route outbound peers through it
--tor-dir DIR               Tor data/config directory (default: sc-tor)
--socks-proxy HOST:PORT     Route outbound peer connections through an existing SOCKS5 proxy
--tor-client-dir DIR        Auto-started Tor client data dir for .onion peers (default: sc-tor-client)
--tor-binary PATH           Path to the tor executable (auto-detected by default)
```

### Mine blocks

The miner is a separate package that connects to a node, requests a block template, searches
nonces locally and submits the solved block:

```bash
uv run miner --port 6789 --address <your-address>
```

If neither `--address` nor `--wallet-file` is supplied, the miner generates a temporary wallet
and prints its address and secret.

Miner options:

```text
--host HOST                 Node host (default: 127.0.0.1)
--port PORT                 Node port (default: 6789)
--address ADDRESS           Reward address
--wallet-file PATH          Read the reward address from a .scw file
--max-blocks N              Stop after N accepted blocks (0 = unlimited)
--timeout SECONDS           Node request timeout (default: 5, or 30 with Tor)
--workers N                 Parallel worker processes (0 = all CPU cores, default: 0)
--tor                       Connect through Tor (reuses local Tor or starts one)
--socks-proxy HOST:PORT     Connect through an existing SOCKS5 proxy
--tor-dir DIR               Auto-started Tor client data dir (default: sc-tor-client)
--tor-binary PATH           Path to the tor executable (auto-detected by default)
--tls-ca PATH               CA bundle for verifying a TLS node
--tls-cert PATH             Client certificate for mutual TLS
--tls-key PATH              Client private key for mutual TLS
```

The miner first scans a small nonce window in-process, then distributes contiguous nonce
batches across worker processes using `multiprocessing` (`spawn`). A worker pool is kept busy
until a solution is found or the node's work changes (a new block or mempool update), in which
case the miner refreshes its template. Use `--workers 1` to force single-process mining.

### Use Tor to connect from outside your LAN

The project supports Tor directly, with no port forwarding and no `torsocks` or
`proxychains` wrapper required. Install Tor on the machine that needs it:

- macOS: `brew install tor` (or install Tor Browser)
- Ubuntu/Debian: `sudo apt install tor`
- Windows: install Tor Browser or the Tor Expert Bundle; the common Tor Browser
  `tor.exe` locations are auto-detected

On the node machine, start the node with `--tor`:

```bash
uv run node --tor
```

The node creates `sc-tor/torrc`, starts Tor, exposes the node port as an onion service, and
prints the `.onion` address plus the exact miner command. Onion hostname creation can take
10–60 seconds on first start.

On the miner machine, connect using the printed onion address:

```bash
uv run miner --tor --host <address>.onion --port 6789 --address <your-SC-address>
```

`--tor` automatically reuses a local Tor proxy on `127.0.0.1:9050` or `127.0.0.1:9150`
(Tor Browser). If neither is running, the miner starts a temporary Tor client, so a single
flag is enough. The miner raises its default request timeout to 30 seconds under Tor. You can
also pass an existing proxy explicitly with `--socks-proxy 127.0.0.1:9050`. Any `.onion`
hostname is routed through the default local Tor proxy automatically, including `testnode`:

```bash
uv run testnode --host <address>.onion --port 6789 --code 3 --message hello --tor
```

Nodes can also connect to other nodes over Tor. With `--tor`, the node's Tor process also
exposes a local SOCKS5 port that is used for outbound peer connections; without `--tor`, an
onion bootstrap peer automatically starts a temporary Tor client (or use
`--socks-proxy HOST:PORT` for an existing proxy):

```bash
# Node reachable as an onion service that also bootstraps from another onion node
uv run node --tor --bootstrap <other-address>.onion:6789

# Node that only connects outbound to an onion node
uv run node --bootstrap <other-address>.onion:6789
```

Peer sync, broadcast and peer-exchange requests to `.onion` addresses (or through a configured
SOCKS5 proxy) use a 30 second timeout, and any `.onion` hostname is routed through a local Tor
proxy automatically.

Nodes that expose an onion service (`--tor`) advertise their own `.onion` address during peer
exchange. When one node bootstraps from the other, both sides learn each other's advertised
address and add each other as peers automatically — only one side needs `--bootstrap` (and the
address is propagated to other peers through normal peer exchange). Nodes that do not host an
onion service are not advertised over Tor.

Use `--tor-binary PATH` if Tor is in a non-standard location and `--tor-dir DIR` to choose
where auto-generated Tor config/data is stored. Node, miner and client configs are plain
`torrc` files and work the same way on macOS, Linux and Windows.

### Run the desktop wallet

```bash
uv run wallet
```

This opens a Bitcoin Core-style Tkinter wallet that talks to a local node on
`127.0.0.1:6789`. On first launch it loads the first `.scw` wallet in `sc-wallets/`, or
creates and saves a new one there automatically. Menu and tab features:

- **Overview**: total/available balance, pending in/out, fees earned, blocks mined, chain
  height and recent transactions
- **Send**: recipient, amount and priority fee in shittings; signs locally and broadcasts via
  the node RPC
- **Receive**: full wallet address with copy button, seed phrase and private key viewers
- **Transactions**: confirmed and pending history with direction, fee, counterparty, block
  height, confirmations and full details
- **File menu**: New Wallet, Open Wallet, Import Wallet (secret, seed phrase, `.scw` or
  keystore JSON), Save Wallet, unencrypted `.scw` backup and passphrase-encrypted `.json`
  backup
- **Tools → Node Connection**: switch node host/port/timeout at runtime

Wallet options:

```text
--host HOST                 Node host (default: 127.0.0.1)
--port PORT                 Node port (default: 6789)
--timeout SECONDS           Request timeout (default: 5, or 30 with Tor)
--wallet-file PATH          Open .scw, seed phrase or keystore JSON on startup
--wallet-dir DIR            Saved .scw wallet directory (default: sc-wallets)
--tor                       Connect to the node through Tor
--socks-proxy HOST:PORT     Use an existing SOCKS5 proxy
--tor-dir DIR               Auto-started Tor client data directory
--tor-binary PATH           Path to the tor executable
--tls-ca PATH               CA bundle for verifying a TLS node
--tls-cert PATH             Client certificate for mutual TLS
--tls-key PATH              Client private key for mutual TLS
```

For a `.onion` node, pass `--tor` and the printed onion address:

```bash
uv run wallet --tor --host <address>.onion --port 6789
```

Paper-wallet style backups (`.scw`) contain the unencrypted private key; the GUI warns before
writing them. Prefer **File → Encrypted Backup (.json)** for passphrase-protected scrypt +
AES-GCM backups.

### Run the network showcase dashboard

```bash
uv run app --port 6789 --wallet-file miner-wallet.scw
```

Then open <http://127.0.0.1:8080>. The app has two tabs:

**Network** (polls `/api/network`):

- An interactive **address graph** with balances, miner nodes, loaded wallets, confirmed
  transaction edges and dashed pending mempool edges
- Block height, current difficulty, estimated network hashrate, target block time, mempool
  transactions, peers and recent blocks (blocks, hashes and transactions link to the explorer)
- A **Send SC** form that signs and submits transfers from any loaded wallet, with an optional
  priority fee in shittings (1 shitting = 0.0000001 SC)
- A **Wallets** sidebar listing loaded signing wallets with `.scw` download and encrypted
  keystore export, a **Generate new address** button that creates and saves a 12-word
  seed-phrase wallet, and an **Import wallet** form accepting a secret key, 12-word seed
  phrase, `.scw` content, or encrypted keystore JSON (with optional passphrase and file
  picker)

**Explorer** (Solscan-style, live-updating):

- `/explorer` overview with chain height, latest block age, difficulty, hashrate,
  transactions, mempool count, block reward, total supply, latest blocks, latest confirmed
  transactions, pending transactions and top accounts
- `/explorer/block/<height-or-hash>` block detail page with header fields, total fees,
  previous/next block links and a fee-aware transaction list
- `/explorer/tx/<tx-id>` transaction detail page showing confirmation status, block link,
  sender, recipient, amount, priority fee, timestamp and confirmations
- `/explorer/address/<address>` wallet/address page showing balance, available balance,
  pending in/out and fees, received/sent/fee totals, earned mining fees, transaction history
  and blocks mined, plus wallet export actions when the address is a loaded signing wallet
- A search bar that resolves block heights, block hashes, transaction IDs and addresses

Click a node in the graph to select it as the recipient, drag to pan and scroll to zoom.
The app loads every `*.scw` file from `--wallet-dir` (default `sc-wallets`) at startup, and
newly generated or imported wallets are written there with owner-only permissions. Pass one or
more `--wallet-file` options to load additional `.scw` files. The node stores no private keys,
so the app signs transactions locally before submitting them through the node transaction RPC.
Encrypted keystore exports use scrypt (`n=2**17, r=8, p=1`, ~128 MiB) and AES-256-GCM.
Wallet files are written atomically with owner-only (`0600`) permissions, wallet directories
with `0700`, and symbolic-link wallet files are rejected.

The dashboard binds to loopback by default and serves unauthenticated HTTP there for local
use. Binding to a non-loopback host requires an authentication token, supplied with
`--auth-token` or the `SC_DASHBOARD_TOKEN` environment variable. When configured, every route
requires `Authorization: Bearer <token>`. Requests are also checked for a valid Host header,
same-origin `Origin`/`Sec-Fetch-Site`, bounded `Content-Length` (no chunked transfer encoding),
JSON bodies without NaN/Infinity, and per-client request/heavy-operation rate limits. Responses
include CSP with a per-process script/style nonce, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy` and `no-store` cache headers.
Requests and connections per IP are bounded, and handler sockets have read deadlines.

App options:

```text
--host HOST                 Node host to query (default: 127.0.0.1)
--port PORT                 Node port to query (default: 6789)
--listen-host HOST          Dashboard HTTP listen host (default: 127.0.0.1)
--listen-port PORT          Dashboard HTTP listen port (default: 8080)
--wallet-file PATH          Wallet .scw file used for signing (repeatable)
--wallet-dir DIR            Directory for saved/imported wallet .scw files (default: sc-wallets)
--auth-token TOKEN          Require Bearer token auth (or set SC_DASHBOARD_TOKEN)
--tls-cert PATH             Dashboard HTTPS server certificate (PEM)
--tls-key PATH              Dashboard HTTPS server private key (PEM)
--tls-ca PATH               CA bundle for dashboard client verification
--tls-require-client-cert   Require trusted dashboard client certificates (mTLS)
--node-tls-ca PATH          CA bundle for verifying a TLS-enabled node
--node-tls-cert PATH        Client certificate for a mutual-TLS node
--node-tls-key PATH         Client private key for a mutual-TLS node
```

App HTTP endpoints:

```text
GET  /                               SPA HTML (Network, Explorer and detail routes)
GET  /explorer                       Explorer overview HTML
GET  /explorer/block/<id>            Explorer block page HTML (height or hash)
GET  /explorer/tx/<id>               Explorer transaction page HTML
GET  /explorer/address/<address>     Explorer wallet/address page HTML
GET  /api/network                    JSON snapshot for the graph and tables
GET  /api/explorer                   Live explorer overview JSON
GET  /api/explorer/block/<id>        Block detail JSON (height or hash)
GET  /api/explorer/tx/<id>           Transaction detail JSON (confirmed or pending)
GET  /api/explorer/address/<address> Address detail JSON (adds "loaded" wallet flag)
GET  /api/search?q=<query>           Resolve block, tx, or address to an explorer URL
GET  /api/wallets                    List loaded wallets and persistence state
POST /api/wallets                    Generate and save a new seed-phrase wallet (returns mnemonic)
POST /api/wallets/import             Import {content|secret|scw|keystore, passphrase?} (accepts a seed phrase)
POST /api/wallets/export             Export {address, passphrase?} as .scw secret/mnemonic or keystore JSON
GET  /api/wallets/<address>/export   Download the wallet's .scw secret file
POST /api/send                       Sign and submit {sender, recipient, amount, fee_shittings?}
                                     (fee aliases: priority_fee_shittings, fee)
GET  /health                         Liveness check
```

### Send a test packet

```bash
uv run testnode --host 127.0.0.1 --port 6789 --code 3 --message hello
```

### Library example

```python
from miner import mine_block
from node import Blockchain, Transaction, Wallet

sender = Wallet()
receiver = Wallet()

# A wallet can also be restored deterministically from its 12-word seed phrase.
restored = Wallet.from_mnemonic(sender.get_mnemonic())
assert restored.get_address() == sender.get_address()

chain = Blockchain(initial_difficulty=1.0)
block = chain.build_block_template(sender.get_address(), timestamp=1.0)
mine_block(block)
chain.add_block(block)

# Optional priority fee: 25 shittings = 0.0000025 SC.
transaction = Transaction(sender, receiver, 1.5, fee_shittings=25)
transaction.sign()
assert chain.add_transaction(transaction) == transaction.tx_id
```

Transaction summaries expose `fee_shittings`, `fee` (alias in shittings) and `fee_sc`.
Explorer block summaries include `total_fees_shittings` and `total_fees_sc`; address summaries
include `pending_fees`, `total_fees`, `total_fees_shittings`, `fees_earned` and per-block fees.
Transactions with a nonzero priority fee use wire format version 2
(`1 + 33 + 33 + 8 + 8 + 2 + signature`) with an 8-byte unsigned big-endian fee field;
zero-fee transactions keep the byte-identical v1 layout (`1 + 33 + 33 + 8 + 2 + signature`).

## Proof-of-Work and Consensus

- **Hashing:** each block header is hashed with SHA-256. A block is valid when its 256-bit hash
  value is less than or equal to the block's target.
- **Block target:** the genesis block fixes the initial target from `initial_difficulty`. A new
  block's target is derived from `MAX_TARGET / difficulty`.
- **Adaptive difficulty:** every `difficulty_window` blocks (default 5), the node compares the
  actual elapsed time of the window against the expected time
  (`block_time * (window - 1)`). The target is scaled by the inverse ratio, clamped between
  0.25x and 4x per retarget. Higher network hashrate produces faster blocks, which lowers the
  target and raises difficulty; slower blocks lower difficulty. Difficulty is capped at
  `MAX_DIFFICULTY = 2**32`.
- **Block rewards and fees:** each accepted non-genesis block credits `block_reward` to
  `block.miner`. Transaction senders pay `amount + fee_sc`; the receiver gets `amount` and the
  miner receives the priority fee (`fee_shittings / 10_000_000` SC).
- **Block rules:** chained previous hash, strictly increasing timestamps (and at most two
  hours in the future), expected target, valid proof-of-work, valid miner address, valid
  transaction signatures and priority fees, no duplicate transactions, sufficient sender
  balances (including fees) and at most 1000 transactions per block.
- **Mempool:** pending transactions are validated against confirmed balances minus pending
  outgoing amounts and fees. Block templates and pending listings are ordered by priority fee
  descending, with stable insertion order for equal fees. The mempool is capped at 10,000
  transactions with at most 1,000 pending transactions per sender. Confirmed or conflicting
  transactions are pruned when blocks are added or the chain is replaced.
- **Chain selection:** nodes adopt a longer valid chain received from peers. Orphaned and
  pending transactions are revalidated and re-added to the mempool when possible.
- **Persistence:** chain and mempool state is stored in a versioned `chain.dat` (magic
  `SCCHAIN1`) with length-prefixed metadata, blocks and pending transactions sections. On
  reload the entire chain, proof-of-work, balances and pending transactions are validated.
  Legacy v1 zero-fee transactions and legacy `sc1...` addresses decode to the same public keys
  and canonical prefix-free addresses.

## Protocol

Every TCP packet uses the frame:

```text
[8-byte truncated SHA-256 checksum][4-byte big-endian packet length][packet]
```

The 8-byte checksum is the first 8 bytes of `SHA-256(packet)` and is verified with a
constant-time comparison. The legacy `fnv_64` helper remains exported for compatibility, but
frames no longer use FNV-1. Packet payloads are bounded to 1 MiB and JSON payloads are parsed
strictly (rejecting NaN/Infinity).

A packet is a one-byte type code followed by its payload. Packet types are defined in
`node.network.packets.PacketType`:

- Handshake, ping/pong and errors
- `TRANSACTION`, `TRANSACTION_ACCEPTED`, `GET_BALANCE`, `BALANCE`
- `BLOCK`, `GET_WORK`, `WORK`, `BLOCK_ACCEPTED`
- `GET_CHAIN`, `CHAIN`, `GET_MEMPOOL`, `MEMPOOL`
- `GET_INFO`, `INFO`
- `GET_PEERS`, `PEERS`

The server handles one packet per connection and closes it after responding. Accepted
transactions and blocks are broadcast to known peers. Nodes periodically request chains from
peers to recover missed blocks. Connections are bounded globally and per IP, clients have
request and heavy-request rate limits and packet deadlines, and all packet errors are returned
as bounded `ERROR` packets without leaking internals. Pass TLS certificate options (or an
explicit `ssl_context`) to `NodeServer` to enable TLS 1.2+; clients verify the node certificate
and expected hostname, with optional mutual TLS.

Peer discovery announces `DISCOVERY_MAGIC`-prefixed JSON over UDP on port `21843` and exchanges
peer lists over TCP using the `GET_PEERS` / `PEERS` packets.

## Security Hardening

- **Transport:** optional TLS 1.2+ with certificate/hostname verification and optional mTLS;
  plaintext remains the compatibility default for existing local workflows.
- **Framing and parsing:** truncated SHA-256 frame checksums, constant-time checksum checks,
  strict JSON (no NaN/Infinity), bounded packet, payload and error sizes, host/port/node-id
  validation and peer caps.
- **Persistence and wallets:** atomic chain and wallet writes with `fsync`/directory sync,
  size limits, symbolic-link rejection for wallet/state files, scrypt (`n=2**17, r=8, p=1`)
  with bounded decrypt parameters, owner-only file modes and capped wallet-file reads.
- **HTTP dashboard:** loopback default, required Bearer token for non-loopback binds, optional
  token auth everywhere, Host/Origin/Sec-Fetch validation, per-IP connection limits and rate
  limits, request deadlines, strict body framing, CSP nonce and security headers.
- **Consensus bounds:** strict block/transaction validation, max future block drift, mempool
  and per-sender caps, and bounded persisted state size.

## Development

```bash
uv run pytest          # run tests
uv run ruff check .    # lint
uv run ruff format .   # format
```
