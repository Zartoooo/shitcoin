"""Bitcoin Core-style Tkinter wallet GUI for the SC network."""

from __future__ import annotations

import contextlib
import queue
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .service import WalletService

APP_TITLE = "SC Core Wallet"
BG = "#f4f6f9"
CARD = "#ffffff"
TEXT = "#17202a"
MUTED = "#5b6b7d"
BORDER = "#d0d7de"
ACCENT = "#1f6feb"
GOOD = "#1a7f37"
BAD = "#cf222e"
WARN = "#9a6700"


class WalletWindow:
    """Main wallet window."""

    def __init__(self, root: tk.Tk, service: WalletService) -> None:
        self.root = root
        self.service = service
        self._queue: queue.Queue[tuple] = queue.Queue()
        self._refresh_in_progress = False
        self._sending = False
        self._tx_rows: dict[str, dict[str, object]] = {}
        self._last_state: dict[str, object] | None = None
        self._closed = False

        self.root.title(APP_TITLE)
        self.root.geometry("1120x760")
        self.root.minsize(940, 650)
        self.root.configure(bg=BG)
        self._configure_style()
        self._build_menu()
        self._build_header()
        self._build_tabs()
        self._build_statusbar()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._update_wallet_labels()
        self.refresh_async()
        self.root.after(100, self._poll_queue)
        self.root.after(5000, self._auto_refresh)

    # ------------------------------------------------------------------ style
    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        with contextlib.suppress(tk.TclError):
            style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD, relief="flat")
        style.configure(
            "TNotebook",
            background=BG,
            borderwidth=0,
            tabmargins=(0, 0, 0, 0),
        )
        style.configure(
            "TNotebook.Tab",
            background="#e6ebf1",
            foreground=TEXT,
            padding=(18, 9),
            font=("TkDefaultFont", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", CARD)],
            foreground=[("selected", ACCENT)],
        )
        style.configure("TButton", padding=(12, 7), font=("TkDefaultFont", 10))
        style.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="#ffffff",
            padding=(14, 8),
            font=("TkDefaultFont", 10, "bold"),
        )
        style.map(
            "Accent.TButton",
            background=[("active", "#1558c0"), ("disabled", "#8ab4f8")],
            foreground=[("disabled", "#f0f4fa")],
        )
        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            rowheight=27,
            borderwidth=0,
            font=("TkDefaultFont", 10),
        )
        style.configure(
            "Treeview.Heading",
            background="#e9eef5",
            foreground=TEXT,
            relief="flat",
            font=("TkDefaultFont", 10, "bold"),
            padding=(6, 6),
        )
        style.map("Treeview", background=[("selected", "#dbeafe")], foreground=[("selected", TEXT)])

    # ------------------------------------------------------------------- menu
    def _build_menu(self) -> None:
        menubar = tk.Menu(self.root)
        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="New Wallet", command=self.new_wallet)
        file_menu.add_command(label="Open Wallet...", command=self.open_wallet_dialog)
        file_menu.add_command(label="Import Wallet...", command=self.import_wallet_dialog)
        file_menu.add_separator()
        file_menu.add_command(label="Save Wallet", accelerator="Ctrl+S", command=self.save_wallet)
        file_menu.add_command(label="Backup Wallet (.scw)...", command=self.backup_scw_dialog)
        file_menu.add_command(
            label="Encrypted Backup (.json)...", command=self.encrypted_backup_dialog
        )
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self._on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        wallet_menu = tk.Menu(menubar, tearoff=False)
        wallet_menu.add_command(label="Refresh", accelerator="F5", command=self.refresh_async)
        wallet_menu.add_command(label="Copy Address", command=self.copy_address)
        wallet_menu.add_separator()
        wallet_menu.add_command(label="Show Seed Phrase...", command=self.show_mnemonic)
        wallet_menu.add_command(label="Show Private Key...", command=self.show_private_key)
        menubar.add_cascade(label="Wallet", menu=wallet_menu)

        tools_menu = tk.Menu(menubar, tearoff=False)
        tools_menu.add_command(label="Node Connection...", command=self.node_connection_dialog)
        menubar.add_cascade(label="Tools", menu=tools_menu)

        help_menu = tk.Menu(menubar, tearoff=False)
        help_menu.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)
        self.root.bind("<Control-s>", lambda _event: self.save_wallet())
        self.root.bind("<Control-S>", lambda _event: self.save_wallet())
        self.root.bind("<F5>", lambda _event: self.refresh_async())

    # ----------------------------------------------------------------- header
    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        header.pack(fill="x", padx=14, pady=(12, 8))
        left = tk.Frame(header, bg=CARD)
        left.pack(side="left", padx=16, pady=12)
        tk.Label(
            left,
            text=APP_TITLE,
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 17, "bold"),
        ).pack(anchor="w")
        self.node_label = tk.Label(
            left,
            text="",
            bg=CARD,
            fg=MUTED,
            font=("TkDefaultFont", 10),
        )
        self.node_label.pack(anchor="w", pady=(3, 0))

        right = tk.Frame(header, bg=CARD)
        right.pack(side="right", padx=16, pady=12)
        self.connection_label = tk.Label(
            right,
            text="● Connecting...",
            bg=CARD,
            fg=WARN,
            font=("TkDefaultFont", 10, "bold"),
        )
        self.connection_label.grid(row=0, column=0, columnspan=3, sticky="e", pady=(0, 6))
        ttk.Button(right, text="Refresh", command=self.refresh_async).grid(
            row=1, column=0, padx=(0, 6)
        )
        ttk.Button(
            right,
            text="Receive",
            command=lambda: self.notebook.select(self.receive_tab),
        ).grid(row=1, column=1, padx=6)
        ttk.Button(
            right,
            text="Send",
            style="Accent.TButton",
            command=lambda: self.notebook.select(self.send_tab),
        ).grid(row=1, column=2, padx=(6, 0))

    # ------------------------------------------------------------------ tabs
    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(0, 8))
        self._build_overview_tab()
        self._build_send_tab()
        self._build_receive_tab()
        self._build_transactions_tab()

    def _card(self, parent: tk.Widget, title: str, value: str = "—") -> tk.Label:
        frame = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        tk.Label(
            frame,
            text=title,
            bg=CARD,
            fg=MUTED,
            font=("TkDefaultFont", 9, "bold"),
        ).pack(anchor="w", padx=12, pady=(10, 0))
        value_label = tk.Label(
            frame,
            text=value,
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 15, "bold"),
        )
        value_label.pack(anchor="w", padx=12, pady=(2, 10))
        frame.value_label = value_label  # type: ignore[attr-defined]
        return frame  # type: ignore[return-value]

    def _build_overview_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(tab, text="Overview")
        self.overview_tab = tab

        top = tk.Frame(tab, bg=BG)
        top.pack(fill="x", padx=12, pady=12)
        balance_card = tk.Frame(
            top,
            bg="#eaf2ff",
            highlightbackground="#c9defc",
            highlightthickness=1,
        )
        balance_card.pack(side="left", fill="y", padx=(0, 10))
        tk.Label(
            balance_card,
            text="Total balance",
            bg="#eaf2ff",
            fg=MUTED,
            font=("TkDefaultFont", 10, "bold"),
        ).pack(anchor="w", padx=18, pady=(16, 0))
        self.balance_label = tk.Label(
            balance_card,
            text="0.00000000 SC",
            bg="#eaf2ff",
            fg=ACCENT,
            font=("TkDefaultFont", 24, "bold"),
        )
        self.balance_label.pack(anchor="w", padx=18, pady=(4, 2))
        self.address_label = tk.Label(
            balance_card,
            text="No wallet loaded",
            bg="#eaf2ff",
            fg=MUTED,
            font=("TkFixedFont", 9),
        )
        self.address_label.pack(anchor="w", padx=18, pady=(0, 14))

        cards = tk.Frame(top, bg=BG)
        cards.pack(side="left", fill="both", expand=True)
        self.available_card = self._card(cards, "Available", "0.00000000 SC")
        self.pending_in_card = self._card(cards, "Pending in", "0.00000000 SC")
        self.pending_out_card = self._card(cards, "Pending out", "0.00000000 SC")
        self.fees_earned_card = self._card(cards, "Fees earned", "0.00000000 SC")
        self.blocks_mined_card = self._card(cards, "Blocks mined", "0")
        self.chain_height_card = self._card(cards, "Chain height", "—")
        for index, card in enumerate(
            (
                self.available_card,
                self.pending_in_card,
                self.pending_out_card,
                self.fees_earned_card,
                self.blocks_mined_card,
                self.chain_height_card,
            )
        ):
            card.grid(
                row=index // 3,
                column=index % 3,
                sticky="nsew",
                padx=5,
                pady=5,
            )
        for column in range(3):
            cards.grid_columnconfigure(column, weight=1)
        cards.grid_rowconfigure(0, weight=1)
        cards.grid_rowconfigure(1, weight=1)

        recent = tk.Frame(tab, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        recent.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        head = tk.Frame(recent, bg=CARD)
        head.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(
            head,
            text="Recent transactions",
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 11, "bold"),
        ).pack(side="left")
        ttk.Button(
            head,
            text="View all",
            command=lambda: self.notebook.select(self.transactions_tab),
        ).pack(side="right")
        self.overview_tree = self._make_tx_tree(recent, height=7)
        self.overview_tree.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def _build_send_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(tab, text="Send")
        self.send_tab = tab
        panel = tk.Frame(tab, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        panel.pack(fill="x", padx=16, pady=16)
        tk.Label(
            panel,
            text="Send SC",
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 14, "bold"),
        ).grid(row=0, column=0, columnspan=3, sticky="w", padx=18, pady=(16, 4))
        self.send_available_label = tk.Label(
            panel,
            text="Available: —",
            bg=CARD,
            fg=MUTED,
            font=("TkDefaultFont", 10),
        )
        self.send_available_label.grid(
            row=1, column=0, columnspan=3, sticky="w", padx=18, pady=(0, 12)
        )

        tk.Label(panel, text="Recipient address", bg=CARD, fg=TEXT).grid(
            row=2, column=0, sticky="w", padx=18, pady=6
        )
        self.recipient_var = tk.StringVar()
        self.recipient_entry = ttk.Entry(panel, textvariable=self.recipient_var, width=72)
        self.recipient_entry.grid(row=2, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(panel, text="Paste", command=self._paste_recipient).grid(
            row=2, column=2, padx=(6, 18), pady=6
        )

        tk.Label(panel, text="Amount (SC)", bg=CARD, fg=TEXT).grid(
            row=3, column=0, sticky="w", padx=18, pady=6
        )
        self.amount_var = tk.StringVar()
        self.amount_entry = ttk.Entry(panel, textvariable=self.amount_var, width=28)
        self.amount_entry.grid(row=3, column=1, sticky="w", padx=6, pady=6)

        tk.Label(panel, text="Priority fee (shittings)", bg=CARD, fg=TEXT).grid(
            row=4, column=0, sticky="w", padx=18, pady=6
        )
        self.fee_var = tk.StringVar(value="0")
        self.fee_entry = ttk.Entry(panel, textvariable=self.fee_var, width=28)
        self.fee_entry.grid(row=4, column=1, sticky="w", padx=6, pady=6)
        tk.Label(
            panel,
            text="1 shitting = 0.0000001 SC",
            bg=CARD,
            fg=MUTED,
            font=("TkDefaultFont", 9),
        ).grid(row=5, column=1, sticky="w", padx=6)

        self.send_status_label = tk.Label(
            panel,
            text="",
            bg=CARD,
            fg=MUTED,
            justify="left",
            wraplength=760,
        )
        self.send_status_label.grid(
            row=6, column=0, columnspan=3, sticky="w", padx=18, pady=(10, 4)
        )
        self.send_button = ttk.Button(
            panel,
            text="Sign and broadcast transaction",
            style="Accent.TButton",
            command=self.send_transaction,
        )
        self.send_button.grid(row=7, column=0, columnspan=3, sticky="w", padx=18, pady=(4, 18))
        panel.grid_columnconfigure(1, weight=1)

    def _build_receive_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(tab, text="Receive")
        self.receive_tab = tab
        panel = tk.Frame(tab, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        panel.pack(fill="x", padx=16, pady=16)
        tk.Label(
            panel,
            text="Receive SC",
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 14, "bold"),
        ).pack(anchor="w", padx=18, pady=(16, 4))
        tk.Label(
            panel,
            text="Share this address with the sender. It is your public wallet address.",
            bg=CARD,
            fg=MUTED,
        ).pack(anchor="w", padx=18, pady=(0, 12))
        self.receive_address_var = tk.StringVar()
        self.receive_entry = ttk.Entry(
            panel,
            textvariable=self.receive_address_var,
            font=("TkFixedFont", 11),
        )
        self.receive_entry.pack(fill="x", padx=18, pady=(0, 8))
        self.receive_entry.configure(state="readonly")
        row = tk.Frame(panel, bg=CARD)
        row.pack(fill="x", padx=18, pady=(0, 16))
        ttk.Button(row, text="Copy address", command=self.copy_address).pack(side="left")
        ttk.Button(row, text="Show seed phrase", command=self.show_mnemonic).pack(
            side="left", padx=8
        )
        ttk.Button(row, text="Show private key", command=self.show_private_key).pack(side="left")
        tk.Label(
            panel,
            text="Only share your address. Never share your seed phrase or private key.",
            bg=CARD,
            fg=WARN,
            font=("TkDefaultFont", 10, "bold"),
        ).pack(anchor="w", padx=18, pady=(0, 16))

    def _make_tx_tree(self, parent: tk.Widget, height: int = 12) -> ttk.Treeview:
        columns = ("date", "status", "direction", "amount", "fee", "counterparty", "txid")
        tree = ttk.Treeview(parent, columns=columns, show="headings", height=height)
        headings = {
            "date": ("Date", 138, "w"),
            "status": ("Status", 84, "w"),
            "direction": ("Type", 82, "w"),
            "amount": ("Amount (SC)", 112, "e"),
            "fee": ("Fee (shittings)", 110, "e"),
            "counterparty": ("Counterparty", 210, "w"),
            "txid": ("Transaction ID", 180, "w"),
        }
        for key, (label, width, anchor) in headings.items():
            tree.heading(key, text=label)
            tree.column(
                key,
                width=width,
                minwidth=60,
                anchor=anchor,
                stretch=key in ("txid", "counterparty"),
            )
        scrollbar = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        tree.tag_configure("pending", foreground=WARN)
        tree.tag_configure("received", foreground=GOOD)
        tree.tag_configure("sent", foreground=BAD)
        return tree

    def _build_transactions_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(tab, text="Transactions")
        self.transactions_tab = tab
        top = tk.Frame(tab, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        top.pack(fill="both", expand=True, padx=12, pady=(12, 8))
        self.tx_tree = self._make_tx_tree(top, height=14)
        self.tx_tree.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=10)
        self.tx_tree.bind("<<TreeviewSelect>>", self._show_selected_tx)
        details = tk.Frame(tab, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        details.pack(fill="x", padx=12, pady=(0, 12))
        tk.Label(
            details,
            text="Transaction details",
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 10, "bold"),
        ).pack(anchor="w", padx=12, pady=(8, 2))
        self.tx_detail = tk.Text(
            details,
            height=7,
            bg=CARD,
            fg=TEXT,
            relief="flat",
            wrap="word",
            font=("TkFixedFont", 9),
        )
        self.tx_detail.pack(fill="x", padx=12, pady=(0, 10))
        self.tx_detail.configure(state="disabled")

    def _build_statusbar(self) -> None:
        bar = tk.Frame(self.root, bg="#e9eef5", highlightbackground=BORDER, highlightthickness=1)
        bar.pack(fill="x", side="bottom")
        self.status_label = tk.Label(
            bar,
            text="Ready",
            bg="#e9eef5",
            fg=MUTED,
            anchor="w",
            font=("TkDefaultFont", 9),
        )
        self.status_label.pack(side="left", padx=10, pady=5)
        self.wallet_file_label = tk.Label(
            bar,
            text="",
            bg="#e9eef5",
            fg=MUTED,
            anchor="e",
            font=("TkDefaultFont", 9),
        )
        self.wallet_file_label.pack(side="right", padx=10, pady=5)

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _short(value: object, size: int = 14) -> str:
        text = str(value or "")
        return text if len(text) <= size * 2 else f"{text[:size]}…{text[-6:]}"

    @staticmethod
    def _fmt_sc(value: object) -> str:
        try:
            return f"{float(value or 0):,.8f} SC"
        except TypeError, ValueError:
            return "—"

    @staticmethod
    def _fmt_date(timestamp: object) -> str:
        if timestamp is None:
            return "Pending"
        try:
            return datetime.fromtimestamp(float(timestamp)).strftime("%Y-%m-%d %H:%M:%S")
        except OSError, OverflowError, TypeError, ValueError:
            return str(timestamp)

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status_label.configure(text=text, fg=BAD if error else MUTED)

    def _update_wallet_labels(self) -> None:
        address = self.service.address
        if address:
            self.address_label.configure(text=address)
            self.receive_address_var.set(address)
        else:
            self.address_label.configure(text="No wallet loaded")
            self.receive_address_var.set("")
        source = self.service.wallet_source
        self.wallet_file_label.configure(
            text=f"Wallet: {source}" if source else "Wallet: memory only"
        )
        self.node_label.configure(text=f"Node: {self.service.host}:{self.service.port}")

    def _clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()

    def _copy_text(self, value: str, label: str = "Copied to clipboard") -> None:
        if not value:
            messagebox.showinfo(APP_TITLE, "Nothing to copy.", parent=self.root)
            return
        self._clipboard(value)
        self._set_status(label)

    # --------------------------------------------------------------- refresh
    def refresh_async(self) -> None:
        if self._closed or self._refresh_in_progress:
            return
        if not self.service.has_wallet:
            self.connection_label.configure(text="● No wallet", fg=WARN)
            return
        self._refresh_in_progress = True
        threading.Thread(target=self._refresh_worker, daemon=True).start()

    def _refresh_worker(self) -> None:
        try:
            state = self.service.fetch_wallet_state()
            info = self.service.get_node_info()
        except Exception as exc:  # noqa: BLE001 - delivered to UI thread
            self._queue.put(("refresh_error", str(exc)))
            return
        self._queue.put(("refresh_ok", state, info))

    def _auto_refresh(self) -> None:
        if self._closed:
            return
        self.refresh_async()
        self.root.after(5000, self._auto_refresh)

    def _poll_queue(self) -> None:
        if self._closed:
            return
        try:
            while True:
                item = self._queue.get_nowait()
                kind = item[0]
                if kind == "refresh_ok":
                    self._refresh_in_progress = False
                    self._apply_state(item[1], item[2])
                elif kind == "refresh_error":
                    self._refresh_in_progress = False
                    self._apply_offline(item[1])
                elif kind == "send_ok":
                    self._sending = False
                    self.send_button.configure(state="normal")
                    tx_id = item[1]
                    self.send_status_label.configure(
                        text=f"Transaction accepted: {tx_id}",
                        fg=GOOD,
                    )
                    self._set_status(f"Transaction broadcast: {self._short(tx_id, 18)}")
                    self.amount_var.set("")
                    self.fee_var.set("0")
                    self.refresh_async()
                elif kind == "send_error":
                    self._sending = False
                    self.send_button.configure(state="normal")
                    message = item[1]
                    self.send_status_label.configure(text=message, fg=BAD)
                    self._set_status(message, error=True)
                    messagebox.showerror("Transaction failed", message, parent=self.root)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _apply_offline(self, message: str) -> None:
        self.connection_label.configure(text="● Offline", fg=BAD)
        self.node_label.configure(
            text=f"Node: {self.service.host}:{self.service.port} — {self._short(message, 70)}"
        )
        self._set_status(f"Node error: {message}", error=True)
        self._update_wallet_labels()

    def _apply_state(self, state: dict[str, object], info: dict[str, object]) -> None:
        self._last_state = state
        self._update_wallet_labels()
        self.connection_label.configure(
            text=f"● Connected · block {info.get('height', '—')}",
            fg=GOOD,
        )
        address = str(state.get("address") or "")
        self.balance_label.configure(text=self._fmt_sc(state.get("balance")))
        self.available_card.value_label.configure(  # type: ignore[attr-defined]
            text=self._fmt_sc(state.get("available"))
        )
        self.pending_in_card.value_label.configure(  # type: ignore[attr-defined]
            text=self._fmt_sc(state.get("pending_in"))
        )
        self.pending_out_card.value_label.configure(  # type: ignore[attr-defined]
            text=self._fmt_sc(state.get("pending_out"))
        )
        self.fees_earned_card.value_label.configure(  # type: ignore[attr-defined]
            text=self._fmt_sc(state.get("fees_earned"))
        )
        self.blocks_mined_card.value_label.configure(  # type: ignore[attr-defined]
            text=str(state.get("blocks_mined_count", 0))
        )
        self.chain_height_card.value_label.configure(  # type: ignore[attr-defined]
            text=str(state.get("chain_height", info.get("height", "—")))
        )
        pending_net = float(state.get("pending_in") or 0) - float(state.get("pending_out") or 0)
        self.send_available_label.configure(
            text=(
                f"Available: {self._fmt_sc(state.get('available'))} · "
                f"Pending: {self._fmt_sc(pending_net)}"
            )
        )
        transactions = list(state.get("transactions") or [])
        self._fill_tree(self.overview_tree, transactions[:8], address)
        self._fill_tree(self.tx_tree, transactions, address)
        self._set_status(
            f"Updated {datetime.now().strftime('%H:%M:%S')} · {len(transactions)} transaction(s)",
        )

    def _fill_tree(self, tree: ttk.Treeview, transactions: list, address: str) -> None:
        tree.delete(*tree.get_children())
        self._tx_rows = {}
        for index, tx in enumerate(transactions):
            iid = f"tx-{index}-{tx.get('tx_id', '')[:12]}"
            self._tx_rows[iid] = tx
            direction = str(tx.get("direction") or "")
            status = str(tx.get("status") or "")
            counterparty = tx.get("receiver") if direction == "sent" else tx.get("sender")
            if direction == "self":
                counterparty = tx.get("receiver")
            tags = [direction] if direction in ("received", "sent") else []
            if status == "pending":
                tags = ["pending"]
            fee = tx.get("fee_shittings")
            tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    self._fmt_date(tx.get("timestamp")),
                    status,
                    direction,
                    f"{float(tx.get('amount') or 0):,.8f}",
                    str(fee if fee is not None else 0),
                    self._short(counterparty, 18),
                    self._short(tx.get("tx_id"), 16),
                ),
                tags=tags,
            )

    def _show_selected_tx(self, _event=None) -> None:
        selection = self.tx_tree.selection()
        tx = self._tx_rows.get(selection[0]) if selection else None
        self.tx_detail.configure(state="normal")
        if tx is None:
            self.tx_detail.delete("1.0", "end")
        else:
            lines = [
                f"Transaction ID : {tx.get('tx_id', '')}",
                f"Status         : {tx.get('status', '')}",
                f"Direction      : {tx.get('direction', '')}",
                f"From           : {tx.get('sender', '')}",
                f"To             : {tx.get('receiver', '')}",
                f"Amount         : {self._fmt_sc(tx.get('amount'))}",
                f"Fee            : {tx.get('fee_shittings', 0)} shittings"
                f" ({self._fmt_sc(tx.get('fee_sc'))})",
                f"Block height   : "
                f"{tx.get('height') if tx.get('height') is not None else 'Pending'}",
                f"Confirmations  : {tx.get('confirmations', 0)}",
                f"Timestamp      : {self._fmt_date(tx.get('timestamp'))}",
            ]
            self.tx_detail.delete("1.0", "end")
            self.tx_detail.insert("1.0", "\n".join(lines))
        self.tx_detail.configure(state="disabled")

    # ------------------------------------------------------------------ send
    def _paste_recipient(self) -> None:
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            return
        self.recipient_var.set(text.strip())

    def send_transaction(self) -> None:
        if self._sending:
            return
        recipient = self.recipient_var.get().strip()
        amount_text = self.amount_var.get().strip()
        fee_text = self.fee_var.get().strip() or "0"
        if not recipient:
            messagebox.showwarning(APP_TITLE, "Enter a recipient address.", parent=self.root)
            return
        try:
            amount = float(amount_text)
            if not fee_text.isdigit():
                raise ValueError("Priority fee must be a whole number of shittings.")
            fee_shittings = int(fee_text)
        except ValueError as exc:
            message = str(exc) if "Priority fee" in str(exc) else "Enter a valid amount."
            self.send_status_label.configure(text=message, fg=BAD)
            return
        self._sending = True
        self.send_button.configure(state="disabled")
        self.send_status_label.configure(text="Signing and broadcasting transaction...", fg=MUTED)
        self._set_status("Signing and broadcasting transaction...")

        def worker() -> None:
            try:
                _accepted, tx_id = self.service.send_transaction(recipient, amount, fee_shittings)
            except Exception as exc:  # noqa: BLE001 - delivered to UI thread
                self._queue.put(("send_error", str(exc)))
                return
            self._queue.put(("send_ok", tx_id))

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------ wallet ops
    def new_wallet(self) -> None:
        if not messagebox.askyesno(
            APP_TITLE,
            "Create a new wallet? Save it to the wallet directory now?",
            parent=self.root,
        ):
            return
        try:
            wallet = self.service.create_wallet(save=True)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, str(exc), parent=self.root)
            return
        self._update_wallet_labels()
        self._set_status(f"Created wallet {wallet.get_address()}")
        self.refresh_async()
        messagebox.showinfo(
            APP_TITLE,
            f"New wallet created.\n\nAddress:\n{wallet.get_address()}\n\n"
            "Use File → Backup Wallet to save a backup, and Wallet → Show Seed Phrase "
            "to record your recovery phrase.",
            parent=self.root,
        )

    def open_wallet_dialog(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Open SC wallet",
            filetypes=[
                ("SC wallet", "*.scw *.json *.txt"),
                ("All files", "*"),
            ],
        )
        if not path:
            return
        passphrase = ""
        if path.lower().endswith(".json"):
            passphrase = self._ask_passphrase("Passphrase for keystore")
            if passphrase is None:
                return
        try:
            wallet = self.service.load_wallet_file(path, passphrase)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, f"Could not open wallet:\n{exc}", parent=self.root)
            return
        self._update_wallet_labels()
        self._set_status(f"Opened wallet {wallet.get_address()}")
        self.refresh_async()

    def import_wallet_dialog(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Import Wallet")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.configure(bg=BG)
        dialog.geometry("620x420")
        frame = tk.Frame(dialog, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        frame.pack(fill="both", expand=True, padx=12, pady=12)
        tk.Label(
            frame,
            text="Import secret key, seed phrase, .scw or keystore JSON",
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 11, "bold"),
        ).pack(anchor="w", padx=14, pady=(14, 6))
        text = tk.Text(frame, height=10, wrap="word", font=("TkFixedFont", 10))
        text.pack(fill="both", expand=True, padx=14, pady=4)
        row = tk.Frame(frame, bg=CARD)
        row.pack(fill="x", padx=14, pady=8)
        tk.Label(row, text="Passphrase", bg=CARD, fg=TEXT).pack(side="left")
        pass_var = tk.StringVar()
        ttk.Entry(row, textvariable=pass_var, show="•", width=34).pack(side="left", padx=8)
        status = tk.Label(frame, text="", bg=CARD, fg=MUTED, wraplength=560, justify="left")
        status.pack(anchor="w", padx=14, pady=(0, 8))

        def choose_file() -> None:
            path = filedialog.askopenfilename(
                parent=dialog,
                title="Choose wallet file",
                filetypes=[("Wallet files", "*.scw *.json *.txt"), ("All files", "*")],
            )
            if not path:
                return
            try:
                text.delete("1.0", "end")
                text.insert("1.0", Path(path).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError) as exc:
                messagebox.showerror(APP_TITLE, str(exc), parent=dialog)

        def submit() -> None:
            content = text.get("1.0", "end").strip()
            try:
                wallet = self.service.import_wallet_content(content, pass_var.get())
                saved = self.service.save_wallet()
            except Exception as exc:  # noqa: BLE001
                status.configure(text=str(exc), fg=BAD)
                return
            dialog.destroy()
            self._update_wallet_labels()
            self._set_status(f"Imported wallet {wallet.get_address()} → {saved}")
            self.refresh_async()
            messagebox.showinfo(
                APP_TITLE,
                f"Wallet imported.\n\nAddress:\n{wallet.get_address()}\n\nSaved to:\n{saved}",
                parent=self.root,
            )

        buttons = tk.Frame(frame, bg=CARD)
        buttons.pack(fill="x", padx=14, pady=(0, 14))
        ttk.Button(buttons, text="Choose file...", command=choose_file).pack(side="left")
        ttk.Button(buttons, text="Import wallet", style="Accent.TButton", command=submit).pack(
            side="right"
        )

    def save_wallet(self) -> None:
        if not self.service.has_wallet:
            return
        try:
            path = self.service.save_wallet()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, f"Could not save wallet:\n{exc}", parent=self.root)
            return
        self._update_wallet_labels()
        self._set_status(f"Wallet saved to {path}")

    def backup_scw_dialog(self) -> None:
        if not self.service.has_wallet:
            return
        if not messagebox.askyesno(
            APP_TITLE,
            "A .scw backup contains your unencrypted private key.\n\n"
            "Anyone with this file can spend your coins. Continue?",
            icon="warning",
            parent=self.root,
        ):
            return
        address = self.service.address or "wallet"
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Backup wallet",
            initialfile=f"{address}.scw",
            defaultextension=".scw",
            filetypes=[("SC wallet backup", "*.scw"), ("All files", "*")],
        )
        if not path:
            return
        try:
            saved = self.service.export_scw(path)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, f"Backup failed:\n{exc}", parent=self.root)
            return
        self._set_status(f"Wallet backup saved to {saved}")
        messagebox.showinfo(APP_TITLE, f"Wallet backup saved to:\n{saved}", parent=self.root)

    def encrypted_backup_dialog(self) -> None:
        if not self.service.has_wallet:
            return
        address = self.service.address or "wallet"
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Encrypted wallet backup",
            initialfile=f"{address}.keystore.json",
            defaultextension=".json",
            filetypes=[("Encrypted keystore", "*.json"), ("All files", "*")],
        )
        if not path:
            return
        passphrase = self._ask_passphrase("Choose encryption passphrase")
        if not passphrase:
            return
        confirm = self._ask_passphrase("Confirm passphrase")
        if confirm != passphrase:
            messagebox.showerror(APP_TITLE, "Passphrases do not match.", parent=self.root)
            return
        try:
            saved = self.service.export_keystore(path, passphrase)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, f"Encrypted backup failed:\n{exc}", parent=self.root)
            return
        self._set_status(f"Encrypted keystore saved to {saved}")
        messagebox.showinfo(
            APP_TITLE,
            f"Encrypted keystore saved to:\n{saved}\n\n"
            "Use File → Open Wallet to restore it with the same passphrase.",
            parent=self.root,
        )

    def _ask_passphrase(self, prompt: str) -> str | None:
        from tkinter import simpledialog

        return simpledialog.askstring(APP_TITLE, prompt, show="•", parent=self.root)

    def show_mnemonic(self) -> None:
        if not self.service.has_wallet:
            return
        if not messagebox.askyesno(
            APP_TITLE,
            "Your 12-word seed phrase gives full control of this wallet.\n\n"
            "Make sure nobody can see your screen or recording. Show it?",
            icon="warning",
            parent=self.root,
        ):
            return
        try:
            mnemonic = self.service.get_mnemonic()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, str(exc), parent=self.root)
            return
        self._secret_dialog("Wallet Seed Phrase", mnemonic)

    def show_private_key(self) -> None:
        if not self.service.has_wallet:
            return
        if not messagebox.askyesno(
            APP_TITLE,
            "Your private key can spend all funds in this wallet.\n\nNever share it. Show it?",
            icon="warning",
            parent=self.root,
        ):
            return
        try:
            secret = self.service.get_secret()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_TITLE, str(exc), parent=self.root)
            return
        self._secret_dialog("Wallet Private Key", secret)

    def _secret_dialog(self, title: str, value: str) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.configure(bg=BG)
        dialog.geometry("620x240")
        frame = tk.Frame(dialog, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        frame.pack(fill="both", expand=True, padx=12, pady=12)
        tk.Label(
            frame,
            text=title,
            bg=CARD,
            fg=TEXT,
            font=("TkDefaultFont", 11, "bold"),
        ).pack(anchor="w", padx=14, pady=(14, 6))
        text = tk.Text(frame, height=4, wrap="word", font=("TkFixedFont", 11))
        text.pack(fill="both", expand=True, padx=14, pady=4)
        text.insert("1.0", value)
        text.configure(state="disabled")
        row = tk.Frame(frame, bg=CARD)
        row.pack(fill="x", padx=14, pady=(4, 14))
        ttk.Button(
            row,
            text="Copy",
            command=lambda: self._copy_text(value, f"{title} copied"),
        ).pack(side="left")
        ttk.Button(row, text="Close", command=dialog.destroy).pack(side="right")

    def copy_address(self) -> None:
        address = self.service.address
        if address:
            self._copy_text(address, "Wallet address copied")
        else:
            messagebox.showinfo(APP_TITLE, "No wallet loaded.", parent=self.root)

    def node_connection_dialog(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Node Connection")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.configure(bg=BG)
        frame = tk.Frame(dialog, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        frame.pack(fill="both", expand=True, padx=12, pady=12)
        host_var = tk.StringVar(value=self.service.host)
        port_var = tk.StringVar(value=str(self.service.port))
        timeout_var = tk.StringVar(value=str(self.service.timeout))
        rows = [
            ("Host", host_var),
            ("Port", port_var),
            ("Timeout (seconds)", timeout_var),
        ]
        for index, (label, variable) in enumerate(rows):
            tk.Label(frame, text=label, bg=CARD, fg=TEXT).grid(
                row=index, column=0, sticky="w", padx=14, pady=8
            )
            ttk.Entry(frame, textvariable=variable, width=34).grid(
                row=index, column=1, sticky="ew", padx=14, pady=8
            )
        frame.grid_columnconfigure(1, weight=1)
        status = tk.Label(frame, text="", bg=CARD, fg=BAD)
        status.grid(row=3, column=0, columnspan=2, sticky="w", padx=14)

        def apply() -> None:
            try:
                port = int(port_var.get().strip())
                timeout = float(timeout_var.get().strip())
                self.service.set_network(host_var.get().strip(), port, timeout)
            except ValueError as exc:
                status.configure(text=str(exc))
                return
            dialog.destroy()
            self._update_wallet_labels()
            self._set_status(f"Node set to {self.service.host}:{self.service.port}")
            self.refresh_async()

        row = tk.Frame(frame, bg=CARD)
        row.grid(row=4, column=0, columnspan=2, sticky="e", padx=14, pady=(8, 14))
        ttk.Button(row, text="Cancel", command=dialog.destroy).pack(side="left", padx=6)
        ttk.Button(row, text="Apply", style="Accent.TButton", command=apply).pack(side="left")

    def show_about(self) -> None:
        messagebox.showinfo(
            APP_TITLE,
            "SC Core Wallet\n\n"
            "A local Tkinter wallet for the SC proof-of-work network.\n"
            "Keys are generated and transactions are signed on this machine.\n\n"
            "The node never receives your private key.",
            parent=self.root,
        )

    def _on_close(self) -> None:
        self._closed = True
        self.root.destroy()


def run_gui(service: WalletService) -> int:
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise RuntimeError(
            "Could not start Tkinter. Make sure a desktop display is available "
            f"and Python was built with Tk support ({exc})."
        ) from exc
    WalletWindow(root, service)
    root.mainloop()
    return 0
