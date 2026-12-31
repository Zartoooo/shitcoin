"""HTTP dashboard that showcases a running SC node's network state."""

import contextlib
import ipaddress
import json
import math
import os
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from node.core.address import is_valid_address
from node.core.block import Block
from node.core.chain import Blockchain
from node.core.keystore import decrypt_wallet, encrypt_wallet, save_wallet_file
from node.core.security import RateLimiter, constant_time_equals, strict_json_loads
from node.core.transaction import MAX_FEE_SHITTINGS, SHITTINGS_PER_SC, Transaction
from node.core.wallet import Wallet
from testnode.client import NodeTestClient

from .explorer import (
    ExplorerNodeError,
    block_summary,
    fetch_explorer_address,
    fetch_explorer_block,
    fetch_explorer_overview,
    fetch_explorer_tx,
    search_explorer,
    tx_summary,
)

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SC Network Explorer</title>
<style>
  :root { color-scheme: dark; --bg:#0b1020; --panel:#121a2e; --panel-2:#0e1627;
          --border:#22304d; --text:#e6edf7; --muted:#8fa3c4; --accent:#4cc9f0;
          --good:#52d273; --warn:#f7b955; --bad:#ff6b6b; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif;
         background: var(--bg); color: var(--text); }
  header { padding: 20px 28px; border-bottom:1px solid var(--border); display:flex;
           justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap; }
  h1 { margin:0; font-size:22px; letter-spacing:.3px; }
  .sub { color:var(--muted); font-size:13px; margin-top:4px; }
  .header-actions { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .pill { padding:6px 12px; border-radius:999px; font-size:12px; font-weight:600;
          border:1px solid var(--border); background:var(--panel); }
  .pill.online { color:var(--good); border-color:#245c35; }
  .pill.offline { color:var(--bad); border-color:#6b2b2b; }
  main { padding: 20px 28px 48px; max-width: 1560px; margin: 0 auto; }
  .cards { display:grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
           gap:12px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px;
          padding:12px 14px; }
  .card .label { color:var(--muted); font-size:11px; text-transform:uppercase;
                 letter-spacing:.7px; }
  .card .value { font-size:20px; font-weight:700; margin-top:6px; word-break:break-word; }
  .workspace { display:grid; grid-template-columns: minmax(0, 1fr) 360px; gap:18px;
               margin-top:18px; }
  .lower { display:grid; grid-template-columns: 1.45fr 1fr; gap:18px; margin-top:18px; }
  @media (max-width: 1100px) {
    .workspace, .lower { grid-template-columns: 1fr; }
  }
  section { background:var(--panel); border:1px solid var(--border); border-radius:12px;
            padding:14px; overflow:hidden; }
  h2 { margin:0 0 10px; font-size:14px; color:var(--accent); letter-spacing:.3px; }
  .panel-head { display:flex; justify-content:space-between; align-items:center;
                gap:12px; flex-wrap:wrap; margin-bottom:8px; }
  .panel-head h2 { margin:0; }
  .legend { display:flex; gap:12px; flex-wrap:wrap; color:var(--muted); font-size:11px; }
  .legend span { display:flex; align-items:center; gap:5px; }
  .dot { width:10px; height:10px; border-radius:50%; display:inline-block; }
  .dot.wallet { background:#1c2a47; border:2px solid var(--accent); }
  .dot.miner { background:#173b4a; border:2px solid #7de3c3; }
  .dot.plain { background:#1c2a47; border:2px solid #38527f; }
  .line { width:18px; height:0; display:inline-block; border-top:2px solid var(--accent); }
  .line.pending { border-top:2px dashed var(--warn); }
  .graph-wrap { position:relative; height:620px; border-radius:10px; overflow:hidden;
                border:1px solid var(--border); background:
                radial-gradient(circle at 50% 45%, #16213a 0%, #0b1020 72%); }
  #graph { width:100%; height:100%; display:block; cursor:grab; touch-action:none; }
  #graph:active, #graph.node-dragging { cursor:grabbing; }
  .node { cursor:grab; }
  #graph.node-dragging .node { cursor:grabbing; }
  .graph-hint { position:absolute; left:12px; bottom:10px; color:var(--muted);
                font-size:11px; pointer-events:none; }
  .graph-empty { position:absolute; inset:0; display:flex; align-items:center;
                 justify-content:center; color:var(--muted); font-size:14px;
                 background:rgba(11,16,32,.72); padding:20px; text-align:center; }
  .edge { fill:none; stroke-width:1.8; opacity:.65; }
  .edge.confirmed { stroke:var(--accent); }
  .edge.pending { stroke:var(--warn); stroke-dasharray:7 5; opacity:.9;
                  animation:dash 1.2s linear infinite; }
  @keyframes dash { to { stroke-dashoffset:-24; } }
  .edge-label { fill:#b9d7ee; font-size:10px; text-anchor:middle;
                font-family: ui-monospace, Menlo, monospace; pointer-events:none; }
  .edge-label.pending { fill:var(--warn); }
  .node .node-circle { fill:#1c2a47; stroke:#38527f; stroke-width:2; transition:.15s; }
  .node .node-glow { fill:none; stroke:var(--accent); stroke-width:8; opacity:0; }
  .node.unlocked .node-circle { stroke:var(--accent); stroke-width:3; }
  .node.unlocked .node-glow { opacity:.22; }
  .node.miner .node-circle { fill:#173b4a; }
  .node.miner .node-glow { stroke:#7de3c3; }
  .node.selected .node-circle { stroke:var(--good); stroke-width:4; }
  .node.selected .node-glow { stroke:var(--good); opacity:.35; }
  .node.dragging .node-circle { stroke:#ffffff; }
  .node:hover .node-circle { stroke:#ffffff; }
  .node-label { fill:#dce8fb; font-size:11px; pointer-events:none;
                font-family: ui-monospace, Menlo, monospace; }
  .node-balance { fill:#8fa3c4; font-size:10px; pointer-events:none; }
  .sidebar { display:flex; flex-direction:column; gap:18px; min-width:0; }
  .sidebar section.grow { flex:1; min-height:180px; display:flex; flex-direction:column; }
  .sidebar label { display:block; color:var(--muted); font-size:11px;
                   text-transform:uppercase; letter-spacing:.5px; margin-bottom:10px; }
  select, input { width:100%; margin-top:6px; padding:9px 10px; border-radius:8px;
                  border:1px solid var(--border); background:var(--panel-2);
                  color:var(--text); font-size:13px; }
  select:focus, input:focus { outline:2px solid rgba(76,201,240,.4); border-color:var(--accent); }
  button { border:0; border-radius:8px; padding:10px 12px; font-size:13px; font-weight:600;
           cursor:pointer; transition:.15s; }
  button.primary { width:100%; background:var(--accent); color:#07111f; }
  button.primary:hover { filter:brightness(1.1); }
  button.ghost { background:transparent; color:var(--text); border:1px solid var(--border); }
  button.ghost:hover { border-color:var(--accent); color:var(--accent); }
  button.full { width:100%; }
  button.mini { padding:5px 8px; font-size:11px; margin-top:8px; }
  .divider { border-top:1px solid var(--border); margin:12px 0; }
  .message { margin-top:10px; font-size:12px; color:var(--muted); word-break:break-word; }
  .message.success { color:var(--good); }
  .message.error { color:var(--bad); }
  .secret code { display:block; margin-top:4px; padding:6px; border-radius:6px;
                 background:var(--panel-2); border:1px solid var(--border); font-size:10px;
                 word-break:break-all; color:var(--text); }
  .selection { font-size:12px; }
  .selection.empty { color:var(--muted); }
  .selection-row { display:flex; justify-content:space-between; gap:8px; margin:8px 0; }
  .address-full { word-break:break-all; font-size:11px; color:var(--accent); }
  .badge { display:inline-block; padding:2px 7px; border-radius:999px; font-size:10px;
           border:1px solid var(--border); margin-right:4px; }
  .badge.unlocked { color:var(--accent); border-color:#1f5b73; }
  .badge.miner { color:#7de3c3; border-color:#225c50; }
  .mini-badge { font-size:9px; color:var(--accent); border:1px solid #1f5b73;
                border-radius:999px; padding:1px 5px; margin-left:4px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:7px 7px; border-bottom:1px solid var(--border);
           vertical-align:top; }
  th { color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase;
       letter-spacing:.5px; }
  tr:last-child td { border-bottom:none; }
  .address-row { cursor:pointer; }
  .address-row:hover td { background:rgba(76,201,240,.07); }
  .address-row.selected-row td { background:rgba(82,210,115,.1); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .muted { color:var(--muted); }
  .hash { color:var(--accent); }
  .right { text-align:right; }
  .empty { color:var(--muted); font-size:13px; padding:10px 0; }
  .scroll { max-height:360px; overflow:auto; }
  .address-scroll { max-height:250px; }
  .stack { display:grid; gap:18px; align-content:start; }
  footer { color:var(--muted); font-size:12px; margin-top:20px; }
  .home-link { color: inherit; text-decoration: none; }
  .tabs { display:flex; gap:6px; background:var(--panel); border:1px solid var(--border);
          border-radius:10px; padding:4px; }
  .tab { padding:8px 14px; border-radius:8px; color:var(--muted); font-size:13px;
         font-weight:600; text-decoration:none; }
  .tab:hover { color:var(--text); text-decoration:none; }
  .tab.active { background:rgba(76,201,240,.16); color:var(--accent); }
  a { color: var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  textarea { width:100%; margin-top:6px; padding:9px 10px; border-radius:8px;
             border:1px solid var(--border); background:var(--panel-2); color:var(--text);
             font-family: ui-monospace, Menlo, monospace; font-size:12px; resize:vertical; }
  textarea:focus { outline:2px solid rgba(76,201,240,.4); border-color:var(--accent); }
  .btn { display:inline-flex; align-items:center; justify-content:center; gap:6px;
         border-radius:8px; padding:8px 11px; font-size:12px; font-weight:600;
         text-decoration:none; cursor:pointer; }
  .btn:hover { text-decoration:none; }
  .btn.primary { background:var(--accent); color:#07111f; }
  .btn.ghost { background:transparent; color:var(--text); border:1px solid var(--border); }
  .btn.ghost:hover { border-color:var(--accent); color:var(--accent); }
  .btn.mini { padding:5px 8px; font-size:11px; }
  .wallet-list { display:grid; gap:8px; }
  .wallet-item { border:1px solid var(--border); border-radius:8px; padding:8px;
                 background:var(--panel-2); }
  .wallet-address { font-size:11px; color:var(--accent); word-break:break-all; }
  .wallet-meta { font-size:11px; color:var(--muted); margin-top:3px; }
  .wallet-actions-row { display:flex; align-items:center; gap:6px; flex-wrap:wrap; margin-top:7px; }
  .mini-link { font-size:11px; }
  .import-box { margin-top:10px; }
  .import-box summary { cursor:pointer; color:var(--muted); font-size:12px; margin-bottom:8px; }
  .import-box label { margin-top:8px; }
  .explorer-search { display:flex; gap:8px; align-items:center; flex-wrap:wrap;
                     margin-bottom:14px; background:var(--panel); border:1px solid var(--border);
                     border-radius:12px; padding:12px; }
  .explorer-search form { display:flex; gap:8px; flex:1; min-width:260px; }
  .explorer-search input { margin-top:0; }
  .explorer-search .message { margin-top:0; flex-basis:100%; }
  .explorer-grid { display:grid; grid-template-columns: 1fr 1fr; gap:18px; margin-top:18px; }
  @media (max-width: 1100px) { .explorer-grid { grid-template-columns: 1fr; } }
  .explorer-section { margin-top:18px; }
  .explorer-title { margin: 18px 0 10px; font-size: 20px; }
  .breadcrumb { color:var(--muted); font-size:12px; margin-top:14px; }
  .breadcrumb a { color:var(--accent); }
  .detail-table td { word-break:break-all; }
  .detail-table td:first-child { color:var(--muted); width:190px; }
  .badge.confirmed, .badge.success { color:var(--good); border-color:#245c35; }
  .badge.pending { color:var(--warn); border-color:#6b5320; }
  .badge.failed { color:var(--bad); border-color:#6b2b2b; }
  .badge.received { color:var(--good); border-color:#245c35; }
  .badge.sent { color:var(--warn); border-color:#6b5320; }
  .badge.self { color:var(--accent); border-color:#1f5b73; }
  tr.clickable-row { cursor:pointer; }
  tr.clickable-row:hover td { background:rgba(76,201,240,.07); }
  .actions-row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
  .mono-wrap { word-break:break-all; }
  .address-heading { margin-bottom:12px; font-size:13px; color:var(--accent); }
  .fee-hint { font-size:10px; text-transform:none; letter-spacing:0; }
  .graph-empty[hidden] { display:none; }
  [hidden] { display:none !important; }
</style>
</head>
<body>
<header>
  <div>
    <h1><a class="home-link" href="/" data-link>SC Network Explorer</a></h1>
    <div class="sub" id="subtitle">Loading network state...</div>
  </div>
  <nav class="tabs" aria-label="Views">
    <a class="tab active" id="tab-network" href="/" data-link>Network</a>
    <a class="tab" id="tab-explorer" href="/explorer" data-link>Explorer</a>
  </nav>
  <div class="header-actions">
    <button class="ghost" id="reset-view" type="button">Reset graph</button>
    <div class="pill" id="status">CONNECTING</div>
  </div>
</header>
<main id="dashboard-view">
  <div class="cards" id="cards"></div>
  <div class="workspace">
    <section>
      <div class="panel-head">
        <h2>Address Graph</h2>
        <div class="legend">
          <span><i class="dot wallet"></i>wallet</span>
          <span><i class="dot miner"></i>miner</span>
          <span><i class="dot plain"></i>address</span>
          <span><i class="line"></i>confirmed</span>
          <span><i class="line pending"></i>pending</span>
        </div>
      </div>
      <div class="graph-wrap">
        <svg id="graph" viewBox="0 0 1000 620" role="img"
             aria-label="Graph of addresses and coin transfers">
          <defs>
            <marker id="arrow-confirmed" viewBox="0 0 10 10" refX="8" refY="5"
                    markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#4cc9f0"></path>
            </marker>
            <marker id="arrow-pending" viewBox="0 0 10 10" refX="8" refY="5"
                    markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#f7b955"></path>
            </marker>
          </defs>
          <g id="graph-viewport">
            <g id="graph-links"></g>
            <g id="graph-labels"></g>
            <g id="graph-nodes"></g>
          </g>
        </svg>
        <div class="graph-hint">Click a node to use it as recipient.
          Drag nodes to move, drag background to pan, scroll to zoom.</div>
        <div class="graph-empty" id="graph-empty">Connecting to node...</div>
      </div>
    </section>
    <aside class="sidebar">
      <section>
        <h2>Send SC</h2>
        <form id="send-form">
          <label>Sender wallet
            <select id="sender" required></select>
          </label>
          <label>Recipient address
            <input id="recipient" list="address-list" placeholder="address" autocomplete="off"
                   required>
          </label>
          <datalist id="address-list"></datalist>
          <label>Amount
            <input id="amount" type="number" min="0.00000001" step="any" placeholder="1.0"
                   required>
          </label>
          <label>Priority fee (shittings)
            <input id="fee-shittings" type="number" min="0" step="1" value="0"
                   placeholder="0">
            <span class="muted fee-hint">
              1 shitting = 0.0000001 SC
            </span>
          </label>
          <button class="primary" type="submit">Send transaction</button>
          <div class="message" id="send-status"></div>
        </form>
        <div class="divider"></div>
        <button class="ghost full" id="generate-wallet" type="button">Generate new address</button>
        <div class="message" id="wallet-result"></div>
      </section>
      <section>
        <h2>Wallets</h2>
        <div id="wallet-list" class="wallet-list"></div>
        <details class="import-box">
          <summary>Import wallet</summary>
          <form id="import-wallet-form">
            <label>Secret key, 12-word seed phrase, .scw or keystore JSON
              <textarea id="import-content" rows="3" required
                placeholder="64-char secret, 12-word phrase, .scw, or keystore JSON"></textarea>
            </label>
            <label>Passphrase (keystore or seed phrase)
              <input id="import-passphrase" type="password" autocomplete="off"
                     placeholder="Passphrase">
            </label>
            <label>Or choose a file
              <input id="import-file" type="file" accept=".scw,.json,.txt">
            </label>
            <button class="primary" type="submit">Import wallet</button>
            <div class="message" id="import-status"></div>
          </form>
        </details>
      </section>
      <section>
        <h2>Selected Address</h2>
        <div id="selection" class="selection empty">Click a node in the graph.</div>
      </section>
      <section class="grow">
        <h2>Addresses</h2>
        <div class="scroll address-scroll">
          <table>
            <thead><tr><th>Address</th><th class="right">Balance</th></tr></thead>
            <tbody id="addresses"></tbody>
          </table>
        </div>
      </section>
    </aside>
  </div>
  <div class="lower">
    <section>
      <h2>Latest Blocks</h2>
      <div class="scroll">
        <table>
          <thead><tr>
            <th>Height</th><th>Hash</th><th>Miner</th><th class="right">Txs</th>
            <th class="right">Difficulty</th><th>Time</th>
          </tr></thead>
          <tbody id="blocks"></tbody>
        </table>
      </div>
    </section>
    <div class="stack">
      <section>
        <h2>Mempool</h2>
        <div class="scroll">
          <table>
            <thead><tr>
              <th>Tx ID</th><th>From</th><th>To</th><th class="right">Amount</th>
              <th class="right">Fee (shittings)</th>
            </tr></thead>
            <tbody id="mempool"></tbody>
          </table>
        </div>
      </section>
      <section>
        <h2>Peers</h2>
        <table>
          <thead><tr><th>Host</th><th class="right">Port</th><th>Node ID</th></tr></thead>
          <tbody id="peers"></tbody>
        </table>
      </section>
    </div>
  </div>
  <footer id="footer"></footer>
</main>
<main id="explorer-view" hidden>
  <div class="explorer-search">
    <form id="explorer-search-form">
      <input id="explorer-search-input" autocomplete="off"
             placeholder="Search by block height, block hash, tx hash, or address">
      <button class="primary" type="submit">Search</button>
    </form>
    <div class="message" id="explorer-search-status"></div>
  </div>
  <div id="explorer-content"></div>
  <footer id="explorer-footer"></footer>
</main>
<script>
const SVG_NS = "http://www.w3.org/2000/svg";
const el = (id) => document.getElementById(id);
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[ch]));
const shortHash = (value, size = 10) => value ? `${value.slice(0, size)}...` : "-";
const shortAddr = (value, size = 12) => value ? `${value.slice(0, size)}...` : "-";
const fmtNum = (value, digits = 2) => Number(value || 0).toLocaleString(undefined, {
  maximumFractionDigits: digits
});
const SHITTINGS_PER_SC = 10000000;
const fmtShittings = (value) => `${fmtNum(value || 0, 0)} shittings`;
const fmtFee = (value) => `${fmtNum(value || 0, 0)} shittings (` +
  `${fmtNum(Number(value || 0) / SHITTINGS_PER_SC, 8)} SC)`;
const fmtTime = (ts) => {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleTimeString();
};
const card = (label, value) => `<div class="card"><div class="label">${esc(label)}</div>
  <div class="value">${esc(value)}</div></div>`;
const row = (cells) => `<tr>${cells.map((cell) =>
  `<td class="${cell.className || ""}">${cell.html}</td>`).join("")}</tr>`;
const span = (cls, title, shown) =>
  `<span class="${cls}" title="${esc(title)}">${esc(shown)}</span>`;

const graph = {
  nodes: new Map(),
  links: [],
  linkEls: [],
  labelEls: [],
  nodeEls: new Map(),
  selected: null,
  view: { x: 0, y: 0, k: 1 },
  drag: null,
  nodeDrag: null,
};
const clampGraphX = (value) => Math.max(55, Math.min(945, value));
const clampGraphY = (value) => Math.max(55, Math.min(565, value));
const state = {
  snapshot: null,
  balances: new Map(),
  wallets: new Set(),
};
const explorerState = {
  active: false,
  route: null,
  loading: false,
  requestId: 0,
};
const fmtAge = (ts) => {
  if (!ts) return "-";
  const delta = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (delta < 60) return `${delta}s ago`;
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86400) return `${Math.floor(delta / 3600)}h ago`;
  return `${Math.floor(delta / 86400)}d ago`;
};
const fmtDateTime = (ts) => ts ? new Date(ts * 1000).toLocaleString() : "-";
const blockLink = (id, text) =>
  `<a class="mono hash" data-link href="/explorer/block/${encodeURIComponent(id)}">` +
  `${esc(text ?? id)}</a>`;
const txLink = (id, text) =>
  `<a class="mono hash" data-link href="/explorer/tx/${encodeURIComponent(id)}" ` +
  `title="${esc(id)}">${esc(text ?? shortHash(id))}</a>`;
const addrLink = (address, text) => address
  ? `<a class="mono" data-link href="/explorer/address/${encodeURIComponent(address)}" ` +
    `title="${esc(address)}">${esc(text ?? shortAddr(address, 14))}</a>`
  : "-";
const statusBadge = (status) =>
  `<span class="badge ${esc(status)}">${esc(status)}</span>`;
const minerOrGenesis = (miner) => miner && miner !== "genesis"
  ? addrLink(miner)
  : `<span class="mono muted">${esc(miner || "-")}</span>`;
const ageCell = (ts) =>
  `<span title="${esc(fmtDateTime(ts))}">${esc(fmtAge(ts))}</span>`;
const txBlockLink = (tx) => tx.height !== null && tx.height !== undefined
  ? blockLink(tx.height, `#${tx.height}`)
  : "-";

function svgPoint(event) {
  const svg = el("graph");
  const matrix = svg.getScreenCTM();
  if (!matrix) return { x: 0, y: 0 };
  const point = svg.createSVGPoint();
  point.x = event.clientX;
  point.y = event.clientY;
  return point.matrixTransform(matrix.inverse());
}

function worldPoint(event) {
  const point = svgPoint(event);
  return {
    x: (point.x - graph.view.x) / graph.view.k,
    y: (point.y - graph.view.y) / graph.view.k,
  };
}

function applyView() {
  el("graph-viewport").setAttribute("transform",
    `translate(${graph.view.x} ${graph.view.y}) scale(${graph.view.k})`);
}

function updateGraphPositions() {
  graph.links.forEach((link, index) => {
    const source = graph.nodes.get(link.source);
    const target = graph.nodes.get(link.target);
    if (!source || !target) return;
    const dx = target.x - source.x;
    const dy = target.y - source.y;
    const dist = Math.hypot(dx, dy) || 1;
    const offset = ((index % 5) - 2) * 14;
    const cx = (source.x + target.x) / 2 - (dy / dist) * offset;
    const cy = (source.y + target.y) / 2 + (dx / dist) * offset;
    const path = graph.linkEls[index];
    if (path) {
      path.setAttribute("d",
        `M ${source.x} ${source.y} Q ${cx} ${cy} ${target.x} ${target.y}`);
    }
    const label = graph.labelEls[index];
    if (label) {
      label.setAttribute("x", source.x * 0.25 + cx * 0.5 + target.x * 0.25);
      label.setAttribute("y", source.y * 0.25 + cy * 0.5 + target.y * 0.25 - 5);
    }
  });
  graph.nodes.forEach((node) => {
    const refs = graph.nodeEls.get(node.address);
    if (refs) refs.group.setAttribute("transform", `translate(${node.x},${node.y})`);
  });
}

function simulate() {
  const nodes = [...graph.nodes.values()];
  const draggedAddress = graph.nodeDrag ? graph.nodeDrag.address : null;
  for (const node of nodes) {
    node.vx += (500 - node.x) * 0.0009;
    node.vy += (310 - node.y) * 0.0009;
  }
  for (let i = 0; i < nodes.length; i += 1) {
    for (let j = i + 1; j < nodes.length; j += 1) {
      const a = nodes[i];
      const b = nodes[j];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      let force = 9500 / (dist * dist);
      if (dist < 80) force += (80 - dist) * 0.035;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.vx -= fx;
      a.vy -= fy;
      b.vx += fx;
      b.vy += fy;
    }
  }
  for (const link of graph.links) {
    const a = graph.nodes.get(link.source);
    const b = graph.nodes.get(link.target);
    if (!a || !b || a === b) continue;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.hypot(dx, dy) || 1;
    const force = (dist - 190) * 0.004;
    const fx = (dx / dist) * force;
    const fy = (dy / dist) * force;
    a.vx += fx;
    a.vy += fy;
    b.vx -= fx;
    b.vy -= fy;
  }
  for (const node of nodes) {
    if (node.address === draggedAddress || node.pinned) {
      node.vx = 0;
      node.vy = 0;
      continue;
    }
    node.vx *= 0.88;
    node.vy *= 0.88;
    node.x = clampGraphX(node.x + node.vx);
    node.y = clampGraphY(node.y + node.vy);
  }
  updateGraphPositions();
  requestAnimationFrame(simulate);
}

function refreshNodeClasses() {
  graph.nodes.forEach((node, address) => {
    const refs = graph.nodeEls.get(address);
    if (!refs) return;
    const classes = ["node"];
    if (node.unlocked) classes.push("unlocked");
    if (node.miner) classes.push("miner");
    if (graph.selected === address) classes.push("selected");
    if (graph.nodeDrag && graph.nodeDrag.address === address) classes.push("dragging");
    refs.group.setAttribute("class", classes.join(" "));
  });
}

function selectAddress(address) {
  graph.selected = address;
  const recipient = el("recipient");
  if (address) recipient.value = address;
  refreshNodeClasses();
  renderSelection();
  renderAddressRows();
}

function renderGraphDom() {
  const linksLayer = el("graph-links");
  const labelsLayer = el("graph-labels");
  const nodesLayer = el("graph-nodes");
  linksLayer.replaceChildren();
  labelsLayer.replaceChildren();
  nodesLayer.replaceChildren();
  graph.linkEls = graph.links.map((link) => {
    const path = document.createElementNS(SVG_NS, "path");
    const cls = link.pending ? "pending" : "confirmed";
    path.setAttribute("class", `edge ${cls}`);
    path.setAttribute("marker-end", `url(#arrow-${cls})`);
    const title = document.createElementNS(SVG_NS, "title");
    title.textContent =
      `${cls} ${fmtNum(link.amount, 8)} SC | ${link.source} -> ${link.target}`;
    path.appendChild(title);
    linksLayer.appendChild(path);
    return path;
  });
  graph.labelEls = graph.links.map((link) => {
    const label = document.createElementNS(SVG_NS, "text");
    label.setAttribute("class", `edge-label ${link.pending ? "pending" : ""}`);
    label.textContent = fmtNum(link.amount, 2);
    labelsLayer.appendChild(label);
    return label;
  });
  graph.nodeEls = new Map();
  graph.nodes.forEach((node) => {
    const group = document.createElementNS(SVG_NS, "g");
    const glow = document.createElementNS(SVG_NS, "circle");
    glow.setAttribute("class", "node-glow");
    glow.setAttribute("r", node.radius + 7);
    const circle = document.createElementNS(SVG_NS, "circle");
    circle.setAttribute("class", "node-circle");
    circle.setAttribute("r", node.radius);
    const balanceText = document.createElementNS(SVG_NS, "text");
    balanceText.setAttribute("class", "node-balance");
    balanceText.setAttribute("text-anchor", "middle");
    balanceText.setAttribute("y", -node.radius - 8);
    balanceText.textContent = `${fmtNum(node.balance, 2)} SC`;
    const label = document.createElementNS(SVG_NS, "text");
    label.setAttribute("class", "node-label");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("y", node.radius + 16);
    label.textContent = shortAddr(node.address, 10);
    const title = document.createElementNS(SVG_NS, "title");
    title.textContent = `${node.address}\nbalance: ${fmtNum(node.balance, 8)} SC`;
    group.setAttribute("data-address", node.address);
    group.appendChild(title);
    group.appendChild(glow);
    group.appendChild(circle);
    group.appendChild(balanceText);
    group.appendChild(label);
    nodesLayer.appendChild(group);
    graph.nodeEls.set(node.address, { group, circle, glow, balanceText, label });
  });
  refreshNodeClasses();
  updateGraphPositions();
}

function buildGraph(data) {
  const active = new Map();
  const balanceMap = new Map(data.balances.map((item) => [item.address, item.balance]));
  const unlocked = new Set(data.wallets || []);
  const addNode = (address, isMiner = false) => {
    if (!address || address === "genesis") return;
    const existing = graph.nodes.get(address);
    if (active.has(address)) {
      if (isMiner) active.get(address).miner = true;
      return;
    }
    let x;
    let y;
    let vx = 0;
    let vy = 0;
    let pinned = false;
    if (existing) {
      ({ x, y, vx, vy, pinned } = existing);
    } else {
      const seed = [...address].reduce((total, ch) => total + ch.charCodeAt(0), 0);
      const angle = (seed % 360) * Math.PI / 180;
      const ring = 150 + (seed % 90);
      x = 500 + Math.cos(angle) * ring;
      y = 310 + Math.sin(angle) * ring * 0.72;
    }
    const balance = balanceMap.get(address) ?? 0;
    active.set(address, {
      address,
      balance,
      unlocked: unlocked.has(address),
      miner: isMiner,
      x,
      y,
      vx,
      vy,
      pinned,
      radius: Math.min(30, 11 + Math.sqrt(Math.max(balance, 0)) * 0.65),
    });
  };
  data.balances.forEach((item) => addNode(item.address));
  (data.wallets || []).forEach((address) => addNode(address));
  const links = [];
  data.blocks.forEach((block) => {
    if (block.height > 0 && block.miner) addNode(block.miner, true);
    (block.transactions || []).forEach((tx) => {
      addNode(tx.sender);
      addNode(tx.receiver);
      if (tx.sender !== tx.receiver) {
        links.push({
          source: tx.sender,
          target: tx.receiver,
          amount: tx.amount,
          pending: false,
          tx_id: tx.tx_id,
        });
      }
    });
  });
  data.mempool.forEach((tx) => {
    addNode(tx.sender);
    addNode(tx.receiver);
    if (tx.sender !== tx.receiver) {
      links.push({
        source: tx.sender,
        target: tx.receiver,
        amount: tx.amount,
        pending: true,
        tx_id: tx.tx_id,
      });
    }
  });
  active.forEach((node) => {
    node.balance = balanceMap.get(node.address) ?? 0;
    node.unlocked = unlocked.has(node.address);
    node.radius = Math.min(30, 11 + Math.sqrt(Math.max(node.balance, 0)) * 0.65);
  });
  graph.nodes = active;
  graph.links = links;
  if (graph.selected && !active.has(graph.selected)) graph.selected = null;
  renderGraphDom();
}

function renderSelection() {
  const box = el("selection");
  const address = graph.selected;
  if (!address || !graph.nodes.has(address)) {
    box.className = "selection empty";
    box.textContent = "Click a node in the graph.";
    return;
  }
  const node = graph.nodes.get(address);
  const badges = [];
  if (node.unlocked) badges.push('<span class="badge unlocked">wallet loaded</span>');
  if (node.miner) badges.push('<span class="badge miner">miner</span>');
  box.className = "selection";
  box.innerHTML = `
    <div class="address-full mono">${esc(address)}</div>
    <div class="selection-row">
      <span class="muted">Balance</span>
      <strong>${fmtNum(node.balance, 8)} SC</strong>
    </div>
    <div>${badges.join(" ")}</div>`;
  box.innerHTML = box.innerHTML.trim();
}

function renderAddressRows() {
  const rows = [...graph.nodes.values()].sort((a, b) => b.balance - a.balance);
  el("addresses").innerHTML = rows.length ? rows.map((node) => {
    const selected = graph.selected === node.address ? "selected-row" : "";
    const badge = node.unlocked ? '<span class="mini-badge">wallet</span>' : "";
    return `<tr class="address-row ${selected}" data-address="${esc(node.address)}">
      <td>${span("mono hash", node.address, shortAddr(node.address, 16))}${badge}</td>
      <td class="right">${fmtNum(node.balance, 4)}</td>
    </tr>`;
  }).join("") : '<tr><td colspan="2" class="empty">No addresses yet</td></tr>';
}

function updateSidebar(data) {
  state.snapshot = data;
  state.balances = new Map(data.balances.map((item) => [item.address, item.balance]));
  state.wallets = new Set(data.wallets || []);
  const senders = [...state.wallets].sort(
    (a, b) => (state.balances.get(b) || 0) - (state.balances.get(a) || 0)
  );
  const senderEl = el("sender");
  const previous = senderEl.value;
  senderEl.innerHTML = senders.length ? senders.map((address) => {
    const balance = state.balances.get(address) || 0;
    return `<option value="${esc(address)}">${esc(shortAddr(address, 18))} ` +
      `(${fmtNum(balance, 2)} SC)</option>`;
  }).join("") : '<option value="">No wallet loaded</option>';
  if (senders.includes(previous)) senderEl.value = previous;
  el("address-list").innerHTML = [...graph.nodes.keys()].map(
    (address) => `<option value="${esc(address)}"></option>`
  ).join("");
  renderAddressRows();
  renderSelection();
}

function setOffline(message) {
  el("status").className = "pill offline";
  el("status").textContent = "OFFLINE";
  el("subtitle").textContent = message;
  el("cards").innerHTML = card("Node", "offline");
  el("graph-empty").hidden = false;
  el("graph-empty").textContent = `Node offline: ${message}`;
}

function renderTables(data) {
  const info = data.info || {};
  el("status").className = "pill online";
  el("status").textContent = "ONLINE";
  if (!explorerState.active) {
    el("subtitle").textContent =
      `Node ${String(info.node_id || "").slice(0, 16)} | ` +
      `Protocol v${info.protocol_version ?? "?"}`;
  }
  el("graph-empty").hidden = true;
  el("cards").innerHTML = [
    card("Block Height", fmtNum(info.height, 0)),
    card("Difficulty", fmtNum(info.difficulty)),
    card("Network Hashrate", `${fmtNum((info.estimated_hashrate || 0) / 1e6)} MH/s`),
    card("Target Block Time", `${fmtNum(info.target_block_time, 0)} s`),
    card("Mempool Txs", fmtNum(info.mempool_count, 0)),
    card("Peers", fmtNum(data.peers.length, 0)),
    card("Block Reward", fmtNum(info.block_reward)),
    card("Total Supply", fmtNum(info.total_supply)),
  ].join("");

  el("blocks").innerHTML = data.blocks.length ? data.blocks.map((b) => row([
    { html: blockLink(b.height, fmtNum(b.height, 0)) },
    { html: blockLink(b.hash, shortHash(b.hash)) },
    { html: minerOrGenesis(b.miner) },
    { html: fmtNum(b.tx_count, 0), className: "right" },
    { html: fmtNum(b.difficulty), className: "right" },
    { html: fmtTime(b.timestamp), className: "muted" },
  ])).join("") : '<tr><td colspan="6" class="empty">No blocks yet</td></tr>';

  el("mempool").innerHTML = data.mempool.length ? data.mempool.map((tx) => row([
    { html: txLink(tx.tx_id) },
    { html: addrLink(tx.sender) },
    { html: addrLink(tx.receiver) },
    { html: fmtNum(tx.amount, 8), className: "right" },
    { html: span("mono", fmtFee(tx.fee_shittings), fmtNum(tx.fee_shittings || 0, 0)),
      className: "right" },
  ])).join("") : '<tr><td colspan="5" class="empty">Mempool is empty</td></tr>';

  el("peers").innerHTML = data.peers.length ? data.peers.map((p) => row([
    { html: `<span class="mono">${esc(p.host)}</span>` },
    { html: fmtNum(p.port, 0), className: "right" },
    { html: span("mono muted", p.node_id || "-", p.node_id ? shortHash(p.node_id) : "-") },
  ])).join("") : '<tr><td colspan="3" class="empty">No peers discovered</td></tr>';
  el("footer").textContent = `Updated ${new Date(data.fetched_at * 1000).toLocaleTimeString()}`;
}

async function refresh() {
  try {
    const response = await fetch("/api/network", { cache: "no-store" });
    const data = await response.json();
    if (!data.online) {
      setOffline(data.error || "Node unreachable");
      return;
    }
    renderTables(data);
    buildGraph(data);
    updateSidebar(data);
  } catch (error) {
    setOffline(String(error));
  }
}

el("addresses").addEventListener("click", (event) => {
  const rowEl = event.target.closest("tr[data-address]");
  if (rowEl) selectAddress(rowEl.dataset.address);
});

el("reset-view").addEventListener("click", () => {
  graph.view = { x: 0, y: 0, k: 1 };
  applyView();
});

const svg = el("graph");
svg.addEventListener("pointerdown", (event) => {
  const nodeEl = event.target.closest ? event.target.closest(".node") : null;
  if (nodeEl) {
    const address = nodeEl.getAttribute("data-address");
    const node = address ? graph.nodes.get(address) : null;
    if (!node) return;
    const point = worldPoint(event);
    graph.nodeDrag = {
      address,
      offsetX: node.x - point.x,
      offsetY: node.y - point.y,
      startX: event.clientX,
      startY: event.clientY,
      moved: false,
    };
    node.vx = 0;
    node.vy = 0;
    svg.classList.add("node-dragging");
    refreshNodeClasses();
    svg.setPointerCapture(event.pointerId);
    event.preventDefault();
    return;
  }
  graph.drag = { start: svgPoint(event), x: graph.view.x, y: graph.view.y };
  svg.setPointerCapture(event.pointerId);
});
svg.addEventListener("pointermove", (event) => {
  if (graph.nodeDrag) {
    const drag = graph.nodeDrag;
    if (Math.hypot(event.clientX - drag.startX, event.clientY - drag.startY) > 3) {
      drag.moved = true;
    }
    const node = graph.nodes.get(drag.address);
    if (node) {
      const point = worldPoint(event);
      node.x = clampGraphX(point.x + drag.offsetX);
      node.y = clampGraphY(point.y + drag.offsetY);
      node.vx = 0;
      node.vy = 0;
      updateGraphPositions();
    }
    return;
  }
  if (!graph.drag) return;
  const point = svgPoint(event);
  graph.view.x = graph.drag.x + (point.x - graph.drag.start.x);
  graph.view.y = graph.drag.y + (point.y - graph.drag.start.y);
  applyView();
});
function finishPointer(event, cancelled) {
  if (graph.nodeDrag) {
    const drag = graph.nodeDrag;
    graph.nodeDrag = null;
    svg.classList.remove("node-dragging");
    const node = graph.nodes.get(drag.address);
    if (!cancelled && drag.moved && node) node.pinned = true;
    refreshNodeClasses();
    if (!cancelled && !drag.moved) selectAddress(drag.address);
  } else if (graph.drag) {
    graph.drag = null;
  } else {
    return;
  }
  if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId);
}
svg.addEventListener("pointerup", (event) => finishPointer(event, false));
svg.addEventListener("pointercancel", (event) => finishPointer(event, true));
svg.addEventListener("wheel", (event) => {
  event.preventDefault();
  const point = svgPoint(event);
  const factor = event.deltaY < 0 ? 1.12 : 1 / 1.12;
  const nextK = Math.max(0.35, Math.min(3, graph.view.k * factor));
  const ratio = nextK / graph.view.k;
  graph.view.x = point.x - (point.x - graph.view.x) * ratio;
  graph.view.y = point.y - (point.y - graph.view.y) * ratio;
  graph.view.k = nextK;
  applyView();
}, { passive: false });

el("send-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const status = el("send-status");
  const sender = el("sender").value;
  const recipient = el("recipient").value.trim();
  const amount = Number(el("amount").value);
  const feeShittings = Number(el("fee-shittings").value || "0");
  if (!sender) {
    status.className = "message error";
    status.textContent = "No wallet loaded. Load a .scw file or generate an address.";
    return;
  }
  if (!Number.isInteger(feeShittings) || feeShittings < 0) {
    status.className = "message error";
    status.textContent = "Priority fee must be a non-negative whole number of shittings.";
    return;
  }
  status.className = "message";
  status.textContent = "Signing and submitting transaction...";
  try {
    const response = await fetch("/api/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sender, recipient, amount, fee_shittings: feeShittings }),
    });
    const result = await response.json();
    if (!response.ok || !result.accepted) {
      throw new Error(result.error || "Transaction failed");
    }
    status.className = "message success";
    status.textContent = `Accepted ${result.tx_id.slice(0, 16)}...` +
      (feeShittings ? ` | fee ${fmtFee(feeShittings)}` : "");
    el("amount").value = "";
    el("fee-shittings").value = "0";
    refresh();
  } catch (error) {
    status.className = "message error";
    status.textContent = String(error.message || error);
  }
});

el("generate-wallet").addEventListener("click", async () => {
  const box = el("wallet-result");
  box.className = "message";
  box.textContent = "Generating...";
  try {
    const response = await fetch("/api/wallets", { method: "POST" });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Could not generate wallet");
    box.className = "message success";
    const saved = result.persisted
      ? `Saved to ${result.filename}`
      : "Loaded in memory for this app session.";
    const mnemonicBlock = result.mnemonic
      ? `<div class="secret">12-word seed phrase <code>${esc(result.mnemonic)}</code></div>`
      : "";
    box.innerHTML =
      `New address: <span class="mono">${esc(result.address)}</span>` +
      `<div><a data-link href="/explorer/address/${encodeURIComponent(result.address)}">` +
      "Open wallet page</a></div>" +
      mnemonicBlock +
      `<div class="secret">Secret <code>${esc(result.secret)}</code></div>` +
      `<div class="muted">${esc(saved)}</div>`;
    refresh();
    refreshWallets();
  } catch (error) {
    box.className = "message error";
    box.textContent = String(error.message || error);
  }
});

el("import-file").addEventListener("change", async (event) => {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  el("import-content").value = await file.text();
});

el("import-wallet-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const status = el("import-status");
  const content = el("import-content").value.trim();
  const passphrase = el("import-passphrase").value;
  if (!content) {
    status.className = "message error";
    status.textContent = "Paste a secret, .scw content, or keystore JSON.";
    return;
  }
  status.className = "message";
  status.textContent = "Importing wallet...";
  try {
    const payload = passphrase ? { content, passphrase } : { content };
    const response = await fetch("/api/wallets/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Import failed");
    status.className = "message success";
    const saved = result.persisted ? ` saved to ${esc(result.filename)}` : " (memory only)";
    status.innerHTML =
      `Imported <span class="mono">${esc(shortAddr(result.address, 20))}</span>${saved} ` +
      `<a data-link href="/explorer/address/${encodeURIComponent(result.address)}">View</a>`;
    el("import-content").value = "";
    el("import-passphrase").value = "";
    el("import-file").value = "";
    refreshWallets();
    refresh();
  } catch (error) {
    status.className = "message error";
    status.textContent = String(error.message || error);
  }
});

async function refreshWallets() {
  const listEl = el("wallet-list");
  if (!listEl) return;
  try {
    const response = await fetch("/api/wallets", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not load wallets");
    const wallets = data.wallets || [];
    listEl.innerHTML = wallets.length ? wallets.map((w) => `
      <div class="wallet-item">
        <div class="wallet-address mono" title="${esc(w.address)}">
          ${esc(shortAddr(w.address, 22))}
        </div>
        <div class="wallet-meta">
          ${w.persisted ? `Saved: ${esc(w.filename)}` : "Memory only"}
        </div>
        <div class="wallet-actions-row">
          <a class="mini-link" data-link
             href="/explorer/address/${encodeURIComponent(w.address)}">Explorer</a>
          <a class="mini-link"
             href="/api/wallets/${encodeURIComponent(w.address)}/export"
             download="${esc(w.address)}.scw">Download .scw</a>
          <button class="ghost btn mini" type="button"
                  data-export-keystore="${esc(w.address)}">Encrypted export</button>
        </div>
      </div>`).join("") : '<div class="empty">No wallets loaded yet.</div>';
  } catch (error) {
    listEl.innerHTML = `<div class="message error">${esc(error.message || error)}</div>`;
  }
}

async function exportEncryptedKeystore(address) {
  const status = document.getElementById("address-wallet-message") || el("wallet-result");
  const passphrase = window.prompt(
    `Passphrase for encrypted keystore (${shortAddr(address, 16)}):`
  );
  if (!passphrase) return;
  if (status) {
    status.className = "message";
    status.textContent = "Encrypting keystore...";
  }
  try {
    const response = await fetch("/api/wallets/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address, passphrase }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Export failed");
    const blob = new Blob([JSON.stringify(result.keystore, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = result.filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    if (status) {
      status.className = "message success";
      status.textContent = `Exported encrypted keystore ${result.filename}`;
    }
  } catch (error) {
    if (status) {
      status.className = "message error";
      status.textContent = String(error.message || error);
    }
  }
}

function renderExplorerOverview(data) {
  const stats = data.stats || {};
  const blocks = data.blocks || [];
  const txs = data.transactions || [];
  const pending = data.pending_transactions || [];
  const accounts = data.accounts || [];
  const latestAge = stats.latest_block_timestamp
    ? fmtAge(stats.latest_block_timestamp) : "-";
  el("explorer-content").innerHTML = `
    <div class="cards">
      ${card("Chain Height", fmtNum(stats.height, 0))}
      ${card("Latest Block Age", latestAge)}
      ${card("Difficulty", fmtNum(stats.difficulty))}
      ${card("Network Hashrate", `${fmtNum((stats.estimated_hashrate || 0) / 1e6)} MH/s`)}
      ${card("Transactions", fmtNum(stats.total_transactions, 0))}
      ${card("Mempool Txs", fmtNum(stats.mempool_count, 0))}
      ${card("Block Reward", fmtNum(stats.block_reward))}
      ${card("Total Supply", fmtNum(stats.total_supply))}
    </div>
    <div class="explorer-grid">
      <section>
        <div class="panel-head"><h2>Latest Blocks</h2><span class="muted">Live</span></div>
        <div class="scroll">
          <table>
            <thead><tr><th>Height</th><th>Hash</th><th>Age</th><th>Miner</th>
              <th class="right">Txs</th><th class="right">Difficulty</th></tr></thead>
            <tbody>${blocks.length ? blocks.map((b) => row([
              { html: blockLink(b.height, fmtNum(b.height, 0)) },
              { html: blockLink(b.hash, shortHash(b.hash)) },
              { html: ageCell(b.timestamp), className: "muted" },
              { html: minerOrGenesis(b.miner) },
              { html: blockLink(b.height, fmtNum(b.tx_count, 0)), className: "right" },
              { html: fmtNum(b.difficulty), className: "right" },
            ])).join("") : '<tr><td colspan="6" class="empty">No blocks yet</td></tr>'}</tbody>
          </table>
        </div>
      </section>
      <section>
        <div class="panel-head"><h2>Latest Transactions</h2>
          <span class="muted">Confirmed</span></div>
        <div class="scroll">
          <table>
            <thead><tr><th>Tx Hash</th><th>Block</th><th>Age</th><th>From</th><th>To</th>
              <th class="right">Amount</th><th class="right">Fee</th></tr></thead>
            <tbody>${txs.length ? txs.map((tx) => row([
              { html: txLink(tx.tx_id) },
              { html: txBlockLink(tx) },
              { html: ageCell(tx.timestamp), className: "muted" },
              { html: addrLink(tx.sender) },
              { html: addrLink(tx.receiver) },
              { html: `${fmtNum(tx.amount, 8)} SC`, className: "right" },
              { html: tx.fee_shittings
                ? span("mono", fmtFee(tx.fee_shittings), fmtShittings(tx.fee_shittings))
                : '<span class="muted">0</span>', className: "right" },
            ])).join("")
              : '<tr><td colspan="7" class="empty">No confirmed transactions yet</td></tr>'}</tbody>
          </table>
        </div>
      </section>
    </div>
    <div class="explorer-grid">
      <section>
        <div class="panel-head"><h2>Pending Transactions</h2>
          <span class="muted">${pending.length} pending</span></div>
        <div class="scroll">
          <table>
            <thead><tr><th>Tx Hash</th><th>From</th><th>To</th>
              <th class="right">Amount</th><th class="right">Fee (shittings)</th></tr></thead>
            <tbody>${pending.length ? pending.map((tx) => row([
              { html: txLink(tx.tx_id) },
              { html: addrLink(tx.sender) },
              { html: addrLink(tx.receiver) },
              { html: `${fmtNum(tx.amount, 8)} SC`, className: "right" },
              { html: fmtNum(tx.fee_shittings || 0, 0), className: "right" },
            ])).join("") : '<tr><td colspan="5" class="empty">Mempool is empty</td></tr>'}</tbody>
          </table>
        </div>
      </section>
      <section>
        <h2>Top Accounts</h2>
        <div class="scroll">
          <table>
            <thead><tr><th>Address</th><th class="right">Balance</th></tr></thead>
            <tbody>${accounts.length ? accounts.map((a) => row([
              { html: addrLink(a.address, shortAddr(a.address, 24)) },
              { html: `${fmtNum(a.balance, 4)} SC`, className: "right" },
            ])).join("") : '<tr><td colspan="2" class="empty">No accounts yet</td></tr>'}</tbody>
          </table>
        </div>
      </section>
    </div>`;
  el("explorer-footer").textContent =
    `Updated ${new Date((data.fetched_at || Date.now() / 1000) * 1000).toLocaleTimeString()}` +
    ` | Chain height ${fmtNum(stats.height, 0)}`;
}

function renderExplorerBlock(data) {
  const b = data.block;
  const txs = b.transactions || [];
  const previous = b.previous_height !== null && b.previous_height !== undefined
    ? blockLink(b.previous_height, `#${b.previous_height} (${shortHash(b.previous_hash)})`)
    : `<span class="mono">${esc(b.previous_hash)}</span>`;
  const next = b.next_hash
    ? blockLink(b.next_height, `#${b.next_height} (${shortHash(b.next_hash)})`)
    : '<span class="muted">Latest block</span>';
  const txRows = txs.length ? txs.map((tx) => `
    <tr class="clickable-row" data-href="/explorer/tx/${encodeURIComponent(tx.tx_id)}">
      <td>${txLink(tx.tx_id)}</td>
      <td>${addrLink(tx.sender)}</td>
      <td>${addrLink(tx.receiver)}</td>
      <td class="right">${fmtNum(tx.amount, 8)} SC</td>
      <td class="right">${fmtNum(tx.fee_shittings || 0, 0)}</td>
    </tr>`).join("")
    : '<tr><td colspan="5" class="empty">This block has no transactions</td></tr>';
  el("explorer-content").innerHTML = `
    <div class="breadcrumb"><a data-link href="/explorer">Explorer</a> / Block #${b.height}</div>
    <h2 class="explorer-title">Block #${fmtNum(b.height, 0)}</h2>
    <div class="cards">
      ${card("Height", fmtNum(b.height, 0))}
      ${card("Timestamp", fmtDateTime(b.timestamp))}
      ${card("Age", fmtAge(b.timestamp))}
      ${card("Confirmations", fmtNum(b.confirmations, 0))}
      ${card("Transactions", fmtNum(b.tx_count, 0))}
      ${card("Difficulty", fmtNum(b.difficulty))}
      ${card("Nonce", fmtNum(b.nonce, 0))}
      ${card("Reward", `${fmtNum(b.block_reward)} SC`)}
      ${card("Total Fees", fmtFee(b.total_fees_shittings))}
    </div>
    <section class="explorer-section">
      <h2>Block Details</h2>
      <table class="detail-table">
        <tbody>
          <tr><td>Hash</td><td class="mono mono-wrap">${esc(b.hash)}</td></tr>
          <tr><td>Previous Hash</td><td class="mono mono-wrap">${previous}</td></tr>
          <tr><td>Next Hash</td><td class="mono mono-wrap">${next}</td></tr>
          <tr><td>Merkle Root</td><td class="mono mono-wrap">${esc(b.merkle_root)}</td></tr>
          <tr><td>Miner</td><td>${minerOrGenesis(b.miner)}</td></tr>
          <tr><td>Timestamp</td><td>${esc(fmtDateTime(b.timestamp))}
            <span class="muted">(${esc(fmtAge(b.timestamp))})</span></td></tr>
          <tr><td>Target</td><td class="mono mono-wrap">${esc(b.target)}</td></tr>
          <tr><td>Size</td><td>${fmtNum(b.size, 0)} bytes</td></tr>
        </tbody>
      </table>
    </section>
    <section class="explorer-section">
      <div class="panel-head"><h2>Transactions (${txs.length})</h2></div>
      <div class="scroll">
        <table>
          <thead><tr><th>Tx Hash</th><th>From</th><th>To</th>
            <th class="right">Amount</th><th class="right">Fee (shittings)</th></tr></thead>
          <tbody>${txRows}</tbody>
        </table>
      </div>
    </section>`;
  el("explorer-footer").textContent =
    `Block #${b.height} | Chain height ${fmtNum(data.chain_height, 0)}`;
}

function renderExplorerTx(data) {
  const tx = data.transaction;
  const confirmed = tx.status === "confirmed";
  const blockCell = confirmed && tx.height !== null && tx.height !== undefined
    ? `${blockLink(tx.height, `#${tx.height}`)}
       <span class="muted mono">(${shortHash(tx.block_hash)})</span>`
    : '<span class="badge pending">pending</span>';
  el("explorer-content").innerHTML = `
    <div class="breadcrumb"><a data-link href="/explorer">Explorer</a> / Transaction</div>
    <h2 class="explorer-title">Transaction ${statusBadge(tx.status)}</h2>
    <div class="cards">
      ${card("Status", confirmed ? "Confirmed" : "Pending")}
      ${card("Amount", `${fmtNum(tx.amount, 8)} SC`)}
      ${card("Priority Fee", fmtFee(tx.fee_shittings))}
      ${card("Block", confirmed ? `#${tx.height}` : "Pending")}
      ${card("Confirmations", fmtNum(tx.confirmations, 0))}
      ${card("Timestamp", fmtDateTime(tx.timestamp))}
      ${card("Age", fmtAge(tx.timestamp))}
    </div>
    <section class="explorer-section">
      <h2>Transaction Details</h2>
      <table class="detail-table">
        <tbody>
          <tr><td>Transaction ID</td><td class="mono mono-wrap">${esc(tx.tx_id)}</td></tr>
          <tr><td>Status</td><td>${statusBadge(tx.status)}
            ${confirmed ? "" : '<span class="muted">Waiting in mempool</span>'}</td></tr>
          <tr><td>From</td><td class="mono-wrap">${addrLink(tx.sender, tx.sender)}</td></tr>
          <tr><td>To</td><td class="mono-wrap">${addrLink(tx.receiver, tx.receiver)}</td></tr>
          <tr><td>Amount</td><td>${fmtNum(tx.amount, 8)} SC</td></tr>
          <tr><td>Priority Fee</td><td>${fmtFee(tx.fee_shittings)}</td></tr>
          <tr><td>Block</td><td>${blockCell}</td></tr>
          <tr><td>Timestamp</td><td>${esc(fmtDateTime(tx.timestamp))}</td></tr>
          <tr><td>Confirmations</td><td>${fmtNum(tx.confirmations, 0)}</td></tr>
        </tbody>
      </table>
    </section>`;
  el("explorer-footer").textContent =
    `Transaction ${shortHash(tx.tx_id)} | Chain height ${fmtNum(data.chain_height, 0)}`;
}

function renderExplorerAddress(data) {
  const address = data.address;
  const txs = data.transactions || [];
  const blocksMined = data.blocks_mined || [];
  const txRows = txs.length ? txs.map((tx) => {
    const blockCell = tx.height !== null && tx.height !== undefined
      ? blockLink(tx.height, `#${tx.height}`)
      : '<span class="badge pending">pending</span>';
    const dirBadge = tx.direction
      ? `<span class="badge ${esc(tx.direction)}">${esc(tx.direction)}</span>`
      : "";
    return row([
      { html: statusBadge(tx.status) + " " + dirBadge },
      { html: txLink(tx.tx_id) },
      { html: blockCell },
      { html: ageCell(tx.timestamp), className: "muted" },
      { html: addrLink(tx.sender) },
      { html: addrLink(tx.receiver) },
      { html: `${fmtNum(tx.amount, 8)} SC`, className: "right" },
      { html: `${fmtNum(tx.fee_shittings || 0, 0)}`, className: "right" },
    ]);
  }).join("") : '<tr><td colspan="8" class="empty">No transactions for this address yet</td></tr>';
  const minedRows = blocksMined.length ? blocksMined.map((b) => row([
    { html: blockLink(b.height, `#${b.height}`) },
    { html: blockLink(b.hash, shortHash(b.hash)) },
    { html: ageCell(b.timestamp), className: "muted" },
    { html: fmtNum(b.tx_count, 0), className: "right" },
    { html: `${fmtNum(b.reward)} SC`, className: "right" },
    { html: fmtShittings(b.fees_shittings || 0), className: "right" },
  ])).join("") : '<tr><td colspan="6" class="empty">No blocks mined by this address</td></tr>';
  const walletActions = data.loaded ? `
    <section class="explorer-section">
      <div class="panel-head"><h2>Wallet Actions</h2>
        <span class="badge unlocked">loaded signing wallet</span></div>
      <div class="actions-row">
        <a class="btn primary"
           href="/api/wallets/${encodeURIComponent(address)}/export"
           download="${esc(address)}.scw">Download .scw</a>
        <button class="ghost btn" type="button"
                data-export-keystore="${esc(address)}">Export encrypted keystore</button>
      </div>
      <div class="message" id="address-wallet-message"></div>
    </section>` : `
    <section class="explorer-section">
      <div class="panel-head"><h2>Wallet</h2><span class="badge">not loaded</span></div>
      <div class="muted">This address is not loaded as a signing wallet.
        Generate or import one from the <a data-link href="/">Network</a> tab.</div>
    </section>`;
  el("explorer-content").innerHTML = `
    <div class="breadcrumb"><a data-link href="/explorer">Explorer</a> /
      ${data.loaded ? "Wallet" : "Address"}</div>
    <h2 class="explorer-title">${data.loaded ? "Wallet" : "Address"}</h2>
    <div class="mono-wrap address-heading">${esc(address)}</div>
    <div class="cards">
      ${card("Balance", `${fmtNum(data.balance, 8)} SC`)}
      ${card("Available", `${fmtNum(data.available, 8)} SC`)}
      ${card("Pending In", `${fmtNum(data.pending_in, 8)} SC`)}
      ${card("Pending Out", `${fmtNum(data.pending_out, 8)} SC`)}
      ${card("Pending Fees", fmtFee(data.pending_fees_shittings))}
      ${card("Total Received", `${fmtNum(data.total_received, 8)} SC`)}
      ${card("Total Sent", `${fmtNum(data.total_sent, 8)} SC`)}
      ${card("Total Fees", `${fmtNum(data.total_fees, 8)} SC`)}
      ${card("Fees Earned", `${fmtNum(data.fees_earned, 8)} SC`)}
      ${card("Transactions", fmtNum(data.tx_count, 0))}
      ${card("Blocks Mined", fmtNum(data.blocks_mined_count, 0))}
    </div>
    ${walletActions}
    <section class="explorer-section">
      <div class="panel-head"><h2>Transactions (${txs.length})</h2></div>
      <div class="scroll">
        <table>
          <thead><tr><th>Status</th><th>Tx Hash</th><th>Block</th><th>Age</th>
            <th>From</th><th>To</th><th class="right">Amount</th>
            <th class="right">Fee (shittings)</th></tr></thead>
          <tbody>${txRows}</tbody>
        </table>
      </div>
    </section>
    <section class="explorer-section">
      <div class="panel-head"><h2>Blocks Mined (${blocksMined.length})</h2>
        <span class="muted">Rewards: ${fmtNum(data.mining_rewards)} SC</span></div>
      <div class="scroll">
        <table>
          <thead><tr><th>Height</th><th>Hash</th><th>Age</th>
            <th class="right">Txs</th><th class="right">Reward</th>
            <th class="right">Fees</th></tr></thead>
          <tbody>${minedRows}</tbody>
        </table>
      </div>
    </section>`;
  el("explorer-footer").textContent =
    `Address ${shortAddr(address, 20)} | ` +
    `Updated ${new Date((data.fetched_at || Date.now() / 1000) * 1000).toLocaleTimeString()}`;
}

function setExplorerOnline(data) {
  el("status").className = "pill online";
  el("status").textContent = "ONLINE";
  if (explorerState.active) {
    const height = data.chain_height ?? (data.info && data.info.height);
    el("subtitle").textContent = "Live explorer" +
      (height !== undefined && height !== null ? ` | Chain height ${fmtNum(height, 0)}` : "");
  }
}

function setExplorerOffline(message) {
  el("status").className = "pill offline";
  el("status").textContent = "OFFLINE";
  if (explorerState.active) el("subtitle").textContent = `Explorer: ${message}`;
}

async function loadExplorerRoute(showLoading, force) {
  const route = explorerState.route;
  if (!route || !explorerState.active) return;
  if (explorerState.loading && !force) return;
  explorerState.loading = true;
  const requestId = ++explorerState.requestId;
  const content = el("explorer-content");
  if (showLoading) content.innerHTML = '<div class="empty">Loading explorer data...</div>';
  try {
    let url = "/api/explorer";
    if (route.kind === "block") url = `/api/explorer/block/${encodeURIComponent(route.id)}`;
    else if (route.kind === "tx") url = `/api/explorer/tx/${encodeURIComponent(route.id)}`;
    else if (route.kind === "address") {
      url = `/api/explorer/address/${encodeURIComponent(route.id)}`;
    }
    const response = await fetch(url, { cache: "no-store" });
    const data = await response.json();
    if (requestId !== explorerState.requestId || route !== explorerState.route) return;
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
    if (data.online === false) throw new Error(data.error || "Node unreachable");
    setExplorerOnline(data);
    if (route.kind === "overview") renderExplorerOverview(data);
    else if (route.kind === "block") renderExplorerBlock(data);
    else if (route.kind === "tx") renderExplorerTx(data);
    else renderExplorerAddress(data);
  } catch (error) {
    if (requestId !== explorerState.requestId || route !== explorerState.route) return;
    const message = String(error.message || error);
    setExplorerOffline(message);
    content.innerHTML = `<section><h2>Explorer</h2>
      <div class="message error">${esc(message)}</div></section>`;
  } finally {
    if (requestId === explorerState.requestId) explorerState.loading = false;
  }
}

function parseExplorerRoute(pathname) {
  const path = pathname.replace(/\/+$/, "") || "/";
  if (path === "/") return { view: "dashboard" };
  if (path === "/explorer") return { view: "explorer", kind: "overview" };
  const parts = path.split("/").filter(Boolean);
  if (parts.length === 3 && parts[0] === "explorer" &&
      ["block", "tx", "address"].includes(parts[1])) {
    return {
      view: "explorer",
      kind: parts[1],
      id: decodeURIComponent(parts[2]),
    };
  }
  return { view: "notfound" };
}

function handleLocation() {
  const route = parseExplorerRoute(window.location.pathname);
  if (route.view !== "explorer") {
    explorerState.active = false;
    explorerState.route = null;
    el("dashboard-view").hidden = false;
    el("explorer-view").hidden = true;
    el("reset-view").hidden = false;
    el("tab-network").classList.add("active");
    el("tab-explorer").classList.remove("active");
    refresh();
    return;
  }
  explorerState.active = true;
  explorerState.route = route;
  el("dashboard-view").hidden = true;
  el("explorer-view").hidden = false;
  el("reset-view").hidden = true;
  el("tab-network").classList.remove("active");
  el("tab-explorer").classList.add("active");
  const searchStatus = el("explorer-search-status");
  searchStatus.className = "message";
  searchStatus.textContent = "";
  loadExplorerRoute(true, true);
}

function navigate(path) {
  if (path === window.location.pathname) {
    handleLocation();
    return;
  }
  history.pushState({}, "", path);
  handleLocation();
}

window.addEventListener("popstate", handleLocation);

document.addEventListener("click", (event) => {
  if (event.defaultPrevented) return;
  const link = event.target.closest ? event.target.closest("a[data-link]") : null;
  if (link) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    navigate(link.getAttribute("href"));
    return;
  }
  const exportButton = event.target.closest
    ? event.target.closest("[data-export-keystore]") : null;
  if (exportButton) {
    exportEncryptedKeystore(exportButton.dataset.exportKeystore);
    return;
  }
  const rowEl = event.target.closest ? event.target.closest("tr[data-href]") : null;
  if (rowEl && !(event.target.closest && event.target.closest("a,button"))) {
    navigate(rowEl.dataset.href);
  }
});

el("explorer-search-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const q = el("explorer-search-input").value.trim();
  const status = el("explorer-search-status");
  if (!q) {
    status.className = "message error";
    status.textContent = "Enter a block, transaction, or address to search.";
    return;
  }
  status.className = "message";
  status.textContent = "Searching...";
  try {
    const response = await fetch(`/api/search?q=${encodeURIComponent(q)}`, {
      cache: "no-store",
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Search failed");
    if (!result.found) {
      status.className = "message error";
      status.textContent = `No results for ${q}`;
      return;
    }
    status.className = "message success";
    status.textContent = `Found ${result.kind}: ${result.label || q}`;
    navigate(result.url);
  } catch (error) {
    status.className = "message error";
    status.textContent = String(error.message || error);
  }
});

applyView();
requestAnimationFrame(simulate);
handleLocation();
refreshWallets();
setInterval(() => {
  if (!explorerState.active) refresh();
}, 2000);
setInterval(() => {
  if (explorerState.active && explorerState.route) loadExplorerRoute(false, false);
}, 2500);
</script>
</body>
</html>
"""

_CSP_NONCE = secrets.token_urlsafe(24)
INDEX_HTML = INDEX_HTML.replace("<style>", f'<style nonce="{_CSP_NONCE}">', 1).replace(
    "<script>", f'<script nonce="{_CSP_NONCE}">', 1
)
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    f"script-src 'nonce-{_CSP_NONCE}'; "
    f"style-src 'nonce-{_CSP_NONCE}'; "
    "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _block_summary(height: int, block: Block) -> dict[str, object]:
    return block_summary(height, block)


def _tx_summary(transaction: Transaction) -> dict[str, object]:
    return tx_summary(transaction)


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "SCDashboard/3.0"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    _response_started = False

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def setup(self) -> None:
        super().setup()
        with contextlib.suppress(OSError):
            self.connection.settimeout(HANDLER_TIMEOUT)

    def handle(self) -> None:
        try:
            super().handle()
        except TimeoutError, ConnectionError, OSError:
            self.close_connection = True

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.close_connection = True
        with contextlib.suppress(OSError):
            self._send_json(code, {"error": message or "request failed"})

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        if not isinstance(body, (bytes, bytearray)):
            raise TypeError("Response body must be bytes")
        body = bytes(body)
        self._response_started = True
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()"
        )
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        self.send_header("X-XSS-Protection", "0")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict[str, object],
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        try:
            body = json.dumps(
                payload,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except TypeError, ValueError:
            status = 500
            body = b'{"error":"internal server error"}'
        self._send_bytes(status, "application/json; charset=utf-8", body, headers=headers)

    def _internal_error(self) -> None:
        if self._response_started:
            self.close_connection = True
            return
        with contextlib.suppress(OSError):
            self._send_json(500, {"error": "internal server error"})

    def _client_ip(self) -> str:
        try:
            return str(self.client_address[0])
        except IndexError, TypeError:
            return "unknown"

    @staticmethod
    def _parse_host_header(value: str) -> tuple[str, str | None] | None:
        if not isinstance(value, str):
            return None
        raw = value.strip().lower()
        if not raw or len(raw) > 255:
            return None
        if any(ord(char) <= 32 or ord(char) == 127 for char in raw):
            return None
        if any(char in "/\\@,;" for char in raw):
            return None
        host: str
        port: str | None = None
        if raw.startswith("["):
            end = raw.find("]")
            if end == -1:
                return None
            candidate = raw[1:end]
            rest = raw[end + 1 :]
            if rest:
                if not rest.startswith(":"):
                    return None
                port = rest[1:]
            try:
                host = str(ipaddress.IPv6Address(candidate))
            except ValueError:
                return None
        else:
            if raw.count(":") > 1:
                return None
            if ":" in raw:
                host, port = raw.rsplit(":", 1)
            else:
                host = raw
            try:
                host = str(ipaddress.ip_address(host))
            except ValueError:
                if host != "localhost":
                    labels = host.rstrip(".").split(".")
                    if not labels or len(host.rstrip(".")) > 253:
                        return None
                    for label in labels:
                        if (
                            not label
                            or len(label) > 63
                            or label[0] == "-"
                            or label[-1] == "-"
                            or not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in label)
                        ):
                            return None
                    host = host.rstrip(".")
        if port is not None:
            if not port.isdigit() or len(port) > 5:
                return None
            port_number = int(port)
            if not 1 <= port_number <= 65535:
                return None
            port = str(port_number)
        return host, port

    def _host_header_allowed(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        parsed_host = self._parse_host_header(hosts[0])
        if parsed_host is None:
            return False
        host, port = parsed_host
        allowed_hosts = getattr(self.server, "allowed_hosts", None)
        if allowed_hosts is not None and host not in allowed_hosts:
            return False
        server_port = getattr(self.server, "server_port", None)
        if port is not None and server_port is not None and int(port) != server_port:
            return False
        return not (port is None and server_port not in (None, 80, 443))

    def _origin_allowed(self) -> bool:
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1:
            return False
        if origins:
            origin = origins[0].strip()
            if not origin or origin.lower() == "null":
                return False
            try:
                parsed = urlsplit(origin)
            except ValueError:
                return False
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.netloc
                or parsed.path not in ("", "/")
                or parsed.query
                or parsed.fragment
            ):
                return False
            origin_host = self._parse_host_header(parsed.netloc)
            host_header = self.headers.get("Host")
            header_host = self._parse_host_header(host_header) if host_header else None
            if origin_host is None or header_host is None:
                return False
            default_port = "443" if parsed.scheme == "https" else "80"
            if origin_host[0] != header_host[0]:
                return False
            if (origin_host[1] or default_port) != (header_host[1] or default_port):
                return False
        sec_fetch_site = self.headers.get_all("Sec-Fetch-Site") or []
        if len(sec_fetch_site) > 1:
            return False
        return not (
            sec_fetch_site and sec_fetch_site[0].strip().lower() not in ("same-origin", "none")
        )

    def _auth_allowed(self) -> bool:
        expected = getattr(self.server, "auth_token", None)
        if not expected:
            return True
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1:
            return False
        parts = values[0].strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        return constant_time_equals(parts[1], expected)

    def _rate_allowed(self, limiter_name: str) -> bool:
        limiter = getattr(self.server, limiter_name, None)
        if limiter is None:
            return True
        return limiter.allow(self._client_ip())

    def _prepare_request(self, *, heavy: bool = False) -> bool:
        if not isinstance(self.path, str) or not self.path.startswith("/"):
            self._send_json(400, {"error": "Invalid request target"})
            return False
        if len(self.path) > MAX_REQUEST_TARGET_LENGTH:
            self._send_json(414, {"error": "Request target too long"})
            return False
        if any(ord(char) < 32 or ord(char) == 127 for char in self.path):
            self._send_json(400, {"error": "Invalid request target"})
            return False
        if not self._host_header_allowed():
            self._send_json(403, {"error": "Invalid Host header"})
            return False
        if not self._origin_allowed():
            self._send_json(403, {"error": "Cross-origin request rejected"})
            return False
        if not self._auth_allowed():
            self._send_json(
                401,
                {"error": "Unauthorized"},
                headers={"WWW-Authenticate": 'Bearer realm="SCDashboard"'},
            )
            return False
        if not self._rate_allowed("request_limiter"):
            self._send_json(
                429,
                {"error": "Rate limit exceeded"},
                headers={"Retry-After": "1"},
            )
            return False
        if heavy and not self._rate_allowed("heavy_limiter"):
            self._send_json(
                429,
                {"error": "Rate limit exceeded"},
                headers={"Retry-After": "1"},
            )
            return False
        return True

    def _read_json(self) -> dict[str, object]:
        transfer_encoding = self.headers.get_all("Transfer-Encoding") or []
        if transfer_encoding:
            raise ValueError("Transfer-Encoding is not supported")
        content_encoding = [
            value.strip().lower()
            for value in (self.headers.get_all("Content-Encoding") or [])
            if value.strip()
        ]
        if any(value != "identity" for value in content_encoding):
            raise ValueError("Content-Encoding is not supported")
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise ValueError("Invalid Content-Length header")
        raw_length = lengths[0].strip()
        if not raw_length.isdigit() or len(raw_length) > 10:
            raise ValueError("Invalid Content-Length header")
        length = int(raw_length)
        if length <= 0 or length > FRAME_LIMIT:
            raise ValueError("Request body must be between 1 byte and 1 MB")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Incomplete request body")
        try:
            data = strict_json_loads(body)
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise ValueError("Invalid JSON body") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    @staticmethod
    def _is_explorer_page(path: str) -> bool:
        parts = path.split("/")
        return (
            len(parts) == 4
            and parts[1] == "explorer"
            and parts[2] in ("block", "tx", "address")
            and bool(parts[3])
        )

    def _node_ssl_context(self) -> ssl.SSLContext | None:
        return getattr(self.server, "node_ssl_context", None)

    def do_GET(self) -> None:
        try:
            raw_path = self.path if isinstance(self.path, str) else ""
            probe_path = raw_path.split("?", 1)[0].rstrip("/") or "/"
            heavy = probe_path.startswith("/api/wallets/") and probe_path.endswith("/export")
            if not self._prepare_request(heavy=heavy):
                return
            try:
                parsed = urlsplit(self.path)
            except ValueError:
                self._send_json(400, {"error": "Invalid request target"})
                return
            path = parsed.path.rstrip("/") or "/"
            self._handle_get(parsed, path)
        except TimeoutError, ConnectionError, OSError:
            self.close_connection = True
        except Exception:
            self._internal_error()

    def _handle_get(self, parsed, path: str) -> None:
        node_host = self.server.node_host  # type: ignore[attr-defined]
        node_port = self.server.node_port  # type: ignore[attr-defined]
        node_ssl_context = self._node_ssl_context()
        if path == "/" or path == "/explorer" or self._is_explorer_page(path):
            self._send_bytes(200, "text/html; charset=utf-8", INDEX_HTML.encode("utf-8"))
        elif path == "/api/network":
            with self.server.wallets_lock:  # type: ignore[attr-defined]
                wallets = list(self.server.signing_wallets)  # type: ignore[attr-defined]
            snapshot = fetch_snapshot(
                node_host,
                node_port,
                wallet_addresses=wallets,
                ssl_context=node_ssl_context,
            )
            self._send_json(200, snapshot)
        elif path == "/api/explorer":
            self._send_json(
                200,
                fetch_explorer_overview(
                    node_host,
                    node_port,
                    ssl_context=node_ssl_context,
                ),
            )
        elif path.startswith("/api/explorer/block/"):
            self._handle_explorer_block(
                unquote(path[len("/api/explorer/block/") :]),
                node_ssl_context,
            )
        elif path.startswith("/api/explorer/tx/"):
            self._handle_explorer_tx(
                unquote(path[len("/api/explorer/tx/") :]),
                node_ssl_context,
            )
        elif path.startswith("/api/explorer/address/"):
            self._handle_explorer_address(
                unquote(path[len("/api/explorer/address/") :]),
                node_ssl_context,
            )
        elif path == "/api/search":
            query = parse_qs(parsed.query).get("q", [""])[0] if parsed is not None else ""
            try:
                result = search_explorer(
                    node_host,
                    node_port,
                    query,
                    ssl_context=node_ssl_context,
                )
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except ExplorerNodeError as exc:
                self._send_json(502, {"error": f"Node error: {exc}"})
            else:
                self._send_json(200, result)
        elif path == "/api/wallets":
            self._handle_list_wallets()
        elif path.startswith("/api/wallets/") and path.endswith("/export"):
            address = unquote(path[len("/api/wallets/") : -len("/export")].strip("/"))
            self._handle_export_scw(address)
        elif path == "/health":
            self._send_json(200, {"status": "ok"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        try:
            if not self._prepare_request(heavy=True):
                return
            try:
                path = urlsplit(self.path).path.rstrip("/") or "/"
            except ValueError:
                self._send_json(400, {"error": "Invalid request target"})
                return
            self._handle_post(path)
        except TimeoutError, ConnectionError, OSError:
            self.close_connection = True
        except Exception:
            self._internal_error()

    def _handle_post(self, path: str) -> None:
        if path == "/api/send":
            self._handle_send()
        elif path == "/api/wallets":
            self._handle_new_wallet()
        elif path == "/api/wallets/import":
            self._handle_import_wallet()
        elif path == "/api/wallets/export":
            self._handle_export_wallet()
        else:
            self._send_json(404, {"error": "not found"})

    def _handle_explorer_block(
        self,
        identifier: str,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        try:
            data = fetch_explorer_block(
                self.server.node_host,  # type: ignore[attr-defined]
                self.server.node_port,  # type: ignore[attr-defined]
                identifier,
                ssl_context=ssl_context,
            )
        except LookupError as exc:
            self._send_json(404, {"error": str(exc)})
        except ExplorerNodeError as exc:
            self._send_json(502, {"error": f"Node error: {exc}"})
        else:
            self._send_json(200, data)

    def _handle_explorer_tx(
        self,
        tx_id: str,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        try:
            data = fetch_explorer_tx(
                self.server.node_host,  # type: ignore[attr-defined]
                self.server.node_port,  # type: ignore[attr-defined]
                tx_id,
                ssl_context=ssl_context,
            )
        except LookupError as exc:
            self._send_json(404, {"error": str(exc)})
        except ExplorerNodeError as exc:
            self._send_json(502, {"error": f"Node error: {exc}"})
        else:
            self._send_json(200, data)

    def _handle_explorer_address(
        self,
        address: str,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        try:
            data = fetch_explorer_address(
                self.server.node_host,  # type: ignore[attr-defined]
                self.server.node_port,  # type: ignore[attr-defined]
                address,
                ssl_context=ssl_context,
            )
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except ExplorerNodeError as exc:
            self._send_json(502, {"error": f"Node error: {exc}"})
        else:
            canonical_address = data["address"]
            with self.server.wallets_lock:  # type: ignore[attr-defined]
                data["loaded"] = canonical_address in self.server.signing_wallets  # type: ignore[attr-defined]
            self._send_json(200, data)

    def _handle_list_wallets(self) -> None:
        with self.server.wallets_lock:  # type: ignore[attr-defined]
            addresses = sorted(self.server.signing_wallets)  # type: ignore[attr-defined]
            sources = dict(self.server.wallet_sources)  # type: ignore[attr-defined]
        entries: list[dict[str, object]] = []
        for address in addresses:
            source = sources.get(address)
            filename = source.name if source is not None and source.is_file() else None
            entries.append(
                {
                    "address": address,
                    "persisted": filename is not None,
                    "filename": filename,
                }
            )
        self._send_json(200, {"wallets": entries})

    def _handle_export_scw(self, address: str) -> None:
        if not is_valid_address(address):
            self._send_json(400, {"error": "Invalid wallet address"})
            return
        canonical_address = Wallet.from_address(address).get_address()
        with self.server.wallets_lock:  # type: ignore[attr-defined]
            wallet = self.server.signing_wallets.get(canonical_address)  # type: ignore[attr-defined]
        if wallet is None or not wallet.has_private_key:
            self._send_json(404, {"error": "Wallet not loaded"})
            return
        body = wallet.get_secret_string().encode("utf-8")
        self._send_bytes(
            200,
            "text/plain; charset=utf-8",
            body,
            headers={
                "Content-Disposition": f'attachment; filename="{canonical_address}.scw"',
            },
        )

    def _persist_wallet(self, wallet: Wallet) -> Path | None:
        wallet_dir = self.server.wallet_dir  # type: ignore[attr-defined]
        if wallet_dir is None:
            return None
        path = save_wallet_file(wallet, wallet_dir)
        with self.server.wallets_lock:  # type: ignore[attr-defined]
            self.server.wallet_sources[wallet.get_address()] = path  # type: ignore[attr-defined]
        return path

    def _handle_send(self) -> None:
        try:
            data = self._read_json()
            sender = data.get("sender")
            recipient = data.get("recipient")
            amount = data.get("amount")
            if not isinstance(sender, str) or not is_valid_address(sender):
                raise ValueError("Invalid sender address")
            if not isinstance(recipient, str) or not is_valid_address(recipient):
                raise ValueError("Invalid recipient address")
            if (
                isinstance(amount, bool)
                or not isinstance(amount, (int, float))
                or not math.isfinite(amount)
                or amount <= 0
            ):
                raise ValueError("Amount must be a positive finite number")
            fee_shittings = data.get(
                "fee_shittings",
                data.get("priority_fee_shittings", data.get("fee", 0)),
            )
            if (
                isinstance(fee_shittings, bool)
                or not isinstance(fee_shittings, int)
                or fee_shittings < 0
                or fee_shittings > MAX_FEE_SHITTINGS
            ):
                raise ValueError("Priority fee must be a non-negative integer number of shittings")
            sender_address = Wallet.from_address(sender).get_address()
            with self.server.wallets_lock:  # type: ignore[attr-defined]
                wallet = self.server.signing_wallets.get(sender_address)  # type: ignore[attr-defined]
            if wallet is None:
                raise ValueError("No signing key loaded for sender address")
            transaction = Transaction(
                wallet,
                Wallet.from_address(recipient),
                float(amount),
                fee_shittings,
            )
            transaction.sign()
        except (OSError, ValueError, TypeError) as exc:
            self._send_json(400, {"accepted": False, "error": str(exc)})
            return

        try:
            with NodeTestClient(
                self.server.node_host,  # type: ignore[attr-defined]
                self.server.node_port,  # type: ignore[attr-defined]
                timeout=SUBMIT_TIMEOUT,
                ssl_context=self._node_ssl_context(),
            ) as client:
                accepted, message = client.submit_transaction(transaction)
        except (OSError, ValueError, ConnectionError) as exc:
            self._send_json(502, {"accepted": False, "error": f"Node error: {exc}"})
            return

        if accepted:
            self._send_json(
                200,
                {
                    "accepted": True,
                    "tx_id": message,
                    "fee_shittings": fee_shittings,
                    "fee_sc": fee_shittings / SHITTINGS_PER_SC,
                },
            )
        else:
            self._send_json(400, {"accepted": False, "error": message})

    def _handle_new_wallet(self) -> None:
        wallet = Wallet()
        address = wallet.get_address()
        try:
            path = self._persist_wallet(wallet)
        except (OSError, ValueError) as exc:
            self._send_json(500, {"error": f"Could not save wallet: {exc}"})
            return
        with self.server.wallets_lock:  # type: ignore[attr-defined]
            self.server.signing_wallets[address] = wallet  # type: ignore[attr-defined]
        self._send_json(
            200,
            {
                "address": address,
                "secret": wallet.get_secret_string(),
                "mnemonic": wallet.get_mnemonic() if wallet.has_mnemonic else None,
                "persisted": path is not None,
                "filename": path.name if path is not None else None,
            },
        )

    def _handle_import_wallet(self) -> None:
        try:
            data = self._read_json()
            content = data.get("content")
            if content is None:
                content = data.get("secret")
            if content is None:
                content = data.get("scw")
            if content is None:
                content = data.get("keystore")
            if content is None:
                raise ValueError("Provide a secret key, .scw content, or keystore JSON")
            passphrase = data.get("passphrase")
            if isinstance(content, str):
                stripped = content.strip()
                if not stripped:
                    raise ValueError("Wallet content is empty")
                if stripped.startswith("{"):
                    wallet = decrypt_wallet(stripped, passphrase)
                elif len(stripped.split()) in (12, 15, 18, 21, 24):
                    mnemonic_passphrase = passphrase if isinstance(passphrase, str) else ""
                    wallet = Wallet.from_mnemonic(stripped, mnemonic_passphrase)
                else:
                    wallet = Wallet.from_private_key(stripped)
            elif isinstance(content, dict):
                wallet = decrypt_wallet(content, passphrase)
            elif isinstance(content, list) and all(isinstance(word, str) for word in content):
                wallet = Wallet.from_mnemonic(" ".join(content))
            else:
                raise ValueError("Wallet content must be a string or keystore object")
            if not wallet.has_private_key:
                raise ValueError("Wallet does not contain a private key")
        except (ValueError, TypeError) as exc:
            self._send_json(400, {"error": str(exc)})
            return

        address = wallet.get_address()
        try:
            path = self._persist_wallet(wallet)
        except (OSError, ValueError) as exc:
            self._send_json(500, {"error": f"Could not save wallet: {exc}"})
            return
        with self.server.wallets_lock:  # type: ignore[attr-defined]
            self.server.signing_wallets[address] = wallet  # type: ignore[attr-defined]
        self._send_json(
            200,
            {
                "address": address,
                "imported": True,
                "persisted": path is not None,
                "filename": path.name if path is not None else None,
            },
        )

    def _handle_export_wallet(self) -> None:
        try:
            data = self._read_json()
            address = data.get("address")
            if not isinstance(address, str) or not is_valid_address(address):
                raise ValueError("Invalid wallet address")
            passphrase = data.get("passphrase")
            if passphrase is not None and not isinstance(passphrase, str):
                raise ValueError("Passphrase must be a string")
        except (ValueError, TypeError) as exc:
            self._send_json(400, {"error": str(exc)})
            return

        canonical_address = Wallet.from_address(address).get_address()
        with self.server.wallets_lock:  # type: ignore[attr-defined]
            wallet = self.server.signing_wallets.get(canonical_address)  # type: ignore[attr-defined]
        if wallet is None or not wallet.has_private_key:
            self._send_json(404, {"error": "Wallet not loaded"})
            return

        if passphrase:
            try:
                keystore = encrypt_wallet(wallet, passphrase)
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(
                200,
                {
                    "address": canonical_address,
                    "format": "keystore",
                    "filename": f"{canonical_address}.keystore.json",
                    "keystore": keystore,
                },
            )
        else:
            self._send_json(
                200,
                {
                    "address": canonical_address,
                    "format": "scw",
                    "filename": f"{canonical_address}.scw",
                    "secret": wallet.get_secret_string(),
                    "mnemonic": wallet.get_mnemonic() if wallet.has_mnemonic else None,
                },
            )


FRAME_LIMIT = 1024 * 1024
SUBMIT_TIMEOUT = 4.0
HANDLER_TIMEOUT = 10.0
MAX_REQUEST_TARGET_LENGTH = 4096
MAX_AUTH_TOKEN_LENGTH = 4096


class _DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    max_connections = 64
    max_connections_per_ip = 16

    def __init__(self, server_address, request_handler_class) -> None:
        self._connection_lock = threading.Lock()
        self._active_connections = 0
        self._active_per_ip: dict[str, int] = {}
        super().__init__(server_address, request_handler_class)

    @staticmethod
    def _client_key(client_address) -> str:
        try:
            return str(client_address[0])
        except IndexError, TypeError:
            return "unknown"

    def _admit(self, key: str) -> bool:
        with self._connection_lock:
            if self._active_connections >= self.max_connections:
                return False
            if self._active_per_ip.get(key, 0) >= self.max_connections_per_ip:
                return False
            self._active_connections += 1
            self._active_per_ip[key] = self._active_per_ip.get(key, 0) + 1
            return True

    def _release(self, key: str) -> None:
        with self._connection_lock:
            self._active_connections = max(0, self._active_connections - 1)
            remaining = self._active_per_ip.get(key, 1) - 1
            if remaining <= 0:
                self._active_per_ip.pop(key, None)
            else:
                self._active_per_ip[key] = remaining

    def process_request(self, request, client_address) -> None:
        key = self._client_key(client_address)
        if not self._admit(key):
            with contextlib.suppress(OSError):
                request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release(key)
            raise

    def process_request_thread(self, request, client_address) -> None:
        key = self._client_key(client_address)
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(key)


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _normalize_host_name(host: str) -> str:
    value = host.strip().lower()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.rstrip(".")


def fetch_snapshot(
    node_host: str,
    node_port: int,
    timeout: float = 2.0,
    *,
    wallet_addresses: list[str] | tuple[str, ...] = (),
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, object]:
    """Fetch and summarize live chain, mempool, peer and balance data from a node."""
    try:
        with NodeTestClient(
            node_host, node_port, timeout=timeout, ssl_context=ssl_context
        ) as client:
            info = client.get_info()
        with NodeTestClient(
            node_host, node_port, timeout=timeout, ssl_context=ssl_context
        ) as client:
            blocks = client.get_chain()
        with NodeTestClient(
            node_host, node_port, timeout=timeout, ssl_context=ssl_context
        ) as client:
            mempool = client.get_mempool()
        with NodeTestClient(
            node_host, node_port, timeout=timeout, ssl_context=ssl_context
        ) as client:
            peers = client.get_peers()
    except (OSError, ValueError, ConnectionError) as exc:
        return {
            "online": False,
            "error": str(exc),
            "fetched_at": time.time(),
        }

    block_reward = info.get("block_reward", 0.0)
    if isinstance(block_reward, bool) or not isinstance(block_reward, (int, float)):
        block_reward = 0.0
    balances = Blockchain.balances_for_blocks(blocks, float(block_reward))
    top_balances = sorted(balances.items(), key=lambda item: item[1], reverse=True)[:100]

    recent_blocks = [
        _block_summary(height, block)
        for height, block in enumerate(blocks[-25:], start=max(0, len(blocks) - 25))
    ]
    recent_blocks.reverse()

    return {
        "online": True,
        "fetched_at": time.time(),
        "info": info,
        "chain_length": len(blocks),
        "blocks": recent_blocks,
        "mempool": [_tx_summary(tx) for tx in mempool],
        "peers": peers,
        "balances": [{"address": address, "balance": balance} for address, balance in top_balances],
        "wallets": sorted(set(wallet_addresses)),
        "tls": ssl_context is not None,
    }


def create_dashboard_server(
    listen_host: str = "127.0.0.1",
    listen_port: int = 8080,
    *,
    node_host: str = "127.0.0.1",
    node_port: int = 6789,
    wallet_files: list[str] | tuple[str, ...] | None = None,
    wallet_dir: str | Path | None = None,
    auth_token: str | None = None,
    node_ssl_context: ssl.SSLContext | None = None,
    server_ssl_context: ssl.SSLContext | None = None,
) -> ThreadingHTTPServer:
    if not isinstance(listen_host, str) or not listen_host.strip():
        raise ValueError("Dashboard listen host must be a non-empty string")
    listen_host = listen_host.strip()
    if isinstance(listen_port, bool) or not isinstance(listen_port, int):
        raise ValueError("Dashboard listen port must be an integer")
    if not 0 <= listen_port <= 65535:
        raise ValueError("Dashboard listen port is out of range")
    if not isinstance(node_host, str) or not node_host.strip():
        raise ValueError("Node host must be a non-empty string")
    node_host = node_host.strip()
    if isinstance(node_port, bool) or not isinstance(node_port, int):
        raise ValueError("Node port must be an integer")
    if not 1 <= node_port <= 65535:
        raise ValueError("Node port is out of range")
    if auth_token is None:
        auth_token = os.environ.get("SC_DASHBOARD_TOKEN") or None
    if auth_token is not None:
        if not isinstance(auth_token, str) or not auth_token:
            raise ValueError("Authentication token must be a non-empty string")
        if len(auth_token) > MAX_AUTH_TOKEN_LENGTH:
            raise ValueError("Authentication token is too long")
        if any(ord(char) <= 32 or ord(char) == 127 for char in auth_token):
            raise ValueError(
                "Authentication token contains invalid whitespace or control characters"
            )
    if not _is_loopback_host(listen_host) and auth_token is None:
        raise ValueError(
            "Refusing to bind the dashboard to a non-loopback address without an "
            "authentication token"
        )

    signing_wallets: dict[str, Wallet] = {}
    wallet_sources: dict[str, Path] = {}
    wallet_dir_path = Path(wallet_dir) if wallet_dir is not None else None
    if wallet_dir_path is not None:
        if wallet_dir_path.is_symlink():
            raise ValueError(f"Wallet directory must not be a symbolic link: {wallet_dir_path}")
        if wallet_dir_path.exists() and not wallet_dir_path.is_dir():
            raise ValueError(f"Wallet directory is not a directory: {wallet_dir_path}")
        wallet_dir_path.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            wallet_dir_path.chmod(0o700)
        for path in sorted(wallet_dir_path.glob("*.scw")):
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Invalid wallet file {path}: not a regular file")
            try:
                wallet = Wallet.from_private_key_file(str(path))
            except (OSError, ValueError, TypeError) as exc:
                raise ValueError(f"Invalid wallet file {path}: {exc}") from exc
            if not wallet.has_private_key:
                raise ValueError(f"Wallet file has no private key: {path}")
            address = wallet.get_address()
            signing_wallets[address] = wallet
            wallet_sources[address] = path
    for path_str in wallet_files or []:
        path = Path(path_str)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Wallet file must be a regular file: {path_str}")
        wallet = Wallet.from_private_key_file(path_str)
        if not wallet.has_private_key:
            raise ValueError(f"Wallet file has no private key: {path_str}")
        address = wallet.get_address()
        signing_wallets[address] = wallet
        if wallet_dir_path is not None and path.resolve().parent == wallet_dir_path.resolve():
            wallet_sources[address] = path

    server = _DashboardHTTPServer((listen_host, listen_port), DashboardHandler)
    if server_ssl_context is not None:
        try:
            server.socket = server_ssl_context.wrap_socket(server.socket, server_side=True)
        except BaseException:
            server.server_close()
            raise
    if _is_loopback_host(listen_host):
        allowed_hosts: set[str] | None = {
            "localhost",
            "127.0.0.1",
            "::1",
            _normalize_host_name(listen_host),
        }
    elif listen_host in ("0.0.0.0", "::") or listen_host == "":
        allowed_hosts = None
    else:
        allowed_hosts = {_normalize_host_name(listen_host)}
    server.allowed_hosts = allowed_hosts  # type: ignore[attr-defined]
    server.auth_token = auth_token  # type: ignore[attr-defined]
    server.node_host = node_host  # type: ignore[attr-defined]
    server.node_port = node_port  # type: ignore[attr-defined]
    server.node_ssl_context = node_ssl_context  # type: ignore[attr-defined]
    server.signing_wallets = signing_wallets  # type: ignore[attr-defined]
    server.wallets_lock = threading.Lock()  # type: ignore[attr-defined]
    server.wallet_dir = wallet_dir_path  # type: ignore[attr-defined]
    server.wallet_sources = wallet_sources  # type: ignore[attr-defined]
    server.request_limiter = RateLimiter(capacity=300.0, refill_rate=60.0)  # type: ignore[attr-defined]
    server.heavy_limiter = RateLimiter(capacity=120.0, refill_rate=20.0)  # type: ignore[attr-defined]
    return server
