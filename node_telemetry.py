#!/usr/bin/env python3
"""Local research telemetry daemon for TraceGrove's custom private Monero node.

Captures strictly protocol-level, non-PII measurements into SQLite:
  1. Mempool tx sightings (ms arrival, node receive_time, key images, rings, fee, weight)
  2. Orphan / alternative blocks (get_alt_blocks_hashes + full decoded tx rings)
  3. Millisecond block arrivals vs block_header.timestamp + miner template metadata
  4. Real-time same-key_image multi-ring intersection detection (mempool + alt blocks +
     rejected double-spend events emitted by our custom-patched monerod)

NEVER logs or stores peer IP addresses, wallet keys, or user identifiers.
"""

import argparse
from contextlib import closing
import json
import logging
from pathlib import Path
import signal
import sqlite3
import threading
import time
import urllib.request

LOG = logging.getLogger("node_telemetry")

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mempool_txs(
  tx_hash TEXT PRIMARY KEY,
  first_seen_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL,
  node_receive_time INTEGER,
  fee INTEGER,
  weight INTEGER,
  double_spend_seen INTEGER DEFAULT 0,
  relayed INTEGER DEFAULT 0,
  input_count INTEGER,
  output_count INTEGER,
  extra_hex TEXT,
  key_images_json TEXT NOT NULL,
  rings_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ring_observations(
  id INTEGER PRIMARY KEY,
  key_image TEXT NOT NULL,
  tx_hash TEXT NOT NULL,
  source TEXT NOT NULL,
  ring_json TEXT NOT NULL,
  observed_ms INTEGER NOT NULL,
  UNIQUE(key_image, tx_hash, source, ring_json)
);
CREATE INDEX IF NOT EXISTS idx_ring_obs_ki ON ring_observations(key_image);
CREATE TABLE IF NOT EXISTS key_image_collisions(
  key_image TEXT PRIMARY KEY,
  distinct_ring_count INTEGER NOT NULL,
  tx_hashes_json TEXT NOT NULL,
  sources_json TEXT NOT NULL,
  intersection_json TEXT NOT NULL,
  intersection_size INTEGER NOT NULL,
  deterministic_spend_exposed INTEGER NOT NULL,
  first_detected_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alt_blocks(
  block_hash TEXT PRIMARY KEY,
  height INTEGER,
  prev_hash TEXT,
  block_timestamp INTEGER,
  first_seen_ms INTEGER NOT NULL,
  tx_count INTEGER,
  tx_hashes_json TEXT,
  miner_extra_hex TEXT
);
CREATE TABLE IF NOT EXISTS block_arrivals(
  height INTEGER PRIMARY KEY,
  block_hash TEXT NOT NULL,
  prev_hash TEXT,
  block_timestamp INTEGER NOT NULL,
  arrival_ms INTEGER NOT NULL,
  clock_skew_ms INTEGER NOT NULL,
  tx_count INTEGER NOT NULL,
  miner_extra_hex TEXT,
  miner_vout_count INTEGER,
  mempool_seen_count INTEGER,
  median_mempool_wait_ms INTEGER
);
CREATE TABLE IF NOT EXISTS daemon_events(
  id INTEGER PRIMARY KEY,
  event_type TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  tx_hash TEXT,
  payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_daemon_events_type ON daemon_events(event_type, ts_ms);
"""


def now_ms():
    return int(time.time() * 1000)


def abs_offsets(rel_offsets):
    out = []
    acc = 0
    for val in rel_offsets:
        acc += int(val)
        out.append(acc)
    return out


def extract_tx_rings(parsed_tx):
    key_images = []
    rings = []
    for inp in parsed_tx.get("vin", []):
        key = inp.get("key") if isinstance(inp, dict) else None
        if not isinstance(key, dict):
            continue
        ki = key.get("k_image")
        offsets = key.get("key_offsets")
        if isinstance(ki, str) and isinstance(offsets, list) and offsets:
            key_images.append(ki.lower())
            rings.append(abs_offsets(offsets))
    extra = parsed_tx.get("extra", [])
    extra_hex = bytes(extra).hex() if isinstance(extra, list) else ""
    return key_images, rings, extra_hex


def rpc_post(base_url, endpoint, payload, timeout=10):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{endpoint}",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class TelemetryCollector:
    def __init__(self, rpc_url, db_path, events_jsonl_path):
        self.rpc_url = rpc_url.rstrip("/")
        self.db_path = Path(db_path)
        self.events_jsonl_path = Path(events_jsonl_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.last_height = None
        self.events_offset = 0
        with closing(self.connect()) as conn, conn:
            conn.executescript(SCHEMA)
            row = conn.execute("SELECT value FROM meta WHERE key='events_offset'").fetchone()
            if row:
                self.events_offset = int(row[0])

    def connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def record_ring_and_check_collision(self, conn, key_image, tx_hash, source, ring, ts_ms):
        ring_json = json.dumps(sorted(ring))
        conn.execute(
            "INSERT OR IGNORE INTO ring_observations(key_image, tx_hash, source, ring_json, observed_ms) VALUES (?,?,?,?,?)",
            (key_image.lower(), tx_hash.lower(), source, ring_json, ts_ms),
        )
        rows = conn.execute(
            "SELECT DISTINCT ring_json, tx_hash, source FROM ring_observations WHERE key_image=?",
            (key_image.lower(),),
        ).fetchall()
        distinct_rings = sorted({r[0] for r in rows})
        if len(distinct_rings) >= 2:
            ring_sets = [set(json.loads(rj)) for rj in distinct_rings]
            inter = sorted(set.intersection(*ring_sets))
            tx_hashes = sorted({r[1] for r in rows})
            sources = sorted({r[2] for r in rows})
            existing = conn.execute(
                "SELECT first_detected_ms FROM key_image_collisions WHERE key_image=?",
                (key_image.lower(),),
            ).fetchone()
            first_ms = existing[0] if existing else ts_ms
            conn.execute(
                """INSERT OR REPLACE INTO key_image_collisions
                   (key_image, distinct_ring_count, tx_hashes_json, sources_json,
                    intersection_json, intersection_size, deterministic_spend_exposed,
                    first_detected_ms, updated_ms)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    key_image.lower(),
                    len(distinct_rings),
                    json.dumps(tx_hashes),
                    json.dumps(sources),
                    json.dumps(inter),
                    len(inter),
                    1 if len(inter) == 1 else 0,
                    first_ms,
                    ts_ms,
                ),
            )
            LOG.warning(
                "KEY IMAGE RING COLLISION DETECTED: ki=%s rings=%d intersection_size=%d deterministic=%s",
                key_image[:16], len(distinct_rings), len(inter), len(inter) == 1,
            )

    def ingest_daemon_events(self, conn):
        if not self.events_jsonl_path.is_file():
            return 0
        size = self.events_jsonl_path.stat().st_size
        if size < self.events_offset:
            self.events_offset = 0
        if size == self.events_offset:
            return 0
        ingested = 0
        with self.events_jsonl_path.open("rb") as f:
            f.seek(self.events_offset)
            for raw in f:
                if not raw.endswith(b"\n"):
                    break
                self.events_offset += len(raw)
                try:
                    ev = json.loads(raw.decode("utf-8"))
                except ValueError:
                    continue
                ev_type = str(ev.get("event", "unknown"))
                ts_ms = int(ev.get("ts_ms") or now_ms())
                tx_hash = ev.get("tx_hash")
                conn.execute(
                    "INSERT INTO daemon_events(event_type, ts_ms, tx_hash, payload_json) VALUES (?,?,?,?)",
                    (ev_type, ts_ms, tx_hash, json.dumps(ev)),
                )
                ingested += 1
                if ev_type == "double_spend_rejected" and tx_hash:
                    kis = ev.get("key_images") or []
                    rings = ev.get("rings") or []
                    for ki, ring in zip(kis, rings):
                        if isinstance(ki, str) and isinstance(ring, list) and ring:
                            self.record_ring_and_check_collision(
                                conn, ki, tx_hash, "daemon_double_spend_rejected", ring, ts_ms
                            )
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('events_offset', ?)",
            (str(self.events_offset),),
        )
        return ingested

    def poll_mempool(self, conn, ts_ms):
        data = rpc_post(self.rpc_url, "/get_transaction_pool", {})
        txs = data.get("transactions") or []
        for tx in txs:
            tx_hash = (tx.get("id_hash") or "").lower()
            if not tx_hash:
                continue
            existing = conn.execute("SELECT first_seen_ms FROM mempool_txs WHERE tx_hash=?", (tx_hash,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE mempool_txs SET last_seen_ms=?, double_spend_seen=MAX(double_spend_seen, ?), relayed=MAX(relayed, ?) WHERE tx_hash=?",
                    (ts_ms, int(bool(tx.get("double_spend_seen"))), int(bool(tx.get("relayed"))), tx_hash),
                )
                continue
            tx_json_str = tx.get("tx_json")
            if not tx_json_str:
                continue
            try:
                parsed = json.loads(tx_json_str)
            except ValueError:
                continue
            kis, rings, extra_hex = extract_tx_rings(parsed)
            conn.execute(
                """INSERT INTO mempool_txs
                   (tx_hash, first_seen_ms, last_seen_ms, node_receive_time, fee, weight,
                    double_spend_seen, relayed, input_count, output_count, extra_hex,
                    key_images_json, rings_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    tx_hash,
                    ts_ms,
                    ts_ms,
                    tx.get("receive_time"),
                    tx.get("fee"),
                    tx.get("weight"),
                    int(bool(tx.get("double_spend_seen"))),
                    int(bool(tx.get("relayed"))),
                    len(parsed.get("vin", [])),
                    len(parsed.get("vout", [])),
                    extra_hex,
                    json.dumps(kis),
                    json.dumps(rings),
                ),
            )
            for ki, ring in zip(kis, rings):
                self.record_ring_and_check_collision(conn, ki, tx_hash, "mempool", ring, ts_ms)
        return len(txs)

    def poll_alt_blocks(self, conn, ts_ms):
        data = rpc_post(self.rpc_url, "/get_alt_blocks_hashes", {})
        hashes = data.get("blks_hashes") or []
        new_count = 0
        for bhash in hashes:
            bhash = bhash.lower()
            if conn.execute("SELECT 1 FROM alt_blocks WHERE block_hash=?", (bhash,)).fetchone():
                continue
            try:
                blk = rpc_post(
                    self.rpc_url,
                    "/json_rpc",
                    {"jsonrpc": "2.0", "id": "alt", "method": "get_block", "params": {"hash": bhash}},
                ).get("result", {})
                hdr = blk.get("block_header") or {}
                decoded = json.loads(blk.get("json", "{}"))
                tx_hashes = [h.lower() for h in (decoded.get("tx_hashes") or [])]
                miner_extra = bytes(decoded.get("miner_tx", {}).get("extra", [])).hex()
                conn.execute(
                    """INSERT OR IGNORE INTO alt_blocks
                       (block_hash, height, prev_hash, block_timestamp, first_seen_ms, tx_count, tx_hashes_json, miner_extra_hex)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (bhash, hdr.get("height"), hdr.get("prev_hash"), hdr.get("timestamp"), ts_ms,
                     len(tx_hashes), json.dumps(tx_hashes), miner_extra),
                )
                new_count += 1
                # Fetch txs in orphan block to detect any resampled ring against canonical/mempool!
                if tx_hashes:
                    for i in range(0, len(tx_hashes), 100):
                        batch = tx_hashes[i:i + 100]
                        tx_resp = rpc_post(self.rpc_url, "/get_transactions", {"txs_hashes": batch, "decode_as_json": True})
                        for tx in tx_resp.get("txs") or []:
                            th = (tx.get("tx_hash") or "").lower()
                            if not th or not tx.get("as_json"):
                                continue
                            parsed = json.loads(tx["as_json"])
                            kis, rings, _ = extract_tx_rings(parsed)
                            for ki, ring in zip(kis, rings):
                                self.record_ring_and_check_collision(conn, ki, th, f"alt_block:{bhash[:12]}", ring, ts_ms)
            except Exception as exc:
                LOG.warning("Failed inspecting alt block %s: %s", bhash[:16], exc)
        return new_count

    def poll_tip_arrival(self, conn, info, ts_ms):
        if not info.get("synchronized"):
            return
        tip_height = int(info["height"]) - 1
        if self.last_height is None:
            self.last_height = tip_height
            return
        if tip_height <= self.last_height:
            return
        start = max(self.last_height + 1, tip_height - 5)
        for h in range(start, tip_height + 1):
            if conn.execute("SELECT 1 FROM block_arrivals WHERE height=?", (h,)).fetchone():
                continue
            blk = rpc_post(
                self.rpc_url,
                "/json_rpc",
                {"jsonrpc": "2.0", "id": "tip", "method": "get_block", "params": {"height": h}},
            ).get("result", {})
            hdr = blk.get("block_header") or {}
            decoded = json.loads(blk.get("json", "{}"))
            tx_hashes = [x.lower() for x in (decoded.get("tx_hashes") or [])]
            miner_tx = decoded.get("miner_tx") or {}
            miner_extra = bytes(miner_tx.get("extra", [])).hex() if isinstance(miner_tx.get("extra"), list) else ""
            miner_vouts = len(miner_tx.get("vout") or [])
            waits = []
            for th in tx_hashes:
                row = conn.execute("SELECT first_seen_ms FROM mempool_txs WHERE tx_hash=?", (th,)).fetchone()
                if row:
                    waits.append(max(0, ts_ms - int(row[0])))
            median_wait = sorted(waits)[len(waits) // 2] if waits else None
            block_ts = int(hdr.get("timestamp", 0))
            conn.execute(
                """INSERT OR IGNORE INTO block_arrivals
                   (height, block_hash, prev_hash, block_timestamp, arrival_ms, clock_skew_ms,
                    tx_count, miner_extra_hex, miner_vout_count, mempool_seen_count, median_mempool_wait_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    h,
                    (hdr.get("hash") or "").lower(),
                    (hdr.get("prev_hash") or "").lower(),
                    block_ts,
                    ts_ms,
                    ts_ms - block_ts * 1000,
                    len(tx_hashes),
                    miner_extra,
                    miner_vouts,
                    len(waits),
                    median_wait,
                ),
            )
            # Also record canonical rings for txs in this new block to catch collisions with mempool/alt blocks!
            if tx_hashes:
                for i in range(0, len(tx_hashes), 100):
                    batch = tx_hashes[i:i + 100]
                    tx_resp = rpc_post(self.rpc_url, "/get_transactions", {"txs_hashes": batch, "decode_as_json": True})
                    for tx in tx_resp.get("txs") or []:
                        th = (tx.get("tx_hash") or "").lower()
                        if not th or not tx.get("as_json"):
                            continue
                        parsed = json.loads(tx["as_json"])
                        kis, rings, _ = extract_tx_rings(parsed)
                        for ki, ring in zip(kis, rings):
                            self.record_ring_and_check_collision(conn, ki, th, f"block:{h}", ring, ts_ms)
        self.last_height = tip_height

    def step(self):
        ts_ms = now_ms()
        with closing(self.connect()) as conn, conn:
            self.ingest_daemon_events(conn)
            info = rpc_post(self.rpc_url, "/json_rpc", {"jsonrpc": "2.0", "id": "0", "method": "get_info"}).get("result", {})
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('last_height', ?)", (str(info.get("height", 0)),))
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('synchronized', ?)", (str(bool(info.get("synchronized"))),))
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('last_poll_ms', ?)", (str(ts_ms),))
            if info.get("synchronized"):
                self.poll_mempool(conn, ts_ms)
                self.poll_alt_blocks(conn, ts_ms)
                self.poll_tip_arrival(conn, info, ts_ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", default="http://10.78.0.3:18081")
    parser.add_argument("--db", default="/var/lib/monero/telemetry/telemetry.db")
    parser.add_argument("--events-jsonl", default="/var/lib/monero/telemetry/daemon_events.jsonl")
    parser.add_argument("--interval-seconds", type=float, default=2.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    collector = TelemetryCollector(args.rpc_url, args.db, args.events_jsonl)
    LOG.info("Custom node telemetry daemon started against %s -> %s", args.rpc_url, args.db)
    while not stop.is_set():
        try:
            collector.step()
        except Exception as exc:
            LOG.warning("Telemetry poll error: %s", exc)
        stop.wait(args.interval_seconds)


if __name__ == "__main__":
    main()
