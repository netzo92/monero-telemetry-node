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
  daemon_admit_ms INTEGER,
  relay_method INTEGER,
  ephemeral_peer_tag TEXT,
  stem_to_fluff_ms INTEGER,
  sub_block_latency_ms INTEGER,
  is_unlock_cliff INTEGER DEFAULT 0,
  node_receive_time INTEGER,
  tip_height_at_broadcast INTEGER,
  max_used_block_height INTEGER,
  fee INTEGER,
  weight INTEGER,
  fee_per_byte REAL,
  pool_size_at_sighting INTEGER,
  pool_fee_percentile REAL,
  pool_median_fee_per_byte REAL,
  double_spend_seen INTEGER DEFAULT 0,
  relayed INTEGER DEFAULT 0,
  input_count INTEGER,
  output_count INTEGER,
  extra_hex TEXT,
  key_images_json TEXT NOT NULL,
  rings_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tx_relay_echoes(
  id INTEGER PRIMARY KEY,
  tx_hash TEXT NOT NULL,
  seq INTEGER NOT NULL,
  ts_ms INTEGER NOT NULL,
  relay_method INTEGER,
  ephemeral_peer_tag TEXT,
  delta_from_first_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_relay_echo_tx ON tx_relay_echoes(tx_hash, seq);
CREATE TABLE IF NOT EXISTS evicted_txs(
  tx_hash TEXT PRIMARY KEY,
  evicted_ms INTEGER NOT NULL,
  reason TEXT NOT NULL,
  weight INTEGER,
  first_seen_ms INTEGER,
  residency_ms INTEGER,
  fee_per_byte REAL,
  key_images_json TEXT NOT NULL,
  rings_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS block_template_audits(
  height INTEGER PRIMARY KEY,
  block_hash TEXT NOT NULL,
  arrival_ms INTEGER NOT NULL,
  daemon_added_ms INTEGER,
  block_weight INTEGER,
  block_tx_count INTEGER NOT NULL,
  unseen_in_mempool_count INTEGER NOT NULL,
  unseen_tx_hashes_json TEXT NOT NULL,
  excluded_eligible_count INTEGER NOT NULL,
  excluded_min_fpb REAL,
  excluded_median_fpb REAL,
  included_min_fpb REAL,
  included_median_fpb REAL
);
CREATE TABLE IF NOT EXISTS mempool_fee_snapshots(
  id INTEGER PRIMARY KEY,
  ts_ms INTEGER NOT NULL,
  tip_height INTEGER NOT NULL,
  pool_size INTEGER NOT NULL,
  min_fee_per_byte REAL,
  median_fee_per_byte REAL,
  p90_fee_per_byte REAL,
  max_fee_per_byte REAL
);
CREATE INDEX IF NOT EXISTS idx_fee_snap_ts ON mempool_fee_snapshots(ts_ms);
CREATE TABLE IF NOT EXISTS broadcast_bursts(
  burst_id INTEGER PRIMARY KEY,
  start_ms INTEGER NOT NULL,
  end_ms INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  tx_count INTEGER NOT NULL,
  tx_hashes_json TEXT NOT NULL,
  relay_methods_json TEXT NOT NULL,
  fee_rates_json TEXT NOT NULL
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
  daemon_added_ms INTEGER,
  block_weight INTEGER,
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
        self.active_mempool = {}  # tx_hash -> {fee_per_byte, weight, first_seen_ms, max_used_block_height, key_images, rings}
        self.live_block_added_ms = {}  # height -> (ts_ms, block_weight)
        with closing(self.connect()) as conn, conn:
            conn.executescript(SCHEMA)
            self._migrate_schema(conn)
            row = conn.execute("SELECT value FROM meta WHERE key='events_offset'").fetchone()
            if row:
                self.events_offset = int(row[0])

    @staticmethod
    def _migrate_schema(conn):
        existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(mempool_txs)")}
        additions = [
            ("daemon_admit_ms", "INTEGER"),
            ("relay_method", "INTEGER"),
            ("ephemeral_peer_tag", "TEXT"),
            ("stem_to_fluff_ms", "INTEGER"),
            ("sub_block_latency_ms", "INTEGER"),
            ("is_unlock_cliff", "INTEGER DEFAULT 0"),
            ("tip_height_at_broadcast", "INTEGER"),
            ("max_used_block_height", "INTEGER"),
            ("fee_per_byte", "REAL"),
            ("pool_size_at_sighting", "INTEGER"),
            ("pool_fee_percentile", "REAL"),
            ("pool_median_fee_per_byte", "REAL"),
        ]
        for col, col_type in additions:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE mempool_txs ADD COLUMN {col} {col_type}")
        ba_cols = {row[1] for row in conn.execute("PRAGMA table_info(block_arrivals)")}
        for col, col_type in (("daemon_added_ms", "INTEGER"), ("block_weight", "INTEGER")):
            if col not in ba_cols:
                conn.execute(f"ALTER TABLE block_arrivals ADD COLUMN {col} {col_type}")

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

    def _record_burst_candidate(self, conn, tx_hash, ts_ms, relay_method, fee, weight, burst_gap_ms=1500):
        """Group sub-second mempool admissions (from daemon_events.jsonl) into broadcast bursts."""
        fee_rate = round(float(fee) / float(weight), 3) if fee is not None and weight and weight > 0 else None
        last = conn.execute(
            "SELECT burst_id, start_ms, end_ms, tx_hashes_json, relay_methods_json, fee_rates_json "
            "FROM broadcast_bursts ORDER BY burst_id DESC LIMIT 1"
        ).fetchone()
        if last and 0 <= ts_ms - int(last[2]) <= burst_gap_ms:
            tx_hashes = json.loads(last[3])
            if tx_hash not in tx_hashes:
                tx_hashes.append(tx_hash)
                relays = json.loads(last[4])
                relays.append(relay_method)
                rates = json.loads(last[5])
                rates.append(fee_rate)
                conn.execute(
                    "UPDATE broadcast_bursts SET end_ms=?, duration_ms=?, tx_count=?, tx_hashes_json=?, relay_methods_json=?, fee_rates_json=? WHERE burst_id=?",
                    (ts_ms, max(0, ts_ms - int(last[1])), len(tx_hashes), json.dumps(tx_hashes), json.dumps(relays), json.dumps(rates), last[0]),
                )
            return
        # Check whether an immediately preceding tx_pool_add event falls within burst_gap_ms
        prev = conn.execute(
            "SELECT ts_ms, tx_hash, payload_json FROM daemon_events "
            "WHERE event_type='tx_pool_add' AND tx_hash != ? AND ts_ms BETWEEN ? AND ? "
            "ORDER BY ts_ms DESC LIMIT 1",
            (tx_hash, ts_ms - burst_gap_ms, ts_ms),
        ).fetchone()
        if prev:
            prev_ev = json.loads(prev[2])
            prev_w = prev_ev.get("weight")
            prev_f = prev_ev.get("fee")
            prev_rate = round(float(prev_f) / float(prev_w), 3) if prev_f is not None and prev_w and prev_w > 0 else None
            start_ms = int(prev[0])
            conn.execute(
                "INSERT INTO broadcast_bursts(start_ms, end_ms, duration_ms, tx_count, tx_hashes_json, relay_methods_json, fee_rates_json) VALUES (?,?,?,?,?,?,?)",
                (
                    start_ms,
                    ts_ms,
                    max(0, ts_ms - start_ms),
                    2,
                    json.dumps([prev[1], tx_hash]),
                    json.dumps([prev_ev.get("relay_method"), relay_method]),
                    json.dumps([prev_rate, fee_rate]),
                ),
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
                if isinstance(tx_hash, str):
                    tx_hash = tx_hash.lower()
                conn.execute(
                    "INSERT INTO daemon_events(event_type, ts_ms, tx_hash, payload_json) VALUES (?,?,?,?)",
                    (ev_type, ts_ms, tx_hash, json.dumps(ev)),
                )
                ingested += 1
                if ev_type == "block_added":
                    bh = ev.get("height")
                    if isinstance(bh, int):
                        bw = ev.get("block_weight")
                        self.live_block_added_ms[bh] = (ts_ms, bw)
                        if len(self.live_block_added_ms) > 256:
                            oldest_h = min(self.live_block_added_ms)
                            del self.live_block_added_ms[oldest_h]
                        conn.execute(
                            "UPDATE block_arrivals SET daemon_added_ms=COALESCE(daemon_added_ms, ?), "
                            "block_weight=COALESCE(block_weight, ?) WHERE height=?",
                            (ts_ms, bw, bh),
                        )
                elif ev_type == "tx_pool_add" and tx_hash:
                    relay_method = ev.get("relay_method")
                    ptag = ev.get("ephemeral_peer_tag") or None
                    existing_flag = bool(ev.get("existing_tx"))
                    tip_h = ev.get("tip_height")
                    max_used_h = ev.get("max_used_height")
                    sub_lat = None
                    if isinstance(tip_h, int):
                        ref = self.live_block_added_ms.get(tip_h)
                        if ref is None:
                            ba_row = conn.execute(
                                "SELECT COALESCE(daemon_added_ms, arrival_ms) FROM block_arrivals WHERE height=?",
                                (tip_h,),
                            ).fetchone()
                            if ba_row and ba_row[0] is not None:
                                sub_lat = max(0, ts_ms - int(ba_row[0]))
                        else:
                            sub_lat = max(0, ts_ms - int(ref[0]))
                    unlock_cliff = 1 if (isinstance(tip_h, int) and isinstance(max_used_h, int) and (tip_h - max_used_h) == 10) else 0
                    if not existing_flag:
                        self._record_burst_candidate(conn, tx_hash, ts_ms, relay_method, ev.get("fee"), ev.get("weight"))
                    else:
                        # Dandelion++ stem -> fluff relay upgrade on an existing pool tx!
                        first_row = conn.execute(
                            "SELECT ts_ms FROM daemon_events WHERE event_type='tx_pool_add' AND tx_hash=? ORDER BY id ASC LIMIT 1",
                            (tx_hash,),
                        ).fetchone()
                        if first_row:
                            s2f = max(0, ts_ms - int(first_row[0]))
                            conn.execute(
                                "UPDATE mempool_txs SET stem_to_fluff_ms=COALESCE(stem_to_fluff_ms, ?) WHERE tx_hash=?",
                                (s2f, tx_hash),
                            )
                    conn.execute(
                        "UPDATE mempool_txs SET daemon_admit_ms=COALESCE(daemon_admit_ms, ?), "
                        "relay_method=COALESCE(relay_method, ?), "
                        "ephemeral_peer_tag=COALESCE(ephemeral_peer_tag, ?), "
                        "sub_block_latency_ms=COALESCE(sub_block_latency_ms, ?), "
                        "is_unlock_cliff=MAX(COALESCE(is_unlock_cliff, 0), ?), "
                        "tip_height_at_broadcast=COALESCE(tip_height_at_broadcast, ?), "
                        "max_used_block_height=COALESCE(max_used_block_height, ?) "
                        "WHERE tx_hash=?",
                        (ts_ms, relay_method, ptag, sub_lat, unlock_cliff, tip_h, max_used_h, tx_hash),
                    )
                elif ev_type == "tx_relay_echo" and tx_hash:
                    seq = int(ev.get("seq") or 2)
                    relay_method = ev.get("relay_method")
                    ptag = ev.get("ephemeral_peer_tag") or None
                    first_row = conn.execute(
                        "SELECT COALESCE(daemon_admit_ms, first_seen_ms) FROM mempool_txs WHERE tx_hash=?",
                        (tx_hash,),
                    ).fetchone()
                    if not first_row:
                        first_row = conn.execute(
                            "SELECT ts_ms FROM daemon_events WHERE event_type='tx_pool_add' AND tx_hash=? ORDER BY id ASC LIMIT 1",
                            (tx_hash,),
                        ).fetchone()
                    delta_ms = max(0, ts_ms - int(first_row[0])) if (first_row and first_row[0] is not None) else None
                    conn.execute(
                        "INSERT INTO tx_relay_echoes(tx_hash, seq, ts_ms, relay_method, ephemeral_peer_tag, delta_from_first_ms) VALUES (?,?,?,?,?,?)",
                        (tx_hash, seq, ts_ms, relay_method, ptag, delta_ms),
                    )
                elif ev_type == "tx_evicted" and tx_hash:
                    kis = ev.get("key_images") or []
                    rings = ev.get("rings") or []
                    prev_row = conn.execute(
                        "SELECT first_seen_ms, fee_per_byte FROM mempool_txs WHERE tx_hash=?",
                        (tx_hash,),
                    ).fetchone()
                    first_seen = int(prev_row[0]) if prev_row else None
                    fpb = prev_row[1] if prev_row else None
                    residency = max(0, ts_ms - first_seen) if first_seen is not None else None
                    conn.execute(
                        """INSERT OR REPLACE INTO evicted_txs
                           (tx_hash, evicted_ms, reason, weight, first_seen_ms, residency_ms, fee_per_byte, key_images_json, rings_json)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (tx_hash, ts_ms, str(ev.get("reason") or "evicted"), ev.get("weight"),
                         first_seen, residency, fpb, json.dumps(kis), json.dumps(rings)),
                    )
                    for ki, ring in zip(kis, rings):
                        if isinstance(ki, str) and isinstance(ring, list) and ring:
                            self.record_ring_and_check_collision(
                                conn, ki, tx_hash, "evicted_tx", ring, ts_ms
                            )
                elif ev_type == "double_spend_rejected" and tx_hash:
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

    @staticmethod
    def _quantile(sorted_vals, q):
        if not sorted_vals:
            return None
        idx = (len(sorted_vals) - 1) * q
        lo = int(idx)
        hi = min(lo + 1, len(sorted_vals) - 1)
        return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo), 3)

    def poll_mempool(self, conn, ts_ms, tip_height=None):
        data = rpc_post(self.rpc_url, "/get_transaction_pool", {})
        txs = data.get("transactions") or []
        fee_rates = []
        for tx in txs:
            fee = tx.get("fee")
            weight = tx.get("weight")
            if isinstance(fee, int) and isinstance(weight, int) and weight > 0:
                fee_rates.append(fee / float(weight))
        fee_rates.sort()
        pool_size = len(txs)
        median_fpb = self._quantile(fee_rates, 0.5)
        p90_fpb = self._quantile(fee_rates, 0.9)
        if tip_height is not None:
            last_snap = conn.execute("SELECT ts_ms FROM mempool_fee_snapshots ORDER BY id DESC LIMIT 1").fetchone()
            # Record a compact fee-regime snapshot every 10s (or when pool changes significantly)
            if not last_snap or (ts_ms - int(last_snap[0])) >= 10000:
                conn.execute(
                    "INSERT INTO mempool_fee_snapshots(ts_ms, tip_height, pool_size, min_fee_per_byte, median_fee_per_byte, p90_fee_per_byte, max_fee_per_byte) VALUES (?,?,?,?,?,?,?)",
                    (
                        ts_ms,
                        tip_height,
                        pool_size,
                        round(fee_rates[0], 3) if fee_rates else None,
                        median_fpb,
                        p90_fpb,
                        round(fee_rates[-1], 3) if fee_rates else None,
                    ),
                )
        current_pool = {}
        for tx in txs:
            tx_hash = (tx.get("id_hash") or "").lower()
            if not tx_hash:
                continue
            fee = tx.get("fee")
            weight = tx.get("weight")
            fpb = round(fee / float(weight), 3) if isinstance(fee, int) and isinstance(weight, int) and weight > 0 else None
            existing = conn.execute("SELECT first_seen_ms, max_used_block_height, key_images_json, rings_json FROM mempool_txs WHERE tx_hash=?", (tx_hash,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE mempool_txs SET last_seen_ms=?, double_spend_seen=MAX(double_spend_seen, ?), relayed=MAX(relayed, ?) WHERE tx_hash=?",
                    (ts_ms, int(bool(tx.get("double_spend_seen"))), int(bool(tx.get("relayed"))), tx_hash),
                )
                current_pool[tx_hash] = {
                    "fee_per_byte": fpb,
                    "weight": weight,
                    "first_seen_ms": int(existing[0]),
                    "max_used_block_height": existing[1],
                    "key_images_json": existing[2],
                    "rings_json": existing[3],
                }
                continue
            tx_json_str = tx.get("tx_json")
            if not tx_json_str:
                continue
            try:
                parsed = json.loads(tx_json_str)
            except ValueError:
                continue
            kis, rings, extra_hex = extract_tx_rings(parsed)
            pct = None
            if fpb is not None and fee_rates:
                below = sum(1 for r in fee_rates if r <= fpb)
                pct = round(below / float(len(fee_rates)), 4)
            ev_row = conn.execute(
                "SELECT ts_ms, payload_json FROM daemon_events WHERE event_type='tx_pool_add' AND tx_hash=? ORDER BY id ASC LIMIT 1",
                (tx_hash,),
            ).fetchone()
            daemon_admit_ms = int(ev_row[0]) if ev_row else None
            ev_payload = json.loads(ev_row[1]) if ev_row else {}
            relay_method = ev_payload.get("relay_method")
            ptag = ev_payload.get("ephemeral_peer_tag") or None
            max_used_h = tx.get("max_used_block_height")
            ref_tip = ev_payload.get("tip_height") if isinstance(ev_payload.get("tip_height"), int) else tip_height
            sub_lat = None
            admit_ref = daemon_admit_ms if daemon_admit_ms is not None else ts_ms
            if isinstance(ref_tip, int):
                blk_ref = self.live_block_added_ms.get(ref_tip)
                if blk_ref is not None:
                    sub_lat = max(0, admit_ref - int(blk_ref[0]))
                else:
                    ba_row = conn.execute(
                        "SELECT COALESCE(daemon_added_ms, arrival_ms) FROM block_arrivals WHERE height=?",
                        (ref_tip,),
                    ).fetchone()
                    if ba_row and ba_row[0] is not None:
                        sub_lat = max(0, admit_ref - int(ba_row[0]))
            unlock_cliff = 1 if (isinstance(ref_tip, int) and isinstance(max_used_h, int) and (ref_tip - max_used_h) == 10) else 0
            kis_json = json.dumps(kis)
            rings_json = json.dumps(rings)
            conn.execute(
                """INSERT INTO mempool_txs
                   (tx_hash, first_seen_ms, last_seen_ms, daemon_admit_ms, relay_method,
                    ephemeral_peer_tag, sub_block_latency_ms, is_unlock_cliff,
                    node_receive_time, tip_height_at_broadcast, max_used_block_height,
                    fee, weight, fee_per_byte, pool_size_at_sighting, pool_fee_percentile,
                    pool_median_fee_per_byte, double_spend_seen, relayed,
                    input_count, output_count, extra_hex, key_images_json, rings_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    tx_hash,
                    ts_ms,
                    ts_ms,
                    daemon_admit_ms,
                    relay_method,
                    ptag,
                    sub_lat,
                    unlock_cliff,
                    tx.get("receive_time"),
                    tip_height,
                    max_used_h,
                    fee,
                    weight,
                    fpb,
                    pool_size,
                    pct,
                    median_fpb,
                    int(bool(tx.get("double_spend_seen"))),
                    int(bool(tx.get("relayed"))),
                    len(parsed.get("vin", [])),
                    len(parsed.get("vout", [])),
                    extra_hex,
                    kis_json,
                    rings_json,
                ),
            )
            current_pool[tx_hash] = {
                "fee_per_byte": fpb,
                "weight": weight,
                "first_seen_ms": ts_ms,
                "max_used_block_height": max_used_h,
                "key_images_json": kis_json,
                "rings_json": rings_json,
            }
            for ki, ring in zip(kis, rings):
                self.record_ring_and_check_collision(conn, ki, tx_hash, "mempool", ring, ts_ms)
        # Detect silent pool drops / evictions (vanished without any new block height advance)
        if self.active_mempool and self.last_height is not None and tip_height == self.last_height:
            for gone_h, meta in self.active_mempool.items():
                if gone_h not in current_pool:
                    conn.execute(
                        """INSERT OR IGNORE INTO evicted_txs
                           (tx_hash, evicted_ms, reason, weight, first_seen_ms, residency_ms, fee_per_byte, key_images_json, rings_json)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (
                            gone_h,
                            ts_ms,
                            "mempool_disappeared",
                            meta.get("weight"),
                            meta.get("first_seen_ms"),
                            max(0, ts_ms - int(meta["first_seen_ms"])) if meta.get("first_seen_ms") is not None else None,
                            meta.get("fee_per_byte"),
                            meta.get("key_images_json") or "[]",
                            meta.get("rings_json") or "[]",
                        ),
                    )
        self.active_mempool = current_pool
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
            unseen_txs = []
            included_fpbs = []
            for th in tx_hashes:
                row = conn.execute("SELECT first_seen_ms, fee_per_byte FROM mempool_txs WHERE tx_hash=?", (th,)).fetchone()
                if row:
                    waits.append(max(0, ts_ms - int(row[0])))
                    if row[1] is not None:
                        included_fpbs.append(float(row[1]))
                else:
                    unseen_txs.append(th)
            median_wait = sorted(waits)[len(waits) // 2] if waits else None
            block_ts = int(hdr.get("timestamp", 0))
            bhash = (hdr.get("hash") or "").lower()
            blk_live = self.live_block_added_ms.get(h)
            daemon_added_ms = blk_live[0] if blk_live else None
            block_weight = blk_live[1] if (blk_live and blk_live[1] is not None) else hdr.get("block_weight")
            conn.execute(
                """INSERT OR IGNORE INTO block_arrivals
                   (height, block_hash, prev_hash, block_timestamp, arrival_ms, daemon_added_ms,
                    block_weight, clock_skew_ms, tx_count, miner_extra_hex, miner_vout_count,
                    mempool_seen_count, median_mempool_wait_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    h,
                    bhash,
                    (hdr.get("prev_hash") or "").lower(),
                    block_ts,
                    ts_ms,
                    daemon_added_ms,
                    block_weight,
                    ts_ms - block_ts * 1000,
                    len(tx_hashes),
                    miner_extra,
                    miner_vouts,
                    len(waits),
                    median_wait,
                ),
            )
            # Hook #5: Direct-to-Miner ("0 ms mempool") & Eligible-but-Excluded Block-Template Audit
            tx_set = set(tx_hashes)
            excluded_fpbs = []
            excluded_count = 0
            for ph, pmeta in self.active_mempool.items():
                if ph not in tx_set:
                    excluded_count += 1
                    if pmeta.get("fee_per_byte") is not None:
                        excluded_fpbs.append(float(pmeta["fee_per_byte"]))
            included_fpbs.sort()
            excluded_fpbs.sort()
            conn.execute(
                """INSERT OR IGNORE INTO block_template_audits
                   (height, block_hash, arrival_ms, daemon_added_ms, block_weight, block_tx_count,
                    unseen_in_mempool_count, unseen_tx_hashes_json, excluded_eligible_count,
                    excluded_min_fpb, excluded_median_fpb, included_min_fpb, included_median_fpb)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    h,
                    bhash,
                    ts_ms,
                    daemon_added_ms,
                    block_weight,
                    len(tx_hashes),
                    len(unseen_txs),
                    json.dumps(unseen_txs),
                    excluded_count,
                    round(excluded_fpbs[0], 3) if excluded_fpbs else None,
                    self._quantile(excluded_fpbs, 0.5),
                    round(included_fpbs[0], 3) if included_fpbs else None,
                    self._quantile(included_fpbs, 0.5),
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
                tip_height = int(info.get("height", 1)) - 1
                self.poll_tip_arrival(conn, info, ts_ms)
                self.poll_mempool(conn, ts_ms, tip_height=tip_height)
                self.poll_alt_blocks(conn, ts_ms)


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
