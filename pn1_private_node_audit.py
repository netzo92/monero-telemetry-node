#!/usr/bin/env python3
"""PN1 head-to-head private validating-node audit & custom telemetry summary script.

Compares the synchronized private VPC node (`http://10.78.0.3:18081`) against the public
fallback RPC (`http://xmr-node.cakewallet.com:18081`) on:
  1. RPC latency (p50 / p95 ms) and block-scan throughput.
  2. Exact consensus agreement across sampled historical + modern blocks and `/get_outs` origins.
  3. Live summary of custom node telemetry (`telemetry.db`: mempool rings, fee-percentile
     snapshots, sub-second broadcast bursts, alt blocks, block-arrival clock skew, Dandelion++
     relay-method counts, and same-key_image ring collisions — strictly aggregate, zero PII).
"""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import time
import urllib.request


def rpc_post(base_url, endpoint, payload, timeout=20):
    t0 = time.perf_counter()
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{endpoint}",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data, round((time.perf_counter() - t0) * 1000.0, 2)


def percentile(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = (len(s) - 1) * p
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    return round(s[lo] + (s[hi] - s[lo]) * (idx - lo), 2)


def benchmark_endpoint(base_url, sample_heights, sample_outputs):
    info, info_ms = rpc_post(base_url, "/json_rpc", {"jsonrpc": "2.0", "id": "0", "method": "get_info"})
    blk_ms = []
    block_hashes = {}
    for h in sample_heights:
        resp, ms = rpc_post(base_url, "/json_rpc", {"jsonrpc": "2.0", "id": "b", "method": "get_block_header_by_height", "params": {"height": h}})
        blk_ms.append(ms)
        block_hashes[h] = resp.get("result", {}).get("block_header", {}).get("hash")
    outs_resp, outs_ms = rpc_post(base_url, "/get_outs", {
        "get_txid": True,
        "outputs": [{"amount": a, "index": i} for a, i in sample_outputs],
    })
    origins = {(a, i): (o.get("height"), o.get("txid")) for (a, i), o in zip(sample_outputs, outs_resp.get("outs", []))}
    res = info.get("result", {})
    return {
        "height": res.get("height"),
        "synchronized": res.get("synchronized"),
        "restricted": res.get("restricted"),
        "version": res.get("version"),
        "get_info_ms": info_ms,
        "block_header_p50_ms": percentile(blk_ms, 0.5),
        "block_header_p95_ms": percentile(blk_ms, 0.95),
        "get_outs_batch_ms": outs_ms,
        "block_hashes": block_hashes,
        "origins": origins,
    }


def summarize_telemetry_db(db_path):
    path = Path(db_path)
    if not path.is_file():
        return {"available": False}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        summary = {"available": True, "tables": sorted(tables)}
        for tbl in ("mempool_txs", "mempool_fee_snapshots", "broadcast_bursts", "alt_blocks", "block_arrivals", "key_image_collisions", "daemon_events", "tx_relay_echoes", "evicted_txs", "block_template_audits"):
            if tbl in tables:
                summary[f"{tbl}_count"] = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
        if "daemon_events" in tables:
            summary["daemon_event_breakdown"] = dict(conn.execute("SELECT event_type, COUNT(*) FROM daemon_events GROUP BY event_type").fetchall())
            de_cols = {r[1] for r in conn.execute("PRAGMA table_info(daemon_events)")}
            if "payload_json" in de_cols:
                bloom_row = conn.execute(
                    "SELECT payload_json FROM daemon_events WHERE event_type='ki_bloom_stats' ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if bloom_row:
                    b = json.loads(bloom_row[0])
                    fm = int(b.get("fast_misses") or 0)
                    ft = int(b.get("fallthroughs") or 0)
                    tot = fm + ft
                    summary["ki_bloom_latest"] = {
                        "inserted": int(b.get("inserted") or 0),
                        "fast_misses": fm,
                        "fallthroughs": ft,
                        "miss_avoidance_pct": round(100.0 * fm / tot, 4) if tot else None,
                    }
        if "mempool_txs" in tables:
            summary["relay_method_breakdown"] = {
                str(k): v for k, v in conn.execute("SELECT relay_method, COUNT(*) FROM mempool_txs GROUP BY relay_method").fetchall()
            }
            cols = {r[1] for r in conn.execute("PRAGMA table_info(mempool_txs)")}
            if "is_unlock_cliff" in cols:
                summary["unlock_cliff_txs_count"] = conn.execute(
                    "SELECT COUNT(*) FROM mempool_txs WHERE is_unlock_cliff = 1"
                ).fetchone()[0]
            if "sub_block_latency_ms" in cols:
                lats = [r[0] for r in conn.execute("SELECT sub_block_latency_ms FROM mempool_txs WHERE sub_block_latency_ms IS NOT NULL")]
                summary["sub_block_latency_p50_ms"] = percentile(lats, 0.5)
                summary["sub_block_latency_p95_ms"] = percentile(lats, 0.95)
                if "is_unlock_cliff" in cols:
                    cl_lats = [r[0] for r in conn.execute("SELECT sub_block_latency_ms FROM mempool_txs WHERE is_unlock_cliff = 1 AND sub_block_latency_ms IS NOT NULL")]
                    summary["unlock_cliff_latency_p50_ms"] = percentile(cl_lats, 0.5)
            if "stem_to_fluff_ms" in cols:
                s2f = [r[0] for r in conn.execute("SELECT stem_to_fluff_ms FROM mempool_txs WHERE stem_to_fluff_ms IS NOT NULL")]
                summary["stem_to_fluff_count"] = len(s2f)
                summary["stem_to_fluff_p50_ms"] = percentile(s2f, 0.5)
        if "block_template_audits" in tables:
            row = conn.execute(
                "SELECT SUM(block_tx_count), SUM(unseen_in_mempool_count), SUM(excluded_eligible_count) FROM block_template_audits"
            ).fetchone()
            if row and row[0]:
                summary["block_template_summary"] = {
                    "audited_block_txs": int(row[0]),
                    "unseen_direct_to_miner_txs": int(row[1] or 0),
                    "direct_to_miner_pct": round(100.0 * (row[1] or 0) / row[0], 4),
                    "excluded_eligible_txs_total": int(row[2] or 0),
                }
        if "key_image_collisions" in tables:
            summary["deterministic_spend_exposures"] = conn.execute(
                "SELECT COUNT(*) FROM key_image_collisions WHERE deterministic_spend_exposed = 1"
            ).fetchone()[0]
        if "block_arrivals" in tables:
            skews = [r[0] for r in conn.execute("SELECT clock_skew_ms FROM block_arrivals WHERE clock_skew_ms IS NOT NULL")]
            summary["block_clock_skew_p50_ms"] = percentile(skews, 0.5)
            summary["block_clock_skew_p95_ms"] = percentile(skews, 0.95)
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-node", default="http://10.78.0.3:18081")
    parser.add_argument("--public-node", default="http://xmr-node.cakewallet.com:18081")
    parser.add_argument("--telemetry-db", default="/var/lib/monero/telemetry/telemetry.db")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    sample_heights = [10000, 100000, 1000000, 1220516, 2688888, 3000000, 3500000, 3800000]
    sample_outputs = [(0, 1000), (0, 1000000), (0, 50000000), (0, 100000000), (1000000000000, 100)]

    priv = benchmark_endpoint(args.private_node, sample_heights, sample_outputs)
    pub = benchmark_endpoint(args.public_node, sample_heights, sample_outputs)

    block_matches = sum(1 for h in sample_heights if priv["block_hashes"].get(h) == pub["block_hashes"].get(h))
    origin_matches = sum(1 for k in sample_outputs if priv["origins"].get(k) == pub["origins"].get(k))
    speedup_header = round(pub["block_header_p50_ms"] / max(priv["block_header_p50_ms"], 0.01), 2)
    speedup_outs = round(pub["get_outs_batch_ms"] / max(priv["get_outs_batch_ms"], 0.01), 2)

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "private_node": {k: v for k, v in priv.items() if k not in ("block_hashes", "origins")},
        "public_node": {k: v for k, v in pub.items() if k not in ("block_hashes", "origins")},
        "reconciliation": {
            "block_header_matches": block_matches,
            "block_header_total": len(sample_heights),
            "origin_matches": origin_matches,
            "origin_total": len(sample_outputs),
            "exact_agreement": block_matches == len(sample_heights) and origin_matches == len(sample_outputs),
        },
        "latency_speedup": {
            "block_header_p50_x": speedup_header,
            "get_outs_batch_x": speedup_outs,
        },
        "custom_telemetry": summarize_telemetry_db(args.telemetry_db),
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
