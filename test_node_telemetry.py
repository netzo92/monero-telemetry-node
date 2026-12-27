"""Unit tests for TraceGrove's custom Monero node protocol telemetry daemon."""

from contextlib import closing
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("node_telemetry", ROOT / "node_telemetry.py")
telemetry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(telemetry)


class NodeTelemetryTests(unittest.TestCase):
    def test_detects_deterministic_ring_intersection_from_rejected_double_spend(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "telemetry.db"
            events_path = root / "daemon_events.jsonl"
            collector = telemetry.TelemetryCollector("http://127.0.0.1:18081", db_path, events_path)

            ki = "aa" * 32
            tx1 = "11" * 32
            tx2 = "22" * 32
            # Ring 1 seen in mempool: true spend 5000 + 15 decoys
            ring1 = [100, 200, 300, 5000, 6000]
            # Ring 2 rejected by custom monerod as double-spend: same true spend 5000 + different decoys
            ring2 = [150, 250, 350, 5000, 7000]

            events_path.write_text(
                json.dumps({
                    "event": "double_spend_rejected",
                    "ts_ms": 1700000002000,
                    "tx_hash": tx2,
                    "reason": "tx_pool_double_spend",
                    "key_images": [ki],
                    "rings": [ring2],
                }) + "\n",
                encoding="utf-8",
            )

            with closing(collector.connect()) as conn, conn:
                collector.record_ring_and_check_collision(conn, ki, tx1, "mempool", ring1, 1700000001000)
                ingested = collector.ingest_daemon_events(conn)
                self.assertEqual(ingested, 1)
                row = conn.execute(
                    "SELECT distinct_ring_count, intersection_json, intersection_size, deterministic_spend_exposed FROM key_image_collisions WHERE key_image=?",
                    (ki,),
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row[0], 2)
                self.assertEqual(json.loads(row[1]), [5000])
                self.assertEqual(row[2], 1)
                self.assertEqual(row[3], 1)

    def test_records_broadcast_tip_fee_percentiles_and_subsecond_bursts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "telemetry.db"
            events_path = root / "daemon_events.jsonl"
            collector = telemetry.TelemetryCollector("http://127.0.0.1:18081", db_path, events_path)

            t1, t2, t3 = "a1" * 32, "b2" * 32, "c3" * 32
            events_path.write_text(
                "\n".join([
                    json.dumps({"event": "tx_pool_add", "ts_ms": 1700000000100, "tx_hash": t1, "relay_method": 1, "fee": 20000, "weight": 2000, "tip_height": 3835650, "max_used_height": 3835640}),
                    json.dumps({"event": "tx_pool_add", "ts_ms": 1700000000450, "tx_hash": t2, "relay_method": 1, "fee": 40000, "weight": 2000, "tip_height": 3835650, "max_used_height": 3835645}),
                    json.dumps({"event": "tx_pool_add", "ts_ms": 1700000000900, "tx_hash": t3, "relay_method": 2, "fee": 100000, "weight": 2000, "tip_height": 3835650, "max_used_height": 3835649}),
                ]) + "\n",
                encoding="utf-8",
            )
            pool_resp = {
                "status": "OK",
                "transactions": [
                    {"id_hash": t1, "fee": 20000, "weight": 2000, "receive_time": 1700000000, "max_used_block_height": 3835640, "tx_json": json.dumps({"vin": [{"key": {"k_image": "01" * 32, "key_offsets": [10, 5]}}], "vout": [{}], "extra": [1, 2]})},
                    {"id_hash": t2, "fee": 40000, "weight": 2000, "receive_time": 1700000000, "max_used_block_height": 3835645, "tx_json": json.dumps({"vin": [{"key": {"k_image": "02" * 32, "key_offsets": [20, 5]}}], "vout": [{}], "extra": [1, 2]})},
                    {"id_hash": t3, "fee": 100000, "weight": 2000, "receive_time": 1700000000, "max_used_block_height": 3835649, "tx_json": json.dumps({"vin": [{"key": {"k_image": "03" * 32, "key_offsets": [30, 5]}}], "vout": [{}], "extra": [1, 2]})},
                ],
            }
            orig_post = telemetry.rpc_post
            telemetry.rpc_post = lambda url, ep, pl, timeout=10: pool_resp
            try:
                with closing(collector.connect()) as conn, conn:
                    collector.ingest_daemon_events(conn)
                    collector.poll_mempool(conn, 1700000001000, tip_height=3835650)
                    burst = conn.execute("SELECT tx_count, duration_ms, tx_hashes_json FROM broadcast_bursts").fetchone()
                    self.assertIsNotNone(burst)
                    self.assertEqual(burst[0], 3)
                    self.assertEqual(burst[1], 800)
                    self.assertEqual(json.loads(burst[2]), [t1, t2, t3])
                    tx_row = conn.execute(
                        "SELECT tip_height_at_broadcast, max_used_block_height, fee_per_byte, pool_fee_percentile, daemon_admit_ms, relay_method FROM mempool_txs WHERE tx_hash=?",
                        (t2,),
                    ).fetchone()
                    self.assertEqual(tx_row[0], 3835650)
                    self.assertEqual(tx_row[1], 3835645)
                    self.assertAlmostEqual(tx_row[2], 20.0)
                    self.assertAlmostEqual(tx_row[3], 2.0 / 3.0, places=3)
                    self.assertEqual(tx_row[4], 1700000000450)
                    self.assertEqual(tx_row[5], 1)
                    snap = conn.execute("SELECT tip_height, pool_size, median_fee_per_byte FROM mempool_fee_snapshots").fetchone()
                    self.assertEqual(snap, (3835650, 3, 20.0))
            finally:
                telemetry.rpc_post = orig_post

    def test_v2_evicted_retry_echoes_unlock_cliff_and_block_template_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "telemetry.db"
            events_path = root / "daemon_events.jsonl"
            collector = telemetry.TelemetryCollector("http://127.0.0.1:18081", db_path, events_path)

            ki = "cc" * 32
            t_evict = "e1" * 32
            t_retry = "e2" * 32
            t_excl = "e3" * 32
            t_direct = "e4" * 32
            bhash_prev = "b0" * 32
            bhash_new = "b1" * 32

            events_path.write_text(
                "\n".join([
                    # Block 3835700 accepted at t=1700001000000
                    json.dumps({"event": "block_added", "ts_ms": 1700001000000, "block_hash": bhash_prev, "height": 3835700, "block_timestamp": 1700000999, "tx_count": 20, "block_weight": 85000}),
                    # Unlock-cliff tx arrives 2,400 ms after block 3835700 as Dandelion++ stem (relay_method=2)
                    json.dumps({"event": "tx_pool_add", "ts_ms": 1700001002400, "tx_hash": t_retry, "relay_method": 2, "existing_tx": False, "ephemeral_peer_tag": "a1b2c3d4", "fee": 40000, "weight": 2000, "tip_height": 3835700, "max_used_height": 3835690}),
                    # Same tx upgrades stem -> fluff 14,000 ms later
                    json.dumps({"event": "tx_pool_add", "ts_ms": 1700001016400, "tx_hash": t_retry, "relay_method": 1, "existing_tx": True, "ephemeral_peer_tag": "deadbeef", "fee": 40000, "weight": 2000, "tip_height": 3835700, "max_used_height": 3835690}),
                    # Multi-hop relay echoes from distinct ephemeral tags
                    json.dumps({"event": "tx_relay_echo", "ts_ms": 1700001016550, "tx_hash": t_retry, "seq": 2, "relay_method": 1, "ephemeral_peer_tag": "11223344"}),
                    json.dumps({"event": "tx_relay_echo", "ts_ms": 1700001016820, "tx_hash": t_retry, "seq": 3, "relay_method": 1, "ephemeral_peer_tag": "55667788"}),
                    # Prior stuck tx evicted with different decoys around same real spend 9000!
                    json.dumps({"event": "tx_evicted", "ts_ms": 1700000990000, "tx_hash": t_evict, "reason": "stuck_timeout", "weight": 2000, "key_images": [ki], "rings": [[100, 200, 9000, 9500]]}),
                    # New block 3835701 lands
                    json.dumps({"event": "block_added", "ts_ms": 1700001120000, "block_hash": bhash_new, "height": 3835701, "block_timestamp": 1700001119, "tx_count": 2, "block_weight": 42000}),
                ]) + "\n",
                encoding="utf-8",
            )

            pool_resp = {
                "status": "OK",
                "transactions": [
                    {"id_hash": t_retry, "fee": 40000, "weight": 2000, "receive_time": 1700001002, "max_used_block_height": 3835690, "tx_json": json.dumps({"vin": [{"key": {"k_image": ki, "key_offsets": [300, 200, 8500, 1000]}}], "vout": [{}, {}], "extra": [1, 2]})},
                    {"id_hash": t_excl, "fee": 10000, "weight": 2000, "receive_time": 1700001003, "max_used_block_height": 3835680, "tx_json": json.dumps({"vin": [{"key": {"k_image": "dd" * 32, "key_offsets": [10, 20]}}], "vout": [{}, {}], "extra": [1, 2]})},
                ],
            }
            block_resp = {
                "result": {
                    "block_header": {"hash": bhash_new, "prev_hash": bhash_prev, "timestamp": 1700001119, "block_weight": 42000},
                    "json": json.dumps({"tx_hashes": [t_retry, t_direct], "miner_tx": {"extra": [1], "vout": [{}]}}),
                }
            }
            txs_resp = {"txs": []}

            orig_post = telemetry.rpc_post
            def fake_post(url, ep, pl, timeout=10):
                if ep == "/get_transaction_pool":
                    return pool_resp
                if ep == "/json_rpc" and pl.get("method") == "get_block":
                    return block_resp
                if ep == "/get_transactions":
                    return txs_resp
                return {}
            telemetry.rpc_post = fake_post
            try:
                collector.last_height = 3835700
                with closing(collector.connect()) as conn, conn:
                    collector.ingest_daemon_events(conn)
                    collector.poll_mempool(conn, 1700001005000, tip_height=3835700)
                    # Check delayed evicted-ring retry intersection exposed real spend 9000!
                    col = conn.execute(
                        "SELECT intersection_json, deterministic_spend_exposed FROM key_image_collisions WHERE key_image=?",
                        (ki,),
                    ).fetchone()
                    self.assertIsNotNone(col)
                    self.assertEqual(json.loads(col[0]), [9000])
                    self.assertEqual(col[1], 1)

                    # Check unlock-cliff sub-block latency (2,400 ms) & ephemeral tag
                    mrow = conn.execute(
                        "SELECT sub_block_latency_ms, is_unlock_cliff, ephemeral_peer_tag FROM mempool_txs WHERE tx_hash=?",
                        (t_retry,),
                    ).fetchone()
                    self.assertEqual(mrow, (2400, 1, "a1b2c3d4"))

                    # Check multi-hop relay echoes recorded with deltas from first sighting
                    echoes = conn.execute(
                        "SELECT seq, ephemeral_peer_tag, delta_from_first_ms FROM tx_relay_echoes WHERE tx_hash=? ORDER BY seq",
                        (t_retry,),
                    ).fetchall()
                    self.assertEqual(echoes, [(2, "11223344", 14150), (3, "55667788", 14420)])

                    # Now block 3835701 lands containing t_retry + unseen direct-to-miner t_direct, excluding t_excl!
                    collector.poll_tip_arrival(conn, {"synchronized": True, "height": 3835702}, 1700001120500)
                    audit = conn.execute(
                        "SELECT block_tx_count, unseen_in_mempool_count, unseen_tx_hashes_json, excluded_eligible_count, excluded_min_fpb, included_min_fpb FROM block_template_audits WHERE height=3835701"
                    ).fetchone()
                    self.assertEqual(audit[0], 2)
                    self.assertEqual(audit[1], 1)
                    self.assertEqual(json.loads(audit[2]), [t_direct])
                    self.assertEqual(audit[3], 1)
                    self.assertAlmostEqual(audit[4], 5.0)
                    self.assertAlmostEqual(audit[5], 20.0)
            finally:
                telemetry.rpc_post = orig_post


if __name__ == "__main__":
    unittest.main()
