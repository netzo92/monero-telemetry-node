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


if __name__ == "__main__":
    unittest.main()
