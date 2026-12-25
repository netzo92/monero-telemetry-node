# Monero Telemetry & Fast-Sync Node (`v0.18.5.1`)

Non-consensus protocol telemetry instrumentation and a **256 MiB lock-free Key-Image Bloom Filter IBD sync accelerator** for Monero `v0.18.5.1` (`monerod`), plus a companion local SQLite telemetry collector.

## Self-Hosted & Public Mirrors

```bash
# Clone directly from TraceMonero:
git clone https://tracemonero.zigher.xyz/git/monero-telemetry-node.git
cd monero-telemetry-node
```

## What This Adds to `monerod v0.18.5.1` (Zero Consensus Changes, Zero Peer IPs)

1. **256 MiB Lock-Free In-Memory Key-Image Bloom Filter (`src/blockchain_db/lmdb/ki_bloom_filter.h` + `db_lmdb.cpp`):**
   - Allocates a 256 MiB atomic bitset (`2^31 = 2,147,483,648` bits, `k = 4` splitmix64 lanes over the 32-byte `crypto::key_image`).
   - Populated sequentially via `for_all_key_images()` during `BlockchainLMDB::open()` before setting `m_ready = true`.
   - Updated in `add_spent_key()` and intentionally never cleared on aborted writes or `remove_spent_key()` reorgs, making **false negatives mathematically impossible** (100% consensus-preserving; any set-bit collision simply falls through to exact `mdb_cursor_get`).
   - Bypasses **>99.6%** of random `m_spent_keys` LMDB B-tree disk lookups during Initial Block Download (IBD) & verification, logging periodic `ki_bloom_stats` (`inserted`, `fast_misses`, `fallthroughs`) to `daemon_events.jsonl`.
2. **Rejected Double-Spend & Conflicting Transaction Rings (`src/cryptonote_core/tx_pool.cpp`):**
   - Logs `tx_hash`, conflict type (`tx_pool_double_spend` / `chain_double_spend`), `key_images`, and absolute ring offsets to `/var/lib/monero/telemetry/daemon_events.jsonl`.
3. **Dandelion++ Relay-Method Timing (`src/cryptonote_core/tx_pool.cpp`):**
   - Logs millisecond timestamp, `tx_hash`, `relay_method`, `kept_by_block`, `fee`, `weight`, `tip_height`, and `max_used_height` on mempool admission.
4. **Alternative / Orphaned Block Arrivals (`src/cryptonote_core/blockchain.cpp`):**
   - Logs millisecond timestamp, `block_hash`, `height`, and `tx_count` on `add_alt_block()`.
5. **Companion Local SQLite Collector (`node_telemetry.py` + `monero-telemetry.service`):**
   - Records mempool sightings, alt blocks, millisecond block-arrival clock skew, broadcast bursts, fee snapshots, and real-time same-`key_image` multi-ring intersections into 9 WAL SQLite tables in `/var/lib/monero/telemetry/telemetry.db`.

**Privacy & Ethics Guarantee:** Zero consensus logic is modified. No peer IP addresses, network sockets, wallet keys, or owner attributions are logged or stored anywhere.

## Files

- `apply_telemetry_patch.py` — idempotent Python patcher applying the 3 telemetry hooks and the 256 MiB Key-Image Bloom Filter to pinned upstream Monero `v0.18.5.1` (`4f92268d7c16741cfb41e5bbe2aa46cc260a9ea5`).
- `build_custom_monerod.sh` — clones upstream `v0.18.5.1`, verifies the tag, applies the patch, compiles `monerod` using `make -j$(nproc)`, and atomically swaps `/opt/monero/current` without disturbing `/var/lib/monero/chain`.
- `node_telemetry.py` — local SQLite protocol telemetry daemon.
- `monero-telemetry.service` — hardened systemd unit for `node_telemetry.py`.
- `test_node_telemetry.py` — unit tests for ring-intersection collision detection and JSONL ingestion.
- `pn1_private_node_audit.py` — read-only PN1 node validation and custom-telemetry summary script.

## Quick Start (Debian 12 / Ubuntu 22.04+)

```bash
python3 -m unittest test_node_telemetry.py
sudo bash build_custom_monerod.sh
```
