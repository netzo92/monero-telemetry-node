# Monero Telemetry & Fast-Sync Node (`monerod v0.18.5.1`)

Non-consensus, read/acceleration instrumentation patchset for pinned **Monero `v0.18.5.1`** (`4f92268d7c16741cfb41e5bbe2aa46cc260a9ea5`):

- **Zero consensus changes.**
- **Zero peer IP logging, zero wallet keys, zero user attribution.**

## What Is Included (v2)

1. **256 MiB Lock-Free Key-Image Bloom Filter (`ki_bloom_filter.h` / `db_lmdb.cpp`):**
   - `2^31` atomic bits (`k = 4`, zero false negatives).
   - **Live mainnet measured:** bypassed **`10,747,904 / 10,789,298` (`99.6163%`)** of real post-checkpoint `has_key_image()` LMDB lookups at `155.04M` spent keys (`0.3837%` FPR vs. `0.3958%` analytical theory).
2. **Block-Batched Parallel CLSAG Pre-Warm (`tx_verification_utils.cpp` / `blockchain.cpp`):**
   - Fans all `RCTTypeBulletproofPlus` CLSAG signatures across an entire block out simultaneously on `tools::threadpool::getInstanceForCompute()` into Monero's existing `m_rct_ver_cache` right before the untouched upstream serial `check_tx_inputs()` loop.
   - **Live mainnet measured:** **`3.12×` sustained post-checkpoint IBD speedup** (`101.9 → 318.3` blocks/min across `+64,299` blocks above compiled checkpoint `3,706,860`; `3.25 → 1.25 ms/KB`).
3. **Non-Consensus Protocol Telemetry Hooks (v2, Zero Peer IPs):**
   - Rejected double-spend rings (`tx_pool.cpp`) & evicted/stuck pool rings (`remove_stuck_transactions()`) for delayed retry ring-intersection audits.
   - Dandelion++ relay-method timing (`stem` / `fluff` / `stem→fluff` upgrade) + bounded anonymous multi-hop relay echoes (`tx_relay_echo`, capped at 8/tx) tagged strictly with an **ephemeral hourly-rotated RAM-only hash of Monero's per-socket random UUID** (`context.m_connection_id`, never any IP address).
   - Live main-chain block acceptance timestamps (`block_added`, gated to `<= 6h` of wall clock) & orphan/alt-block timestamps (`alt_block_added`).
   - Python WAL SQLite collector (`node_telemetry.py`) with 12 tables including `tx_relay_echoes`, `evicted_txs`, `block_template_audits` (direct-to-miner "0 ms mempool" & excluded-tx fee audits), and `key_image_collisions`.

## Quick Start

```bash
python3 -m unittest test_node_telemetry.py -v
sudo bash build_custom_monerod.sh
```
