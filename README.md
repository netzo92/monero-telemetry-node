# Monero Telemetry Node (`v0.18.5.1`)

Non-consensus, read-only protocol telemetry instrumentation for Monero `v0.18.5.1` (`monerod`) plus a companion local SQLite telemetry collector.

## What this collects (strictly non-PII protocol research)

1. **Rejected double-spend & conflicting transaction rings** (`src/cryptonote_core/tx_pool.cpp`): logs `tx_hash`, conflict type (`tx_pool_double_spend` / `chain_double_spend`), `key_images`, and absolute ring offsets to `/var/lib/monero/telemetry/daemon_events.jsonl`.
2. **Dandelion++ relay-method timing** (`src/cryptonote_core/tx_pool.cpp`): logs millisecond timestamp, `tx_hash`, `relay_method`, `kept_by_block`, `fee`, and `weight` on mempool admission.
3. **Alternative / orphaned block arrivals** (`src/cryptonote_core/blockchain.cpp`): logs millisecond timestamp, `block_hash`, `height`, and `tx_count` when an alternative chain block is stored.
4. **Companion RPC telemetry daemon** (`node_telemetry.py` + `monero-telemetry.service`): records mempool sightings, alt blocks, millisecond block-arrival clock skew, and real-time same-`key_image` multi-ring intersections into `/var/lib/monero/telemetry/telemetry.db`.

**Privacy & safety boundary:** Zero consensus logic is modified. No peer IP addresses, network sockets, or wallet keys are logged or stored anywhere.

## Files

- `apply_telemetry_patch.py` — applies the read-only C++ header and 4 telemetry hook lines to an upstream Monero `v0.18.5.1` checkout.
- `build_custom_monerod.sh` — clones upstream `v0.18.5.1`, verifies the tag, applies the patch, builds `monerod`, and atomically swaps `/opt/monero/current` without disturbing `/var/lib/monero/chain`.
- `node_telemetry.py` — local SQLite protocol telemetry collector.
- `monero-telemetry.service` — hardened systemd unit for `node_telemetry.py`.
- `test_node_telemetry.py` — unit tests for ring-intersection collision detection.

## Quick start (Debian 12)

```bash
python3 -m unittest test_node_telemetry.py
sudo bash build_custom_monerod.sh
```
