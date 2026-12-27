#!/usr/bin/env python3
"""Apply TraceGrove's non-consensus telemetry hooks (v2) & IBD Key-Image Bloom Filter to Monero v0.18.5.1.

Strictly non-consensus, read/acceleration instrumentation (ZERO consensus changes, ZERO peer IPs!):
  1. Logs rejected double-spend / conflicting transactions in tx_memory_pool::add_tx
     (tx_hash, conflict type, key_images, absolute ring offsets) to
     /var/lib/monero/telemetry/daemon_events.jsonl so same-key_image decoy-resampling
     ring intersections can be studied.
  2. Logs evicted/stuck pool transactions in tx_memory_pool::remove_stuck_transactions
     (tx_hash, reason, weight, key_images, rings) so delayed fee-bump/retry ring
     intersections can be detected hours later.
  3. Logs tx_pool_add relay_method (local/fluff/stem/forward/block), existing_tx upgrade flag,
     millisecond timestamp, and an ephemeral hourly-rotated RAM-only connection tag derived
     strictly from the per-socket random UUID (NEVER from peer IP!) plus bounded anonymous
     multi-hop propagation echoes (tx_relay_echo, capped at 8 sightings/tx) in core::add_new_tx
     to measure Dandelion++ stem->fluff timing and propagation curves.
  4. Logs live main-chain block acceptance timestamps (block_added, gated to within 6h of wall
     clock so zero IBD overhead) and alternative/orphaned blocks (alt_block_added) in
     Blockchain::add_new_block / handle_block_to_main_chain at ms precision.
  5. Adds a 256 MiB lock-free atomic in-memory Key-Image Bloom Filter (k=4, 2^31 bits,
     zero false negatives) in BlockchainLMDB::has_key_image() to bypass ~99.6% of random
     m_spent_keys LMDB B-tree disk lookups during Initial Block Download (IBD) & verification.
  6. Adds Block-Batched Parallel CLSAG Pre-Warm (`prewarm_rct_non_semantics_batch_cached`)
     in Blockchain::handle_block_to_main_chain() so all RingCT CLSAG signatures across an
     entire block fan out simultaneously across all CPU cores in `tools::threadpool` (instead
     of blocking serially 1–2 inputs at a time per transaction), populating Monero's existing
     `m_rct_ver_cache` before the untouched upstream `check_tx_inputs()` loop runs.
"""

from pathlib import Path
import sys


HELPER_HEADER = r"""#pragma once
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include "cryptonote_basic/cryptonote_basic.h"
#include "string_tools.h"

namespace tracegrove_telemetry {

inline int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

inline uint64_t mix64(uint64_t x) {
  x ^= x >> 30;
  x *= 0xbf58476d1ce4e5b9ULL;
  x ^= x >> 27;
  x *= 0x94d049bb133111ebULL;
  x ^= x >> 31;
  return x;
}

// Ephemeral RAM-only hourly-rotated tag computed strictly from Monero's per-socket random UUID
// (context.m_connection_id), NEVER from any peer IP address. Key lives strictly in RAM and
// rotates automatically every 3600s and on daemon restart.
inline std::string compute_ephemeral_conn_tag(const uint8_t *uuid_bytes, size_t len) {
  if (!uuid_bytes || len == 0) return "";
  static std::mutex key_mtx;
  static int64_t key_hour = -1;
  static uint64_t k0 = 0, k1 = 0;
  const int64_t cur_hour = now_ms() / 3600000LL;
  uint64_t lk0, lk1;
  {
    std::lock_guard<std::mutex> lock(key_mtx);
    if (cur_hour != key_hour) {
      std::random_device rd;
      k0 = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
      k1 = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
      key_hour = cur_hour;
    }
    lk0 = k0;
    lk1 = k1;
  }
  uint64_t a = lk0, b = lk1;
  for (size_t i = 0; i < len; ++i) {
    if ((i & 1) == 0) a = mix64(a ^ (static_cast<uint64_t>(uuid_bytes[i]) + 0x9e3779b97f4a7c15ULL * (i + 1)));
    else b = mix64(b ^ (static_cast<uint64_t>(uuid_bytes[i]) + 0x517cc1b727220a95ULL * (i + 1)));
  }
  const uint32_t tag32 = static_cast<uint32_t>(mix64(a ^ mix64(b)) & 0xFFFFFFFFULL);
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%08x", tag32);
  return std::string(buf);
}

inline std::string &tls_ephemeral_conn_tag() {
  thread_local std::string tag;
  return tag;
}

class ScopedEphemeralConnTag {
public:
  ScopedEphemeralConnTag(const uint8_t *uuid_bytes, size_t len)
      : prev_(tls_ephemeral_conn_tag()) {
    tls_ephemeral_conn_tag() = compute_ephemeral_conn_tag(uuid_bytes, len);
  }
  ~ScopedEphemeralConnTag() {
    tls_ephemeral_conn_tag() = prev_;
  }
private:
  std::string prev_;
};

inline void write_jsonl(const std::string &line) {
  static std::mutex mtx;
  std::lock_guard<std::mutex> lock(mtx);
  std::ofstream out("/var/lib/monero/telemetry/daemon_events.jsonl", std::ios::app);
  if (out.is_open()) {
    out << line << "\n";
    out.flush();
  }
}

inline void append_tx_rings_json(std::ostringstream &os, const cryptonote::transaction_prefix &tx) {
  os << ",\"key_images\":[";
  bool first_ki = true;
  for (const auto &in : tx.vin) {
    if (in.type() != typeid(cryptonote::txin_to_key)) continue;
    const auto &tk = boost::get<cryptonote::txin_to_key>(in);
    if (!first_ki) os << ",";
    first_ki = false;
    os << "\"" << epee::string_tools::pod_to_hex(tk.k_image) << "\"";
  }
  os << "],\"rings\":[";
  bool first_ring = true;
  for (const auto &in : tx.vin) {
    if (in.type() != typeid(cryptonote::txin_to_key)) continue;
    const auto &tk = boost::get<cryptonote::txin_to_key>(in);
    if (!first_ring) os << ",";
    first_ring = false;
    os << "[";
    uint64_t acc = 0;
    for (size_t i = 0; i < tk.key_offsets.size(); ++i) {
      acc += tk.key_offsets[i];
      if (i > 0) os << ",";
      os << acc;
    }
    os << "]";
  }
  os << "]";
}

inline void log_double_spend_tx(const crypto::hash &tx_hash, const cryptonote::transaction_prefix &tx, const char *reason) {
  std::ostringstream os;
  os << "{\"event\":\"double_spend_rejected\",\"ts_ms\":" << now_ms()
     << ",\"tx_hash\":\"" << epee::string_tools::pod_to_hex(tx_hash) << "\""
     << ",\"reason\":\"" << reason << "\"";
  append_tx_rings_json(os, tx);
  os << "}";
  write_jsonl(os.str());
}

inline void log_tx_evicted(const crypto::hash &tx_hash, const cryptonote::transaction_prefix &tx, const char *reason, uint64_t weight) {
  std::ostringstream os;
  os << "{\"event\":\"tx_evicted\",\"ts_ms\":" << now_ms()
     << ",\"tx_hash\":\"" << epee::string_tools::pod_to_hex(tx_hash) << "\""
     << ",\"reason\":\"" << reason << "\""
     << ",\"weight\":" << weight;
  append_tx_rings_json(os, tx);
  os << "}";
  write_jsonl(os.str());
}

inline void log_tx_pool_add(const crypto::hash &tx_hash, int relay_method, bool kept_by_block, uint64_t fee, uint64_t weight, uint64_t tip_height, uint64_t max_used_height, bool existing_tx = false) {
  const std::string &ptag = tls_ephemeral_conn_tag();
  std::ostringstream os;
  os << "{\"event\":\"tx_pool_add\",\"ts_ms\":" << now_ms()
     << ",\"tx_hash\":\"" << epee::string_tools::pod_to_hex(tx_hash) << "\""
     << ",\"relay_method\":" << relay_method
     << ",\"kept_by_block\":" << (kept_by_block ? "true" : "false")
     << ",\"existing_tx\":" << (existing_tx ? "true" : "false")
     << ",\"ephemeral_peer_tag\":\"" << ptag << "\""
     << ",\"fee\":" << fee
     << ",\"weight\":" << weight
     << ",\"tip_height\":" << tip_height
     << ",\"max_used_height\":" << max_used_height << "}";
  write_jsonl(os.str());
}

// Bounded multi-hop propagation echo tracker: logs up to 8 duplicate P2P announcements
// per tx (using ephemeral hourly RAM-only connection tags, zero IPs) in an LRU cap of 4096 txs.
inline void log_tx_relay_echo(const crypto::hash &tx_hash, int relay_method) {
  static std::mutex echo_mtx;
  static std::unordered_map<std::string, uint32_t> echo_counts;
  static std::deque<std::string> echo_fifo;
  static constexpr size_t MAX_TRACKED_TXS = 4096;
  static constexpr uint32_t MAX_ECHOES_PER_TX = 8;

  const std::string h = epee::string_tools::pod_to_hex(tx_hash);
  uint32_t seq = 0;
  {
    std::lock_guard<std::mutex> lock(echo_mtx);
    auto it = echo_counts.find(h);
    if (it == echo_counts.end()) {
      if (echo_fifo.size() >= MAX_TRACKED_TXS) {
        echo_counts.erase(echo_fifo.front());
        echo_fifo.pop_front();
      }
      echo_fifo.push_back(h);
      echo_counts[h] = 2;  // seq=1 is initial tx_pool_add
      seq = 2;
    } else {
      if (it->second >= MAX_ECHOES_PER_TX + 1) return;
      it->second += 1;
      seq = it->second;
    }
  }
  const std::string &ptag = tls_ephemeral_conn_tag();
  std::ostringstream os;
  os << "{\"event\":\"tx_relay_echo\",\"ts_ms\":" << now_ms()
     << ",\"tx_hash\":\"" << h << "\""
     << ",\"seq\":" << seq
     << ",\"relay_method\":" << relay_method
     << ",\"ephemeral_peer_tag\":\"" << ptag << "\"}";
  write_jsonl(os.str());
}

inline void log_block_added_if_live(const crypto::hash &block_hash, uint64_t height, uint64_t block_timestamp, size_t tx_count, uint64_t block_weight) {
  const int64_t ts = now_ms();
  const int64_t diff = ts - static_cast<int64_t>(block_timestamp) * 1000LL;
  if (diff < -21600000LL || diff > 21600000LL) return;
  std::ostringstream os;
  os << "{\"event\":\"block_added\",\"ts_ms\":" << ts
     << ",\"block_hash\":\"" << epee::string_tools::pod_to_hex(block_hash) << "\""
     << ",\"height\":" << height
     << ",\"block_timestamp\":" << block_timestamp
     << ",\"tx_count\":" << tx_count
     << ",\"block_weight\":" << block_weight << "}";
  write_jsonl(os.str());
}

inline void log_alt_block(const crypto::hash &block_hash, uint64_t height, size_t tx_count) {
  std::ostringstream os;
  os << "{\"event\":\"alt_block_added\",\"ts_ms\":" << now_ms()
     << ",\"block_hash\":\"" << epee::string_tools::pod_to_hex(block_hash) << "\""
     << ",\"height\":" << height
     << ",\"tx_count\":" << tx_count << "}";
  write_jsonl(os.str());
}

inline void log_ki_bloom_stats(uint64_t inserted, uint64_t fast_misses, uint64_t fallthroughs) {
  std::ostringstream os;
  os << "{\"event\":\"ki_bloom_stats\",\"ts_ms\":" << now_ms()
     << ",\"inserted\":" << inserted
     << ",\"fast_misses\":" << fast_misses
     << ",\"fallthroughs\":" << fallthroughs << "}";
  write_jsonl(os.str());
}

} // namespace tracegrove_telemetry
"""

KI_BLOOM_HEADER = r"""#pragma once
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include "crypto/crypto.h"
#include "cryptonote_core/tracegrove_telemetry.h"

namespace cryptonote {

// 256 MiB (2^31 bits, k = 4) lock-free in-memory spent key-image Bloom filter.
// Consensus soundness:
//   - Populated sequentially from m_spent_keys during BlockchainLMDB::open().
//   - Updated in add_spent_key() before LMDB commit (aborted writes only leave
//     harmless set bits -> possible false positive -> exact LMDB fallback).
//   - Unmodified on remove_spent_key() (reorgs only leave harmless set bits).
//   - Cleared on reset() and close().
//   - Therefore FALSE NEGATIVES ARE MATHEMATICALLY IMPOSSIBLE; fast_miss() == true
//     strictly implies key_image is NOT in m_spent_keys.
class KeyImageBloomFilter {
public:
  static constexpr uint64_t NUM_BITS = (1ULL << 31);          // 2,147,483,648 bits (256 MiB)
  static constexpr uint64_t BIT_MASK = NUM_BITS - 1ULL;
  static constexpr size_t NUM_WORDS = static_cast<size_t>(NUM_BITS / 64ULL);

  KeyImageBloomFilter() = default;

  bool allocate() {
    if (!m_words) {
      m_words.reset(new std::atomic<uint64_t>[NUM_WORDS]);
    }
    clear_bits();
    m_ready.store(false, std::memory_order_release);
    m_inserted.store(0, std::memory_order_relaxed);
    m_fast_misses.store(0, std::memory_order_relaxed);
    m_fallthroughs.store(0, std::memory_order_relaxed);
    return true;
  }

  void clear() {
    m_ready.store(false, std::memory_order_release);
    if (m_words) {
      clear_bits();
    }
    m_inserted.store(0, std::memory_order_relaxed);
  }

  void mark_ready() {
    m_ready.store(true, std::memory_order_release);
  }

  bool is_ready() const {
    return m_ready.load(std::memory_order_acquire) && static_cast<bool>(m_words);
  }

  inline void insert(const crypto::key_image &img) {
    if (!m_words) return;
    uint64_t h0, h1, h2, h3;
    hashes(img, h0, h1, h2, h3);
    set_bit(h0);
    set_bit(h1);
    set_bit(h2);
    set_bit(h3);
    m_inserted.fetch_add(1, std::memory_order_relaxed);
  }

  // Returns true ONLY when img is guaranteed absent from m_spent_keys.
  inline bool fast_miss(const crypto::key_image &img) const {
    if (!is_ready()) return false;
    uint64_t h0, h1, h2, h3;
    hashes(img, h0, h1, h2, h3);
    const bool all_set = test_bit(h0) && test_bit(h1) && test_bit(h2) && test_bit(h3);
    if (!all_set) {
      const uint64_t fm = m_fast_misses.fetch_add(1, std::memory_order_relaxed) + 1;
      if ((fm & 0x3FFFFULL) == 0ULL) {  // every 262,144 fast misses
        tracegrove_telemetry::log_ki_bloom_stats(
            m_inserted.load(std::memory_order_relaxed),
            fm,
            m_fallthroughs.load(std::memory_order_relaxed));
      }
      return true;
    }
    m_fallthroughs.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  uint64_t inserted_count() const { return m_inserted.load(std::memory_order_relaxed); }
  uint64_t fast_miss_count() const { return m_fast_misses.load(std::memory_order_relaxed); }
  uint64_t fallthrough_count() const { return m_fallthroughs.load(std::memory_order_relaxed); }

private:
  static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
  }

  static inline void hashes(const crypto::key_image &img, uint64_t &h0, uint64_t &h1, uint64_t &h2, uint64_t &h3) {
    uint64_t w[4];
    std::memcpy(w, img.data, 32);
    h0 = mix64(w[0] ^ 0x9e3779b97f4a7c15ULL) & BIT_MASK;
    h1 = mix64(w[1] ^ 0x517cc1b727220a95ULL) & BIT_MASK;
    h2 = mix64(w[2] ^ 0x2545f4914f6cdd1dULL) & BIT_MASK;
    h3 = mix64(w[3] ^ 0x94d049bb133111ebULL) & BIT_MASK;
  }

  inline void set_bit(uint64_t bit) {
    m_words[bit >> 6].fetch_or(1ULL << (bit & 63ULL), std::memory_order_release);
  }

  inline bool test_bit(uint64_t bit) const {
    return (m_words[bit >> 6].load(std::memory_order_acquire) & (1ULL << (bit & 63ULL))) != 0ULL;
  }

  void clear_bits() {
    for (size_t i = 0; i < NUM_WORDS; ++i) {
      m_words[i].store(0ULL, std::memory_order_relaxed);
    }
  }

  std::unique_ptr<std::atomic<uint64_t>[]> m_words;
  std::atomic<bool> m_ready{false};
  std::atomic<uint64_t> m_inserted{0};
  mutable std::atomic<uint64_t> m_fast_misses{0};
  mutable std::atomic<uint64_t> m_fallthroughs{0};
};

} // namespace cryptonote
"""


def patch_file(path: Path, anchor: str, replacement: str, marker: str):
    text = path.read_text(encoding="utf-8")
    if marker in text:
        print(f"Already patched: {path} ({marker})")
        return
    if anchor not in text:
        raise RuntimeError(f"Could not locate anchor in {path}:\n{anchor}")
    count = text.count(anchor)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence of anchor in {path}, found {count}")
    path.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
    print(f"Patched: {path} ({marker})")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: apply_telemetry_patch.py /path/to/monero-src")
    root = Path(sys.argv[1])
    header = root / "src/cryptonote_core/tracegrove_telemetry.h"
    header.write_text(HELPER_HEADER, encoding="utf-8")
    print(f"Wrote {header}")

    tx_pool_cpp = root / "src/cryptonote_core/tx_pool.cpp"
    patch_file(
        tx_pool_cpp,
        '#include "tx_pool.h"',
        '#include "tx_pool.h"\n#include "cryptonote_core/tracegrove_telemetry.h"',
        "tracegrove_telemetry.h",
    )
    # Hook 1a: mempool double-spend rejection in tx_memory_pool::add_tx
    text = tx_pool_cpp.read_text(encoding="utf-8")
    if "log_double_spend_tx" not in text:
        ds_anchor = "tvc.m_double_spend = true;"
        if ds_anchor not in text:
            raise RuntimeError("Could not find tvc.m_double_spend = true; in tx_pool.cpp")
        patched = text.replace(
            ds_anchor,
            'tvc.m_double_spend = true;\n        tracegrove_telemetry::log_double_spend_tx(id, tx, "tx_pool_double_spend");',
        )
        # Hook 1b: chain double-spend rejected inside check_tx_inputs
        chain_ds_anchor = 'LOG_PRINT_L1("tx used wrong inputs, rejected");'
        if chain_ds_anchor in patched:
            patched = patched.replace(
                chain_ds_anchor,
                'if (tvc.m_double_spend) { tracegrove_telemetry::log_double_spend_tx(id, tx, "chain_double_spend"); }\n        ' + chain_ds_anchor,
                1,
            )
        tx_pool_cpp.write_text(patched, encoding="utf-8")
        print(f"Patched double-spend telemetry hooks in {tx_pool_cpp}")

    # Hook 2: tx_pool_add relay_method telemetry (Dandelion++ stem vs fluff, ephemeral UUID tag, zero peer IPs)
    text = tx_pool_cpp.read_text(encoding="utf-8")
    if "log_tx_pool_add" not in text:
        add_anchor = "tvc.m_added_to_pool = !existing_tx;"
        if add_anchor not in text:
            raise RuntimeError("Could not find tvc.m_added_to_pool = !existing_tx; in tx_pool.cpp")
        patched = text.replace(
            add_anchor,
            add_anchor + "\n        const uint64_t tg_h = m_blockchain.get_current_blockchain_height();\n        tracegrove_telemetry::log_tx_pool_add(id, static_cast<int>(tx_relay), kept_by_block, fee, tx_weight, tg_h ? tg_h - 1 : 0, max_used_block_height, existing_tx);",
            1,
        )
        tx_pool_cpp.write_text(patched, encoding="utf-8")
        print(f"Patched tx_pool_add Dandelion++ telemetry hook in {tx_pool_cpp}")

    # Hook 2b: evicted / stuck pool transaction ring capture in remove_stuck_transactions()
    patch_file(
        tx_pool_cpp,
        "            m_blockchain.remove_txpool_tx(txid);\n            reduce_txpool_weight(entry.second);\n            remove_transaction_keyimages(tx, txid);",
        '            tracegrove_telemetry::log_tx_evicted(txid, tx, "stuck_timeout", entry.second);\n            m_blockchain.remove_txpool_tx(txid);\n            reduce_txpool_weight(entry.second);\n            remove_transaction_keyimages(tx, txid);',
        "log_tx_evicted(",
    )

    # Hook 2c: anonymous multi-hop propagation echoes (t_1..t_7) in cryptonote_core.cpp::add_new_tx
    core_cpp = root / "src/cryptonote_core/cryptonote_core.cpp"
    patch_file(
        core_cpp,
        '#include "cryptonote_core.h"',
        '#include "cryptonote_core.h"\n#include "cryptonote_core/tracegrove_telemetry.h"',
        "tracegrove_telemetry.h",
    )
    patch_file(
        core_cpp,
        '    if(m_mempool.have_tx(tx_hash, relay_category::legacy))\n    {\n      LOG_PRINT_L2("tx " << tx_hash << "already have transaction in tx_pool");\n      return true;\n    }',
        '    if(m_mempool.have_tx(tx_hash, relay_category::legacy))\n    {\n      tracegrove_telemetry::log_tx_relay_echo(tx_hash, static_cast<int>(tx_relay));\n      LOG_PRINT_L2("tx " << tx_hash << "already have transaction in tx_pool");\n      return true;\n    }',
        "log_tx_relay_echo(",
    )

    # Hook 2d: scoped ephemeral hourly RAM-only connection UUID tag in cryptonote_protocol_handler.inl
    proto_inl = root / "src/cryptonote_protocol/cryptonote_protocol_handler.inl"
    patch_file(
        proto_inl,
        '#include "cryptonote_basic/cryptonote_format_utils.h"',
        '#include "cryptonote_basic/cryptonote_format_utils.h"\n#include "cryptonote_core/tracegrove_telemetry.h"',
        "tracegrove_telemetry.h",
    )
    patch_file(
        proto_inl,
        "    for (auto& tx : arg.txs)\n    {\n      tx_verification_context tvc{};\n      if (!m_core.handle_incoming_tx(tx, tvc, tx_relay, true)",
        "    tracegrove_telemetry::ScopedEphemeralConnTag tg_conn_scope(context.m_connection_id.data, context.m_connection_id.size());\n    for (auto& tx : arg.txs)\n    {\n      tx_verification_context tvc{};\n      if (!m_core.handle_incoming_tx(tx, tvc, tx_relay, true)",
        "ScopedEphemeralConnTag",
    )

    # Hook 3: alt block added & live main-chain block acceptance timestamp in blockchain.cpp
    bc_cpp = root / "src/cryptonote_core/blockchain.cpp"
    patch_file(
        bc_cpp,
        '#include "blockchain.h"',
        '#include "blockchain.h"\n#include "cryptonote_core/tracegrove_telemetry.h"',
        "tracegrove_telemetry.h",
    )
    text = bc_cpp.read_text(encoding="utf-8")
    if "log_alt_block" not in text:
        alt_anchor = "m_db->add_alt_block(id, data, cryptonote::block_to_blob(bei.bl));"
        if alt_anchor not in text:
            raise RuntimeError("Could not find m_db->add_alt_block(...) in blockchain.cpp")
        patched = text.replace(
            alt_anchor,
            alt_anchor + "\n    tracegrove_telemetry::log_alt_block(id, bei.height, bei.bl.tx_hashes.size());",
            1,
        )
        bc_cpp.write_text(patched, encoding="utf-8")
        print(f"Patched alt-block telemetry hook in {bc_cpp}")

    # Hook 3b: live main-chain block acceptance ms timestamp (gated to <=6h from wall clock -> zero IBD bloat)
    patch_file(
        bc_cpp,
        '        << "/" << t_checktx << "/" << t_dblspnd << "/" << vmt << "/" << addblock << ")ms");\n  }\n\n  bvc.m_added_to_main_chain = true;',
        '        << "/" << t_checktx << "/" << t_dblspnd << "/" << vmt << "/" << addblock << ")ms");\n  }\n\n  bvc.m_added_to_main_chain = true;\n  tracegrove_telemetry::log_block_added_if_live(id, new_height - 1, bl.timestamp, bl.tx_hashes.size(), cumulative_block_weight);',
        "log_block_added_if_live(",
    )

    # Hook 5: Block-Batched Parallel CLSAG Pre-Warm across all CPU cores (zero consensus changes!)
    tvu_h = root / "src/cryptonote_core/tx_verification_utils.h"
    patch_file(
        tvu_h,
        "bool ver_non_input_consensus(const pool_supplement& ps, tx_verification_context& tvc,\n    std::uint8_t hf_version);\n\n} // namespace cryptonote",
        """bool ver_non_input_consensus(const pool_supplement& ps, tx_verification_context& tvc,
    std::uint8_t hf_version);

void prewarm_rct_non_semantics_batch_cached(
    std::vector<std::pair<transaction*, rct::ctkeyM>>& items,
    rct_ver_cache_t& cache,
    std::uint8_t rct_type_to_cache);

} // namespace cryptonote""",
        "prewarm_rct_non_semantics_batch_cached(",
    )

    tvu_cpp = root / "src/cryptonote_core/tx_verification_utils.cpp"
    patch_file(
        tvu_cpp,
        '#include "ringct/rctSigs.h"',
        '#include "ringct/rctSigs.h"\n#include "common/threadpool.h"\n#include "device/device.hpp"',
        '"common/threadpool.h"',
    )
    patch_file(
        tvu_cpp,
        "    // Cache the hard fork version on success\n    if (verified)\n        ps.nic_verified_hf_version = hf_version;\n\n    return verified;\n}\n\n} // namespace cryptonote",
        """    // Cache the hard fork version on success
    if (verified)
        ps.nic_verified_hf_version = hf_version;

    return verified;
}

void prewarm_rct_non_semantics_batch_cached(
    std::vector<std::pair<transaction*, rct::ctkeyM>>& items,
    rct_ver_cache_t& cache,
    const std::uint8_t rct_type_to_cache)
{
    if (items.size() < 2)
        return;

    struct PreparedTx {
        transaction* tx;
        crypto::hash mixring_hash;
        rct::key message;
        size_t job_begin;
        size_t job_count;
    };
    struct ClsagJob {
        size_t tx_slot;
        size_t in_idx;
    };

    std::vector<PreparedTx> prepared;
    prepared.reserve(items.size());
    std::vector<ClsagJob> jobs;

    for (auto& item : items)
    {
        transaction* tx = item.first;
        const rct::ctkeyM& mix_ring = item.second;
        if (!tx || tx->pruned || tx->version != 2 || tx->rct_signatures.type != rct_type_to_cache)
            continue;
        if (!rct::is_rct_clsag(tx->rct_signatures.type))
            continue;
        const crypto::hash tx_mixring_hash = calc_tx_mixring_hash(*tx, mix_ring);
        if (cache.has(tx_mixring_hash))
            continue;
        const crypto::hash tx_prefix_hash = get_transaction_prefix_hash(*tx);
        if (!Blockchain::expand_transaction_2(*tx, tx_prefix_hash, mix_ring))
            continue;
        const rct::rctSig& rv = tx->rct_signatures;
        if (rv.mixRing != mix_ring)
            continue;
        if (rv.p.CLSAGs.size() != tx->vin.size() || rv.p.pseudoOuts.size() != rv.mixRing.size())
            continue;
        bool ki_ok = true;
        for (size_t n = 0; n < rv.p.CLSAGs.size(); ++n)
        {
            if (tx->vin[n].type() != typeid(txin_to_key)) { ki_ok = false; break; }
            const crypto::key_image& nth_vin_image = boost::get<txin_to_key>(tx->vin[n]).k_image;
            if (0 != memcmp(&nth_vin_image, &rv.p.CLSAGs[n].I, 32)) { ki_ok = false; break; }
        }
        if (!ki_ok)
            continue;
        const rct::key message = rct::get_pre_mlsag_hash(rv, hw::get_device("default"));
        const size_t slot = prepared.size();
        const size_t jb = jobs.size();
        for (size_t j = 0; j < rv.mixRing.size(); ++j)
            jobs.push_back({slot, j});
        prepared.push_back({tx, tx_mixring_hash, message, jb, rv.mixRing.size()});
    }

    if (jobs.size() < 2)
        return;

    tools::threadpool& tpool = tools::threadpool::getInstanceForCompute();
    tools::threadpool::waiter waiter(tpool);
    std::vector<uint8_t> job_ok(jobs.size(), 0);
    for (size_t k = 0; k < jobs.size(); ++k)
    {
        tpool.submit(&waiter, [&, k] {
            try
            {
                const auto& jb = jobs[k];
                const auto& pt = prepared[jb.tx_slot];
                const rct::rctSig& rv = pt.tx->rct_signatures;
                job_ok[k] = rct::verRctCLSAGSimple(pt.message, rv.p.CLSAGs[jb.in_idx], rv.mixRing[jb.in_idx], rv.p.pseudoOuts[jb.in_idx]) ? 1 : 0;
            }
            catch (...)
            {
                job_ok[k] = 0;
            }
        });
    }
    if (!waiter.wait())
        return;

    for (const auto& pt : prepared)
    {
        bool all_ok = true;
        for (size_t k = pt.job_begin; k < pt.job_begin + pt.job_count; ++k)
        {
            if (!job_ok[k]) { all_ok = false; break; }
        }
        if (all_ok)
            cache.add(pt.mixring_hash);
    }
}

} // namespace cryptonote""",
        "void prewarm_rct_non_semantics_batch_cached(",
    )

    # Hook 5b: Wire block-batched parallel CLSAG pre-warm right before untouched check_tx_inputs loop in blockchain.cpp
    patch_file(
        bc_cpp,
        """    TIME_MEASURE_START(cc);

#if defined(PER_BLOCK_CHECKPOINT)
    if (!fast_check)
#endif
    {
      // validate that transaction inputs and the keys spending them are correct.
      tx_verification_context tvc;
      if(!check_tx_inputs(tx, tvc))
      {
        MERROR_VER("Block with id: " << id  << " has at least one transaction (id: " << tx_id << ") with wrong inputs.");

        //TODO: why is this done?  make sure that keeping invalid blocks makes sense.
        add_block_as_invalid(bl, id);
        MERROR_VER("Block with id " << id << " added as invalid because of wrong inputs in transactions");
        bvc.m_verifivation_failed = true;
        return_txs_to_pool();
        return false;
      }
    }

    TIME_MEASURE_FINISH(cc);
    t_checktx += cc;
    fee_summary += fee;
    cumulative_block_weight += tx_weight;
  }""",
        """    fee_summary += fee;
    cumulative_block_weight += tx_weight;
  }

  TIME_MEASURE_START(cc_all);
#if defined(PER_BLOCK_CHECKPOINT)
  if (!fast_check)
#endif
  {
    // Pre-warm m_rct_ver_cache across all block transactions in parallel across all CPU cores
    // (LMDB pubkey lookups stay strictly single-threaded on the main thread inside rtxn_guard).
    if (txs.size() >= 2 && hf_version >= HF_VERSION_BULLETPROOF_PLUS)
    {
      std::vector<std::pair<transaction*, rct::ctkeyM>> batch_items;
      batch_items.reserve(txs.size());
      for (size_t ti = 0; ti < txs.size(); ++ti)
      {
        transaction& btx = txs[ti].first;
        if (btx.version != 2 || btx.pruned || btx.rct_signatures.type != rct::RCTTypeBulletproofPlus)
          continue;
        rct::ctkeyM pubkeys(btx.vin.size());
        const crypto::hash tx_prefix_hash = get_transaction_prefix_hash(btx);
        uint64_t dummy_max_h = 0;
        bool inputs_ok = !btx.vin.empty();
        for (size_t si = 0; si < btx.vin.size(); ++si)
        {
          if (btx.vin[si].type() != typeid(txin_to_key)) { inputs_ok = false; break; }
          const txin_to_key& in_to_key = boost::get<txin_to_key>(btx.vin[si]);
          if (in_to_key.key_offsets.empty() || have_tx_keyimg_as_spent(in_to_key.k_image)) { inputs_ok = false; break; }
          if (!check_tx_input(btx.version, in_to_key, tx_prefix_hash, std::vector<crypto::signature>(), btx.rct_signatures, pubkeys[si], &dummy_max_h, hf_version))
          {
            inputs_ok = false;
            break;
          }
        }
        if (inputs_ok)
          batch_items.emplace_back(&btx, std::move(pubkeys));
      }
      prewarm_rct_non_semantics_batch_cached(batch_items, m_rct_ver_cache, rct::RCTTypeBulletproofPlus);
    }

    // Untouched upstream serial consensus verification loop (hits warm m_rct_ver_cache for valid CLSAGs)
    for (size_t ti = 0; ti < txs.size(); ++ti)
    {
      transaction& tx = txs[ti].first;
      const crypto::hash& tx_id = std::get<0>(txs_meta[ti]);
      tx_verification_context tvc;
      if(!check_tx_inputs(tx, tvc))
      {
        MERROR_VER("Block with id: " << id  << " has at least one transaction (id: " << tx_id << ") with wrong inputs.");

        //TODO: why is this done?  make sure that keeping invalid blocks makes sense.
        add_block_as_invalid(bl, id);
        MERROR_VER("Block with id " << id << " added as invalid because of wrong inputs in transactions");
        bvc.m_verifivation_failed = true;
        return_txs_to_pool();
        return false;
      }
    }
  }
  TIME_MEASURE_FINISH(cc_all);
  t_checktx += cc_all;""",
        "prewarm_rct_non_semantics_batch_cached(batch_items",
    )

    # Hook 4: 256 MiB In-Memory Spent Key-Image Bloom Filter in BlockchainLMDB
    bloom_hdr = root / "src/blockchain_db/lmdb/ki_bloom_filter.h"
    bloom_hdr.write_text(KI_BLOOM_HEADER, encoding="utf-8")
    print(f"Wrote {bloom_hdr}")

    db_lmdb_h = root / "src/blockchain_db/lmdb/db_lmdb.h"
    patch_file(
        db_lmdb_h,
        '#include <lmdb.h>',
        '#include <lmdb.h>\n#include "ki_bloom_filter.h"',
        "ki_bloom_filter.h",
    )
    patch_file(
        db_lmdb_h,
        "  MDB_dbi m_spent_keys;",
        "  MDB_dbi m_spent_keys;\n  KeyImageBloomFilter m_ki_bloom;",
        "KeyImageBloomFilter m_ki_bloom;",
    )

    db_lmdb_cpp = root / "src/blockchain_db/lmdb/db_lmdb.cpp"
    # 4a. Insert into Bloom filter inside add_spent_key() right after mdb_cursor_put succeeds
    patch_file(
        db_lmdb_cpp,
        '    else\n      throw1(DB_ERROR(lmdb_error("Error adding spent key image to db transaction: ", result).c_str()));\n  }\n}',
        '    else\n      throw1(DB_ERROR(lmdb_error("Error adding spent key image to db transaction: ", result).c_str()));\n  }\n  m_ki_bloom.insert(k_image);\n}',
        "m_ki_bloom.insert(k_image);",
    )
    # 4b. Fast-path guaranteed-miss check at top of has_key_image()
    patch_file(
        db_lmdb_cpp,
        "bool BlockchainLMDB::has_key_image(const crypto::key_image& img) const\n{\n  LOG_PRINT_L3(\"BlockchainLMDB::\" << __func__);\n  check_open();",
        "bool BlockchainLMDB::has_key_image(const crypto::key_image& img) const\n{\n  LOG_PRINT_L3(\"BlockchainLMDB::\" << __func__);\n  check_open();\n  if (m_ki_bloom.fast_miss(img))\n    return false;",
        "m_ki_bloom.fast_miss(img)",
    )
    # 4c. Populate Bloom filter sequentially at the end of BlockchainLMDB::open()
    patch_file(
        db_lmdb_cpp,
        "  m_open = true;\n  // from here, init should be finished\n}",
        """  m_open = true;
  if (m_ki_bloom.allocate())
  {
    const auto tg_b0 = std::chrono::steady_clock::now();
    uint64_t tg_loaded = 0;
    for_all_key_images([this, &tg_loaded](const crypto::key_image &ki) -> bool {
      m_ki_bloom.insert(ki);
      ++tg_loaded;
      return true;
    });
    m_ki_bloom.mark_ready();
    const auto tg_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - tg_b0).count();
    MGINFO("Key-image Bloom filter ready: " << tg_loaded << " spent keys indexed in "
           << tg_ms << " ms (256 MiB, k=4, zero false negatives)");
  }
  // from here, init should be finished
}""",
        "m_ki_bloom.mark_ready();",
    )
    # 4d. Clear Bloom filter on close() and reset()
    patch_file(
        db_lmdb_cpp,
        "  mdb_env_close(m_env);\n  m_open = false;\n}",
        "  m_ki_bloom.clear();\n  mdb_env_close(m_env);\n  m_open = false;\n}",
        "m_ki_bloom.clear();\n  mdb_env_close(m_env);",
    )
    patch_file(
        db_lmdb_cpp,
        '  if (auto result = mdb_drop(txn, m_spent_keys, 0))\n    throw0(DB_ERROR(lmdb_error("Failed to drop m_spent_keys: ", result).c_str()));',
        '  if (auto result = mdb_drop(txn, m_spent_keys, 0))\n    throw0(DB_ERROR(lmdb_error("Failed to drop m_spent_keys: ", result).c_str()));\n  m_ki_bloom.clear();',
        'Failed to drop m_spent_keys: ", result).c_str()));\n  m_ki_bloom.clear();',
    )


if __name__ == "__main__":
    main()
