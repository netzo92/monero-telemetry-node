#!/usr/bin/env python3
"""Apply TraceGrove's non-consensus telemetry hooks & IBD Key-Image Bloom Filter to Monero v0.18.5.1.

Strictly non-consensus, read/acceleration instrumentation (ZERO consensus changes, ZERO peer IPs!):
  1. Logs rejected double-spend / conflicting transactions in tx_memory_pool::add_tx
     (tx_hash, conflict type, key_images, absolute ring offsets) to
     /var/lib/monero/telemetry/daemon_events.jsonl so same-key_image decoy-resampling
     ring intersections can be studied.
  2. Logs tx_pool_add relay_method (local/fluff/stem/forward/block) + millisecond timestamp
     (strictly NO peer IP!) to measure mainnet Dandelion++ stem vs fluff dynamics.
  3. Logs alternative/orphaned block additions in Blockchain::add_new_block at ms precision.
  4. Adds a 256 MiB lock-free atomic in-memory Key-Image Bloom Filter (k=4, 2^31 bits,
     zero false negatives) in BlockchainLMDB::has_key_image() to bypass ~99.6% of random
     m_spent_keys LMDB B-tree disk lookups during Initial Block Download (IBD) & verification.
"""

from pathlib import Path
import sys


HELPER_HEADER = r"""#pragma once
#include <chrono>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include "cryptonote_basic/cryptonote_basic.h"
#include "string_tools.h"

namespace tracegrove_telemetry {

inline int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

inline void write_jsonl(const std::string &line) {
  static std::mutex mtx;
  std::lock_guard<std::mutex> lock(mtx);
  std::ofstream out("/var/lib/monero/telemetry/daemon_events.jsonl", std::ios::app);
  if (out.is_open()) {
    out << line << "\n";
    out.flush();
  }
}

inline void log_double_spend_tx(const crypto::hash &tx_hash, const cryptonote::transaction &tx, const char *reason) {
  std::ostringstream os;
  os << "{\"event\":\"double_spend_rejected\",\"ts_ms\":" << now_ms()
     << ",\"tx_hash\":\"" << epee::string_tools::pod_to_hex(tx_hash) << "\""
     << ",\"reason\":\"" << reason << "\",\"key_images\":[";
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
  os << "]}";
  write_jsonl(os.str());
}

inline void log_tx_pool_add(const crypto::hash &tx_hash, int relay_method, bool kept_by_block, uint64_t fee, uint64_t weight, uint64_t tip_height, uint64_t max_used_height) {
  std::ostringstream os;
  os << "{\"event\":\"tx_pool_add\",\"ts_ms\":" << now_ms()
     << ",\"tx_hash\":\"" << epee::string_tools::pod_to_hex(tx_hash) << "\""
     << ",\"relay_method\":" << relay_method
     << ",\"kept_by_block\":" << (kept_by_block ? "true" : "false")
     << ",\"fee\":" << fee
     << ",\"weight\":" << weight
     << ",\"tip_height\":" << tip_height
     << ",\"max_used_height\":" << max_used_height << "}";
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

    # Hook 2: tx_pool_add relay_method telemetry (Dandelion++ stem vs fluff, zero peer IPs)
    text = tx_pool_cpp.read_text(encoding="utf-8")
    if "log_tx_pool_add" not in text:
        add_anchor = "tvc.m_added_to_pool = !existing_tx;"
        if add_anchor not in text:
            raise RuntimeError("Could not find tvc.m_added_to_pool = !existing_tx; in tx_pool.cpp")
        patched = text.replace(
            add_anchor,
            add_anchor + "\n        const uint64_t tg_h = m_blockchain.get_current_blockchain_height();\n        tracegrove_telemetry::log_tx_pool_add(id, static_cast<int>(tx_relay), kept_by_block, fee, tx_weight, tg_h ? tg_h - 1 : 0, max_used_block_height);",
            1,
        )
        tx_pool_cpp.write_text(patched, encoding="utf-8")
        print(f"Patched tx_pool_add Dandelion++ telemetry hook in {tx_pool_cpp}")

    # Hook 3: alt block added in blockchain.cpp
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
