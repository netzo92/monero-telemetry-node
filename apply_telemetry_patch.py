#!/usr/bin/env python3
"""Apply TraceGrove's non-consensus read-only telemetry hooks to Monero v0.18.5.1 C++ source.

Strictly defensive protocol research instrumentation (ZERO consensus changes, ZERO peer IPs!):
  1. Logs rejected double-spend / conflicting transactions in tx_memory_pool::add_tx
     (tx_hash, conflict type, key_images, absolute ring offsets) to
     /var/lib/monero/telemetry/daemon_events.jsonl so same-key_image decoy-resampling
     ring intersections can be studied.
  2. Logs tx_pool_add relay_method (local/fluff/stem/forward/block) + millisecond timestamp
     (strictly NO peer IP!) to measure mainnet Dandelion++ stem vs fluff dynamics.
  3. Logs alternative/orphaned block additions in Blockchain::add_new_block at ms precision.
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

} // namespace tracegrove_telemetry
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


if __name__ == "__main__":
    main()
