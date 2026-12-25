#!/usr/bin/env bash
# Build TraceGrove's custom-instrumented Monero v0.18.5.1 daemon on tracegrove-node
# and atomically swap it into /opt/monero/current without losing any chain sync state.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root on tracegrove-node." >&2; exit 2; }

BUILD_ROOT=/opt/monero-build
SRC_DIR=$BUILD_ROOT/monero
CUSTOM_RELEASE=/opt/monero/releases/custom-v0.18.5.1
PATCH_SCRIPT=/opt/monero/custom/apply_telemetry_patch.py

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  git build-essential cmake pkg-config libssl-dev libzmq3-dev \
  libunbound-dev libsodium-dev libunwind8-dev liblzma-dev libreadline-dev \
  libexpat1-dev libpgm-dev qttools5-dev-tools libhidapi-dev libusb-1.0-0-dev \
  libprotobuf-dev protobuf-compiler libudev-dev libboost-all-dev ccache

mkdir -p "$BUILD_ROOT"
if [[ ! -d "$SRC_DIR/.git" ]]; then
  git clone --depth 1 --branch v0.18.5.1 --recurse-submodules --shallow-submodules \
    https://github.com/monero-project/monero.git "$SRC_DIR"
fi

# Verify exact upstream v0.18.5.1 tag before applying our read-only telemetry patch
git -C "$SRC_DIR" describe --tags --exact-match v0.18.5.1

# Apply TraceGrove's read-only non-consensus telemetry patch (zero peer IPs!)
python3 "$PATCH_SCRIPT" "$SRC_DIR"

# Compile daemon target ONLY (uses all available cores at nice -n 15 so active sync stays smooth!)
mkdir -p "$SRC_DIR/build/release"
cd "$SRC_DIR/build/release"
cmake -D CMAKE_BUILD_TYPE=Release -D BUILD_TESTS=OFF -D BUILD_GUI_DEPS=OFF -D USE_DEVICE_TREZOR=OFF ../..
nice -n 15 make -j"$(nproc)" daemon

BIN="$SRC_DIR/build/release/bin/monerod"
[[ -x "$BIN" ]] || { echo "Custom monerod binary missing after build." >&2; exit 1; }
"$BIN" --version

mkdir -p "$CUSTOM_RELEASE"
install -m 0755 "$BIN" "$CUSTOM_RELEASE/monerod"
printf '%s\n' "custom-v0.18.5.1-telemetry" > "$CUSTOM_RELEASE/REVISION"

# Ensure telemetry directory exists and is writable by monero
install -d -o monero -g monero -m 0750 /var/lib/monero/telemetry

# Atomic binary swap — preserves 100% of /var/lib/monero/chain sync progress!
ln -sfn "$CUSTOM_RELEASE" /opt/monero/current.next
mv -Tf /opt/monero/current.next /opt/monero/current
systemctl restart monerod.service
systemctl --no-pager --full status monerod.service

# Clean up build tree to keep boot disk roomy
rm -rf "$BUILD_ROOT"
echo "Custom-instrumented monerod v0.18.5.1 is now live on tracegrove-node!"
