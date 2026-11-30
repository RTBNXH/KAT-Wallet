#!/bin/bash
# KAT Wallet regtest nodes — DEV ONLY. Boots the KAT fork node and a Bitcoin
# Core 29.0 node on private regtest with fresh datadirs. Nothing leaves this
# machine; no real funds. Run once, then start the bridge (node src/bridge.js).
set -e
HOME_DIR="${HOME:-/home/hatch}"
KAT_BIN="$HOME_DIR/workspace/rtbnxh-chain/build/core/build/bin/bitcoind"
KAT_CLI="$HOME_DIR/workspace/rtbnxh-chain/build/core/build/bin/bitcoin-cli"
KAT_DIR="$HOME_DIR/workspace/rtbnxh-chain/build/regtest-wallet-kat"
BTC_BIN="$HOME_DIR/workspace/kat-wallet/tools/bitcoin-29.0/bin/bitcoind"
BTC_CLI="$HOME_DIR/workspace/kat-wallet/tools/bitcoin-29.0/bin/bitcoin-cli"
BTC_DIR="$HOME_DIR/workspace/kat-wallet/tools/btc-regtest"

# --- KAT regtest node (forked Core v29.0, Step 2 build; regtest HRP krt) ---
mkdir -p "$KAT_DIR"
if ! "$KAT_CLI" -datadir="$KAT_DIR" -chain=regtest -rpcport=19446 getblockchaininfo >/dev/null 2>&1; then
  "$KAT_BIN" -datadir="$KAT_DIR" -chain=regtest -listen=0 -dnsseed=0 \
    -port=19445 -rpcport=19446 -fallbackfee=0.00001 -txindex=1 \
    -blockfilterindex=1 -peerblockfilters=1 -daemon
  echo "KAT node starting…"
fi

# --- Bitcoin regtest node (unmodified Core 29.0, SHA256-verified binary) ---
mkdir -p "$BTC_DIR"
if ! "$BTC_CLI" -datadir="$BTC_DIR" -chain=regtest -rpcport=18443 getblockchaininfo >/dev/null 2>&1; then
  "$BTC_BIN" -datadir="$BTC_DIR" -chain=regtest -listen=0 -dnsseed=0 \
    -port=18444 -rpcport=18443 -fallbackfee=0.00001 -daemon
  echo "BTC node starting…"
fi

# --- wait for RPC on both ---
for i in $(seq 1 30); do
  if "$KAT_CLI" -datadir="$KAT_DIR" -chain=regtest -rpcport=19446 getblockchaininfo >/dev/null 2>&1 && \
     "$BTC_CLI" -datadir="$BTC_DIR" -chain=regtest -rpcport=18443 getblockchaininfo >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# --- miner wallets (for funding test addresses) ---
# createwallet errors (|| true) when the wallet already exists after a
# restart — but a restart does NOT auto-load it, so load it explicitly.
"$KAT_CLI" -datadir="$KAT_DIR" -chain=regtest -rpcport=19446 createwallet miner >/dev/null 2>&1 || true
"$KAT_CLI" -datadir="$KAT_DIR" -chain=regtest -rpcport=19446 loadwallet miner >/dev/null 2>&1 || true
"$BTC_CLI" -datadir="$BTC_DIR" -chain=regtest -rpcport=18443 createwallet miner >/dev/null 2>&1 || true
"$BTC_CLI" -datadir="$BTC_DIR" -chain=regtest -rpcport=18443 loadwallet miner >/dev/null 2>&1 || true

echo "KAT regtest: $($KAT_CLI -datadir="$KAT_DIR" -chain=regtest -rpcport=19446 getblockchaininfo | grep '"blocks"')"
echo "BTC regtest: $($BTC_CLI -datadir="$BTC_DIR" -chain=regtest -rpcport=18443 getblockchaininfo | grep '"blocks"')"
echo "Nodes up. Start the bridge: cd ~/workspace/kat-wallet && node src/bridge.js"
