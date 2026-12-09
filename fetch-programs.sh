#!/bin/sh
# Dumps the mainnet binaries the harnesses load and builds the test-only mock venue.
# Needs the Solana CLI (solana, cargo build-sbf). RPC defaults to the public mainnet endpoint.
set -e
cd "$(dirname "$0")"
RPC="${RPC:-https://api.mainnet-beta.solana.com}"

solana program dump -u "$RPC" ABuxTFJyNHCoH9cAvGRhz1PJWwAPQKVF4HZ41EtAAkbg aggregator/qraft_pq_agg.so
solana program dump -u "$RPC" cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG aggregator/cpamm.so
solana program dump -u "$RPC" LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo aggregator/dlmm.so
solana program dump -u "$RPC" SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x multisig/qraft_pq_gov.so

(cd aggregator/mock-venue && cargo build-sbf)
cp aggregator/mock-venue/target/deploy/mock_venue.so aggregator/mock_venue.so

sha256sum aggregator/*.so multisig/*.so
