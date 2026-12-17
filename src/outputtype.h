// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_OUTPUTTYPE_H
#define BITCOIN_OUTPUTTYPE_H

#include <addresstype.h>
#include <script/signingprovider.h>

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

enum class OutputType {
    LEGACY,
    P2SH_SEGWIT,
    BECH32,
    BECH32M,
    PQ, //!< AURA witness v2 (ML-DSA-65), bech32m with witness version 2
    PQ44, //!< AURA (proposed) compact witness v3 (ML-DSA-44), bech32m with witness version 3: "compact"
    UNKNOWN,
};

inline constexpr auto OUTPUT_TYPES = std::array{
    OutputType::LEGACY,
    OutputType::P2SH_SEGWIT,
    OutputType::BECH32,
    OutputType::BECH32M,
};
// (OutputType::PQ is not in OUTPUT_TYPES: wallets add it only on chains with witness v2.)

/** AURA: a quantum-safe address type (witness v2 "pq", or the proposed witness v3 "compact"). */
constexpr bool IsQuantumSafeOutputType(OutputType type) { return type == OutputType::PQ || type == OutputType::PQ44; }

std::optional<OutputType> ParseOutputType(std::string_view str);
const std::string& FormatOutputType(OutputType type);
std::string FormatAllOutputTypes();
//! Wallet address types for RPC help: "pq" first, and the old types (regtest only).
std::string FormatWalletOutputTypes();

/**
 * Get a destination of the requested type (if possible) to the specified script.
 * This function will automatically add the script (and any other
 * necessary scripts) to the keystore.
 */
CTxDestination AddAndGetDestinationForScript(FlatSigningProvider& keystore, const CScript& script, OutputType);

/** Get the OutputType for a CTxDestination */
std::optional<OutputType> OutputTypeFromDestination(const CTxDestination& dest);

#endif // BITCOIN_OUTPUTTYPE_H
