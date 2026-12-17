// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_MLDSA_H
#define BITCOIN_CRYPTO_MLDSA_H

#include <support/allocators/secure.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

/**
 * ML-DSA-65 (FIPS 204, "pure" mode with a context string), backed by
 * mldsa-native v2.1.0 in src/mldsa-native.
 */
namespace mldsa65 {

inline constexpr size_t PUBLIC_KEY_SIZE{1952};
inline constexpr size_t SECRET_KEY_SIZE{4032};
inline constexpr size_t SIGNATURE_SIZE{3309};
inline constexpr size_t SEED_SIZE{32};
inline constexpr size_t RANDOMNESS_SIZE{32};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

/** FIPS 204 ML-DSA.Verify. False for wrong sizes or a context over 255 bytes. */
bool Verify(std::span<const unsigned char> signature, std::span<const unsigned char> message,
            std::span<const unsigned char> context, std::span<const unsigned char> public_key);

/**
 * An expanded ML-DSA-65 secret key. Its memory is locked where possible and wiped when it is
 * freed, on every path (success, early return or exception), so callers need no manual cleanse.
 */
using SecretKey = std::vector<unsigned char, secure_allocator<unsigned char>>;

/** FIPS 204 ML-DSA.KeyGen_internal from a 32-byte seed (deterministic). */
bool KeyPairFromSeed(std::span<const unsigned char> seed, std::vector<unsigned char>& public_key,
                     SecretKey& secret_key);

/**
 * FIPS 204 ML-DSA.Sign with caller-supplied randomness `rnd` (32 bytes; all
 * zero gives the deterministic variant). The caller must keep `secret_key`
 * secret and should pass fresh randomness for the hedged variant.
 */
bool Sign(std::vector<unsigned char>& signature, std::span<const unsigned char> message,
          std::span<const unsigned char> context, std::span<const unsigned char> secret_key,
          std::span<const unsigned char> rnd);

} // namespace mldsa65

/**
 * ML-DSA-44 (FIPS 204, NIST security category 2), same API as mldsa65. Backed by a second build
 * of mldsa-native (parameter set 44, its own symbol prefix). Used by the proposed "compact"
 * witness v3 outputs, which are opt-in and do not change how witness v2 (ML-DSA-65) coins work.
 */
namespace mldsa44 {

inline constexpr size_t PUBLIC_KEY_SIZE{1312};
inline constexpr size_t SECRET_KEY_SIZE{2560};
inline constexpr size_t SIGNATURE_SIZE{2420};
inline constexpr size_t SEED_SIZE{32};
inline constexpr size_t RANDOMNESS_SIZE{32};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

using SecretKey = mldsa65::SecretKey;

bool Verify(std::span<const unsigned char> signature, std::span<const unsigned char> message,
            std::span<const unsigned char> context, std::span<const unsigned char> public_key);
bool KeyPairFromSeed(std::span<const unsigned char> seed, std::vector<unsigned char>& public_key,
                     SecretKey& secret_key);
bool Sign(std::vector<unsigned char>& signature, std::span<const unsigned char> message,
          std::span<const unsigned char> context, std::span<const unsigned char> secret_key,
          std::span<const unsigned char> rnd);

} // namespace mldsa44

#endif // BITCOIN_CRYPTO_MLDSA_H
