// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_MLKEM_H
#define BITCOIN_CRYPTO_MLKEM_H

#include <cstddef>
#include <span>

/**
 * ML-KEM-768 (FIPS 203), backed by mlkem-native v2.1.0 in src/mlkem-native.
 *
 * Only the deterministic ("_internal") entry points are exposed: callers pass
 * in the randomness, which lets AURA use its own RNG and lets tests replay
 * known-answer vectors.
 */
namespace mlkem768 {

inline constexpr size_t PUBLIC_KEY_SIZE{1184};   //!< encapsulation key (ek)
inline constexpr size_t SECRET_KEY_SIZE{2400};   //!< decapsulation key (dk)
inline constexpr size_t CIPHERTEXT_SIZE{1088};
inline constexpr size_t SHARED_SECRET_SIZE{32};
inline constexpr size_t KEYGEN_SEED_SIZE{64};    //!< d || z
inline constexpr size_t ENCAPS_SEED_SIZE{32};    //!< m

/** FIPS 203 ML-KEM.KeyGen_internal(d, z). All spans must have exactly the sizes above. */
bool KeyPairFromSeed(std::span<const std::byte> seed, std::span<std::byte> public_key,
                     std::span<std::byte> secret_key) noexcept;

/**
 * FIPS 203 ML-KEM.Encaps_internal(ek, m), including the encapsulation key
 * (modulus) check. Returns false if the key is malformed or sizes are wrong.
 */
bool Encapsulate(std::span<const std::byte> public_key, std::span<const std::byte> seed,
                 std::span<std::byte> ciphertext, std::span<std::byte> shared_secret) noexcept;

/**
 * FIPS 203 ML-KEM.Decaps(dk, c), including the decapsulation key (hash)
 * check. A tampered ciphertext does NOT fail: as the standard requires it
 * yields an unrelated pseudorandom secret ("implicit rejection"), so the
 * handshake fails later, when the first authenticated packet does not decrypt.
 */
bool Decapsulate(std::span<const std::byte> ciphertext, std::span<const std::byte> secret_key,
                 std::span<std::byte> shared_secret) noexcept;

} // namespace mlkem768

#endif // BITCOIN_CRYPTO_MLKEM_H
