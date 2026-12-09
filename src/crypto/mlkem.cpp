// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mlkem.h>

#include <mlkem_native.h>

#include <cstdint>

static_assert(MLKEM768_PUBLICKEYBYTES == mlkem768::PUBLIC_KEY_SIZE);
static_assert(MLKEM768_SECRETKEYBYTES == mlkem768::SECRET_KEY_SIZE);
static_assert(MLKEM768_CIPHERTEXTBYTES == mlkem768::CIPHERTEXT_SIZE);
static_assert(MLKEM768_BYTES == mlkem768::SHARED_SECRET_SIZE);
static_assert(2 * MLKEM_SYMBYTES == mlkem768::KEYGEN_SEED_SIZE);
static_assert(MLKEM_SYMBYTES == mlkem768::ENCAPS_SEED_SIZE);

namespace mlkem768 {
namespace {
const uint8_t* U(std::span<const std::byte> s) { return reinterpret_cast<const uint8_t*>(s.data()); }
uint8_t* U(std::span<std::byte> s) { return reinterpret_cast<uint8_t*>(s.data()); }
} // namespace

bool KeyPairFromSeed(std::span<const std::byte> seed, std::span<std::byte> public_key,
                     std::span<std::byte> secret_key) noexcept
{
    if (seed.size() != KEYGEN_SEED_SIZE || public_key.size() != PUBLIC_KEY_SIZE || secret_key.size() != SECRET_KEY_SIZE) {
        return false;
    }
    return AURA_MLKEM_keypair_derand(U(public_key), U(secret_key), U(seed)) == 0;
}

bool Encapsulate(std::span<const std::byte> public_key, std::span<const std::byte> seed,
                 std::span<std::byte> ciphertext, std::span<std::byte> shared_secret) noexcept
{
    if (public_key.size() != PUBLIC_KEY_SIZE || seed.size() != ENCAPS_SEED_SIZE ||
        ciphertext.size() != CIPHERTEXT_SIZE || shared_secret.size() != SHARED_SECRET_SIZE) {
        return false;
    }
    return AURA_MLKEM_enc_derand(U(ciphertext), U(shared_secret), U(public_key), U(seed)) == 0;
}

bool Decapsulate(std::span<const std::byte> ciphertext, std::span<const std::byte> secret_key,
                 std::span<std::byte> shared_secret) noexcept
{
    if (ciphertext.size() != CIPHERTEXT_SIZE || secret_key.size() != SECRET_KEY_SIZE ||
        shared_secret.size() != SHARED_SECRET_SIZE) {
        return false;
    }
    return AURA_MLKEM_dec(U(shared_secret), U(ciphertext), U(secret_key)) == 0;
}

} // namespace mlkem768
