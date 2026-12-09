// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mldsa.h>

#include <mldsa_native.h>

static_assert(MLDSA65_PUBLICKEYBYTES == mldsa65::PUBLIC_KEY_SIZE);
static_assert(MLDSA65_SECRETKEYBYTES == mldsa65::SECRET_KEY_SIZE);
static_assert(MLDSA65_BYTES == mldsa65::SIGNATURE_SIZE);
static_assert(MLDSA_SEEDBYTES == mldsa65::SEED_SIZE);
static_assert(MLDSA_RNDBYTES == mldsa65::RANDOMNESS_SIZE);

namespace mldsa65 {

bool Verify(std::span<const unsigned char> signature, std::span<const unsigned char> message,
            std::span<const unsigned char> context, std::span<const unsigned char> public_key)
{
    if (signature.size() != SIGNATURE_SIZE || public_key.size() != PUBLIC_KEY_SIZE || context.size() > MAX_CONTEXT_SIZE) {
        return false;
    }
    return AURA_MLDSA_verify(signature.data(), message.data(), message.size(), context.data(), context.size(),
                             public_key.data()) == 0;
}

bool KeyPairFromSeed(std::span<const unsigned char> seed, std::vector<unsigned char>& public_key,
                     std::vector<unsigned char>& secret_key)
{
    if (seed.size() != SEED_SIZE) return false;
    public_key.assign(PUBLIC_KEY_SIZE, 0);
    secret_key.assign(SECRET_KEY_SIZE, 0);
    return AURA_MLDSA_keypair_internal(public_key.data(), secret_key.data(), seed.data()) == 0;
}

bool Sign(std::vector<unsigned char>& signature, std::span<const unsigned char> message,
          std::span<const unsigned char> context, std::span<const unsigned char> secret_key,
          std::span<const unsigned char> rnd)
{
    if (secret_key.size() != SECRET_KEY_SIZE || rnd.size() != RANDOMNESS_SIZE || context.size() > MAX_CONTEXT_SIZE) {
        return false;
    }
    // Pure ML-DSA formats the message as 0x00 || len(ctx) || ctx || M (FIPS 204, Algorithm 2).
    std::vector<unsigned char> prefix{0x00, static_cast<unsigned char>(context.size())};
    prefix.insert(prefix.end(), context.begin(), context.end());
    signature.assign(SIGNATURE_SIZE, 0);
    return AURA_MLDSA_signature_internal(signature.data(), message.data(), message.size(), prefix.data(), prefix.size(),
                                         rnd.data(), secret_key.data(), /*externalmu=*/0) == 0;
}

} // namespace mldsa65
