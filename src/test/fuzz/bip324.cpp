// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bip324.h>

#include <chainparams.h>
#include <random.h>
#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/check.h>

#include <algorithm>
#include <cstdint>
#include <vector>

namespace {

void Initialize()
{
    static ECC_Context ecc_context{};
    SelectParams(ChainType::MAIN);
}

}  // namespace

FUZZ_TARGET(bip324_hybrid_handshake, .init=Initialize)
{
    // AURA: the hybrid (ECDH + ML-KEM-768) key exchange agrees on keys when nothing is tampered
    // with, and never crashes or agrees when the ML-KEM data is tampered with.
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    CKey init_key = ConsumePrivateKey(provider, /*compressed=*/true);
    CKey resp_key = ConsumePrivateKey(provider, /*compressed=*/true);
    if (!init_key.IsValid() || !resp_key.IsValid()) return;
    auto ent = provider.ConsumeBytes<std::byte>(32 + 32 + 2 * BIP324Cipher::KEM_ENTROPY_LEN);
    ent.resize(32 + 32 + 2 * BIP324Cipher::KEM_ENTROPY_LEN);
    const auto e = std::span{ent};
    BIP324Cipher initiator(init_key, e.subspan(0, 32), e.subspan(64, BIP324Cipher::KEM_ENTROPY_LEN));
    BIP324Cipher responder(resp_key, e.subspan(32, 32), e.subspan(64 + BIP324Cipher::KEM_ENTROPY_LEN));
    initiator.GenerateKemKeyPair();
    std::vector<std::byte> ek(initiator.GetOurKemData().begin(), initiator.GetOurKemData().end());
    assert(ek.size() == BIP324Cipher::KEM_PUBLIC_KEY_LEN);

    // Optionally tamper with the encapsulation key: overwrite a fuzzer-chosen range.
    bool ek_tampered{false};
    if (provider.ConsumeBool()) {
        size_t pos = provider.ConsumeIntegralInRange<size_t>(0, ek.size() - 1);
        auto patch = provider.ConsumeBytes<std::byte>(provider.ConsumeIntegralInRange<size_t>(1, 64));
        for (size_t i = 0; i < patch.size() && pos + i < ek.size(); ++i) {
            ek_tampered |= ek[pos + i] != patch[i];
            ek[pos + i] = patch[i];
        }
    }
    if (!responder.InitializeHybrid(initiator.GetOurPubKey(), ek, /*initiator=*/false)) {
        assert(ek_tampered); // only a tampered key can fail the modulus check
        return;
    }
    std::vector<std::byte> ct(responder.GetOurKemData().begin(), responder.GetOurKemData().end());
    assert(ct.size() == BIP324Cipher::KEM_CIPHERTEXT_LEN);
    bool ct_tampered{false};
    if (provider.ConsumeBool()) {
        size_t pos = provider.ConsumeIntegralInRange<size_t>(0, ct.size() - 1);
        uint8_t flip = provider.ConsumeIntegralInRange<uint8_t>(1, 255);
        ct[pos] ^= std::byte{flip};
        ct_tampered = true;
    }
    assert(initiator.InitializeHybrid(responder.GetOurPubKey(), ct, /*initiator=*/true));
    const bool agree = std::ranges::equal(initiator.GetSessionID(), responder.GetSessionID());
    assert(agree == (!ek_tampered && !ct_tampered));
    if (agree) {
        assert(std::ranges::equal(initiator.GetSendGarbageTerminator(), responder.GetReceiveGarbageTerminator()));
        assert(std::ranges::equal(initiator.GetReceiveGarbageTerminator(), responder.GetSendGarbageTerminator()));
    }
}

FUZZ_TARGET(bip324_cipher_roundtrip, .init=Initialize)
{
    // Test that BIP324Cipher's encryption and decryption agree.

    // Load keys from fuzzer.
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    // Initiator key
    CKey init_key = ConsumePrivateKey(provider, /*compressed=*/true);
    if (!init_key.IsValid()) return;
    // Initiator entropy
    auto init_ent = provider.ConsumeBytes<std::byte>(32);
    init_ent.resize(32);
    // Responder key
    CKey resp_key = ConsumePrivateKey(provider, /*compressed=*/true);
    if (!resp_key.IsValid()) return;
    // Responder entropy
    auto resp_ent = provider.ConsumeBytes<std::byte>(32);
    resp_ent.resize(32);

    // Initialize ciphers by exchanging public keys.
    BIP324Cipher initiator(init_key, init_ent);
    assert(!initiator);
    BIP324Cipher responder(resp_key, resp_ent);
    assert(!responder);
    initiator.Initialize(responder.GetOurPubKey(), true);
    assert(initiator);
    responder.Initialize(initiator.GetOurPubKey(), false);
    assert(responder);

    // Initialize RNG deterministically, to generate contents and AAD. We assume that there are no
    // (potentially buggy) edge cases triggered by specific values of contents/AAD, so we can avoid
    // reading the actual data for those from the fuzzer input (which would need large amounts of
    // data).
    InsecureRandomContext rng(provider.ConsumeIntegral<uint64_t>());

    // Compare session IDs and garbage terminators.
    assert(std::ranges::equal(initiator.GetSessionID(), responder.GetSessionID()));
    assert(std::ranges::equal(initiator.GetSendGarbageTerminator(), responder.GetReceiveGarbageTerminator()));
    assert(std::ranges::equal(initiator.GetReceiveGarbageTerminator(), responder.GetSendGarbageTerminator()));

    LIMITED_WHILE (provider.remaining_bytes(), 1000) {
        // Mode:
        // - Bit 0: whether the ignore bit is set in message
        // - Bit 1: whether the responder (0) or initiator (1) sends
        // - Bit 2: whether this ciphertext will be corrupted (making it the last sent one)
        // - Bit 3-4: controls the maximum aad length (max 4095 bytes)
        // - Bit 5-7: controls the maximum content length (max 16383 bytes, for performance reasons)
        unsigned mode = provider.ConsumeIntegral<uint8_t>();
        bool ignore = mode & 1;
        bool from_init = mode & 2;
        bool damage = mode & 4;
        unsigned aad_length_bits = 4 * ((mode >> 3) & 3);
        unsigned aad_length = provider.ConsumeIntegralInRange<unsigned>(0, (1 << aad_length_bits) - 1);
        unsigned length_bits = 2 * ((mode >> 5) & 7);
        unsigned length = provider.ConsumeIntegralInRange<unsigned>(0, (1 << length_bits) - 1);
        // Generate aad and content.
        auto aad = rng.randbytes<std::byte>(aad_length);
        auto contents = rng.randbytes<std::byte>(length);

        // Pick sides.
        auto& sender{from_init ? initiator : responder};
        auto& receiver{from_init ? responder : initiator};

        // Encrypt
        std::vector<std::byte> ciphertext(length + initiator.EXPANSION);
        sender.Encrypt(contents, aad, ignore, ciphertext);

        // Optionally damage 1 bit in either the ciphertext (corresponding to a change in transit)
        // or the aad (to make sure that decryption will fail if the AAD mismatches).
        if (damage) {
            unsigned damage_bit = provider.ConsumeIntegralInRange<unsigned>(0,
                (ciphertext.size() + aad.size()) * 8U - 1U);
            unsigned damage_pos = damage_bit >> 3;
            std::byte damage_val{(uint8_t)(1U << (damage_bit & 7))};
            if (damage_pos >= ciphertext.size()) {
                aad[damage_pos - ciphertext.size()] ^= damage_val;
            } else {
                ciphertext[damage_pos] ^= damage_val;
            }
        }

        // Decrypt length
        uint32_t dec_length = receiver.DecryptLength(std::span{ciphertext}.first(initiator.LENGTH_LEN));
        if (!damage) {
            assert(dec_length == length);
        } else {
            // For performance reasons, don't try to decode if length got increased too much.
            if (dec_length > 16384 + length) break;
            // Otherwise, just append zeros if dec_length > length.
            ciphertext.resize(dec_length + initiator.EXPANSION);
        }

        // Decrypt
        std::vector<std::byte> decrypt(dec_length);
        bool dec_ignore{false};
        bool ok = receiver.Decrypt(std::span{ciphertext}.subspan(initiator.LENGTH_LEN), aad, dec_ignore, decrypt);
        // Decryption *must* fail if the packet was damaged, and succeed if it wasn't.
        assert(!ok == damage);
        if (!ok) break;
        assert(ignore == dec_ignore);
        assert(decrypt == contents);
    }
}
