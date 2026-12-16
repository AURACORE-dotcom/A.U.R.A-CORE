// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bip324.h>

#include <chainparams.h>
#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/hkdf_sha256_32.h>
#include <crypto/mlkem.h>
#include <crypto/sha256.h>
#include <key.h>
#include <pubkey.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>

BIP324Cipher::BIP324Cipher(const CKey& key, std::span<const std::byte> ent32) noexcept
    : m_key(key)
{
    m_our_pubkey = m_key.EllSwiftCreate(ent32);
}

BIP324Cipher::BIP324Cipher(const CKey& key, const EllSwiftPubKey& pubkey) noexcept :
    m_key(key), m_our_pubkey(pubkey) {}

BIP324Cipher::BIP324Cipher(const CKey& key, std::span<const std::byte> ent32, std::span<const std::byte> kem_entropy) noexcept
    : m_key(key), m_hybrid(true)
{
    m_our_pubkey = m_key.EllSwiftCreate(ent32);
    assert(kem_entropy.size() == KEM_ENTROPY_LEN);
    m_kem_entropy.assign(kem_entropy.begin(), kem_entropy.end());
}

void BIP324Cipher::GenerateKemKeyPair() noexcept
{
    assert(m_kem_entropy.size() == KEM_ENTROPY_LEN && m_kem_secret_key.empty());
    m_our_kem_data.resize(mlkem768::PUBLIC_KEY_SIZE);
    m_kem_secret_key.resize(mlkem768::SECRET_KEY_SIZE);
    bool ok = mlkem768::KeyPairFromSeed(m_kem_entropy, m_our_kem_data, m_kem_secret_key);
    assert(ok);
}

bool BIP324Cipher::InitializeHybrid(const EllSwiftPubKey& their_pubkey, std::span<const std::byte> their_kem_data,
                                    bool initiator) noexcept
{
    const auto& message_header = Params().MessageStart();
    return InitializeHybrid(their_pubkey, their_kem_data, initiator, std::as_bytes(std::span{message_header}));
}

bool BIP324Cipher::InitializeHybrid(const EllSwiftPubKey& their_pubkey, std::span<const std::byte> their_kem_data,
                                    bool initiator, std::span<const std::byte> magic) noexcept
{
    assert(m_hybrid && m_kem_entropy.size() == KEM_ENTROPY_LEN);
    static_assert(KEM_PUBLIC_KEY_LEN == mlkem768::PUBLIC_KEY_SIZE);
    static_assert(KEM_CIPHERTEXT_LEN == mlkem768::CIPHERTEXT_SIZE);
    static_assert(KEM_ENTROPY_LEN == mlkem768::KEYGEN_SEED_SIZE);

    // Input keying material: ecdh_secret || kem_secret || SHA256(ek) || SHA256(ct).
    std::array<std::byte, 32 * 4> ikm;
    // Wipe everything that could re-derive the keys on every way out of this function, success
    // or failure: the input keying material, the ML-KEM secret key and the ML-KEM entropy. The
    // secure_allocator only wipes when the memory is freed, and clear() keeps the memory, so wipe
    // explicitly and then release it. The ML-KEM ciphertext/encapsulation key in m_our_kem_data
    // are public and may still be needed by the caller to send.
    struct Wipe {
        BIP324Cipher& c;
        std::array<std::byte, 32 * 4>& ikm;
        ~Wipe()
        {
            memory_cleanse(ikm.data(), ikm.size());
            c.WipeKemSecrets();
        }
    } wipe{*this, ikm};
    const auto ecdh_part = std::span{ikm}.subspan(0, 32);
    const auto kem_part = std::span{ikm}.subspan(32, 32);
    const auto ek_hash = std::span{ikm}.subspan(64, 32);
    const auto ct_hash = std::span{ikm}.subspan(96, 32);

    if (initiator) {
        // We sent the encapsulation key; they sent the ciphertext.
        assert(m_kem_secret_key.size() == mlkem768::SECRET_KEY_SIZE);
        if (their_kem_data.size() != KEM_CIPHERTEXT_LEN) return false;
        if (!mlkem768::Decapsulate(their_kem_data, m_kem_secret_key, kem_part)) return false;
        CSHA256().Write(UCharCast(m_our_kem_data.data()), m_our_kem_data.size()).Finalize(UCharCast(ek_hash.data()));
        CSHA256().Write(UCharCast(their_kem_data.data()), their_kem_data.size()).Finalize(UCharCast(ct_hash.data()));
    } else {
        // They sent the encapsulation key; we answer with a ciphertext.
        if (their_kem_data.size() != KEM_PUBLIC_KEY_LEN) return false;
        m_our_kem_data.resize(KEM_CIPHERTEXT_LEN);
        if (!mlkem768::Encapsulate(their_kem_data, std::span{m_kem_entropy}.first(mlkem768::ENCAPS_SEED_SIZE),
                                   m_our_kem_data, kem_part)) {
            m_our_kem_data.clear();
            return false;
        }
        CSHA256().Write(UCharCast(their_kem_data.data()), their_kem_data.size()).Finalize(UCharCast(ek_hash.data()));
        CSHA256().Write(UCharCast(m_our_kem_data.data()), m_our_kem_data.size()).Finalize(UCharCast(ct_hash.data()));
    }

    // Classic BIP324 ECDH (binds both ellswift encodings).
    ECDHSecret ecdh_secret = m_key.ComputeBIP324ECDHSecret(their_pubkey, m_our_pubkey, initiator);
    std::copy(ecdh_secret.begin(), ecdh_secret.end(), ecdh_part.begin());
    memory_cleanse(ecdh_secret.data(), ecdh_secret.size());

    std::string salt = std::string{"aura_v2pq_shared_secret"};
    for (std::byte b : magic) salt.push_back(static_cast<char>(b));
    DeriveKeys(ikm, salt, initiator, /*self_decrypt=*/false);
    return true; // `wipe` clears the secrets
}

void BIP324Cipher::WipeKemSecrets() noexcept
{
    // (memory_cleanse is memset: never pass it the null pointer of an empty vector, e.g. a
    // responder's secret key, which it never has. Found by UBSan.)
    if (!m_kem_secret_key.empty()) memory_cleanse(m_kem_secret_key.data(), m_kem_secret_key.size());
    m_kem_secret_key.clear();
    m_kem_secret_key.shrink_to_fit();
    if (!m_kem_entropy.empty()) memory_cleanse(m_kem_entropy.data(), m_kem_entropy.size());
    m_kem_entropy.clear();
    m_kem_entropy.shrink_to_fit();
}

void BIP324Cipher::Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt) noexcept
{
    const auto& message_header = Params().MessageStart();
    Initialize(their_pubkey, initiator, self_decrypt, std::as_bytes(std::span{message_header}));
}

void BIP324Cipher::Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt,
                              std::span<const std::byte> magic) noexcept
{
    // Determine salt (fixed string + network magic bytes)
    std::string salt = std::string{"bitcoin_v2_shared_secret"};
    for (std::byte b : magic) salt.push_back(static_cast<char>(b));

    // Perform ECDH to derive shared secret.
    ECDHSecret ecdh_secret = m_key.ComputeBIP324ECDHSecret(their_pubkey, m_our_pubkey, initiator);
    DeriveKeys(ecdh_secret, salt, initiator, self_decrypt);
    memory_cleanse(ecdh_secret.data(), ecdh_secret.size());
}

void BIP324Cipher::DeriveKeys(std::span<const std::byte> ikm, const std::string& salt, bool initiator, bool self_decrypt) noexcept
{
    // Derive encryption keys from shared secret, and initialize stream ciphers and AEADs.
    bool side = (initiator != self_decrypt);
    CHKDF_HMAC_SHA256_L32 hkdf(UCharCast(ikm.data()), ikm.size(), salt);
    std::array<std::byte, 32> hkdf_32_okm;
    hkdf.Expand32("initiator_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_l_cipher : m_recv_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("initiator_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_p_cipher : m_recv_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("responder_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_l_cipher : m_send_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("responder_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_p_cipher : m_send_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);

    // Derive garbage terminators from shared secret.
    hkdf.Expand32("garbage_terminators", UCharCast(hkdf_32_okm.data()));
    std::copy(std::begin(hkdf_32_okm), std::begin(hkdf_32_okm) + GARBAGE_TERMINATOR_LEN,
        (initiator ? m_send_garbage_terminator : m_recv_garbage_terminator).begin());
    std::copy(std::end(hkdf_32_okm) - GARBAGE_TERMINATOR_LEN, std::end(hkdf_32_okm),
        (initiator ? m_recv_garbage_terminator : m_send_garbage_terminator).begin());

    // Derive session id from shared secret.
    hkdf.Expand32("session_id", UCharCast(m_session_id.data()));

    // Wipe all variables that contain information which could be used to re-derive encryption keys.
    memory_cleanse(hkdf_32_okm.data(), sizeof(hkdf_32_okm));
    memory_cleanse(&hkdf, sizeof(hkdf));
    m_key = CKey();
}

void BIP324Cipher::Encrypt(std::span<const std::byte> contents, std::span<const std::byte> aad, bool ignore, std::span<std::byte> output) noexcept
{
    assert(output.size() == contents.size() + EXPANSION);

    // Encrypt length.
    std::byte len[LENGTH_LEN];
    len[0] = std::byte{(uint8_t)(contents.size() & 0xFF)};
    len[1] = std::byte{(uint8_t)((contents.size() >> 8) & 0xFF)};
    len[2] = std::byte{(uint8_t)((contents.size() >> 16) & 0xFF)};
    m_send_l_cipher->Crypt(len, output.first(LENGTH_LEN));

    // Encrypt plaintext.
    std::byte header[HEADER_LEN] = {ignore ? IGNORE_BIT : std::byte{0}};
    m_send_p_cipher->Encrypt(header, contents, aad, output.subspan(LENGTH_LEN));
}

uint32_t BIP324Cipher::DecryptLength(std::span<const std::byte> input) noexcept
{
    assert(input.size() == LENGTH_LEN);

    std::byte buf[LENGTH_LEN];
    // Decrypt length
    m_recv_l_cipher->Crypt(input, buf);
    // Convert to number.
    return uint32_t(buf[0]) + (uint32_t(buf[1]) << 8) + (uint32_t(buf[2]) << 16);
}

bool BIP324Cipher::Decrypt(std::span<const std::byte> input, std::span<const std::byte> aad, bool& ignore, std::span<std::byte> contents) noexcept
{
    assert(input.size() + LENGTH_LEN == contents.size() + EXPANSION);

    std::byte header[HEADER_LEN];
    if (!m_recv_p_cipher->Decrypt(input, aad, header, contents)) return false;

    ignore = (header[0] & IGNORE_BIT) == IGNORE_BIT;
    return true;
}
