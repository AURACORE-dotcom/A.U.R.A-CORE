// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BIP324_H
#define BITCOIN_BIP324_H

#include <array>
#include <cstddef>
#include <optional>

#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <key.h>
#include <pubkey.h>
#include <span.h>
#include <support/allocators/secure.h>

#include <vector>

inline constexpr unsigned BIP324_SHORTIDS_IMPLEMENTED{38};

/** The BIP324 packet cipher, encapsulating its key derivation, stream cipher, and AEAD.
 *
 * AURA extension (doc/aura-encrypted-p2p.md): in "hybrid" mode the key exchange combines
 * BIP324's secp256k1 ElligatorSwift ECDH with ML-KEM-768 (FIPS 203), so that recorded
 * traffic stays private even against a future quantum computer, as long as either of the two
 * holds. The initiator sends its ML-KEM encapsulation key right after its ellswift key; the
 * responder answers with an ML-KEM ciphertext right after its own ellswift key. Everything after
 * the keys (garbage, terminators, packets, rekeying) is exactly BIP324. AURA nodes always use
 * hybrid mode; the classic mode is kept only to check the published BIP324 test vectors. */
class BIP324Cipher
{
public:
    static constexpr unsigned SESSION_ID_LEN{32};
    static constexpr unsigned GARBAGE_TERMINATOR_LEN{16};
    static constexpr unsigned REKEY_INTERVAL{224};
    static constexpr unsigned LENGTH_LEN{3};
    static constexpr unsigned HEADER_LEN{1};
    static constexpr unsigned EXPANSION = LENGTH_LEN + HEADER_LEN + FSChaCha20Poly1305::EXPANSION;
    static constexpr std::byte IGNORE_BIT{0x80};

private:
    std::optional<FSChaCha20> m_send_l_cipher;
    std::optional<FSChaCha20> m_recv_l_cipher;
    std::optional<FSChaCha20Poly1305> m_send_p_cipher;
    std::optional<FSChaCha20Poly1305> m_recv_p_cipher;

    CKey m_key;
    EllSwiftPubKey m_our_pubkey;

    std::array<std::byte, SESSION_ID_LEN> m_session_id;
    std::array<std::byte, GARBAGE_TERMINATOR_LEN> m_send_garbage_terminator;
    std::array<std::byte, GARBAGE_TERMINATOR_LEN> m_recv_garbage_terminator;

    /** Whether this cipher uses the hybrid (post-quantum) key exchange. */
    bool m_hybrid{false};
    /** Hybrid mode only: 64 bytes of ML-KEM randomness (key generation seed d||z for the
     *  initiator, encapsulation seed m = first 32 bytes for the responder). */
    std::vector<std::byte, secure_allocator<std::byte>> m_kem_entropy;
    /** Hybrid mode only, initiator: our ML-KEM-768 decapsulation key. */
    std::vector<std::byte, secure_allocator<std::byte>> m_kem_secret_key;
    /** Hybrid mode only: what we send after our ellswift key. Initiator: our ML-KEM encapsulation
     *  key (after GenerateKemKeyPair). Responder: the ML-KEM ciphertext (after InitializeHybrid). */
    std::vector<std::byte> m_our_kem_data;

    /** Hybrid mode: wipe and release the ML-KEM secret key and entropy (once InitializeHybrid ends). */
    void WipeKemSecrets() noexcept;

    /** Derive all session keys from the input keying material. */
    void DeriveKeys(std::span<const std::byte> ikm, const std::string& salt, bool initiator, bool self_decrypt) noexcept;

public:
    /** Hybrid (post-quantum) handshake sizes. */
    static constexpr size_t KEM_PUBLIC_KEY_LEN{1184};  //!< ML-KEM-768 encapsulation key
    static constexpr size_t KEM_CIPHERTEXT_LEN{1088};  //!< ML-KEM-768 ciphertext
    static constexpr size_t KEM_ENTROPY_LEN{64};
    /** Bytes the initiator sends before its garbage: ellswift key || ML-KEM encapsulation key. */
    static constexpr size_t HYBRID_INITIATOR_KEY_LEN{64 + KEM_PUBLIC_KEY_LEN};
    /** Bytes the responder sends before its garbage: ellswift key || ML-KEM ciphertext. */
    static constexpr size_t HYBRID_RESPONDER_KEY_LEN{64 + KEM_CIPHERTEXT_LEN};

    /** No default constructor; keys must be provided to create a BIP324Cipher. */
    BIP324Cipher() = delete;

    /** Initialize a BIP324 cipher with specified key and encoding entropy (testing only). */
    BIP324Cipher(const CKey& key, std::span<const std::byte> ent32) noexcept;

    /** Initialize a BIP324 cipher with specified key (testing only). */
    BIP324Cipher(const CKey& key, const EllSwiftPubKey& pubkey) noexcept;

    /** Initialize a hybrid (ECDH + ML-KEM-768) cipher with the given secp256k1 key, ellswift
     *  encoding entropy (32 bytes) and ML-KEM entropy (KEM_ENTROPY_LEN bytes). */
    BIP324Cipher(const CKey& key, std::span<const std::byte> ent32, std::span<const std::byte> kem_entropy) noexcept;

    /** Whether this is a hybrid (post-quantum) cipher. */
    bool IsHybrid() const noexcept { return m_hybrid; }

    /** Hybrid mode: whether ML-KEM secret material (entropy or decapsulation key) is still held.
     *  False once InitializeHybrid has returned, whether it succeeded or not (testing only). */
    bool HasKemSecrets() const noexcept { return !m_kem_entropy.empty() || !m_kem_secret_key.empty(); }

    /** Hybrid mode, initiator only: create our ML-KEM-768 key pair (before Initialize). */
    void GenerateKemKeyPair() noexcept;

    /** Hybrid mode: the ML-KEM bytes to send after our ellswift key (see m_our_kem_data). */
    std::span<const std::byte> GetOurKemData() const noexcept { return m_our_kem_data; }

    /** Hybrid mode: initialize when the other side's keys are received. Can only be called once.
     *
     * their_kem_data is their ML-KEM encapsulation key (if we are the responder) or the ML-KEM
     * ciphertext (if we are the initiator). Returns false if it is malformed (wrong size, or an
     * encapsulation key failing the FIPS 203 modulus check); the connection must then be dropped.
     * The shared secret is HKDF over ecdh_secret || mlkem_secret || SHA256(ek) || SHA256(ct),
     * with salt "aura_v2pq_shared_secret" || network magic.
     */
    bool InitializeHybrid(const EllSwiftPubKey& their_pubkey, std::span<const std::byte> their_kem_data,
                          bool initiator) noexcept;
    /** Same, with explicit network magic bytes (testing only). */
    bool InitializeHybrid(const EllSwiftPubKey& their_pubkey, std::span<const std::byte> their_kem_data,
                          bool initiator, std::span<const std::byte> magic) noexcept;

    /** Retrieve our public key. */
    const EllSwiftPubKey& GetOurPubKey() const noexcept { return m_our_pubkey; }

    /** Initialize when the other side's public key is received. Can only be called once.
     *
     * initiator is set to true if we are the initiator establishing the v2 P2P connection.
     * self_decrypt is only for testing, and swaps encryption/decryption keys, so that encryption
     * and decryption can be tested without knowing the other side's private key.
     */
    void Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt = false) noexcept;

    /** Same as above, but with explicit network magic bytes (testing only, used to check the
     *  published BIP324 test vectors, which were made with Bitcoin's mainnet magic). */
    void Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt,
                    std::span<const std::byte> magic) noexcept;

    /** Determine whether this cipher is fully initialized. */
    explicit operator bool() const noexcept { return m_send_l_cipher.has_value(); }

    /** Encrypt a packet. Only after Initialize().
     *
     * It must hold that output.size() == contents.size() + EXPANSION.
     */
    void Encrypt(std::span<const std::byte> contents, std::span<const std::byte> aad, bool ignore, std::span<std::byte> output) noexcept;

    /** Decrypt the length of a packet. Only after Initialize().
     *
     * It must hold that input.size() == LENGTH_LEN.
     */
    unsigned DecryptLength(std::span<const std::byte> input) noexcept;

    /** Decrypt a packet. Only after Initialize().
     *
     * It must hold that input.size() + LENGTH_LEN == contents.size() + EXPANSION.
     * Contents.size() must equal the length returned by DecryptLength.
     */
    bool Decrypt(std::span<const std::byte> input, std::span<const std::byte> aad, bool& ignore, std::span<std::byte> contents) noexcept;

    /** Get the Session ID. Only after Initialize(). */
    std::span<const std::byte> GetSessionID() const noexcept { return m_session_id; }

    /** Get the Garbage Terminator to send. Only after Initialize(). */
    std::span<const std::byte> GetSendGarbageTerminator() const noexcept { return m_send_garbage_terminator; }

    /** Get the expected Garbage Terminator to receive. Only after Initialize(). */
    std::span<const std::byte> GetReceiveGarbageTerminator() const noexcept { return m_recv_garbage_terminator; }
};

#endif // BITCOIN_BIP324_H
