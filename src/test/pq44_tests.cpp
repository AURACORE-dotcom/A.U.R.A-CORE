// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for the PROPOSED "compactpq" soft fork: witness v3 outputs whose scripts use ML-DSA-44
// (FIPS 204, category 2) instead of witness v2's ML-DSA-65 (category 3). Prototype only: the
// deployment is not scheduled on any public network.

#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/data/mldsa44_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
constexpr std::array<unsigned char, 32> ZERO_RND{};

const script_verify_flags BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_WITNESS_V2_PQ};
const script_verify_flags V3_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_WITNESS_V3_PQ44};

/** A key of either scheme: ML-DSA-44 (v3) or ML-DSA-65 (v2). */
struct TestKey {
    bool small;
    Bytes pk;
    mldsa65::SecretKey sk;
    TestKey(unsigned char seed_byte, bool small_in) : small{small_in}
    {
        const std::array<unsigned char, 32> seed{seed_byte};
        BOOST_REQUIRE(small ? mldsa44::KeyPairFromSeed(seed, pk, sk) : mldsa65::KeyPairFromSeed(seed, pk, sk));
    }
};

uint256 ScriptHash(const CScript& script)
{
    uint256 h;
    CSHA256().Write(script.data(), script.size()).Finalize(h.begin());
    return h;
}

CScript PQOutput(int version, const CScript& script)
{
    return CScript() << CScript::EncodeOP_N(version) << ToByteVector(ScriptHash(script));
}

/** A transaction spending one witness v2 or v3 output to two v2 outputs (a payment and change). */
struct Spend {
    int version;
    CScript script;
    CTxOut spent;
    CMutableTransaction tx;
    PrecomputedTransactionData txdata;

    Spend(int version_in, const CScript& script_in) : version{version_in}, script{script_in}, spent{50'000'000, PQOutput(version_in, script_in)}
    {
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(20'000'000, PQOutput(2, CScript() << OP_TRUE));
        tx.vout.emplace_back(29'000'000, PQOutput(2, CScript() << OP_FALSE));
        txdata.Init(tx, {spent}, /*force=*/true);
    }

    uint256 Sighash(SigVersion sigversion, uint8_t hash_type = SIGHASH_DEFAULT)
    {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash = ScriptHash(script);
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_codeseparator_pos_init = true;
        uint256 hash;
        BOOST_REQUIRE(SignatureHashSchnorr(hash, execdata, tx, 0, hash_type, sigversion, txdata, MissingDataBehavior::FAIL));
        return hash;
    }

    /** A correct signature for this spend (unless a test overrides the sighash version or context). */
    Bytes Sign(const TestKey& key, uint8_t hash_type = SIGHASH_DEFAULT)
    {
        return SignWith(key, version == 3 ? SigVersion::WITNESS_V3_PQ44 : SigVersion::WITNESS_V2_PQ,
                        key.small ? PQ44_SIGNATURE_CONTEXT : PQ_SIGNATURE_CONTEXT, hash_type);
    }

    Bytes SignWith(const TestKey& key, SigVersion sigversion, std::string_view context, uint8_t hash_type = SIGHASH_DEFAULT)
    {
        Bytes sig;
        const uint256 hash{Sighash(sigversion, hash_type)};
        BOOST_REQUIRE(key.small ? mldsa44::Sign(sig, hash, MakeUCharSpan(context), key.sk, ZERO_RND)
                                : mldsa65::Sign(sig, hash, MakeUCharSpan(context), key.sk, ZERO_RND));
        if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
        return sig;
    }

    void SetWitness(std::vector<Bytes> args)
    {
        args.emplace_back(script.begin(), script.end());
        tx.vin[0].scriptWitness = CScriptWitness{args};
    }

    ScriptError Verify(std::vector<Bytes> args, script_verify_flags flags = V3_FLAGS)
    {
        SetWitness(std::move(args));
        MutableTransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_OK};
        const bool ok{VerifyScript(CScript(), spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }

    int64_t VSize() const { return GetVirtualTransactionSize(CTransaction{tx}); }
};

CScript MultisigScript(int k, std::vector<const TestKey*> keys)
{
    std::ranges::sort(keys, [](const TestKey* a, const TestKey* b) { return a->pk < b->pk; });
    CScript script;
    for (size_t i{0}; i < keys.size(); ++i) {
        script << keys[i]->pk << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }
    return script << k << OP_NUMEQUAL;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq44_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa44_cross_check_openssl)
{
    // Vectors from OpenSSL's independent ML-DSA-44 (via Python cryptography): same key from the
    // same seed, OpenSSL's signatures verify here, ours verify and tampering fails.
    const UniValue vectors{read_json(json_tests::mldsa44_vectors)};
    BOOST_REQUIRE(vectors.size() > 0);
    for (const auto& v : vectors.getValues()) {
        const Bytes seed{ParseHex(v["seed"].get_str())};
        const Bytes pk{ParseHex(v["public_key"].get_str())};
        const Bytes msg{ParseHex(v["message"].get_str())};
        const Bytes ctx{ParseHex(v["context"].get_str())};
        Bytes sig{ParseHex(v["signature"].get_str())};
        Bytes our_pk;
        mldsa44::SecretKey our_sk;
        BOOST_REQUIRE(mldsa44::KeyPairFromSeed(seed, our_pk, our_sk));
        BOOST_CHECK(our_pk == pk);
        BOOST_CHECK(mldsa44::Verify(sig, msg, ctx, pk));
        Bytes our_sig;
        BOOST_REQUIRE(mldsa44::Sign(our_sig, msg, ctx, our_sk, ZERO_RND));
        BOOST_CHECK_EQUAL(our_sig.size(), mldsa44::SIGNATURE_SIZE);
        BOOST_CHECK(mldsa44::Verify(our_sig, msg, ctx, pk));
        sig[7] ^= 1;
        BOOST_CHECK(!mldsa44::Verify(sig, msg, ctx, pk));
        // An ML-DSA-44 signature is never accepted by the ML-DSA-65 verifier (wrong sizes).
        BOOST_CHECK(!mldsa65::Verify(our_sig, msg, ctx, pk));
    }
}

BOOST_AUTO_TEST_CASE(v3_single_key_spend)
{
    const TestKey key{1, /*small=*/true};
    Spend spend{3, CScript() << key.pk << OP_CHECKSIG};
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key)}), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key, SIGHASH_ALL)}), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY)}), SCRIPT_ERR_OK);

    // Wrong key, tampered signature, wrong sizes, explicit 0x00 hash type.
    const TestKey other{2, /*small=*/true};
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(other)}), SCRIPT_ERR_PQ_SIG);
    Bytes bad{spend.Sign(key)};
    bad[100] ^= 0x10;
    BOOST_CHECK_EQUAL(spend.Verify({bad}), SCRIPT_ERR_PQ_SIG);
    Bytes short_sig{spend.Sign(key)};
    short_sig.pop_back();
    BOOST_CHECK_EQUAL(spend.Verify({short_sig}), SCRIPT_ERR_PQ_SIG_SIZE);
    Bytes zero_type{spend.Sign(key)};
    zero_type.push_back(SIGHASH_DEFAULT);
    BOOST_CHECK_EQUAL(spend.Verify({zero_type}), SCRIPT_ERR_PQ_SIG_HASHTYPE);
    // Empty signature: a failed check, not an abort.
    BOOST_CHECK_EQUAL(spend.Verify({{}}), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(v3_domain_separation)
{
    // A v3 signature must be made for v3: the v2 sighash (key_version 0x02) or the v2 ML-DSA
    // context don't verify, so a signature can't be carried between the two output types.
    const TestKey key{3, /*small=*/true};
    Spend spend{3, CScript() << key.pk << OP_CHECKSIG};
    BOOST_CHECK(spend.Sighash(SigVersion::WITNESS_V2_PQ) != spend.Sighash(SigVersion::WITNESS_V3_PQ44));
    BOOST_CHECK_EQUAL(spend.Verify({spend.SignWith(key, SigVersion::WITNESS_V2_PQ, PQ44_SIGNATURE_CONTEXT)}), SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK_EQUAL(spend.Verify({spend.SignWith(key, SigVersion::WITNESS_V3_PQ44, PQ_SIGNATURE_CONTEXT)}), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(key_types_stay_with_their_version)
{
    // Witness v2 is unchanged: it still takes only ML-DSA-65 keys, even with the new flag on.
    const TestKey small{4, /*small=*/true};
    const TestKey big{5, /*small=*/false};
    {
        Spend spend{2, CScript() << small.pk << OP_CHECKSIG};
        BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(small)}), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    }
    {
        Spend spend{2, CScript() << big.pk << OP_CHECKSIG};
        BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(big)}), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(big)}, BASE_FLAGS), SCRIPT_ERR_OK);
    }
    // Witness v3 takes only ML-DSA-44 keys.
    {
        Spend spend{3, CScript() << big.pk << OP_CHECKSIG};
        BOOST_CHECK_EQUAL(spend.Verify({spend.SignWith(big, SigVersion::WITNESS_V3_PQ44, PQ44_SIGNATURE_CONTEXT)}), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    }
}

BOOST_AUTO_TEST_CASE(v3_is_a_soft_fork)
{
    // Before activation (no flag), a v3 program is an "upgradable witness program": consensus
    // accepts any witness (anyone can spend, which is why wallets and relay refuse to create v3
    // outputs until activation), and relay policy refuses to spend one.
    const TestKey key{6, /*small=*/true};
    Spend spend{3, CScript() << key.pk << OP_CHECKSIG};
    const TestKey thief{7, /*small=*/true};
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(thief)}, BASE_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(thief)}, BASE_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    // After activation only the owner can spend: the new rule only removes valid spends.
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(thief)}), SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key)}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(v3_multisig_and_validation_weight)
{
    const TestKey a{8, true}, b{9, true}, c{10, true};
    const CScript script{MultisigScript(2, {&a, &b, &c})};
    Spend spend{3, script};
    // Witness arguments are consumed in reverse key order (last key first).
    std::vector<const TestKey*> sorted{&a, &b, &c};
    std::ranges::sort(sorted, [](const TestKey* x, const TestKey* y) { return x->pk < y->pk; });
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(*sorted[2]), {}, spend.Sign(*sorted[0])}), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({{}, {}, spend.Sign(*sorted[0])}), SCRIPT_ERR_EVAL_FALSE);

    // One signature can't be checked over and over: each check costs a signature's worth of weight.
    const TestKey k{11, true};
    CScript loop;
    loop << k.pk;
    for (int i{0}; i < 10; ++i) loop << OP_2DUP << OP_CHECKSIGVERIFY;
    loop << OP_CHECKSIG;
    Spend greedy{3, loop};
    BOOST_CHECK_EQUAL(greedy.Verify({greedy.Sign(k)}), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
}

BOOST_AUTO_TEST_CASE(v3_policy_outputs)
{
    // A v3 output is only "spendable quantum-safe" (and so relayed) once the soft fork is active.
    const CScript v3{CScript() << OP_3 << ToByteVector(uint256::ONE)};
    const CScript v4{CScript() << OP_4 << ToByteVector(uint256::ONE)};
    BOOST_CHECK(!IsSpendableQuantumSafeOutput(v3));
    BOOST_CHECK(IsSpendableQuantumSafeOutput(v3, /*compact_pq_active=*/true));
    BOOST_CHECK(!IsSpendableQuantumSafeOutput(v4, /*compact_pq_active=*/true));
    BOOST_CHECK(IsSpendableQuantumSafeOutput(CScript() << OP_2 << ToByteVector(uint256::ONE)));
}

BOOST_AUTO_TEST_CASE(v3_size_savings)
{
    // The point of v3: a typical payment (1 input, payment + change) is about a quarter smaller.
    const TestKey small{12, true}, big{13, false};
    Spend v2{2, CScript() << big.pk << OP_CHECKSIG};
    v2.SetWitness({v2.Sign(big)});
    Spend v3{3, CScript() << small.pk << OP_CHECKSIG};
    v3.SetWitness({v3.Sign(small)});
    BOOST_TEST_MESSAGE("1-in 2-out vsize: witness v2 (ML-DSA-65) " << v2.VSize() << " vB, witness v3 (ML-DSA-44) " << v3.VSize() << " vB");
    BOOST_CHECK_EQUAL(v2.VSize(), 1456);
    BOOST_CHECK_EQUAL(v3.VSize(), 1074);

    const TestKey a{14, true}, b{15, true}, c{16, true};
    Spend multi{3, MultisigScript(2, {&a, &b, &c})};
    std::vector<const TestKey*> sorted{&a, &b, &c};
    std::ranges::sort(sorted, [](const TestKey* x, const TestKey* y) { return x->pk < y->pk; });
    multi.SetWitness({multi.Sign(*sorted[2]), {}, multi.Sign(*sorted[0])});
    const TestKey d{17, false}, e{18, false}, f{19, false};
    Spend multi_v2{2, MultisigScript(2, {&d, &e, &f})};
    std::vector<const TestKey*> sorted_v2{&d, &e, &f};
    std::ranges::sort(sorted_v2, [](const TestKey* x, const TestKey* y) { return x->pk < y->pk; });
    multi_v2.SetWitness({multi_v2.Sign(*sorted_v2[2]), {}, multi_v2.Sign(*sorted_v2[0])});
    BOOST_TEST_MESSAGE("2-of-3 1-in 2-out vsize: witness v2 " << multi_v2.VSize() << " vB, witness v3 " << multi.VSize() << " vB");
    BOOST_CHECK_EQUAL(multi_v2.VSize(), 3263);
    BOOST_CHECK_EQUAL(multi.VSize(), 2338);
}

BOOST_AUTO_TEST_SUITE_END()
