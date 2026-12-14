// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <support/allocators/secure.h>
#include <script/descriptor.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/data/mldsa65_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <type_traits>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

struct TestKey {
    Bytes pk;
    mldsa65::SecretKey sk;
    explicit TestKey(unsigned char seed_byte)
    {
        const std::array<unsigned char, 32> seed{seed_byte};
        BOOST_REQUIRE(mldsa65::KeyPairFromSeed(seed, pk, sk));
    }
};

constexpr std::array<unsigned char, 32> ZERO_RND{};
const script_verify_flags PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_WITNESS_V2_PQ};

uint256 ScriptHash(const CScript& script)
{
    uint256 h;
    CSHA256().Write(script.data(), script.size()).Finalize(h.begin());
    return h;
}

CScript PQOutput(const CScript& script)
{
    return CScript() << OP_2 << ToByteVector(ScriptHash(script));
}

/** A transaction spending one witness v2 output, and the data to sign and check it. */
struct Spend {
    CScript script;
    CTxOut spent;
    CMutableTransaction tx;
    PrecomputedTransactionData txdata;

    explicit Spend(const CScript& script_in) : script{script_in}, spent{50'000, PQOutput(script_in)}
    {
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(49'000, CScript() << OP_RETURN);
        txdata.Init(tx, {spent}, /*force=*/true);
    }

    uint256 Sighash(uint8_t hash_type = SIGHASH_DEFAULT)
    {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash = ScriptHash(script);
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_codeseparator_pos_init = true;
        uint256 hash;
        BOOST_REQUIRE(SignatureHashSchnorr(hash, execdata, tx, 0, hash_type, SigVersion::WITNESS_V2_PQ, txdata, MissingDataBehavior::FAIL));
        return hash;
    }

    Bytes Sign(const TestKey& key, uint8_t hash_type = SIGHASH_DEFAULT)
    {
        Bytes sig;
        BOOST_REQUIRE(mldsa65::Sign(sig, Sighash(hash_type), MakeUCharSpan(PQ_SIGNATURE_CONTEXT), key.sk, ZERO_RND));
        if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
        return sig;
    }

    ScriptError Verify(std::vector<Bytes> args, script_verify_flags flags = PQ_FLAGS)
    {
        args.emplace_back(script.begin(), script.end());
        tx.vin[0].scriptWitness = CScriptWitness{args};
        MutableTransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_OK};
        const bool ok{VerifyScript(CScript(), spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }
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

BOOST_FIXTURE_TEST_SUITE(pq_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mldsa65_cross_check_openssl)
{
    // A vector from OpenSSL's independent ML-DSA-65 (via Python cryptography).
    const UniValue vectors{read_json(json_tests::mldsa65_vectors)};
    BOOST_REQUIRE(vectors.size() > 0);
    for (const auto& v : vectors.getValues()) {
        const Bytes seed{ParseHex(v["seed"].get_str())};
        const Bytes pk{ParseHex(v["public_key"].get_str())};
        const Bytes msg{ParseHex(v["message"].get_str())};
        const Bytes ctx{ParseHex(v["context"].get_str())};
        const Bytes sig{ParseHex(v["signature"].get_str())};
        // Same key from the same seed (FIPS 204 KeyGen_internal).
        Bytes our_pk;
        mldsa65::SecretKey our_sk;
        BOOST_REQUIRE(mldsa65::KeyPairFromSeed(seed, our_pk, our_sk));
        BOOST_CHECK(our_pk == pk);
        // Their signature verifies here; any change breaks it.
        BOOST_CHECK(mldsa65::Verify(sig, msg, ctx, pk));
        Bytes bad_sig{sig};
        bad_sig[100] ^= 1;
        BOOST_CHECK(!mldsa65::Verify(bad_sig, msg, ctx, pk));
        Bytes bad_msg{msg};
        bad_msg[0] ^= 1;
        BOOST_CHECK(!mldsa65::Verify(sig, bad_msg, ctx, pk));
        BOOST_CHECK(!mldsa65::Verify(sig, msg, {}, pk)); // context is part of the signed message
        // Our signatures verify too, deterministic (zero randomness) and hedged.
        Bytes our_sig;
        BOOST_REQUIRE(mldsa65::Sign(our_sig, msg, ctx, our_sk, ZERO_RND));
        BOOST_CHECK(mldsa65::Verify(our_sig, msg, ctx, pk));
        Bytes our_sig2;
        BOOST_REQUIRE(mldsa65::Sign(our_sig2, msg, ctx, our_sk, ZERO_RND));
        BOOST_CHECK(our_sig == our_sig2);
        std::array<unsigned char, 32> rnd{};
        rnd[0] = 7;
        BOOST_REQUIRE(mldsa65::Sign(our_sig2, msg, ctx, our_sk, rnd));
        BOOST_CHECK(our_sig != our_sig2);
        BOOST_CHECK(mldsa65::Verify(our_sig2, msg, ctx, pk));
    }
    // Wrong sizes are refused, not read out of bounds.
    const TestKey key{1};
    BOOST_CHECK(!mldsa65::Verify(Bytes(3308), Bytes(32), {}, key.pk));
    BOOST_CHECK(!mldsa65::Verify(Bytes(3309), Bytes(32), {}, Bytes(1951)));
}

BOOST_AUTO_TEST_CASE(witness_v2_single_key)
{
    const TestKey key{1}, other{2};
    Spend spend{CScript() << key.pk << OP_CHECKSIG};

    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key)}), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key, SIGHASH_ALL)}), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(key, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY)}), SCRIPT_ERR_OK);

    // A signature by another key, a tampered one, or one for another transaction fails the script.
    BOOST_CHECK_EQUAL(spend.Verify({spend.Sign(other)}), SCRIPT_ERR_PQ_SIG);
    Bytes sig{spend.Sign(key)};
    sig[0] ^= 1;
    BOOST_CHECK_EQUAL(spend.Verify({sig}), SCRIPT_ERR_PQ_SIG);
    const Bytes good{spend.Sign(key)};
    Spend other_tx{spend.script};
    other_tx.tx.vout[0].nValue -= 1; // changes the signature hash (SIGHASH_DEFAULT commits to outputs)
    other_tx.txdata = PrecomputedTransactionData{};
    other_tx.txdata.Init(other_tx.tx, {other_tx.spent}, /*force=*/true);
    BOOST_CHECK_EQUAL(other_tx.Verify({good}), SCRIPT_ERR_PQ_SIG);

    // Sizes and hash types.
    BOOST_CHECK_EQUAL(spend.Verify({Bytes(good.begin(), good.end() - 1)}), SCRIPT_ERR_PQ_SIG_SIZE);
    Bytes explicit_default{good};
    explicit_default.push_back(SIGHASH_DEFAULT);
    BOOST_CHECK_EQUAL(spend.Verify({explicit_default}), SCRIPT_ERR_PQ_SIG_HASHTYPE);
    Bytes bad_type{good};
    bad_type.push_back(0x04);
    BOOST_CHECK_EQUAL(spend.Verify({bad_type}), SCRIPT_ERR_PQ_SIG_HASHTYPE);

    // An empty signature is a failed check (false), not an error.
    BOOST_CHECK_EQUAL(spend.Verify({Bytes{}}), SCRIPT_ERR_EVAL_FALSE);

    // The witness script must match the program.
    Spend wrong{CScript() << key.pk << OP_CHECKSIG};
    wrong.spent.scriptPubKey = PQOutput(CScript() << other.pk << OP_CHECKSIG);
    BOOST_CHECK_EQUAL(wrong.Verify({Bytes{}}), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
}

BOOST_AUTO_TEST_CASE(witness_v2_rules)
{
    const TestKey key{1};
    // Keys must be 1952-byte ML-DSA-65 keys, even with an empty signature.
    Spend short_key{CScript() << Bytes(32, 2) << OP_CHECKSIG};
    BOOST_CHECK_EQUAL(short_key.Verify({Bytes{}}), SCRIPT_ERR_PQ_PUBKEY_SIZE);

    // OP_CHECKMULTISIG is not available; k-of-n uses OP_CHECKSIGADD.
    Spend cms{CScript() << OP_1 << key.pk << OP_1 << OP_CHECKMULTISIG};
    BOOST_CHECK_EQUAL(cms.Verify({Bytes{}, Bytes{}}), SCRIPT_ERR_PQ_CHECKMULTISIG);

    // Pushes up to 4096 bytes are allowed (Bitcoin's limit is 520), but no more.
    Spend big{CScript() << Bytes(4096, 1) << OP_DROP << OP_TRUE};
    BOOST_CHECK_EQUAL(big.Verify({}), SCRIPT_ERR_OK);
    Spend too_big{CScript() << Bytes(4097, 1) << OP_DROP << OP_TRUE};
    BOOST_CHECK_EQUAL(too_big.Verify({}), SCRIPT_ERR_PUSH_SIZE);
    Spend big_arg{CScript() << OP_DROP << OP_TRUE};
    BOOST_CHECK_EQUAL(big_arg.Verify({Bytes(4097, 1)}), SCRIPT_ERR_PUSH_SIZE);

    // OP_IF arguments must be minimal, as in tapscript.
    Spend minimal_if{CScript() << OP_IF << OP_TRUE << OP_ELSE << OP_TRUE << OP_ENDIF};
    BOOST_CHECK_EQUAL(minimal_if.Verify({Bytes{2}}), SCRIPT_ERR_TAPSCRIPT_MINIMALIF);

    // Without the witness v2 flag (Bitcoin rules), v2 is an upgradable witness version.
    Spend spend{CScript() << key.pk << OP_CHECKSIG};
    const script_verify_flags no_v2{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
    BOOST_CHECK_EQUAL(spend.Verify({Bytes{}}, no_v2), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify({Bytes{}}, no_v2 | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
}

BOOST_AUTO_TEST_CASE(witness_v2_two_of_three)
{
    const TestKey a{1}, b{2}, c{3}, outsider{4};
    const CScript script{MultisigScript(2, {&a, &b, &c})};
    BOOST_CHECK(script.size() > 3 * mldsa65::PUBLIC_KEY_SIZE);
    std::vector<const TestKey*> order{&a, &b, &c};
    std::ranges::sort(order, [](const TestKey* x, const TestKey* y) { return x->pk < y->pk; });

    Spend spend{script};
    // Arguments are consumed last key first: [sig for key 3, sig for key 2, sig for key 1].
    const auto args = [&](bool s1, bool s2, bool s3) {
        return std::vector<Bytes>{s3 ? spend.Sign(*order[2]) : Bytes{}, s2 ? spend.Sign(*order[1]) : Bytes{}, s1 ? spend.Sign(*order[0]) : Bytes{}};
    };
    BOOST_CHECK_EQUAL(spend.Verify(args(true, true, false)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify(args(true, false, true)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify(args(false, true, true)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(spend.Verify(args(true, true, true)), SCRIPT_ERR_EVAL_FALSE); // 3 != 2
    BOOST_CHECK_EQUAL(spend.Verify(args(true, false, false)), SCRIPT_ERR_EVAL_FALSE);
    // An outsider's signature in a slot is an invalid signature, which fails the script.
    BOOST_CHECK_EQUAL(spend.Verify({Bytes{}, spend.Sign(outsider), spend.Sign(*order[0])}), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(quantum_safe_outputs)
{
    const TestKey key{1};
    BOOST_CHECK(IsQuantumSafeOutput(PQOutput(CScript() << key.pk << OP_CHECKSIG)));
    BOOST_CHECK(IsQuantumSafeOutput(CScript() << OP_RETURN));
    BOOST_CHECK(IsQuantumSafeOutput(CScript() << OP_RETURN << Bytes(20, 1)));
    BOOST_CHECK(IsQuantumSafeOutput(CScript() << OP_3 << Bytes(32, 1)));  // future witness versions
    BOOST_CHECK(IsQuantumSafeOutput(CScript() << OP_1 << Bytes{0x4e, 0x73})); // keyless pay-to-anchor
    BOOST_CHECK(!IsQuantumSafeOutput(CScript() << OP_DUP << OP_HASH160 << Bytes(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG));
    BOOST_CHECK(!IsQuantumSafeOutput(CScript() << OP_HASH160 << Bytes(20, 1) << OP_EQUAL));
    BOOST_CHECK(!IsQuantumSafeOutput(CScript() << OP_0 << Bytes(20, 1)));
    BOOST_CHECK(!IsQuantumSafeOutput(CScript() << OP_0 << Bytes(32, 1)));
    BOOST_CHECK(!IsQuantumSafeOutput(CScript() << OP_1 << Bytes(32, 1))); // Taproot keys are not quantum-safe
    BOOST_CHECK(!IsQuantumSafeOutput(CScript()));
}

// Security review finding 101: consensus admits any witness version >= 2 (and any v2 program
// length) as a "quantum-safe" output, but only 32-byte witness v2 programs have spending rules;
// the rest are anyone-can-spend. Wallets, miners and relay use the stricter check.
BOOST_AUTO_TEST_CASE(spendable_quantum_safe_outputs)
{
    const TestKey key{1};
    const CScript v2{PQOutput(CScript() << key.pk << OP_CHECKSIG)};
    BOOST_CHECK(IsSpendableQuantumSafeOutput(v2));
    BOOST_CHECK(IsSpendableQuantumSafeOutput(CScript() << OP_RETURN));
    BOOST_CHECK(IsSpendableQuantumSafeOutput(CScript() << OP_RETURN << Bytes(20, 1)));
    BOOST_CHECK(IsSpendableQuantumSafeOutput(CScript() << OP_1 << Bytes{0x4e, 0x73})); // pay-to-anchor
    for (const CScript& unspendable : {CScript() << OP_3 << Bytes(32, 1), CScript() << OP_16 << Bytes(32, 1),
                                       CScript() << OP_2 << Bytes(20, 1), CScript() << OP_2 << Bytes(40, 1),
                                       CScript() << OP_2 << Bytes(2, 1)}) {
        BOOST_CHECK(IsQuantumSafeOutput(unspendable));            // consensus still allows it...
        BOOST_CHECK(!IsSpendableQuantumSafeOutput(unspendable));  // ...but we never create it
    }
    BOOST_CHECK(!IsSpendableQuantumSafeOutput(CScript() << OP_0 << Bytes(20, 1)));
    BOOST_CHECK(!IsSpendableQuantumSafeOutput(CScript() << OP_1 << Bytes(32, 1)));
    BOOST_CHECK(!IsSpendableQuantumSafeOutput(CScript()));
}

// Security review findings 104/105: expanded ML-DSA secret keys live in memory that is wiped when
// freed, on every path, instead of relying on a manual memory_cleanse at each exit.
static_assert(std::is_same_v<mldsa65::SecretKey::allocator_type, secure_allocator<unsigned char>>);

BOOST_AUTO_TEST_CASE(aura_chains_quantum_safe_only)
{
    // Launch decision (2026-12-06): AURA chains accept only quantum-safe outputs from genesis.
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET4, ChainType::SIGNET}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        BOOST_CHECK(params->GetConsensus().fWitnessV2PQ);
        BOOST_CHECK(params->GetConsensus().fPostQuantumOutputsOnly);
        // The dev fund payout (placeholder or multisig) must itself be allowed.
        const auto& dev{params->GetConsensus().devFundScript};
        BOOST_CHECK(IsQuantumSafeOutput(CScript(dev.begin(), dev.end())));
    }
    const auto regtest{CreateChainParams(*m_node.args, ChainType::REGTEST)};
    BOOST_CHECK(!regtest->GetConsensus().fPostQuantumOutputsOnly);
}

BOOST_AUTO_TEST_CASE(pq_descriptor_expand_and_sign)
{
    CExtKey master;
    const std::array<std::byte, 32> seed{std::byte{0x42}};
    master.SetSeed(seed);
    const std::string desc_str{"pq(" + EncodeExtKey(master) + "/9000h/0h/0h/0/*)"};
    FlatSigningProvider keys;
    std::string error;
    auto descs{Parse(desc_str, keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    const auto& desc{descs[0]};
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->GetOutputType() == OutputType::PQ);

    // Expanding a new position needs the private key; the result is cached.
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    DescriptorCache cache;
    BOOST_REQUIRE(desc->Expand(3, keys, scripts, out, &cache));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    const CScript spk{scripts[0]};
    int version;
    std::vector<unsigned char> program;
    BOOST_REQUIRE(spk.IsWitnessProgram(version, program));
    BOOST_CHECK_EQUAL(version, 2);
    BOOST_CHECK(IsQuantumSafeOutput(spk));
    BOOST_CHECK_EQUAL(cache.GetCachedPQPubKeys().size(), 1U);
    // The ML-DSA key needs the root (master) secret, not just the address's EC key: someone who
    // learns that EC private key (say, with a quantum computer and a leaked xpub) can't rebuild it.
    {
        FlatSigningProvider child_only;
        desc->ExpandPrivate(3, keys, child_only);
        BOOST_REQUIRE_EQUAL(child_only.keys.size(), 1U);
        const CKey& child{child_only.keys.begin()->second};
        std::vector<unsigned char> guess_pk;
        mldsa65::SecretKey guess_sk;
        BOOST_REQUIRE(PQKeyFromSeed(PQSeedFromKeys(child, child), guess_pk, guess_sk));
        BOOST_CHECK(guess_pk != cache.GetCachedPQPubKeys().begin()->second);
        std::vector<unsigned char> real_pk;
        mldsa65::SecretKey real_sk;
        BOOST_REQUIRE(PQKeyFromSeed(PQSeedFromKeys(master.key, child), real_pk, real_sk));
        BOOST_CHECK(real_pk == cache.GetCachedPQPubKeys().begin()->second);
        // Without the root key in the provider, a new position cannot be derived.
        std::vector<CScript> s2;
        FlatSigningProvider o3;
        BOOST_CHECK(!desc->Expand(5, child_only, s2, o3));
    }
    // Without private keys and without the cache it cannot be expanded...
    std::vector<CScript> none;
    FlatSigningProvider none_out;
    const auto pub_descs{Parse(desc->ToString(), none_out, error)};
    BOOST_REQUIRE_EQUAL(pub_descs.size(), 1U);
    BOOST_CHECK(!pub_descs[0]->Expand(3, DUMMY_SIGNING_PROVIDER, none, none_out));
    // ...but the cache is enough (this is how a wallet reloads its addresses).
    std::vector<CScript> from_cache;
    FlatSigningProvider cache_out;
    BOOST_REQUIRE(desc->ExpandFromCache(3, cache, from_cache, cache_out));
    BOOST_CHECK(from_cache == scripts);
    // Same key path, same address; another position, another address.
    std::vector<CScript> again, other;
    FlatSigningProvider o1, o2;
    BOOST_REQUIRE(desc->Expand(3, keys, again, o1));
    BOOST_REQUIRE(desc->Expand(4, keys, other, o2));
    BOOST_CHECK(again == scripts);
    BOOST_CHECK(other != scripts);

    // Sign a spend with the wallet-style provider (public data from the cache + private keys).
    FlatSigningProvider signer{cache_out};
    FlatSigningProvider priv;
    desc->ExpandPrivate(3, keys, priv);
    signer.Merge(std::move(priv));
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(49'000, spk);
    std::map<COutPoint, Coin> coins;
    coins[tx.vin[0].prevout] = Coin{CTxOut{50'000, spk}, 1, false};
    std::map<int, bilingual_str> errors;
    BOOST_REQUIRE(SignTransaction(tx, &signer, coins, {.sighash_type = SIGHASH_DEFAULT}, errors));
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.size(), 2U);
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness[0].size(), mldsa65::SIGNATURE_SIZE);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut{50'000, spk}});
    ScriptError serror;
    BOOST_CHECK(VerifyScript(CScript(), spk, &tx.vin[0].scriptWitness, PQ_FLAGS, MutableTransactionSignatureChecker{&tx, 0, 50'000, txdata, MissingDataBehavior::FAIL}, &serror));
    // The public-only provider can't sign, but it can solve (for fee estimation).
    CMutableTransaction unsigned_tx{tx};
    unsigned_tx.vin[0].scriptWitness = {};
    BOOST_CHECK(!SignTransaction(unsigned_tx, &cache_out, coins, {.sighash_type = SIGHASH_DEFAULT}, errors));
    SignatureData dummy_sig;
    BOOST_CHECK(ProduceSignature(cache_out, DUMMY_SIGNATURE_CREATOR, spk, dummy_sig));
    const auto inferred{InferDescriptor(spk, cache_out)};
    BOOST_CHECK(inferred->IsSolvable());
    BOOST_CHECK(inferred->ToString().starts_with("pq("));

    // pqmulti(2,...) over three keys: any two can sign.
    const std::string multi_str{"pqmulti(2," + EncodeExtKey(master) + "/1/*," + EncodeExtKey(master) + "/2/*," + EncodeExtKey(master) + "/3/*)"};
    FlatSigningProvider mkeys;
    auto multi{Parse(multi_str, mkeys, error)};
    BOOST_REQUIRE_MESSAGE(multi.size() == 1, error);
    std::vector<CScript> mscripts;
    FlatSigningProvider mout;
    BOOST_REQUIRE(multi[0]->Expand(0, mkeys, mscripts, mout));
    multi[0]->ExpandPrivate(0, mkeys, mout);
    CMutableTransaction mtx{tx};
    mtx.vin[0].scriptWitness = {};
    std::map<COutPoint, Coin> mcoins;
    mcoins[mtx.vin[0].prevout] = Coin{CTxOut{50'000, mscripts[0]}, 1, false};
    BOOST_REQUIRE(SignTransaction(mtx, &mout, mcoins, {.sighash_type = SIGHASH_DEFAULT}, errors));
    BOOST_CHECK_EQUAL(mtx.vin[0].scriptWitness.size(), 4U); // 3 arguments (one empty) + script

    // Bad descriptors.
    BOOST_CHECK(Parse("pqmulti(4," + EncodeExtKey(master) + "/1/*," + EncodeExtKey(master) + "/2/*)", mkeys, error).empty());
    BOOST_CHECK(Parse("wsh(pq(" + EncodeExtKey(master) + "/1/*))", mkeys, error).empty());
}

// Security review finding 102: a pqmulti() script with 5 keys is over the relay limit (8,000 bytes)
// and with 6+ keys over the consensus script limit (10,000 bytes), so coins sent there could not be
// spent (or not without a miner's help). Descriptors allow at most 4 keys.
BOOST_AUTO_TEST_CASE(pqmulti_size_limit)
{
    CExtKey master;
    const std::array<std::byte, 32> seed{std::byte{0x43}};
    master.SetSeed(seed);
    const auto multi = [&](int k, int n) {
        std::string s{"pqmulti(" + util::ToString(k)};
        for (int i{0}; i < n; ++i) s += "," + EncodeExtKey(master) + "/" + util::ToString(i) + "/*";
        return s + ")";
    };
    FlatSigningProvider keys;
    std::string error;
    // 4 keys: fine, and the script fits the standard limit.
    auto four{Parse(multi(2, 4), keys, error)};
    BOOST_REQUIRE_MESSAGE(four.size() == 1, error);
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_REQUIRE(four[0]->Expand(0, keys, scripts, out));
    BOOST_REQUIRE_EQUAL(out.scripts.size(), 1U);
    const CScript& script{out.scripts.begin()->second};
    BOOST_CHECK_EQUAL(script.size(), 7826U);
    BOOST_CHECK_LE(script.size(), MAX_STANDARD_PQ_SCRIPT_SIZE);
    // 5, 6 and 16 keys: refused up front.
    for (const int n : {5, 6, 16}) {
        error.clear();
        BOOST_CHECK(Parse(multi(1, n), keys, error).empty());
        BOOST_CHECK_MESSAGE(error.find("keys <= 4") != std::string::npos, error);
    }
    // Same with standalone ML-DSA public keys.
    std::string raw{"pqmulti(1"};
    for (unsigned char i{1}; i <= 5; ++i) raw += "," + HexStr(TestKey{i}.pk);
    BOOST_CHECK(Parse(raw + ")", keys, error).empty());
}

// Security review finding 106: every final ML-DSA key in a pqmulti() must be different, also when
// two different key expressions derive the same key.
BOOST_AUTO_TEST_CASE(pqmulti_duplicate_keys)
{
    CExtKey master;
    const std::array<std::byte, 32> seed{std::byte{0x44}};
    master.SetSeed(seed);
    const std::string xprv{EncodeExtKey(master)};
    FlatSigningProvider keys;
    std::string error;
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    // The same derivation path twice: parses (as a key expression), but never expands to a script.
    auto same_path{Parse("pqmulti(2," + xprv + "/1/*," + xprv + "/1/*)", keys, error)};
    BOOST_REQUIRE_MESSAGE(same_path.size() == 1, error);
    BOOST_CHECK(!same_path[0]->Expand(0, keys, scripts, out));
    BOOST_CHECK(scripts.empty());
    // The same fixed (non-ranged) key twice is caught the same way (the check is on the final keys).
    auto same_key{Parse("pqmulti(1," + xprv + "/7," + xprv + "/7)", keys, error)};
    BOOST_REQUIRE_MESSAGE(same_key.size() == 1, error);
    BOOST_CHECK(!same_key[0]->Expand(0, keys, scripts, out));
    // A standalone seed next to its own public key: refused when parsing.
    const std::string seed_hex(64, '7');
    uint256 seed256;
    const auto seed_bytes{ParseHex(seed_hex)};
    std::copy(seed_bytes.begin(), seed_bytes.end(), seed256.begin());
    std::vector<unsigned char> pk;
    mldsa65::SecretKey sk;
    BOOST_REQUIRE(PQKeyFromSeed(seed256, pk, sk));
    BOOST_CHECK(Parse("pqmulti(1,mldsaseed(" + seed_hex + ")," + HexStr(pk) + ")", keys, error).empty());
    // Different keys still work.
    auto ok{Parse("pqmulti(2," + xprv + "/1/*," + xprv + "/2/*)", keys, error)};
    BOOST_REQUIRE_MESSAGE(ok.size() == 1, error);
    BOOST_CHECK(ok[0]->Expand(0, keys, scripts, out));
}

BOOST_AUTO_TEST_SUITE_END()
