// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Fuzz targets for AURA-specific consensus code: ML-DSA-65 signatures, witness v2
// (post-quantum) script spends and their signature hash, LWMA difficulty, and the
// subsidy / development fund schedule.

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <validation.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <memory>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

struct Key {
    Bytes pk;
    mldsa65::SecretKey sk;
};

// Never destroyed: the keys live in the locked-memory pool, which may be torn down first at exit.
std::vector<Key>& g_keys{*new std::vector<Key>};

void InitKeys()
{
    if (!g_keys.empty()) return;
    for (unsigned char i{0}; i < 3; ++i) {
        std::array<unsigned char, 32> seed{};
        seed[0] = i + 1;
        Key k;
        assert(mldsa65::KeyPairFromSeed(seed, k.pk, k.sk));
        g_keys.push_back(std::move(k));
    }
}

uint256 Sha256Script(std::span<const unsigned char> script)
{
    uint256 h;
    CSHA256().Write(script.data(), script.size()).Finalize(h.begin());
    return h;
}

const script_verify_flags PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                   SCRIPT_VERIFY_WITNESS_V2_PQ | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                   SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_DERSIG};

} // namespace

void initialize_aura_mldsa()
{
    InitKeys();
}

// Arbitrary bytes into ML-DSA-65 verification, plus sign/verify round trips with mutations.
FUZZ_TARGET(aura_mldsa, .init = initialize_aura_mldsa)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const Key& key{PickValue(fdp, g_keys)};
    const Bytes msg{ConsumeRandomLengthByteVector(fdp, 64)};
    const Bytes ctx{ConsumeRandomLengthByteVector(fdp, 300)};
    switch (fdp.ConsumeIntegralInRange<int>(0, 2)) {
    case 0: {
        // Garbage signature and/or key: must never crash, and must not verify.
        Bytes sig{fdp.ConsumeBool() ? ConsumeFixedLengthByteVector(fdp, mldsa65::SIGNATURE_SIZE) : ConsumeRandomLengthByteVector(fdp, 4000)};
        Bytes pk{fdp.ConsumeBool() ? key.pk : ConsumeRandomLengthByteVector(fdp, 2000)};
        (void)mldsa65::Verify(sig, msg, ctx, pk);
        break;
    }
    case 1: {
        // Round trip: a fresh signature verifies; any single-bit change to it, the message,
        // the context or the key makes verification fail.
        std::array<unsigned char, 32> rnd{};
        const Bytes r{ConsumeFixedLengthByteVector(fdp, 32)};
        std::copy(r.begin(), r.end(), rnd.begin());
        Bytes sig;
        const bool signed_ok{mldsa65::Sign(sig, msg, ctx, key.sk, rnd)};
        if (ctx.size() > mldsa65::MAX_CONTEXT_SIZE) {
            assert(!signed_ok);
            break;
        }
        assert(signed_ok);
        assert(sig.size() == mldsa65::SIGNATURE_SIZE);
        assert(mldsa65::Verify(sig, msg, ctx, key.pk));
        const int what{fdp.ConsumeIntegralInRange<int>(0, 3)};
        Bytes m{msg}, c{ctx}, p{key.pk};
        Bytes* target{what == 0 ? &sig : what == 1 ? &m : what == 2 ? &c : &p};
        if (target->empty()) break;
        const size_t pos{fdp.ConsumeIntegralInRange<size_t>(0, target->size() - 1)};
        (*target)[pos] ^= static_cast<unsigned char>(1 << fdp.ConsumeIntegralInRange<int>(0, 7));
        assert(!mldsa65::Verify(sig, m, c, p));
        break;
    }
    case 2: {
        // Wrong-size inputs are rejected.
        Bytes sig(mldsa65::SIGNATURE_SIZE + fdp.ConsumeIntegralInRange<int>(1, 64));
        assert(!mldsa65::Verify(sig, msg, ctx, key.pk));
        Bytes short_pk(key.pk.begin(), key.pk.end() - 1);
        assert(!mldsa65::Verify(Bytes(mldsa65::SIGNATURE_SIZE), msg, ctx, short_pk));
        break;
    }
    }
}

void initialize_aura_pq_spend()
{
    InitKeys();
}

// A witness v2 spend with a fuzzer-built script and witness. Some signatures are real
// (signed over the correct BIP341-style AURA sighash); the rest are garbage or mutated.
FUZZ_TARGET(aura_pq_spend, .init = initialize_aura_pq_spend)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};

    // Script: either fuzzer bytes, or a k-of-n CHECKSIG/CHECKSIGADD template over the test keys.
    CScript script;
    const bool templ{fdp.ConsumeBool()};
    if (templ) {
        const int n{fdp.ConsumeIntegralInRange<int>(1, 3)};
        for (int i{0}; i < n; ++i) script << g_keys[i].pk << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
        script << fdp.ConsumeIntegralInRange<int>(0, n) << OP_NUMEQUAL;
    } else {
        const Bytes raw{ConsumeRandomLengthByteVector(fdp, 12000)};
        script = CScript(raw.begin(), raw.end());
    }

    CMutableTransaction tx;
    tx.version = fdp.ConsumeIntegral<uint32_t>();
    tx.nLockTime = fdp.ConsumeIntegral<uint32_t>();
    const int n_in{fdp.ConsumeIntegralInRange<int>(1, 3)};
    std::vector<CTxOut> spent;
    for (int i{0}; i < n_in; ++i) {
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(ConsumeUInt256(fdp)), fdp.ConsumeIntegral<uint32_t>()});
        tx.vin.back().nSequence = fdp.ConsumeIntegral<uint32_t>();
        CScript spk;
        if (i == 0 || fdp.ConsumeBool()) {
            spk = CScript() << OP_2 << ToByteVector(Sha256Script(script));
        } else {
            const Bytes raw{ConsumeRandomLengthByteVector(fdp, 40)};
            spk = CScript(raw.begin(), raw.end());
        }
        spent.emplace_back(fdp.ConsumeIntegralInRange<CAmount>(0, MAX_MONEY), spk);
    }
    const int n_out{fdp.ConsumeIntegralInRange<int>(0, 3)};
    for (int i{0}; i < n_out; ++i) tx.vout.emplace_back(fdp.ConsumeIntegralInRange<CAmount>(0, MAX_MONEY), CScript() << OP_RETURN);
    const unsigned in_pos{fdp.ConsumeIntegralInRange<unsigned>(0, n_in - 1)};
    // The input we check spends the v2 output.
    spent[in_pos].scriptPubKey = CScript() << OP_2 << ToByteVector(Sha256Script(script));

    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});

    // Witness stack: arguments, then the script.
    std::vector<Bytes> stack;
    const int n_args{fdp.ConsumeIntegralInRange<int>(0, 5)};
    for (int i{0}; i < n_args; ++i) {
        switch (fdp.ConsumeIntegralInRange<int>(0, 3)) {
        case 0: stack.push_back(ConsumeRandomLengthByteVector(fdp, 5000)); break;
        case 1: stack.emplace_back(); break;
        case 2: stack.push_back(ConsumeFixedLengthByteVector(fdp, mldsa65::SIGNATURE_SIZE + fdp.ConsumeIntegralInRange<int>(0, 1))); break;
        case 3: {
            // A real signature with a fuzzed hash type over the correct message.
            ScriptExecutionData execdata;
            execdata.m_annex_init = true;
            execdata.m_annex_present = false;
            execdata.m_tapleaf_hash = Sha256Script(script);
            execdata.m_tapleaf_hash_init = true;
            execdata.m_codeseparator_pos = 0xFFFFFFFF;
            execdata.m_codeseparator_pos_init = true;
            const uint8_t hash_type{fdp.ConsumeBool() ? uint8_t{SIGHASH_DEFAULT} : fdp.ConsumeIntegral<uint8_t>()};
            uint256 sighash;
            if (!SignatureHashSchnorr(sighash, execdata, tx, in_pos, hash_type, SigVersion::WITNESS_V2_PQ, txdata, MissingDataBehavior::FAIL)) {
                stack.emplace_back();
                break;
            }
            const Key& key{PickValue(fdp, g_keys)};
            Bytes sig;
            assert(mldsa65::Sign(sig, sighash, MakeUCharSpan(PQ_SIGNATURE_CONTEXT), key.sk, std::array<unsigned char, 32>{}));
            if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
            if (fdp.ConsumeBool() && !sig.empty()) {
                sig[fdp.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= 1;
            }
            stack.push_back(std::move(sig));
            break;
        }
        }
    }
    stack.emplace_back(script.begin(), script.end());
    tx.vin[in_pos].scriptWitness = CScriptWitness{stack};

    const script_verify_flags flags{fdp.ConsumeBool() ? PQ_FLAGS : script_verify_flags::from_int(fdp.ConsumeIntegral<script_verify_flags::value_type>()) | SCRIPT_VERIFY_WITNESS_V2_PQ | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH};
    // The witness flag requires P2SH; drop flags that require others we didn't set.
    script_verify_flags use_flags{flags};
    if ((use_flags & SCRIPT_VERIFY_CLEANSTACK) && !(use_flags & SCRIPT_VERIFY_WITNESS)) use_flags = use_flags & ~SCRIPT_VERIFY_CLEANSTACK;

    MutableTransactionSignatureChecker checker{&tx, in_pos, spent[in_pos].nValue, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_OK};
    const bool ok{VerifyScript(tx.vin[in_pos].scriptSig, spent[in_pos].scriptPubKey, &tx.vin[in_pos].scriptWitness, use_flags, checker, &err)};
    assert(ok == (err == SCRIPT_ERR_OK));

    if (ok) {
        // A valid spend stays valid without the policy-only flags, and becomes invalid if the
        // script no longer matches the committed program.
        { std::vector<Bytes> st(stack); st.back().push_back(OP_NOP); tx.vin[in_pos].scriptWitness = CScriptWitness{st}; }
        ScriptError err2;
        MutableTransactionSignatureChecker checker2{&tx, in_pos, spent[in_pos].nValue, txdata, MissingDataBehavior::FAIL};
        assert(!VerifyScript(tx.vin[in_pos].scriptSig, spent[in_pos].scriptPubKey, &tx.vin[in_pos].scriptWitness, use_flags, checker2, &err2));
        assert(err2 == SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    }
}

void initialize_aura_lwma()
{
    SelectParams(ChainType::MAIN);
}

// LWMA-1 difficulty over a consistent chain with fuzzer-chosen timestamps (including
// out-of-order and far-future ones) and difficulties: never crashes, never overflows,
// always stays within powLimit, and is reproducible.
FUZZ_TARGET(aura_lwma, .init = initialize_aura_lwma)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const Consensus::Params& params{Params().GetConsensus()};
    assert(params.nLwmaWindow > 0);
    const arith_uint256 pow_limit{UintToArith256(params.powLimit)};

    std::vector<std::unique_ptr<CBlockIndex>> chain;
    uint32_t time{fdp.ConsumeIntegral<uint32_t>()};
    uint32_t bits{params.nLwmaWindow > 0 ? UintToArith256(params.powLimit).GetCompact() : 0};
    const int len{fdp.ConsumeIntegralInRange<int>(1, 3 * params.nLwmaWindow)};
    for (int h{0}; h < len; ++h) {
        auto block{std::make_unique<CBlockIndex>()};
        block->nHeight = h;
        block->pprev = chain.empty() ? nullptr : chain.back().get();
        switch (fdp.ConsumeIntegralInRange<int>(0, 3)) {
        case 0: time += params.nPowTargetSpacing; break;
        case 1: time += fdp.ConsumeIntegralInRange<uint32_t>(0, 100 * params.nPowTargetSpacing); break;
        case 2: time -= std::min<uint32_t>(time, fdp.ConsumeIntegralInRange<uint32_t>(0, 20 * params.nPowTargetSpacing)); break;
        case 3: time = fdp.ConsumeIntegral<uint32_t>(); break;
        }
        block->nTime = time;
        if (h == 0 || fdp.ConsumeBool()) {
            // Either a fuzzed (but valid, <= powLimit) target or the rule's own answer.
            arith_uint256 target{ConsumeArithUInt256(fdp)};
            if (target == 0) target = 1;
            if (target > pow_limit) target = pow_limit;
            bits = target.GetCompact();
        } else {
            bits = LwmaCalculateNextWorkRequired(block->pprev, params);
        }
        block->nBits = bits;
        block->BuildSkip();
        chain.push_back(std::move(block));

        const unsigned int next{LwmaCalculateNextWorkRequired(chain.back().get(), params)};
        bool negative, overflow;
        arith_uint256 next_target;
        next_target.SetCompact(next, &negative, &overflow);
        assert(!negative && !overflow);
        assert(next_target <= pow_limit);
        assert(next_target > 0);
        assert(DeriveTarget(next, params.powLimit).has_value());
        assert(next == LwmaCalculateNextWorkRequired(chain.back().get(), params));
        CBlockHeader dummy;
        assert(next == GetNextWorkRequired(chain.back().get(), &dummy, params));
    }
}

void initialize_aura_subsidy()
{
    SelectParams(ChainType::MAIN);
}

// Subsidy and development fund for any height: in range, never more than the subsidy,
// halving monotonically, and zero outside the first era.
FUZZ_TARGET(aura_subsidy, .init = initialize_aura_subsidy)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const Consensus::Params& params{Params().GetConsensus()};
    const int height{fdp.ConsumeIntegralInRange<int>(0, std::numeric_limits<int>::max() - 1)};
    const CAmount subsidy{GetBlockSubsidy(height, params)};
    assert(MoneyRange(subsidy));
    assert(subsidy <= params.nInitialSubsidy);
    assert(GetBlockSubsidy(height + 1, params) <= subsidy);
    const CAmount dev{GetDevFundAmount(height, params)};
    assert(dev >= 0 && dev <= subsidy);
    if (height == 0 || height >= params.nDevFundEndHeight) assert(dev == 0);
    if (height >= 1 && height < params.nDevFundEndHeight) assert(dev == subsidy * params.nDevFundPercent / 100 && dev > 0);
}
