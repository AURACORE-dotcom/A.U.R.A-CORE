// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <common/args.h>
#include <common/license_info.h>
#include <common/system.h>
#include <compat/compat.h>
#include <core_io.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <kernel/chainparams.h>
#include <random.h>
#include <script/descriptor.h>
#include <span.h>
#include <support/cleanse.h>
#include <util/fs.h>
#include <streams.h>
#include <univalue.h>
#include <util/check.h>
#include <util/exception.h>
#include <util/strencodings.h>
#include <util/translation.h>

#ifndef WIN32
#include <sys/stat.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <memory>
#include <thread>

static const int CONTINUE_EXECUTION=-1;

const TranslateFn G_TRANSLATION_FUN{nullptr};

static void SetupBitcoinUtilArgs(ArgsManager &argsman)
{
    SetupHelpOptions(argsman);

    argsman.AddArg("-version", "Print version and exit", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);

    argsman.AddCommand("grind", "Perform proof of work on hex header string");
    argsman.AddCommand("getchainparams", "Get hardcoded parameters for the selected chain");
    argsman.AddCommand("pqkey-generate", "Create a new ML-DSA-65 (post-quantum) key, for example a dev-fund keyholder key. Arguments: <secret-key-file> <public-key-file>. Neither file may exist yet.");
    argsman.AddCommand("pqkey-show", "Check a secret key file (for example one typed back in from a paper backup) and print its public key fingerprint. Argument: <secret-key-file>");
    argsman.AddCommand("pqkey-fingerprint", "Check a public key file and print its fingerprint. Argument: <public-key-file>");
    argsman.AddCommand("pqkey-sign", "Sign a 32-byte witness v2 signature hash (hex) with a secret key file and print the signature. Arguments: <secret-key-file> <sighash-hex>");
    argsman.AddCommand("devfund-wallet-descriptor", "Print the wallet descriptor a dev-fund keyholder imports (importdescriptors) to watch the fund and sign with their own key. It contains your SECRET key: paste it only into your own node. Arguments: <your-secret-key-file> <other-public-key-file> <other-public-key-file>");
    argsman.AddCommand("devfund-address", "Print the dev-fund 2-of-3 address and witness script for three public key files, for the selected chain. Arguments: <public-key-file> <public-key-file> <public-key-file>");

    SetupChainParamsBaseOptions(argsman);
}

// This function returns either one of EXIT_ codes when it's expected to stop the process or
// CONTINUE_EXECUTION when it's expected to continue further.
static int AppInitUtil(ArgsManager& args, int argc, char* argv[])
{
    SetupBitcoinUtilArgs(args);
    std::string error;
    if (!args.ParseParameters(argc, argv, error)) {
        tfm::format(std::cerr, "Error parsing command line arguments: %s\n", error);
        return EXIT_FAILURE;
    }

    if (HelpRequested(args) || args.GetBoolArg("-version", false)) {
        // First part of help message is specific to this utility
        std::string strUsage = CLIENT_NAME " bitcoin-util utility version " + FormatFullVersion() + "\n";

        if (args.GetBoolArg("-version", false)) {
            strUsage += FormatParagraph(LicenseInfo());
        } else {
            strUsage += "\n"
                "The bitcoin-util tool provides bitcoin related functionality that does not rely on the ability to access a running node. Available [commands] are listed below.\n"
                "\n"
                "Usage:  bitcoin-util [options] [command]\n"
                "or:     bitcoin-util [options] grind <hex-block-header>\n"
                "or:     bitcoin-util pqkey-generate <secret-key-file> <public-key-file>\n"
                "or:     bitcoin-util pqkey-show <secret-key-file>\n"
                "or:     bitcoin-util pqkey-fingerprint <public-key-file>\n"
                "or:     bitcoin-util pqkey-sign <secret-key-file> <sighash-hex>\n"
                "or:     bitcoin-util devfund-wallet-descriptor <your-secret-key-file> <public-key-file> <public-key-file>\n"
                "or:     bitcoin-util [-chain=<chain>] devfund-address <public-key-file> <public-key-file> <public-key-file>\n";
            strUsage += "\n" + args.GetHelpMessage();
        }

        tfm::format(std::cout, "%s", strUsage);

        if (argc < 2) {
            tfm::format(std::cerr, "Error: too few parameters\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }

    // Check for chain settings (Params() calls are only valid after this clause)
    try {
        SelectParams(args.GetChainType());
    } catch (const std::exception& e) {
        tfm::format(std::cerr, "Error: %s\n", e.what());
        return EXIT_FAILURE;
    }

    return CONTINUE_EXECUTION;
}

static void grind_task(uint32_t nBits, CBlockHeader header, uint32_t offset, uint32_t step, std::atomic<bool>& found, uint32_t& proposed_nonce)
{
    arith_uint256 target;
    bool neg, over;
    target.SetCompact(nBits, &neg, &over);
    if (target == 0 || neg || over) return;
    header.nNonce = offset;

    uint32_t finish = std::numeric_limits<uint32_t>::max() - step;
    finish = finish - (finish % step) + offset;

    while (!found && header.nNonce < finish) {
        const uint32_t next = (finish - header.nNonce < 5000*step) ? finish : header.nNonce + 5000*step;
        do {
            if (UintToArith256(header.GetHash()) <= target) {
                if (!found.exchange(true)) {
                    proposed_nonce = header.nNonce;
                }
                return;
            }
            header.nNonce += step;
        } while(header.nNonce != next);
    }
}

static int Grind(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 1) {
        strPrint = "Must specify block header to grind";
        return EXIT_FAILURE;
    }

    CBlockHeader header;
    if (!DecodeHexBlockHeader(header, args[0])) {
        strPrint = "Could not decode block header";
        return EXIT_FAILURE;
    }

    uint32_t nBits = header.nBits;
    std::atomic<bool> found{false};
    uint32_t proposed_nonce{};

    std::vector<std::thread> threads;
    int n_tasks = std::max(1u, std::thread::hardware_concurrency());
    threads.reserve(n_tasks);
    for (int i = 0; i < n_tasks; ++i) {
        threads.emplace_back(grind_task, nBits, header, i, n_tasks, std::ref(found), std::ref(proposed_nonce));
    }
    for (auto& t : threads) {
        t.join();
    }
    if (found) {
        header.nNonce = proposed_nonce;
    } else {
        strPrint = "Could not satisfy difficulty target";
        return EXIT_FAILURE;
    }

    DataStream ss{};
    ss << header;
    strPrint = HexStr(ss);
    return EXIT_SUCCESS;
}

static int GetChainParams(const std::vector<std::string>& args, std::string& strPrint)
{
    if (!args.empty()) {
        strPrint = "getchainparams does not take arguments";
        return EXIT_FAILURE;
    }

    const auto& params = Params();
    const auto& consensus = params.GetConsensus();

    UniValue result{UniValue::VOBJ};
    result.pushKV("chain", params.GetChainTypeString());
    result.pushKV("test_chain", params.IsTestChain());
    result.pushKV("genesis", consensus.hashGenesisBlock.GetHex());
    result.pushKV("subsidy_halving_interval", consensus.nSubsidyHalvingInterval);

    if (consensus.signet_blocks) {
        UniValue signet{UniValue::VOBJ};
        signet.pushKV("challenge", HexStr(consensus.signet_challenge));
        result.pushKV("signet", signet);
    }

    {
        UniValue pow{UniValue::VOBJ};
        pow.pushKV("limit", consensus.powLimit.ToString());
        pow.pushKV("algorithm", consensus.fPowRandomX ? "randomx" : "sha256d");
        if (!consensus.fPowNoRetargeting) {
            pow.pushKV("target_spacing", TicksSeconds(consensus.PowTargetSpacing()));
            pow.pushKV("difficulty_retarget_interval", consensus.DifficultyAdjustmentInterval());
            std::string mindiff_blocks = (consensus.fPowAllowMinDifficultyBlocks ?
                  (consensus.enforce_BIP94 ? "bip94" : "yes") : "no");
            pow.pushKV("mindiff_blocks", mindiff_blocks);
        }
        result.pushKV("pow", pow);
    }

    {
        UniValue net{UniValue::VOBJ};
        net.pushKV("default_port", params.GetDefaultPort());
        net.pushKV("magic", HexStr(params.MessageStart()));
        UniValue dns{UniValue::VARR};
        for (const auto& seed : params.DNSSeeds()) {
            dns.push_back(seed);
        }
        net.pushKV("dns_seeds", dns);
        result.pushKV("net", net);
    }

    {
        UniValue addr{UniValue::VOBJ};
        addr.pushKV("bech32_hrp", params.Bech32HRP());
        result.pushKV("addresses", addr);
    }

    if (consensus.nDevFundPercent > 0) {
        UniValue devfund{UniValue::VOBJ};
        devfund.pushKV("percent", consensus.nDevFundPercent);
        devfund.pushKV("end_height", consensus.nDevFundEndHeight);
        devfund.pushKV("script_pubkey", HexStr(consensus.devFundScript));
        const CScript spk(consensus.devFundScript.begin(), consensus.devFundScript.end());
        CTxDestination dest;
        const bool placeholder{spk.IsUnspendable()};
        devfund.pushKV("placeholder", placeholder);
        if (!placeholder && ExtractDestination(spk, dest)) devfund.pushKV("address", EncodeDestination(dest));
        result.pushKV("devfund", devfund);
    }

    strPrint = result.write(/*prettyIndent=*/2);
    return EXIT_SUCCESS;
}

// ---------------------------------------------------------------------------
// AURA post-quantum (ML-DSA-65) keys for dev-fund keyholders.
//
// A key is fully determined by a 32-byte seed (FIPS 204 KeyGen_internal), so
// the secret key file only holds the seed, written as 8 groups of 8 hex
// characters plus a checksum group, short enough to copy onto paper. The
// public key file holds the 1952-byte public key as one hex line.
// ---------------------------------------------------------------------------

static const std::string PQ_SECRET_HEADER{"AURA ML-DSA-65 secret key v1"};
static const std::string PQ_PUBLIC_HEADER{"AURA ML-DSA-65 public key v1"};
static constexpr std::string_view PQ_SIGNATURE_CONTEXT{"AURA witness v2"};

/** First 4 bytes of SHA256(data), as 8 hex characters. */
static std::string PQChecksum(std::span<const unsigned char> data)
{
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(hash);
    return HexStr(std::span{hash, 4});
}

/** First 8 bytes of SHA256(public key) as xxxx-xxxx-xxxx-xxxx, for comparing keys by eye or by phone. */
static std::string PQFingerprint(std::span<const unsigned char> pubkey)
{
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(hash);
    const std::string hex{HexStr(std::span{hash, 8})};
    return hex.substr(0, 4) + "-" + hex.substr(4, 4) + "-" + hex.substr(8, 4) + "-" + hex.substr(12, 4);
}

static std::string ReadSmallFile(const fs::path& path)
{
    std::ifstream file{static_cast<const std::filesystem::path&>(path)};
    if (!file) throw std::runtime_error(strprintf("cannot read %s", fs::PathToString(path)));
    std::stringstream buf;
    buf << file.rdbuf();
    std::string content{buf.str()};
    if (content.size() > 100000) throw std::runtime_error(strprintf("%s is too large to be a key file", fs::PathToString(path)));
    return content;
}

/** The value after "<label>:" on a line of a key file, with spaces removed. */
static std::optional<std::string> KeyFileField(const std::string& content, const std::string& label)
{
    std::istringstream lines{content};
    std::string line;
    while (std::getline(lines, line)) {
        if (line.starts_with(label + ":")) {
            std::string value{line.substr(label.size() + 1)};
            std::erase_if(value, [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '-'; });
            return value;
        }
    }
    return std::nullopt;
}

static std::vector<unsigned char> ReadPQSeed(const fs::path& path)
{
    std::string content{ReadSmallFile(path)};
    const auto seed_hex{KeyFileField(content, "seed")};
    const auto check_hex{KeyFileField(content, "check")};
    memory_cleanse(content.data(), content.size());
    if (!seed_hex || !check_hex) throw std::runtime_error(strprintf("%s is not an AURA secret key file (no seed/check lines)", fs::PathToString(path)));
    auto seed{TryParseHex<unsigned char>(*seed_hex)};
    if (!seed || seed->size() != mldsa65::SEED_SIZE) throw std::runtime_error("the seed line must be 64 hex characters (8 groups of 8)");
    if (ToLower(*check_hex) != PQChecksum(*seed)) {
        memory_cleanse(seed->data(), seed->size());
        throw std::runtime_error("the checksum does not match the seed: a character was copied wrong");
    }
    return *seed;
}

static std::vector<unsigned char> ReadPQPublicKey(const fs::path& path)
{
    const std::string content{ReadSmallFile(path)};
    // Accept either our .pub file format or a bare hex line.
    std::string hex{KeyFileField(content, "pubkey").value_or(content)};
    std::erase_if(hex, [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; });
    auto pubkey{TryParseHex<unsigned char>(hex)};
    if (!pubkey || pubkey->size() != mldsa65::PUBLIC_KEY_SIZE) {
        throw std::runtime_error(strprintf("%s does not hold an ML-DSA-65 public key (3904 hex characters)", fs::PathToString(path)));
    }
    return *pubkey;
}

static void DerivePQKey(std::span<const unsigned char> seed, std::vector<unsigned char>& pubkey, mldsa65::SecretKey& seckey)
{
    if (!mldsa65::KeyPairFromSeed(seed, pubkey, seckey)) throw std::runtime_error("ML-DSA-65 key generation failed");
}

static void WriteNewFile(const fs::path& path, const std::string& content, bool secret)
{
    if (fs::exists(path)) throw std::runtime_error(strprintf("%s already exists; refusing to overwrite it", fs::PathToString(path)));
#ifndef WIN32
    const mode_t old_mask{umask(secret ? 077 : 022)};
#endif
    std::ofstream file{static_cast<const std::filesystem::path&>(path)};
#ifndef WIN32
    umask(old_mask);
#endif
    if (!file) throw std::runtime_error(strprintf("cannot create %s", fs::PathToString(path)));
    file << content;
    file.close();
    if (!file) throw std::runtime_error(strprintf("cannot write %s", fs::PathToString(path)));
    if (secret) fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
}

static std::string PublicKeyFileContent(std::span<const unsigned char> pubkey)
{
    return PQ_PUBLIC_HEADER + "\n"
           "# Safe to share: send this whole file to the AURA release coordinator.\n"
           "fingerprint: " + PQFingerprint(pubkey) + "\n"
           "pubkey: " + HexStr(pubkey) + "\n";
}

static int PQKeyGenerate(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 2) {
        strPrint = "pqkey-generate needs two arguments: <secret-key-file> <public-key-file>";
        return EXIT_FAILURE;
    }
    const fs::path secret_path{fs::u8path(args[0])}, public_path{fs::u8path(args[1])};
    if (fs::exists(secret_path) || fs::exists(public_path)) {
        strPrint = "error: an output file already exists; refusing to overwrite a key";
        return EXIT_FAILURE;
    }

    std::vector<unsigned char> seed(mldsa65::SEED_SIZE), pubkey;
    mldsa65::SecretKey seckey;
    GetStrongRandBytes(seed); // OS randomness, mixed with hardware and timing entropy
    DerivePQKey(seed, pubkey, seckey);
    memory_cleanse(seckey.data(), seckey.size());

    std::string seed_hex{HexStr(seed)};
    std::string grouped;
    for (size_t i{0}; i < seed_hex.size(); i += 8) grouped += (i ? " " : "") + seed_hex.substr(i, 8);
    std::string secret_content{PQ_SECRET_HEADER + "\n"
        "# SECRET. Anyone who has this file (or a copy of the two lines below) can sign\n"
        "# for this key. Never send it to anyone, never upload it, never photograph it.\n"
        "# Back it up by copying the seed and check lines onto paper.\n"
        "seed: " + grouped + "\n"
        "check: " + PQChecksum(seed) + "\n"
        "fingerprint: " + PQFingerprint(pubkey) + "\n"};
    memory_cleanse(seed.data(), seed.size());
    memory_cleanse(seed_hex.data(), seed_hex.size());
    memory_cleanse(grouped.data(), grouped.size());

    try {
        WriteNewFile(secret_path, secret_content, /*secret=*/true);
    } catch (...) {
        memory_cleanse(secret_content.data(), secret_content.size());
        throw;
    }
    memory_cleanse(secret_content.data(), secret_content.size());
    WriteNewFile(public_path, PublicKeyFileContent(pubkey), /*secret=*/false);

    UniValue result{UniValue::VOBJ};
    result.pushKV("secret_key_file", fs::PathToString(secret_path));
    result.pushKV("public_key_file", fs::PathToString(public_path));
    result.pushKV("fingerprint", PQFingerprint(pubkey));
    strPrint = result.write(/*prettyIndent=*/2);
    return EXIT_SUCCESS;
}

static int PQKeyShow(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 1) {
        strPrint = "pqkey-show needs one argument: <secret-key-file>";
        return EXIT_FAILURE;
    }
    std::vector<unsigned char> seed{ReadPQSeed(fs::u8path(args[0]))}, pubkey;
    mldsa65::SecretKey seckey;
    DerivePQKey(seed, pubkey, seckey);
    memory_cleanse(seed.data(), seed.size());
    memory_cleanse(seckey.data(), seckey.size());
    UniValue result{UniValue::VOBJ};
    result.pushKV("fingerprint", PQFingerprint(pubkey));
    result.pushKV("pubkey", HexStr(pubkey));
    strPrint = result.write(/*prettyIndent=*/2);
    return EXIT_SUCCESS;
}

static int PQKeyFingerprint(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 1) {
        strPrint = "pqkey-fingerprint needs one argument: <public-key-file>";
        return EXIT_FAILURE;
    }
    const auto pubkey{ReadPQPublicKey(fs::u8path(args[0]))};
    strPrint = PQFingerprint(pubkey);
    return EXIT_SUCCESS;
}

static int PQKeySign(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 2) {
        strPrint = "pqkey-sign needs two arguments: <secret-key-file> <sighash-hex>";
        return EXIT_FAILURE;
    }
    const auto msg{TryParseHex<unsigned char>(args[1])};
    if (!msg || msg->size() != 32) {
        strPrint = "error: the signature hash must be 64 hex characters";
        return EXIT_FAILURE;
    }
    std::vector<unsigned char> seed{ReadPQSeed(fs::u8path(args[0]))}, pubkey;
    mldsa65::SecretKey seckey;
    DerivePQKey(seed, pubkey, seckey);
    memory_cleanse(seed.data(), seed.size());

    std::vector<unsigned char> rnd(mldsa65::RANDOMNESS_SIZE), sig;
    GetStrongRandBytes(rnd); // hedged signing
    const auto context{MakeUCharSpan(PQ_SIGNATURE_CONTEXT)};
    const bool ok{mldsa65::Sign(sig, *msg, context, seckey, rnd)};
    memory_cleanse(seckey.data(), seckey.size());
    if (!ok || !mldsa65::Verify(sig, *msg, context, pubkey)) {
        strPrint = "error: signing failed";
        return EXIT_FAILURE;
    }
    UniValue result{UniValue::VOBJ};
    result.pushKV("fingerprint", PQFingerprint(pubkey));
    result.pushKV("sighash", HexStr(*msg));
    result.pushKV("signature", HexStr(sig));
    strPrint = result.write(/*prettyIndent=*/2);
    return EXIT_SUCCESS;
}

static int DevFundWalletDescriptor(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 3) {
        strPrint = "devfund-wallet-descriptor needs your secret key file and the other two public key files";
        return EXIT_FAILURE;
    }
    auto seed{ReadPQSeed(fs::u8path(args[0]))};
    std::vector<unsigned char> own_pub;
    mldsa65::SecretKey own_sec;
    DerivePQKey(seed, own_pub, own_sec);
    memory_cleanse(own_sec.data(), own_sec.size());
    std::vector<std::vector<unsigned char>> others{ReadPQPublicKey(fs::u8path(args[1])), ReadPQPublicKey(fs::u8path(args[2]))};
    if (others[0] == own_pub || others[1] == own_pub || others[0] == others[1]) {
        strPrint = "error: the three keys must all be different (give the OTHER two holders' public key files)";
        memory_cleanse(seed.data(), seed.size());
        return EXIT_FAILURE;
    }
    std::string desc{"pqmulti(2,mldsaseed(" + HexStr(seed) + ")," + HexStr(others[0]) + "," + HexStr(others[1]) + ")"};
    memory_cleanse(seed.data(), seed.size());
    desc += "#" + GetDescriptorChecksum(desc);
    UniValue out{UniValue::VOBJ};
    out.pushKV("warning", "This descriptor contains your SECRET key. Use it only with importdescriptors on your own node.");
    out.pushKV("your_fingerprint", PQFingerprint(own_pub));
    out.pushKV("descriptor", desc);
    strPrint = out.write(2);
    return EXIT_SUCCESS;
}

static int DevFundAddress(const std::vector<std::string>& args, std::string& strPrint)
{
    if (args.size() != 3) {
        strPrint = "devfund-address needs three public key files";
        return EXIT_FAILURE;
    }
    std::vector<std::string> keys;
    UniValue fingerprints{UniValue::VARR};
    for (const std::string& arg : args) {
        const auto pubkey{ReadPQPublicKey(fs::u8path(arg))};
        keys.push_back(HexStr(pubkey));
        fingerprints.push_back(PQFingerprint(pubkey));
    }
    const auto witness_script{AuraDevFundWitnessScript(keys)};
    const auto spk{AuraDevFundMultisigScript(keys)};
    if (!witness_script || !spk) {
        strPrint = "error: the three public keys must all be different";
        return EXIT_FAILURE;
    }
    const CScript script_pubkey(spk->begin(), spk->end());
    CTxDestination dest;
    if (!ExtractDestination(script_pubkey, dest)) {
        strPrint = "error: cannot encode the address";
        return EXIT_FAILURE;
    }
    const auto& consensus{Params().GetConsensus()};
    UniValue result{UniValue::VOBJ};
    result.pushKV("chain", Params().GetChainTypeString());
    result.pushKV("address", EncodeDestination(dest));
    result.pushKV("script_pubkey", HexStr(*spk));
    result.pushKV("witness_script_sha256", HexStr(std::span{*spk}.subspan(2)));
    result.pushKV("witness_script_size", witness_script->size());
    result.pushKV("fingerprints", fingerprints);
    result.pushKV("matches_chainparams", consensus.devFundScript == *spk);
    strPrint = result.write(/*prettyIndent=*/2);
    return EXIT_SUCCESS;
}

MAIN_FUNCTION
{
    ArgsManager& args = gArgs;
    SetupEnvironment();
    SHA256AutoDetect();

    try {
        int ret = AppInitUtil(args, argc, argv);
        if (ret != CONTINUE_EXECUTION) {
            return ret;
        }
    } catch (const std::exception& e) {
        PrintExceptionContinue(&e, "AppInitUtil()");
        return EXIT_FAILURE;
    } catch (...) {
        PrintExceptionContinue(nullptr, "AppInitUtil()");
        return EXIT_FAILURE;
    }

    const auto cmd = args.GetCommand();
    if (!cmd) {
        tfm::format(std::cerr, "Error: must specify a command\n");
        return EXIT_FAILURE;
    }

    int ret = EXIT_FAILURE;
    std::string strPrint;
    try {
        if (cmd->command == "grind") {
            ret = Grind(cmd->args, strPrint);
        } else if (cmd->command == "getchainparams") {
            ret = GetChainParams(cmd->args, strPrint);
        } else if (cmd->command == "pqkey-generate") {
            ret = PQKeyGenerate(cmd->args, strPrint);
        } else if (cmd->command == "pqkey-show") {
            ret = PQKeyShow(cmd->args, strPrint);
        } else if (cmd->command == "pqkey-fingerprint") {
            ret = PQKeyFingerprint(cmd->args, strPrint);
        } else if (cmd->command == "pqkey-sign") {
            ret = PQKeySign(cmd->args, strPrint);
        } else if (cmd->command == "devfund-wallet-descriptor") {
            ret = DevFundWalletDescriptor(cmd->args, strPrint);
        } else if (cmd->command == "devfund-address") {
            ret = DevFundAddress(cmd->args, strPrint);
        } else {
            AssertUnreachable(); // unknown command should be caught earlier
        }
    } catch (const std::exception& e) {
        strPrint = std::string("error: ") + e.what();
    } catch (...) {
        strPrint = "unknown error";
    }

    if (strPrint != "") {
        tfm::format(ret == 0 ? std::cout : std::cerr, "%s\n", strPrint);
    }

    return ret;
}
