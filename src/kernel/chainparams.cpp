// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>

#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <crypto/sha256.h>
#include <crypto/hex_base.h>
#include <kernel/messagestartchars.h>
#include <kernel/signet.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/verify_flags.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/log.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>

using namespace util::hex_literals;

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.version = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.nBits    = nBits;
    genesis.nNonce   = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation
 * transaction cannot be spent since it did not originally exist in the
 * database.
 *
 * CBlock(hash=000000000019d6, ver=1, hashPrevBlock=00000000000000, hashMerkleRoot=4a5e1e, nTime=1231006505, nBits=1d00ffff, nNonce=2083236893, vtx=1)
 *   CTransaction(hash=4a5e1e, ver=1, vin.size=1, vout.size=1, nLockTime=0)
 *     CTxIn(COutPoint(000000, -1), coinbase 04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73)
 *     CTxOut(nValue=50.00000000, scriptPubKey=0x5F1DF16B2B704C8A578D0B)
 *   vMerkleTree: 4a5e1e
 */
static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
    const CScript genesisOutputScript = CScript() << "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"_hex << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

/**
 * AURA development fund payout script.
 *
 * PLACEHOLDER: an unspendable OP_RETURN, so dev-fund coins on any pre-launch network are
 * burned rather than sent to someone's key. Before mainnet this must be replaced with the
 * published k-of-n multisig of the dev-fund keyholders (see the launch roadmap).
 */
static std::vector<unsigned char> AuraDevFundPlaceholderScript()
{
    const CScript script = CScript() << OP_RETURN << std::vector<unsigned char>{'A', 'U', 'R', 'A', '-', 'D', 'E', 'V', 'F', 'U', 'N', 'D', '-', 'P', 'L', 'A', 'C', 'E', 'H', 'O', 'L', 'D', 'E', 'R'};
    return {script.begin(), script.end()};
}

/**
 * The three dev-fund keyholders' ML-DSA-65 public keys (1952 bytes, so 3904 hex
 * characters each). While any entry is empty the chain pays the dev fund to the
 * unspendable placeholder above.
 *
 * Three keyholders each hold one key.
 * Each holder
 * creates a key on their own computer with `aura-util pqkey-generate` and shares
 * only the public key file (see doc/aura-devfund-keyholders.md). Paste each
 * holder's public key (the whole hex line of their .pub file) between the
 * quotes; the order does not matter, the keys are sorted.
 *
 * The payout is a post-quantum 2-of-3 witness v2 output (see
 * doc/aura-post-quantum.md), so the fund is not exposed to quantum attacks on
 * ECDSA, and it passes the quantum-safe-only output rule.
 *
 * Mainnet and the test networks (testnet, signet) have separate slots, so a
 * trial run on testnet never needs the real mainnet keys, and the real keys
 * are never used anywhere but mainnet.
 */
static constexpr std::array<const char*, 3> AURA_DEVFUND_PUBKEYS_MAIN{
    // Keyholder 1, fingerprint 1c8e-4416-adc0-bae8
    "9adc7c2b29190445bd97f403d5ba56622ae5e1b2444f6250f18575ad20b8ee5276a69ffa232a290202ca0e12ef41f7348b63fb3adafd07b2d9c8016467492e1ddbe1c8c4f6e748ff61096c169d9ac3b08daf52abad1d9c01938677932cebb15e82878da9b3d6d131dc99aa7c9100a28eb506c12c121bf5dd376bfbc74ccfcff50f77720c8fc678d00a7645e0d5b65bb6ff1fcaaf3e40e198fd30f111204ed2299e9f8a7a8ad2ead5432187ceaf673f7b21ae6758567444c7094596abae40ec01ef7ec8fec36dd7cf4b2a051dcd69ede491161057cb95a02f08d61b40e9bd66061257c5e0e62181d533126cffc4682107d558efa5a6e9d57a07571c1cd8009372e54d27be58a5613bcaa4c4bc875dd0f009cbed3cf3b7b5dada3c937c2de931322a8b67ffbcd771754c5617e6048bdd054180761e0dc8c68519d9b26a58dc1373c927ffb7280b37ad4c98dfbcc5cce60796bcb21ff088c462a5b6e90bab3cb7b5a822dc86b46703197be2c288f5b41265f4f6cf6b6c8effc97b70d5b813f0ad546fa1db1fd010fd7edf8a9aa14c9a0dd5c049d00d9cf17e6bdb0485fa47ca8e6ca5125085f0f295db041b756ceaba638d742da14bf1f50838c5ea6b23aa9158fae9881db40981b008f328e84b6287832b56e9deff6c88a192e6148a05d14865dff117740fc066e1a151ec1dc27bc2268798168094cd807795450713f9a48b0a036d0d6ea17b9c5c4193c6c5438e5dc2ff9e120911eaaf4ec7b9af2225d89c74ca9fd1885cb5c57d01fb9d264214a4c178cc6c8f708aea150c580d4188710009875d8bd4fdd4ae425378530a4a66a71b6268ec37d6d43d16a8c9b3afba8a5a321167a879a713a9cd4002dd0617a55d4fdf99a75cbe1015952b22c8ee50e3b88ae7306e8d4675c1d5a776f8da1ba9b4cf90d1614268776342432b8b50e938b12b1f9de4f5388619ff00f1c3b1ea10a64b5e169cd314ffcee180fa88c7a0e33f2f728e1b940bf80283fee16c6b1111982da60f74efaff65a188307cb01668eafb3ceef19b16f6d7c81f5e5f32d69f113a81794f9b4cd53f8a13e7445fe62b3415564041986b6a1d3f3deb2d3f2d7e21ec7a8908091df9924551b7e3a7dff4b399188162869d495b25710d234d0b99299fa58a375d27eef012c6e35b81e466cda25ab744deccb973332560038bb1bf92e7957b729c31ac8307fd7e79754081439954bbef0a6affaaf09c86305ed667fffcd3a431edbdd55ab2ff29440e3897ecc00c86025576ef95d437eb02801117af36c626ab59351fe5513649a2c1ac3c8edb41a8059296e62082a7339623379a02303dfcd70631a9e84eebc81f2d4f5ed54de5b8a591118e47929c63bb8f61688aa66a8cd39911668566dc5355c801f1cdaf9c0472e191e9e6df5004dfbd58f9e3bc6cbb0de4eb24329d4f3c59548e0be48caae099a958812f8d1fbfb959691fa4ac42a1cdeb7dd4ddd77d91760fbc41cd48b36e15ddef97044fd05410700527d7ef4f784a1b911f098a0322df9f4b9401c4ea7dfcaa19d42472cbdb5b3e536a0340e4725ebcbbdff6884384c1e46f302482221b61a5c80dec11d8baddee3dbef0ac0567c7405601ce60093fb0e5eb672b8c48b2f2e46f749777928b9776592209d0f217ce8d612d267b32a504c561f47ae05da1302fc240b6d665e7c6783c526397a67c1c83171d3c6acfba095eb175af44f8ae3b9e71b082b3ece8eacbee64ceded9fa10229dec3fc7cbd898f16abf254f5f86f747e4f452d5b13ee91e7be181b61bc00d0bd5c5b663bcf19a6de792963018edeb1d6bd87ee0707b9fa8628cd907cde6493290f6c3fcef30fe01d27065a950005e0f579eef501d702a2dbe6f1eacb0c3c7d52289f744103974227cd903a39888e626bd5ef53dd31c56dc7331c8e83464f312d0fe2613c497a4087e60f2e41c30cd2101a2826f72574547b5dfc1b9705a704bb970f3870516251af2d7def186b2076273f32b58a41ebc503bc52da5009fef000da43bbe60d6a78e2e0783cbb7d03db356d901fe9161f2c65c3a7b1b88511f335ef45c9e9649bd97bf2f78fdf6e98c5916f5ce2bf67f6560d58329c5d4e033980cab129b77ab276a0df6ebb3f4b2107292dfd658c8e3782bcae813ef0c2e466273e646fe4229789602d835ec1b03a9dc22b9a2863349e2b3e4b772b926ef5dd29511b636ca5b1c862a18ca364e72a2f26b9016ef422a63814a279721eb456b49a9e1cb716df2e670013d48576960abdfa0006b7d1ae53a75ca166ff4fcc09efded663e8c29d6d98cdb03d9b13f909b6b3709ede8062b68f02cc6b530bed72a3216b882336bcfaa0fb251502bb5e2bf2b1c779eedb8bde09793beea03bb737f340f9d7852110df119e157ad1e8761a307919596da2694d03ccbedaecda60bf6ea1e24ceab14733d8be8be0ecff5904d3c3345c322aa4f2740d8a5c6468dc010dafac9d38fc868b65124efbe6597b1cef61301ea3a9276fb9543b1b31e0dba0ac3cd18984dac5371227fba86e3659958d3570833ae1af2506f626b50f582fc1cc4eebe4d128e79c2d6ba31823cad1f0184f03b51c07312c65951f88314e6de5f774fe789b6b84190b8461641bbf63e627f4cb7157647d2f8a6bc340a7eb3df371583d4faae3219cc100487742bc47555f297fd16323316c1b69f25e41edecb7c974bf26d2a18c8b7ed16b3bba8260da027e283ef91f787e964bf2b0b0db63a68d21bed1d503a7b3121cd5dd9d71cd",
    // Keyholder 2, fingerprint 3611-96a3-0d89-41c1
    "859a4c52be18c9bdfea5e6f732c6fddbb7dc5fe55d53270b89a117aea7ca0ca9407b94f11cf41f13ef1576c1351bb5bed3fbcc69b18181b3b7d6245e29e134798eb374bf39ddbd6e17ea6c1ed4a37284e603089a58b8a29bf6aee699eefe6cf0b1e8cad29e5b6900c1ce29e1abbd01a8f44c547853c0a43d0d659004e28cb93092e00de7601c02fa80ad78ed66d3c5031d489f9cd1c78a3a28cdd1ab99f67afe0070e81f79aa6fab74fe81397c5a92357dfcc5b051ffea59cc0255f66e31b102b7df6e3ae051026fe0beda367dbd2f6f98780be3209ddadda1e4718d087378f51e6901c1c418b38c42275cb39eedfa9c686cee67897677732bc58278a8e3ac3c3b30abbc954fa79a18ceb9f2e351428ef351d8ba42abba73001f9552ef676d401252b01cecb8825513bf294e535334d3c580316cfb5b03ee5a61c82d0760da657df9c9fb5f7086ce99bc3bc9a6f391ba0638e1ba7eabc086755409464ed461774b37981788f2bb037299e787c75a18b8ea408b7e5ca7ec6a98de01dc5bedf8bff0b13d9d59cab58597307d1cfb36b34706b8b4a505ec70c2c5199e96471b01fef293b7d42a1f264e0666d5dc3f19abbfeb6df41c16b1c0af20cd0da7409896d7402f930f6453e31375f6d7224d168897d62e0992030bcd817464aa6dbe2892c2367e1e785645ceafe5d7b999d6e6a2268e1cebab6a571673887a306232f5d3842e23c3c64643a3332e6aadc47bf0e7f9d3f1ae04337ba9f4f627e10f1eb10a7357362124d93ec13fa668079aea2efeda5e531de75f41035d5c7736c0b706c3dbf7fa9508f153ae7d157339253024dbfe30591da67d9ec4a5b24fd42547fa8c5ad68fa6f79fe88e3f8dc639c38834702156e51e519c672dca27ff72a02ab09af966330f4bf8b10eb860d9eed2e90741ad4fa7a3056bd7365132f2da54ef9258fdaac51696b5282a6ce6a9485f99835138b796da9e3ad3eb5be74f801c6cc307b0a88d3f6d96b0320a67a33a558a088ba46eedb53d6d84221e0dfd5720aa354256801718d1bfda41d993dee833e3192523dde56aa87ebb57b0ea13c18196694c1d95783378f76ddcb2f8f49c016815afe0ba9e828ba4d0503e917dcc187e1e8237fcd6b504f0bc864e0dc57720afb47f7a6c8218d1229c45239dbd5893af0f2be73a27f847bae89279f03f479dcb4c954fdb80193676faf67500cf19a1db977a67e2327467680c13217b6ec02f5aecce5f771467626d6c301db97e7fff2c76cb1ef39b7f2aa27aa59887cb809aaba44ede0355e848c9e774518e02a8b95f44464460399c9c49d6fc861e897e4514ad75a673faf8d07a644f2f0f65b1d9629fc270c6aed883000b60b08465ffca5ac9d79d3c61ccbb98652680a5c3692936dee8e8e838d50cab9762801facd2c868b99ba14037e1ec8f40a8b0df6cee4ddcd2157f86cd657d5770ca6e0281de1063e1ae820ad30a2f83e98b8ef293ea3e28737c517bf6dcf6878a7863e26ef6d3d4e8efb5761a554562a4da3ec0cb0095ca129dacbaaa9b2bf4a56a7db9743ad2adb840742039ce5f739b103776a7c2f65474de12089774c2e6d1d6b6aa34a66e38485eb7707dac95e82f8266a043f380de7cc0d2e23851e2b2933640f74d2d6f35be21e4ff4b912f6f77712e4172fa0035c70c71476ddf2d8b8d88128b9f2b72dc2735727d702008983576d3ab2f13dd13758a3c2b3d20f6abcc568cd5aeaa2d2af79c8baf36049dbd15c27b69776756d83b870cb66d42ea62dc6a2105cbc7147ec529553e530279a43ec14275ad912f76479f373f813dc4455bf95800848ecad48c7628a6978fc4b291d0505594bb7395fcdb5c16013226829ac049066d7755f05ed1e8a8a9d018a53c95e28f350a5c72a53b1cc9cf90ef7145afd460124e1cbaeb40ff6f96a74303d801314765b546877524be80c9e89484e825fccd46a6e5987c16869fecca2933a87def556e87befd80d55f91f1ae7af8f91f467bda02efa885d963dd65468ead1217b38354e3d1cd04fba29af21503a8ad4942ead9260625c5dc9a475c3d318f1cee021fd524f178a306d0d468955d637bc9794cf498727575d20f537e5e695db582b782def6fa747d25483382c2498d370683e32ef18642656ea45a00ae0a309fd63417f9281181360c37050547970df2e84be97cc93c9e3302bd35d946abf96b280d76b68b2a73d4f1cb60a11553681ab24b04d79455280e3f8963772334bec7c8e9022b0a53bd310bb96e2179e20409a4bb9a583e739926c1bdc47fa5456c48e99acd679a91a5c3fae553c7339364739ca98d193cfed129657b2e7e8551f6ca3beb73e55db33039b9ad046e35cba0ef53bf55c4723effe42e7e978d5c5577ad2f42a807dfadc739881a390989b502fce3a01ada8a2717f1ec8a021c9d9b80502ab1efc53bdb74ff79e5d126ca3c4106cfda90d152ec9aef3653703afd80b3e919cfaed78a7bd4f3ac55eaf4829c9b027c4c90333df22dc2ab446b3e81b68dd4aec24fed8ec7196d2f2a882632ec47ba0b51ddbc4d7356bb93eea5fc37542807f5f6ee6f173cd521c6bd706dbbe09d1e800f0b5eb86ddaac643cb2e0dc85158de4e701deef07d09e7f61c9abd63f1ea9bf6a2842970433101bf1d95999f37911996c71bf68a6b776301969da29ffd2f72e662fe800ace12c8a4db842c7b3076b185c2c5ad357f0839270a414dabafc4728255541407158070d1aa2af1f7e61c989e0e2534444ab8320f4",
    // Keyholder 3, fingerprint 0e1c-a530-47b1-e25d
    "d29ad6aa21f6714471c07309ce7a42a03879664bdf0a01697cf04fa5751430c883b5ea2e0ec747a5ccdd042a9d2dab123a83da63901f210cd44a425e56caec767cd58ccb369cfeb9745bbbaa890271000faa31ad741333cf6699c5f286c55465288be72584bee21ab708859567887f5270aae1c611e9a9b1760fdd53a38f01e867ce33395e2cea17dcd2a6207f3a0ab8fe15401e3eec5915e4d1482d83495c01db02c837e2d5628543b7d17a09f833ba0c69deb2dbd03d93d67208d7bedc325c3ce0a1e4f21c51c9759c6590d55e01b8794293dd3c23093deff739d1c2313387c7b27ad8ea2d9e016f04e89777d18812a43694318d6f7571247597e6485b271d5f18ce5fae01d975e1e78cb36a2364b15d677dd214cb8ff57e5ca7a0a73914a13b9d7dd7025a88c09aa21eda4b39f0920d1d7fc57851cc22a33dcf796cddc442e008588eb5107e35cdb18652c656dc05acac4cf3a43b82b9a4d0c34952ea2a1964995f0dec82e35d67f11d91f84c9f12edd2a6d5905da1d0b08a7515afbaea7182b4f5fabf2bdbc29e1c6b2015aacafa2c6e667373b93862976b8c75cb31e6d225eca99ae5f3a6441331877a66c0512a0c4a9cdbab68a9d3ffd6647f8b6c95b2debf842a005ae0e70bc1b592a5f57f1d156a57fa2dbe42bbfecce947d4aa893f0343e3fecf24913ffb52b472013918c2951af5d7e213e37cb5b1d1f603d2550345e0903fea21bf9aaa36af345d5ba8781e8355436641b6761b4d599b9cfb8e185cf367bf88e8efbe40f449c18931ad59a547dd2c4233e2b9279319966f729622a3b4515fcabb63e1261d64e4b39e4c89449600cb543c6206c5adf7b67c7e276715cc19a5e8cf4dda14a4ec81f258d2b04414c37b45e330342a42453cef8f4d459ded99b89388178de2d98cda345479cd280f95799ee4d21f3da85730f8c700a5e671d7c82480eefe98d87237309bbc384f75c0324cd940e9a3f52d06797fd9dccb0ddb1750ffe57047029bf15d0fb1db2de7a65547a0509c469fe74ddb025d740d00fe58120fce7eafe33b600e8f25edc0e723e8c933326b8a64df1d51123110fc1b9e160342df8afe1669e29423856b1293a63474e944c3b9e3a496fb7c1b01a32f153e39b218be39ff64b78e4c956d7f1ee9a4167568a8e13ca984dcb611171d0ba5450fbbd56b11ce2b320bfebbdea1510a889eb6346b1d46328348e8e01e1e9a4b922147fca25de984515391b367e22ef5dd8f63105e20d3b097b57da04b1f9cf2d923808498709d1896a6fde0635913dc5421f25f9beb13930256ec5efd54e9494fd494077c5d2f62674db998f557f985262345d924452ecbb5482ef1326548dd16c06395f504f7a893cd2a8a5dba7f8ba846a9d9904943fa70ec6876294ae79d9c96a35ce0859c0f5ba1c56c4cec0f136870c31cabc5fe023b2d3afac88f5ee98717e461db84e0a6edeb76dc5766006749d1a442ab3d7dfda1d2b0143c6807ff814ed98c32de111c2904ae8cb5f19a1c20ee005fadc31c2523650eea0383a9b0a42cf70b50d8692d658114037c2bdc64f5ab808f5fe7851cfc4ff39760d66ffbd770acf660782633ada6b97d24d8f439d4f5f65e1ac0c1cd461b445cbbdfb60c8945bf1ba1299a70033bec97eeba7fe4ada7cb54a78303fe3a44daf42ce9485192f62a167236452924c8f47c6207904f2848928224a008326ce05aefeada348204d1526544e3755809dd4c91cfeaa23efeeb8c5d6cb352844642c6c7767ec0f6a4aee411d79247924cb3f75047ed66380879fbe6b3d1947434ca5362e6927465428e5a7ed4da2e50cd0ba8b98e8234b61fd14505f01229fe3dad05bad02302784e8784e2ed4dca2ad668d21456ce9305ff83bd88729df6d701053a4325631997dbdca790776fb0672f454e6bb48daa727ee697ccbafc63d8c15da73dddd5f4a3ad03f97d97f1fcbc9fa0f04d796afd21a4906fc940aa907d36606532393c53dbaa2e84ac7207959686d9f5ee556f395b5eab909a024d815a385e55e5fb9d4fba166932e673f62f7acb1ac90cd37fcfd4f8d4ab6ede9a101ebd6adddd8e67c16fa1745d25c4914c139b65f0d2897751ed051a893b275c01d5fbfe722159f07abcbb6daef04c42043317d9f8321a685d914f50c8d817a4eafe5f624199baeacc702fd7d91884b67094bcb58701439c9b5323825dc484e0024c6cf33a1051e79e5edf4a2ac935dd3412f422a157c6107c81d581eb625505b46daef383d3f95d2d1ee67bb436a577d3c59306c6bde087d28717bb074d96164036af810a62b2b1e42757c6ad95814dc3a62a2234a6d35ff6fb2d55ea0b20b07440bb7173f40be8ee683a21a3ef2f2a9eae9aa13cd4ad4f3bde2fec4431a3700224f9312f5c3a396a0fedbdc40e6d2720da96e8c901d3effe419c5d8a1e1ba254ead408c71329559d5153b9f1133036221b43ab4c3d37fcac5bb50dac1f85bb9fa028706e69aa97c184668bddb31ed9827832cf6ed5792ca9181323afe3f97ac6d6de63ef078a9a22ca5f25c4e6f70055495780b16dfdfbdd89f1cd27c5edcec980397c456ea1d56faba6343cd47961c4375a51498011db66e95b1eec37d03a057da3585fd25e11a89635981b5f44c606e5cd62f6d41a0dc878af9db3236447966bbd8aeceb2b022d2fca4b4d900d5af47bb806ddb04e1c71cf32dd18ee466ced13f485c5f8ad240fdaf21aadb92a1aeb3fc1d562c73a5a2b0fa554e3dc7faa46503818cba0ae",
};
// Public testnet keys (2026-12-07). These are TEST keys made for the public
// testnet, so anyone can rehearse a 2-of-3 dev-fund spend there; their secret
// files are kept with the testnet kit. They are not, and must never be, mainnet keys.
static constexpr std::array<const char*, 3> AURA_DEVFUND_PUBKEYS_TEST{
    // testnet key 1, fingerprint d10b-ce5d-1f70-1e95
    "2c7f0de2fcc604806b3a6a5dd188542707d09dd1647c26232e0f0b6840d344943ab40cd9523f5b9f08075564dfdc2b3bb2ea86c9a391e59cb9c0425558e8dc6a1734fc3e96a654c48b136f50ea20d2a6c717bbd3fac25f33a9d034d2e75a8a15f66c1a56530dfdbe59899319d5f92f3e2a3ed0af8aa58ea0346bc676b1f49d0063cfb74f9e840021cb4faac4cbfc34c51a00499648bd4e5706c8f0ab298c15c27c8eb34e644536acca356dabdc5016cc1eb38c4081f8575acfd17b0a85af69390fdfc95861cb84f8ffb8af9a36aff203d062a76571bb904ddcc028781fbfd3ed7c65ebe098d2ad0bb1a6ad7b2c6bb48de34a949524223c5147aae42c0b8b75cd3eaa3936d82715f065b98e60e5b9a561530b3ce1c1f728e88dbe6ec5e9e64bc6d090253c30c7ea9f939152def787d41b105723fc458fbdbddbef4a4ede847afb9101dc028853922429eab71dbecf9175a0c8945b921581a637f52e5254e86eac613a3cf93d9493acfe04454c16d539afbca3083bb9be5204d1f99fdbdcfcfa6881b61302d9ab678299a4476846fe103cc96d96596909474ec3b2efa096c32abbd6aa87f17a8c8d9ac358026a3719667edab1710c2f1306d0ed95a9a778f3c0d4045c8d41b61926a72f1d8c5983eb402d879ac4c403ae5f958eb7228c61c7820357b03d6a8e5a6708d5b92947fe49630bdcdba6c533406a430b57a1c60f1f6b08b276b3f3bd6b06f3843b16c3fd7ebe0407d43f5286b2f57f9d7cb83d7d1150bd632cc3e21246abc86ce362ac041b4e874db0769cf847bb47a43a1d70f5add055767c95dec92178b487df1a794cf93f4371e00c72109162abaa56645aab7addd555faecea014e645ac1d0c11c88d464395896a761412154c176e38bae6adcc10ebef6ce4c9acc3f33ea06a910793acf63f2371b8b0475f85e55bf2f4efb2bea179b06173122a600359b72096a5f46a430ffe074623b40cc896c15770e5d8b9672e922a1b7d462ed5d31b4c0b41e15ae8c180c92266cfd4735c99895910bf09fab271632d16c0164c82636ea2afd42ad20c9b5f2970391b6bbecd8a7a850f45e32c6f70b1fd7ee678c6e2cd0d46592057f03d5c25735ecacba39254d5e078cc3f265a84422851a87e67340fb2fd73ea86e29f60e0438df31076357c29335ae0310adeddce0b6eb5bd8506b4a66aab2685b2440bc60c57aa2cab5c3ec90d36827231306eac3db4d101329801a84bf56c6756610f5e7e12f90ba41682bf1bc305b13d7da086765f8b8d2ce70036d5a215d1ab9d0eeb460e6ccca3df6bb6f48249ad59bc2eeb523408abf825e5ec42c84368244493b8f17ae8adc9f0638322cfbf754875ed9a595f2feadc8ffeed64eb3c8c0b6f87a4cedb6e3b48abd87b750eb881f7a8966c38641c3362f15985986dfd4692f3ccd5d138421abcb35aa67e273eec39e26a9bd3d29506a7fca453e7d3a07edbc3003803bb5466b4f643b5decb9fb3be44740a4179ad061a69900e6bc2ea1bd45bdc19341c7a3dffd5b0fa55495ef5567b6a3ba262e654d4d10376135ea50d74414c5a1e44a9d27f2b3814fef101da8164073bb0525092016c1dcd1c9741938f5330b6fe47abba4505102748216eb29f1f5d519399d9b9c0842e75ba14ca9c1573ac1ccedb9bdaaad83f941366ce43b357ee5a856110e5b15e6e6e13797d8c9e2df5b438c6fed52c630c17dd11c2d592e2cdda3ea711f9782fa5ed95345dd4ef9dfdc2e4383d5881fa1b0b3c2d974cc5714589f4e0f15998b818a741e0ccd8610bbfddfddf3aefe47fa0f7d1823af21ac22c81b905edc2072ea49f6933492e632366f57f2cb95d74ce112fad10d6c30f45cf5f8938999c5691a1edd1ae9fc12cc3cb69223b4fae4d43ab7aaa6a072911e660b72982c93e5524421ff987ec11dbed608012e8481c78058efae89a18d6f23ba3e7e319dc0c10ffd4a675d56bc94221bb32ea59778e0f57889fbe898e5dedcf82bacb86aa1d601ec528eb54810db7e2a31e830d738bf4a48a063583ed3cc56efc74943d548df23f6659bdba3d5ab2c5f79f63b1dd723c185b838685f78efe90cf2630d75864c632760500cbd944430210b3e52fecbf30b5722b83e6da2d3d69ce14ab4dd4e318ce08ff8a593bb003fe5e300d656be0765e332b92cb44925e852c2203cdf53b12f22804d20cb2ae2af2700d2795aaf3a15bb1c141baa48e5a88faec23777d5f6dd93af512cb3c404d8f8d6306371e30765643723b3d7e0f64aadc53787a6eb9e6464f3539a393a558d617af147df600835715acde17c0a8e39a85b4bf781452493983c2e99d868c165c2c6ac149654a7d41cd7db47cf53cd1c9ef3b02b11a296605cdb855ef091907c5d18ed1f10279bfb8e2ca393bbfa25cf1e4766b2182023ea600a7661a536e3cafb08227b4f9e04ce637552a2e1bcb67bf0ac488ea6e78402d885d39feb99b52f449b632a964bffc68b74421499a6d7f7198073bf43a7bb208e68a46c0b1065aca5bc2372feddd1ab3da23ae4581716f9f9d5c47b892bd169852dca255f43de9b39e5b8f351639a8e0784b54511d697f9b17e5324cab66703b9f6cc8f54a346e04271c00175989519ebe86281ea0fed2a1fd6c14c335bc30fc3ceb980c0a0371a6f2d503b573f9b84afd171af3e1ec3b496d182a808040af58c3572a30350fcac1e10572219133e46cc8bbc6a3524f5953bd16e727e9867255780531b433c3d62737ee21dc3b4db4a6ba1cfef925f17",
    // testnet key 2, fingerprint 3123-dc45-6e14-651d
    "e6325e75cabfed56fc9387842f9266ea3ebd727bb21652f66f2ce581e7e6ef99bda31cc15495c92b3cfa4d830d50f427060f09b89378c3b2ebc227dc510e53232b24ea6222256b80d5f52853436bf702950bb129be00b55d37818ef7932c58161425abb01903a3cd2cb98c0366cbf8ccee29f484a19ca8f4168db32c9ea084cde0ff4c713e0e3fdfc12236a309f165a060f5b7781220f36803151af613036be4f6c88a070efc336582f117a7344cf36a1daad842dfdedc8225a9e3838bd99672669b82594331e67bc80c079b79d73f665a1267d40226f937e173aad9425588d5cf789e925061c9b6d1333dc8148d9885b4d16d4b4fc58b8365397d087ce802e9b46f392ddd6409b37553a725fc1a6ef4746c5713fc0dcd9636ab251bfe6b026adc55418eb6c03487fa28b791d4c1bf05e57a6d4e7a6a1c072d749017e4e5baa5b3fb5c9c26f818c0e8ae2042a34bc87359d070bc7d2bdc7892be79211f854489f6d92af80b49f04123a70a4e1303eefe9a0f5d2bfe6c9b732abb40bad1d1317e71432df1015246184642b69cda8d4af07860edaf717d99f409a7d1481d79cbe9e568787c4d51332a22b30a212122a852a7c9d867578615c4ddc51bbf34ae89e960386532914ecd057017e804cb964bc0aa65c9ecf65f2a793d4b230b51af64a88f4502ac2a1a6d1a466e43b6f8609eb25c282ebf38b1a758660e499da8b09acef455543f6f16c7bea6c3b516acd05a4e52d2d966cf0d6e913807fe99f007abab5a63aebc11dfe2b88ac96aaf82d7c772458c16da0ae41e6ba2347096575e9123b27eceaf89d5dfd3ee5426502262ff7710feb0afe3b640d5bfe877f12e961f209a2231817916524f1c0ac77b43fe4aab0e594883850d57dad7e7dd64d95ed7b9cf1fc4bc8f16eb2620240d3b3569d8377bcd2481994bde7f3c5ef5d9cc46367bf6c73cd2aeaee35f33018688dffb6454db980b296fad2bb1ad557184bd96a46a4f8c225efd711fe91fce185526f7cb389826ed54e44528bbf377fa9e6fe85dceea91c9dd469eebf274bc98d97fa0d1b730e5eda461f4402274a1b9f97e1a1c901fcfa099aa9e70e7b8c42e53f2c7e3117799e76ba2a19fb173732b6c8160bffc7bd1dad3d400840d48141e0143b02e0936cc1b21000260b22447da87d545b5023605fe8a4cbd44eac6a117b409f418d5f4696b72ada61e42f7e475a7ad41030da22d7666055c4bcad3c6a17d69d3625752400bc26afe7afec22471568b3088292e2520cbfb494cc36bc5b9415fcfadac0d23f4a681a1bb0843c71d1968ab1bc41c03eaf8d08ae7bee60f2b19787d5fa45ce5d2c570c820be0235745f2e195ca2ac559e2b401968bd96de023d3c84a096b5b3f2ebdbcaddee9abc92f558db8276aa5c1465377535c9f622a24dcbe4f89584c5882a165aaa26006e284b318fabc379280e2607f2d2d2b475aa8748ac6601ba1500fa2fbbcd93615007932e9e1d2153b44bf01562b17b285cecabc0e9c8b6f0b67fd62049e7bbdd08cd1db9c9a1add0859e23156d0541b7e8a0903a744f93823026c47271dc716fbfd505f64d794d633f442d9f00169b3c34111c9e99633c963cc88d386e5e6cffcd2ef80eb79c61180ed7870b21c9b1f37e31c8c6843af2e4465cc56bbf6ab60b2133a75daccbc6e05f6418e85cf3b1a969ddb4629973dcf2fca68af6fd6169eaef0e704a6f9bbee8ee61fc532cbd76276ad1337cda7db1a74f0d9afb6457f0ea00d8bc3eb7f93101074ea82884aec04346b8e9c6f477fd4aba91500dd5c74cd9ab675f773336af128b00e6bafc08566dc93da0d4fad6b4cdd32cb73b25a5194c9e159be1dac899dcc44c6843191265af1dfe5014d154a4e753ab5ba8953e87cb4ea7abb50cec07e3e5f3a1efd242d4d64f843766c776f9251dc01608851bd28ac1f4be36e4f092e6be96d13bd83d207ecbd185e27293318ec4e18e7e5a69c06f5071ca7bb05e5c2e52da656d43fd42e9c2758ce0412a1657d26a9b8d67ad9b73422ba141a833de575a017729ffe4ae4f570eef92365d3890c386f878ae340967a9fa584b4a63a7a6dc178268fee5674a2e50b061db81805b14d97e05ffa2b026b279110e8acc6f8e6273d6aa3e5958c2dad671869236c5e66989d232a6eb9a3cbafd10d8b9561048b469479e18175f66038ba00ccc386ecdd49d35241fd0ca36590a281074115d4de9cb2712d7aca0d94abf1e1cd41dae1cf6483da8a2196ece44d08a7d4cd5c24d51e5dd32b1cf4e75d591db9d9fb1804288b6620a32a1390edb7ba4c674e229c828c73396224d312940c5e58c1cc1b36bbd8349a75aa546b476b5164d2cfdd15589451c89f39b78196b5769311d3c51d688d23791083c415ab708c211be99362378dd39bbd828ae5b6f3d1be649f65e2e0b0a78d402bc9204b38399c8cd9978e8c30c89e21e3ac59b347d41d630f9cc64c149f647ddc92f3f7bd4b151f298626a3360c33ae3dc5e78f05a788d903f3a5eec675efc9631648b3af2ee255e146366e3c2187417e0e7a3d90c975b5770e0a82922728cda170cea877110c61f8bac0f874f419791801e927e5549027ac0a8da165684ae3b37e95a9e11510033f18814c885cd2bbbf38467df7e7376826aa0f88aba9973055774f243e05a8b32aed573fdf00e16f73a62e34602cbefa0725f41aa7c911fd2552f549ae6a83b89c304f1ba415bd66fea00f655ae62de961384cb0c64639d4b8358a27925d741e205c6",
    // testnet key 3, fingerprint e482-936f-8a23-afb2
    "67b7ce28957060c93fe87cfd59f17df328fafac91036b3ff56467f85925da8ce7fd04e750d3cead7aa3fad870e1c2145279fe1c86b3aaa70f0f19f5049601bf0454bf82359f1c927dbeb48fceae711aae40184172465130722abe667d95affd093461f0b08c79cc3d2c00109c47cba5ef071444afe77ab03a80cde6357710f35bdb9d03adaaccbd3b330e100f3eb87f0a1946271844d1d04c006cfbe2f6adda003a9df74082e3647ffd4c459e71eab2de60a94692f789d2e3a1fdd958106283d7c29386fd3fd7929b0f6295019e1dc15b1df2911db73e5e6306642c559c1fa46f4b1e7ad7d0b3b29d87c132db3d2917b274ba504db2c047ead6e542b14f995ebd3927a06b6280d99e5591fde0faa06ed3e6810c5f466490cb9a6e375587e338beb80be3cc9f6f91adcaed3faf0564cce58e1f4b02a961b3367bdf981338de5edd49bce3e093f4b484352938a8ae3fd8ca2a25cd68df4776a0747abf699cf87adb15d85de65f5bf2423a2bd6878ff3b1e9ccbf59e311b8c0a74d461377679d52b8ab132050ccf1c87772569b32a77fc915acbd77f2affc7b7654d7cbdb82a1412385b2268e99f5352672024bbc9c9f7ab8a0505c6d5d6bce0e6d90b535c6a85c7f3d9f90de466f4c46b0ecf244fc3d325f430bca540045d866a686dfe6237b248d7d232ef6841b2ee9676d87768dad8e471e74b6c5ff8765ad0ad961272fe6604b2f28c34b347b6fc02d63290dd2c20d1cbcbc3f13ab7860ff1e04c5dfce3a057e4fb0711f17d51bd70754f34551806e1707b314febe4964cb533fa8574c2b03172b68872927796014c80c60a40e7380ab4fe691a09e36a2b3e59af7ec2a179b07ee3b94bd5dd81109263e7e34620b3a774c6dd48432469ac185be6d27ab8fc88b3bc0f2c9459c499430422e0aa3576047d859b5dc153910a22c1542a4fb26aad5ca93211f1ac8ff76f68b20d7660f61ee03d80e1863929529d66834420e06a987d1031144813a1e4524df489f5362682aac240ad4967788dcd2023e101b8b61164ccae0ea13e931bb3adc7314a6badb58bca998a8e39ea1d03e1275410dec5fc5975ded55a1a5b06faf4fa2faba3a96c662432cc2cd5867bc71cf7890fc4e3adf7da889f1ba592e58cfaf86ba2d1d52db79b865b545ea7297d891ae086cf2b5a0ccb5bd23efa2f27ccfd2f00789ef1c2d27cdb01b006068c136c1077bf36cec83e341684f0c7f52f796e82209d30270dd9a080f86354100deb18739673668add7b1adcf298a3ec153d88b57e482c99b841c73a805628e9dbdadd57b33919f7acd58ce66f90fe49ce9c1c23751d62831d48d6d5121394350670c057b2aecf4c1e205c397c0669d28ed20f6493c82bdbf65e3751a0c4c39a433170c45a2b138e542a4739c74d466df2f1190a4519252c1b0620f029985fb822f23e72574a01f02d454fca8af2deb8359e7527895535e468fe59a13e95dcabb6bcf70e1085bb9537a1d80507fc67abcad5d6feb1100dbd26b61e97f74e5894e24219afc20e47807cdff3fdb6892008bcf6b233b60bce94652a474dff085cc4d3f53075f362bcba5a52f89722dcebc462b9f11b303b3586540cceb19ffd0205da31e7a1992ae9a046457213b2fc1065cdaff66434cc2e953693a3c474f20e280bbec35b665808d71f51e462ed6a4823f771cb5450d05d43d9e75c51d10a8e85a3a8ba520942bc0e937224879f2420ff59c1dee254ae18a4d289d70d967bf541e41a65b1118aa5a37def71642d8fb60892ce2c4684c1e921383548bc32c5176771efd801ace8be73fe9aa3ecb13f2550621b7d084c3f62fe72edc8a6d896511c246862160e506886e01ef6ae02e4ac5425c139caac3e20129fee9b90b82e3814cb258ea93fc8125897b574a4aa5f266789285daa0853de3ebe3f6011847051cfc408f32dafbd45c4096941133beaa56c2aa60085c7b6349972ec4ae6b7539d05093329cd0154f38e46b746ac12d264e1d5c437dbd01173b624adcd7461a7d17668d6d5b80704325dc3945a73907e37fb21be76e0b1d81d6bfb049734a08c90e28ee43fb217e91ac6befe11318bce1fbd80c6d3f78024fe0c670a8a3d81bd442b27f1c9151da622d661e860b508fe7c12eba0b8503df40f065fdc45e0e72ba69fa5fda81b753690b0c479559848f72eed3089cf3ca097a26e127957ab1341f199ce9e93da3f6da1f05ce3ae4bdfb49775795ac28da2b21c7daab0854c928d2af178da86fb53c7c935784c19d24b66963a26e0e6ce82228f36df39289f81e8e667ba6d4981efa63cb21229b29e5328f16129b95e3693bdb1b74e972d99f282b1601bfc3f60fb2e242b350e4c74c92b1caf002207212b218113d568455fc644219faf429c92b529c38ac9ec61a7c45432b6e47a0c991ccc6bdb1177cd9a907049482bdc6792f543703f69e70e98dfe2c1e1a36b0318c52d5b1c3918625cca1c66dd828c33367903a6d717a445e91e2b105940a45e7d16f7ebec74592c02e9c85429eef1eb11ecf75b56a3e271f018a2e652594501d9d1816d84b94ddd2ac1c8d0f3a14653c3bbab7b0aae954dacef8e7f8e48e2c307f5529299530d11e2ae3f548df1b2d774ca77dfb4addb00c25137c12ef5b8d73ddb79305522b65c062965f7fecc833e1c6c6d8f94213b0994cf99917372ad3e56ad75bbbac4280c0e8c0d4171774f8d6546ed7b9eb2b433aa3bfd8b348f63895aab58fecfe981f2786cce7aab907bc53a216d8913d2",
};

std::optional<CScript> AuraDevFundWitnessScript(std::span<const std::string> pubkeys_hex)
{
    if (pubkeys_hex.size() != 3) return std::nullopt;
    std::vector<std::vector<unsigned char>> keys;
    for (const std::string& hex : pubkeys_hex) {
        auto key{TryParseHex<unsigned char>(hex)};
        if (!key || key->size() != 1952) return std::nullopt; // ML-DSA-65 public keys only
        keys.push_back(std::move(*key));
    }
    // Sorted, so the result does not depend on the order keys are listed in.
    std::sort(keys.begin(), keys.end());
    if (std::adjacent_find(keys.begin(), keys.end()) != keys.end()) return std::nullopt;

    // <k1> OP_CHECKSIG <k2> OP_CHECKSIGADD <k3> OP_CHECKSIGADD 2 OP_NUMEQUAL
    CScript script;
    for (size_t i{0}; i < keys.size(); ++i) {
        script << keys[i] << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }
    script << 2 << OP_NUMEQUAL;
    return script;
}

std::optional<std::vector<unsigned char>> AuraDevFundMultisigScript(std::span<const std::string> pubkeys_hex)
{
    const auto witness_script{AuraDevFundWitnessScript(pubkeys_hex)};
    if (!witness_script) return std::nullopt;
    // Witness v2: OP_2 <SHA256(witness script)>
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(witness_script->data(), witness_script->size()).Finalize(hash);
    const CScript script = CScript() << OP_2 << std::vector<unsigned char>(hash, hash + sizeof(hash));
    return std::vector<unsigned char>{script.begin(), script.end()};
}

static std::vector<unsigned char> AuraDevFundScript(const std::array<const char*, 3>& pubkeys)
{
    if (std::ranges::any_of(pubkeys, [](const char* k) { return k[0] == '\0'; })) {
        return AuraDevFundPlaceholderScript();
    }
    const std::vector<std::string> keys(pubkeys.begin(), pubkeys.end());
    auto script{AuraDevFundMultisigScript(keys)};
    assert(script); // a malformed key must never reach a release
    return *script;
}

/**
 * AURA genesis block. Its coinbase pays to an unspendable OP_RETURN output.
 * Mainnet carries a headline of launch day (14 Dec 2026).
 */
static CBlock CreateAuraGenesisBlock(const char* pszTimestamp, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const CScript genesisOutputScript = CScript() << OP_RETURN << "41555241"_hex;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

static CBlock CreateAuraGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    return CreateAuraGenesisBlock("The Hindu 14/Dec/2026 Microsoft Azure disruption: services restored after storage outage", nTime, nNonce, nBits, nVersion, genesisReward);
}

void CChainParams::ApplyDeploymentOptions(const DeploymentOptions& opts)
{
    for (const auto& [dep, height] : opts.activation_heights) {
        switch (dep) {
        case Consensus::BuriedDeployment::DEPLOYMENT_SEGWIT:
            consensus.SegwitHeight = int{height};
            break;
        case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
            consensus.BIP34Height = int{height};
            break;
        case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
            consensus.BIP66Height = int{height};
            break;
        case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
            consensus.BIP65Height = int{height};
            break;
        case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
            consensus.CSVHeight = int{height};
            break;
        }
    }

    for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
        consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
        consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
        consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
    }
}

/**
 * Main network on which people trade goods and services.
 */
class CMainParams : public CChainParams {
public:
    CMainParams(const MainNetOptions& opts) {
        m_chain_type = ChainType::MAIN;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        // AURA: 40 AURA per block, halving every 875,000 blocks, hard cap 70,000,000 AURA.
        consensus.nSubsidyHalvingInterval = 875000;
        consensus.nInitialSubsidy = 40 * COIN;
        // 10% of the subsidy to the development fund for the first era (about 3.5M AURA).
        consensus.nDevFundEndHeight = 875000;
        consensus.nDevFundPercent = 10;
        consensus.devFundScript = AuraDevFundScript(AURA_DEVFUND_PUBKEYS_MAIN);
        // 400 blocks at 2.5 minutes is about 16.7 hours, matching Bitcoin's 100 blocks at 10 minutes.
        consensus.nCoinbaseMaturity = 400;
        // Difficulty adjusts on every block (LWMA-1 over the last 90 blocks, about 3.75 hours),
        // so block times stay near 2.5 minutes even if many miners join or leave at once.
        consensus.nLwmaWindow = 90;
        consensus.fWitnessV2PQ = true; // ML-DSA-65 witness v2 spends from genesis
        // Quantum-safe only from launch (decided 2026-12-06): every new output, coinbase included,
        // must be witness v2 (ML-DSA-65) or later, OP_RETURN data, or a keyless anchor.
        consensus.fPostQuantumOutputsOnly = true;
        // LWMA needs a tight future-timestamp limit so miners can't drag difficulty down
        // with timestamps far ahead of real time (Bitcoin allows 2 hours).
        consensus.nMaxFutureBlockTime = 10 * 60;
        // New chain: every soft fork Bitcoin activated over time is active from the start.
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.MinBIP9WarningHeight = 0;
        // RandomX proof of work (CPU-friendly). powLimit is the floor LWMA can fall to,
        // about 256 hashes per block. The chain starts harder, at the genesis difficulty
        // (0x1f00ffff, about 65,000 hashes: two small servers every few minutes), and LWMA
        // takes over after 90 blocks. LWMA stays overflow-free while powLimit < 2^253.
        consensus.fPowRandomX = true;
        consensus.powLimit = uint256{"00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetSpacing = 150; // 2.5 minutes
        consensus.nPowTargetTimespan = 2016 * 150; // keep the 2016-block retarget window (3.5 days)
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.enforce_BIP94 = true;
        consensus.fPowNoRetargeting = false;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].threshold = 1815; // 90%
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].period = 2016;
        // AURA (proposed, not scheduled): compact witness v3 (ML-DSA-44) outputs, by miner signalling.
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].bit = 3;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].min_activation_height = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].threshold = 1815;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].period = 2016;

        ApplyDeploymentOptions(opts.dep_opts);

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        // AURA network magic: distinct from every Bitcoin network so the two can never connect.
        pchMessageStart[0] = 0xa7;
        pchMessageStart[1] = 0x75;
        pchMessageStart[2] = 0x72;
        pchMessageStart[3] = 0xa1;
        nDefaultPort = 7333;
        nPruneAfterHeight = 100000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 1;

        genesis = CreateAuraGenesisBlock(1797255600, 7277, 0x1f00ffff, 1, 40 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"ab811cb783e4826ad404a188026ddfe59ca5ab70f86b49727e1ae7183d9aeb95"});
        assert(genesis.hashMerkleRoot == uint256{"99886b9d4ebebc80c9d97ac8664abe1b44111d6cd5092191ef2a78e71936b29a"});

        // Fixed seeds: the project's seed servers (contrib/seeds/nodes_main.txt). No DNS seeds yet.
        vSeeds.clear();
        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_main), std::end(chainparams_seed_main));

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,23);  // addresses start with 'A'
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,83);  // addresses start with 'a'
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,151);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};

        bech32_hrp = "aura";
        silent_payments_hrp = "spaura";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        m_assumeutxo_data = {};

        chainTxData = ChainTxData{
            .nTime    = 0,
            .tx_count = 0,
            .dTxRate  = 0,
        };

        // Bitcoin's values for now; regenerate with headerssync-params.py once AURA has history.
        m_headers_sync_params = HeadersSyncParams{
            .commitment_period = 649,
            .redownload_buffer_size = 15400,
        };
    }
};

/**
 * Testnet (v3): public test network which is reset from time to time.
 */
class CTestNetParams : public CChainParams {
public:
    CTestNetParams(const TestNetOptions& opts) {
        m_chain_type = ChainType::TESTNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.nInitialSubsidy = 50 * COIN;
        consensus.script_flag_exceptions.emplace( // BIP16 exception
            uint256{"00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105"}, SCRIPT_VERIFY_NONE);
        consensus.BIP34Height = 21111;
        consensus.BIP34Hash = uint256{"0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8"};
        consensus.BIP65Height = 581885; // 00000000007f6655f22f98e72ed80d8b06dc761d5da09df0fa1dc4be4f861eb6
        consensus.BIP66Height = 330776; // 000000002104c8c45e99a8853285a3b592602a3ccde2b832481da85e9e4ba182
        consensus.CSVHeight = 770112; // 00000000025e930139bac5c6c31a403776da130831ab85be56578f3fa75369bb
        consensus.SegwitHeight = 834624; // 00000000002b980fcd729daaa248fd9316a5200e9b367f4ff2c42453e84201ca
        consensus.MinBIP9WarningHeight = 2013984; // taproot activation height + miner confirmation window
        consensus.powLimit = uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enforce_BIP94 = false;
        consensus.fPowNoRetargeting = false;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].threshold = 1512; // 75%
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].period = 2016;
        // AURA (proposed, not scheduled): compact witness v3 (ML-DSA-44) outputs, by miner signalling.
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].bit = 3;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].min_activation_height = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].threshold = 1512;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].period = 2016;

        ApplyDeploymentOptions(opts.dep_opts);

        consensus.nMinimumChainWork = uint256{"0000000000000000000000000000000000000000000017f49f702147f10c0eb6"};
        consensus.defaultAssumeValid = uint256{"00000000b318a3703d14a844c55ef507f4c2fc8f8766e24271fd43c180c51637"}; // 5128859

        pchMessageStart[0] = 0x0b;
        pchMessageStart[1] = 0x11;
        pchMessageStart[2] = 0x09;
        pchMessageStart[3] = 0x07;
        nDefaultPort = 18333;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 245;
        m_assumed_chain_state_size = 19;

        genesis = CreateGenesisBlock(1296688602, 414098458, 0x1d00ffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"});
        assert(genesis.hashMerkleRoot == uint256{"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"});

        vFixedSeeds.clear();
        vSeeds.clear();
        // nodes with support for servicebits filtering should be at the top
        vSeeds.emplace_back("testnet-seed.bitcoin.jonasschnelli.ch.");
        vSeeds.emplace_back("seed.tbtc.petertodd.net.");
        vSeeds.emplace_back("testnet-seed.bluematt.me."); // Just a static list of stable node(s), only supports x9
        vSeeds.emplace_back("seed.testnet.achownodes.xyz."); // Ava Chow, only supports x1, x5, x9, x49, x809, x849, xd, x400, x404, x408, x448, xc08, xc48, x40c

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";
        silent_payments_hrp = "tsp";

        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_test), std::end(chainparams_seed_test));

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        m_assumeutxo_data = {
            {
                .height = 2'500'000,
                .hash_serialized = AssumeutxoHash{uint256{"f841584909f68e47897952345234e37fcd9128cd818f41ee6c3ca68db8071be7"}},
                .m_chain_tx_count = 66484552,
                .blockhash = uint256{"0000000000000093bcb68c03a9a168ae252572d348a2eaeba2cdf9231d73206f"},
            },
            {
                .height = 4'840'000,
                .hash_serialized = AssumeutxoHash{uint256{"ce6bb677bb2ee9789c4a1c9d73e6683c53fc20e8fdbedbdaaf468982a0c8db2a"}},
                .m_chain_tx_count = 536078574,
                .blockhash = uint256{"00000000000000f4971a7fb37fbdff89315b69a2e1920c467654a382f0d64786"},
            },
            {
                .height = 5'125'000,
                .hash_serialized = AssumeutxoHash{uint256{"d05430f34c9b7dd7eb98c0718cdf03782bcce8273847557d68ac2efc1365d4b8"}},
                .m_chain_tx_count = 536708663,
                .blockhash = uint256{"00000000000009ad1946e21cb4f1a6323ee99c89017b59d5166472672b868133"},
            }
        };

        chainTxData = ChainTxData{
            // Data from RPC: getchaintxstats 4096 00000000b318a3703d14a844c55ef507f4c2fc8f8766e24271fd43c180c51637
            .nTime    = 1788932318,
            .tx_count = 536748780,
            .dTxRate  = 0.02306697351149596,
        };

        // Generated by headerssync-params.py on 2026-09-08.
        m_headers_sync_params = HeadersSyncParams{
            .commitment_period = 682,
            .redownload_buffer_size = 14613, // 14613/682 = ~21.4 commitments
        };
    }
};

/**
 * Testnet (v4): public test network which is reset from time to time.
 */
class CTestNet4Params : public CChainParams {
public:
    CTestNet4Params(const TestNetOptions& opts) {
        m_chain_type = ChainType::TESTNET4;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        // AURA testnet: same money rules as AURA mainnet. Coins have no value.
        consensus.nSubsidyHalvingInterval = 875000;
        consensus.nInitialSubsidy = 40 * COIN;
        // 10% of the subsidy to the development fund for the first era (about 3.5M AURA).
        consensus.nDevFundEndHeight = 875000;
        consensus.nDevFundPercent = 10;
        consensus.devFundScript = AuraDevFundScript(AURA_DEVFUND_PUBKEYS_TEST);
        // 400 blocks at 2.5 minutes is about 16.7 hours, matching Bitcoin's 100 blocks at 10 minutes.
        consensus.nCoinbaseMaturity = 400;
        // Difficulty adjusts on every block (LWMA-1 over the last 90 blocks, about 3.75 hours),
        // so block times stay near 2.5 minutes even if many miners join or leave at once.
        consensus.nLwmaWindow = 90;
        consensus.fWitnessV2PQ = true; // ML-DSA-65 witness v2 spends from genesis
        // Quantum-safe only from launch (decided 2026-12-06): every new output, coinbase included,
        // must be witness v2 (ML-DSA-65) or later, OP_RETURN data, or a keyless anchor.
        consensus.fPostQuantumOutputsOnly = true;
        // LWMA needs a tight future-timestamp limit so miners can't drag difficulty down
        // with timestamps far ahead of real time (Bitcoin allows 2 hours).
        consensus.nMaxFutureBlockTime = 10 * 60;
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.MinBIP9WarningHeight = 0;
        // RandomX like mainnet, but starting at the floor (about 256 hashes per block).
        consensus.fPowRandomX = true;
        consensus.powLimit = uint256{"00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetSpacing = 150; // 2.5 minutes
        consensus.nPowTargetTimespan = 2016 * 150;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enforce_BIP94 = true;
        consensus.fPowNoRetargeting = false;

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].threshold = 1512; // 75%
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].period = 2016;
        // AURA (proposed, not scheduled): compact witness v3 (ML-DSA-44) outputs, by miner signalling.
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].bit = 3;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].min_activation_height = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].threshold = 1512;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].period = 2016;

        ApplyDeploymentOptions(opts.dep_opts);

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        pchMessageStart[0] = 0xa7;
        pchMessageStart[1] = 0x75;
        pchMessageStart[2] = 0x74;
        pchMessageStart[3] = 0xa1;
        nDefaultPort = 17333;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 1;

        genesis = CreateAuraGenesisBlock("AURA testnet 03/Dec/2026 for testing only, coins have no value",
                1796256000, 51, 0x2000ffff, 1, 40 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"ce00705eb724dabfda2fe235b2c1412a2fd5c2a9bd97ccc69f14124df72426a3"});
        assert(genesis.hashMerkleRoot == uint256{"abe162ee8d1e0fcd050815e0729f563bd805ecfb810766247d7e6457c9b6226a"});

        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_testnet4), std::end(chainparams_seed_testnet4));
        vSeeds.clear();
        // AURA testnet seeds are added before the public testnet opens.

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "taura";
        silent_payments_hrp = "tspaura";


        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        m_assumeutxo_data = {};

        chainTxData = ChainTxData{
            .nTime    = 0,
            .tx_count = 0,
            .dTxRate  = 0,
        };

        // Generated by headerssync-params.py on 2026-09-08.
        m_headers_sync_params = HeadersSyncParams{
            .commitment_period = 616,
            .redownload_buffer_size = 16199, // 16199/616 = ~26.3 commitments
        };
    }
};

/**
 * Signet: test network with an additional consensus parameter (see BIP325).
 */
class SigNetParams : public CChainParams {
public:
    explicit SigNetParams(const SigNetOptions& options)
    {
        std::vector<uint8_t> bin;
        vFixedSeeds.clear();
        vSeeds.clear();

        if (!options.challenge) {
            // AURA has no signet operator key yet: the default challenge is OP_TRUE, so anyone
            // can produce blocks. Replace it with the operator's key before a public signet.
            bin = kernel::SIGNET_DEFAULT_CHALLENGE;
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                0,
                0,
                0,
            };
        } else {
            bin = *options.challenge;
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                0,
                0,
                0,
            };
            LogInfo("Signet with challenge %s", HexStr(bin));
        }

        if (options.seeds) {
            vSeeds = *options.seeds;
        }

        m_chain_type = ChainType::SIGNET;
        consensus.signet_blocks = true;
        consensus.signet_challenge.assign(bin.begin(), bin.end());
        consensus.nSubsidyHalvingInterval = 875000;
        consensus.nInitialSubsidy = 40 * COIN;
        // 10% of the subsidy to the development fund for the first era (about 3.5M AURA).
        consensus.nDevFundEndHeight = 875000;
        consensus.nDevFundPercent = 10;
        consensus.devFundScript = AuraDevFundScript(AURA_DEVFUND_PUBKEYS_TEST);
        // 400 blocks at 2.5 minutes is about 16.7 hours, matching Bitcoin's 100 blocks at 10 minutes.
        consensus.nCoinbaseMaturity = 400;
        // Difficulty adjusts on every block (LWMA-1 over the last 90 blocks, about 3.75 hours),
        // so block times stay near 2.5 minutes even if many miners join or leave at once.
        consensus.nLwmaWindow = 90;
        consensus.fWitnessV2PQ = true; // ML-DSA-65 witness v2 spends from genesis
        // Quantum-safe only from launch (decided 2026-12-06): every new output, coinbase included,
        // must be witness v2 (ML-DSA-65) or later, OP_RETURN data, or a keyless anchor.
        // (A custom -signetchallenge is a private test network and keeps the rule off, as Bitcoin Core's signet tests expect.)
        consensus.fPostQuantumOutputsOnly = !options.challenge;
        // LWMA needs a tight future-timestamp limit so miners can't drag difficulty down
        // with timestamps far ahead of real time (Bitcoin allows 2 hours).
        consensus.nMaxFutureBlockTime = 10 * 60;
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.nPowTargetSpacing = 150; // 2.5 minutes
        consensus.nPowTargetTimespan = 2016 * 150;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.enforce_BIP94 = false;
        consensus.fPowNoRetargeting = false;
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256{"00000377ae000000000000000000000000000000000000000000000000000000"};
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].threshold = 1815; // 90%
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].period = 2016;
        // AURA (proposed, not scheduled): compact witness v3 (ML-DSA-44) outputs, by miner signalling.
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].bit = 3;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].min_activation_height = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].threshold = 1815;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].period = 2016;

        ApplyDeploymentOptions(options.dep_opts);

        pchMessageStart = kernel::GetSignetMessageStart(consensus.signet_challenge);

        nDefaultPort = 37333;
        nPruneAfterHeight = 1000;

        genesis = CreateAuraGenesisBlock("AURA signet 03/Dec/2026 for testing only, coins have no value",
                1796256000, 3932691, 0x1e0377ae, 1, 40 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"0000017f070d5bd1a19233cbfc1de68d56c000d7d4b23104a1c5a899bc1fbf56"});
        assert(genesis.hashMerkleRoot == uint256{"84f1a94ecb58d1f3761537b4b5e942795198c334d35345dceb300faef76e125f"});

        m_assumeutxo_data = {};

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "taura";
        silent_payments_hrp = "tspaura";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        // Generated by headerssync-params.py on 2026-09-08.
        m_headers_sync_params = HeadersSyncParams{
            .commitment_period = 629,
            .redownload_buffer_size = 15885, // 15885/629 = ~25.3 commitments
        };
    }
};

/**
 * Regression test: intended for private networks only. Has minimal difficulty to ensure that
 * blocks can be found instantly.
 */
class CRegTestParams : public CChainParams
{
public:
    explicit CRegTestParams(const RegTestOptions& opts)
    {
        m_chain_type = ChainType::REGTEST;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 150;
        consensus.nInitialSubsidy = 50 * COIN;
        if (opts.dev_fund) {
            // -test=devfund: exercise AURA's development fund rule on regtest. The payout
            // script is OP_TRUE so tests can spend it, unless three -devfundpubkey keys
            // are given, which makes it the 2-of-3 ML-DSA-65 multisig mainnet uses.
            consensus.nDevFundEndHeight = consensus.nSubsidyHalvingInterval;
            consensus.nDevFundPercent = 10;
            if (opts.dev_fund_pubkeys.empty()) {
                consensus.devFundScript = {OP_TRUE};
            } else {
                auto script{AuraDevFundMultisigScript(opts.dev_fund_pubkeys)};
                if (!script) throw std::runtime_error("-devfundpubkey needs three different ML-DSA-65 public keys (3904 hex characters each)");
                consensus.devFundScript = std::move(*script);
            }
        }
        if (opts.pq || opts.pq_only) {
            // -test=pq: enforce AURA's witness v2 post-quantum (ML-DSA-65) spending rules.
            consensus.fWitnessV2PQ = true;
        }
        if (opts.pq_only) {
            // -test=pqonly: also require every output to be quantum-safe.
            consensus.fPostQuantumOutputsOnly = true;
        }
        if (opts.randomx) {
            // -test=randomx: judge proof of work by RandomX, as AURA mainnet does.
            // powLimit stays 7fff.., so a block needs about two light-mode hashes.
            consensus.fPowRandomX = true;
        }
        consensus.BIP34Height = 1; // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;  // Always active unless overridden
        consensus.BIP66Height = 1;  // Always active unless overridden
        consensus.CSVHeight = 1;    // Always active unless overridden
        consensus.SegwitHeight = 0; // Always active unless overridden
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 24 * 60 * 60; // one day
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enforce_BIP94 = opts.enforce_bip94;
        consensus.fPowNoRetargeting = true;

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].threshold = 108; // 75%
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].period = 144; // Faster than normal for regtest (144 instead of 2016)
        // AURA (proposed): off unless -vbparams=compactpq:<start>:<timeout>, so Bitcoin's regtest
        // tests of unknown witness versions keep their meaning.
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].bit = 3;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].min_activation_height = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].threshold = 108; // 75%
        consensus.vDeployments[Consensus::DEPLOYMENT_COMPACTPQ].period = 144;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;
        nDefaultPort = 18444;
        nPruneAfterHeight = opts.fastprune ? 100 : 1000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        ApplyDeploymentOptions(opts.dep_opts);

        // With -test=randomx the genesis block must pass RandomX too: nonce 0 does.
        genesis = CreateGenesisBlock(1296688602, opts.randomx ? 0 : 2, 0x207fffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == (opts.randomx ? uint256{"7374775866c9f72db31c45bd736bb0b41f4bc54409d792bf2a3679aaa4ed75f5"} : uint256{"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"}));
        assert(genesis.hashMerkleRoot == uint256{"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"});

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();
        vSeeds.emplace_back("dummySeed.invalid.");

        fDefaultConsistencyChecks = true;
        m_is_mockable_chain = true;

        m_assumeutxo_data = {
            {   // For use by unit tests
                .height = 110,
                .hash_serialized = AssumeutxoHash{uint256{"86e9a1205b418b16dde3a18a78c730e30137e28466bda5dbf6b33ab8fc05447c"}},
                .m_chain_tx_count = 111,
                .blockhash = uint256{"135eec25a6fb277884e5824e7aa7d052c4868161c99a5122170b5266f86c273d"},
            },
            {
                // For use by fuzz target src/test/fuzz/utxo_snapshot.cpp
                .height = 200,
                .hash_serialized = AssumeutxoHash{uint256{"17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a"}},
                .m_chain_tx_count = 201,
                .blockhash = uint256{"385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9"},
            },
            {
                // For use by test/functional/feature_assumeutxo.py and test/functional/tool_bitcoin_chainstate.py
                .height = 299,
                .hash_serialized = AssumeutxoHash{uint256{"106b2c56233e378a824cf0d5ff2be42ed32c72f1605c9be288d00942908a40ac"}},
                .m_chain_tx_count = 334,
                .blockhash = uint256{"0c552ced4721c249a389eb9b08cb8da261cd46f0e7b5f9d064d48f3113406853"},
            },
        };

        chainTxData = ChainTxData{
            .nTime = 0,
            .tx_count = 0,
            .dTxRate = 0.001, // Set a non-zero rate to make it testable
        };

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "bcrt";
        silent_payments_hrp = "sprt";

        // Copied from Testnet4.
        m_headers_sync_params = HeadersSyncParams{
            .commitment_period = 275,
            .redownload_buffer_size = 7017, // 7017/275 = ~25.5 commitments
        };
    }
};

std::unique_ptr<const CChainParams> CChainParams::SigNet(const SigNetOptions& options)
{
    return std::make_unique<const SigNetParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::RegTest(const RegTestOptions& options)
{
    return std::make_unique<const CRegTestParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::Main(const MainNetOptions& options)
{
    return std::make_unique<const CMainParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::TestNet(const TestNetOptions& options)
{
    return std::make_unique<const CTestNetParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::TestNet4(const TestNetOptions& options)
{
    return std::make_unique<const CTestNet4Params>(options);
}

std::vector<int> CChainParams::GetAvailableSnapshotHeights() const
{
    std::vector<int> heights;
    heights.reserve(m_assumeutxo_data.size());

    for (const auto& data : m_assumeutxo_data) {
        heights.emplace_back(data.height);
    }
    return heights;
}

std::optional<ChainType> GetNetworkForMagic(const MessageStartChars& message)
{
    const auto mainnet_msg = CChainParams::Main()->MessageStart();
    const auto testnet_msg = CChainParams::TestNet()->MessageStart();
    const auto testnet4_msg = CChainParams::TestNet4()->MessageStart();
    const auto regtest_msg = CChainParams::RegTest()->MessageStart();
    const auto signet_msg = CChainParams::SigNet()->MessageStart();

    if (std::ranges::equal(message, mainnet_msg)) {
        return ChainType::MAIN;
    } else if (std::ranges::equal(message, testnet_msg)) {
        return ChainType::TESTNET;
    } else if (std::ranges::equal(message, testnet4_msg)) {
        return ChainType::TESTNET4;
    } else if (std::ranges::equal(message, regtest_msg)) {
        return ChainType::REGTEST;
    } else if (std::ranges::equal(message, signet_msg)) {
        return ChainType::SIGNET;
    }
    return std::nullopt;
}
