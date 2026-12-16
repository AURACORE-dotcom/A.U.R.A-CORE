#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test RandomX proof of work on an alternate AURA mainnet

AURA mainnet judges a block's proof of work by the RandomX hash of its header,
not by its SHA256d block id. This loads two blocks of an alternate mainnet
chain mined with RandomX at the genesis difficulty, checks that a wrong nonce is
refused as "high-hash", and that the dev fund was paid. See data/README.md for
how the blocks were generated. Difficulty adjustment is tested in
feature_aura_lwma.py.
"""

from test_framework.blocktools import (
    create_coinbase,
    nbits_str,
)
from test_framework.messages import (
    COIN,
    CBlock,
    CTxOut,
    SEQUENCE_FINAL,
    uint256_from_compact,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

import json
import os

# Witness v2 (quantum-safe) output for the script OP_TRUE: these chains refuse classical outputs.
COINBASE_SCRIPT_PUBKEY = "52204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260"
# Dev fund: the keyholders' 2-of-3 ML-DSA-65 witness v2 output (AURA_DEVFUND_PUBKEYS_MAIN).
DEV_FUND_SCRIPT = "5220720979bdd3443b747d08ccdd98c5ffba85a8d9b3c900771ec0e203f6498d3cf7"
GENESIS_HASH = "ab811cb783e4826ad404a188026ddfe59ca5ab70f86b49727e1ae7183d9aeb95"
MOCK_TIME = 1797255600 + 600  # genesis time + 10 minutes
GENESIS_N_BITS = 0x1f00ffff  # about 65,000 RandomX hashes per block


class MiningMainnetTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = "main"
        # The alternate blocks are dated just after the genesis (launch) time, which can
        # be in the future when the test runs: pin the node clock just after them.
        self.extra_args = [[f"-mocktime={MOCK_TIME}"]]

    def add_options(self, parser):
        parser.add_argument(
            '--datafile',
            default='data/mainnet_alt.json',
            help='Block data file (default: %(default)s)',
        )

    def make_block(self, height, prev_hash, blocks, nonce):
        block = CBlock()
        block.nVersion = 0x20000000
        block.hashPrevBlock = int(prev_hash, 16)
        block.nTime = blocks['timestamps'][height - 1]
        block.nBits = GENESIS_N_BITS
        block.nNonce = nonce
        coinbase = create_coinbase(height=height, script_pubkey=bytes.fromhex(COINBASE_SCRIPT_PUBKEY), nValue=36)
        coinbase.vout.append(CTxOut(4 * COIN, bytes.fromhex(DEV_FUND_SCRIPT)))
        # The alternate mainnet chain was mined with non-timelocked coinbase txs.
        coinbase.nLockTime = 0
        coinbase.vin[0].nSequence = SEQUENCE_FINAL
        block.vtx = [coinbase]
        block.hashMerkleRoot = block.calc_merkle_root()
        return block

    def run_test(self):
        node = self.nodes[0]
        # Clear disk space warning
        node.stderr.seek(0)
        node.stderr.truncate()
        assert_equal(node.getbestblockhash(), GENESIS_HASH)
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), self.options.datafile)
        with open(path) as f:
            blocks = json.load(f)
        assert_equal(len(blocks['timestamps']), 2)

        self.log.info("The chain starts at the genesis difficulty, above the powLimit floor")
        assert_equal(node.getmininginfo()['next']['bits'], nbits_str(GENESIS_N_BITS))
        assert_equal(node.getblockheader(GENESIS_HASH)['bits'], nbits_str(GENESIS_N_BITS))

        self.log.info("A block whose RandomX hash misses the target is refused")
        good = self.make_block(1, GENESIS_HASH, blocks, blocks['nonces'][0])
        bad = self.make_block(1, GENESIS_HASH, blocks, blocks['nonces'][0] + 1)
        assert_equal(node.submitblock(bad.serialize().hex()), "high-hash")
        assert_equal(node.getblockcount(), 0)
        # The block id alone is not proof of work: it is far above the target.
        assert int(good.hash_hex, 16) > uint256_from_compact(GENESIS_N_BITS)

        self.log.info("Blocks mined with RandomX are accepted")
        prev_hash = GENESIS_HASH
        for height in (1, 2):
            block = self.make_block(height, prev_hash, blocks, blocks['nonces'][height - 1])
            assert_equal(node.submitblock(block.serialize().hex()), None)
            prev_hash = node.getbestblockhash()
            assert_equal(prev_hash, block.hash_hex)
        assert_equal(node.getblockcount(), 2)

        self.log.info("They are still valid after a restart and a reindex")
        self.restart_node(0, extra_args=["-reindex", f"-mocktime={MOCK_TIME}"])
        self.wait_until(lambda: node.getblockcount() == 2)
        assert_equal(node.getbestblockhash(), prev_hash)

        self.log.info("The dev fund was paid")
        cb = node.getblock(prev_hash, 2)['tx'][0]
        assert_equal(cb['vout'][1]['scriptPubKey']['hex'], DEV_FUND_SCRIPT)
        assert_equal(cb['vout'][1]['value'], 4)


if __name__ == '__main__':
    MiningMainnetTest(__file__).main()
