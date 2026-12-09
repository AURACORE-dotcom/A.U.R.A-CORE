#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test per-block difficulty adjustment on an alternate AURA testnet

Test mining related RPCs that involve difficulty adjustment, which regtest
doesn't have. AURA adjusts difficulty on every block (LWMA-1 over 90 blocks)
and pays 10% of the subsidy to the development fund in the first era.

It uses an alternate AURA testnet chain of 200 RandomX blocks mined 30 seconds
apart (five times faster than the 2.5-minute target), so difficulty rises once
there are 90 blocks of history. Testnet is used because it has the same rules as
mainnet but starts at the powLimit floor, so the chain is cheap to mine. See
data/README.md for how it was generated.
"""

from test_framework.aura_pow import AURA_LWMA_WINDOW, AURA_POW_LIMIT, lwma_next_nbits
from test_framework.blocktools import (
    create_coinbase,
    nbits_str,
    target_str,
)
from test_framework.messages import (
    COIN,
    CBlock,
    CTxOut,
    SEQUENCE_FINAL,
    uint256_from_compact,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
)

import json
import os

# Witness v2 (quantum-safe) output for the script OP_TRUE: these chains refuse classical outputs.
COINBASE_SCRIPT_PUBKEY = "52204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260"
# Placeholder dev fund script (unspendable) until the real multisig is set.
DEV_FUND_SCRIPT = "52209cd8968d8f28af5f883ba5d24aeb51fcf24adde6077ba24d914cc3139b432dde"  # testnet dev fund (2-of-3 test keys)
GENESIS_TIME = 1796256000
GENESIS_N_BITS = 0x2000ffff
# getmininginfo reports difficulty relative to Bitcoin's difficulty-1 target.
BITCOIN_DIFF_1_TARGET = uint256_from_compact(0x1d00ffff)


def difficulty(nbits):
    return BITCOIN_DIFF_1_TARGET / uint256_from_compact(nbits)


class AuraLwmaTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.chain = "testnet4"

    def setup_network(self):
        # node1 stays unconnected until the chain is built, then syncs it from scratch.
        self.setup_nodes()

    def add_options(self, parser):
        parser.add_argument(
            '--datafile',
            default='data/testnet_alt.json',
            help='Block data file (default: %(default)s)',
        )

    def mine(self, height, prev_hash, blocks, nbits, node):
        self.log.debug(f"height={height}")
        block = CBlock()
        block.nVersion = 0x20000000
        block.hashPrevBlock = int(prev_hash, 16)
        block.nTime = blocks['timestamps'][height - 1]
        block.nBits = nbits
        block.nNonce = blocks['nonces'][height - 1]
        coinbase = create_coinbase(height=height, script_pubkey=bytes.fromhex(COINBASE_SCRIPT_PUBKEY), nValue=36)
        coinbase.vout.append(CTxOut(4 * COIN, bytes.fromhex(DEV_FUND_SCRIPT)))
        # The alternate chain was mined with non-timelocked coinbase txs.
        coinbase.nLockTime = 0
        coinbase.vin[0].nSequence = SEQUENCE_FINAL
        block.vtx = [coinbase]
        block.hashMerkleRoot = block.calc_merkle_root()
        block_hex = block.serialize(with_witness=False).hex()
        self.log.debug(block_hex)
        assert_equal(node.submitblock(block_hex), None)
        prev_hash = node.getbestblockhash()
        assert_equal(prev_hash, block.hash_hex)
        return prev_hash

    def run_test(self):
        node = self.nodes[0]
        # Clear disk space warning
        node.stderr.seek(0)
        node.stderr.truncate()
        self.log.info("Load alternative testnet blocks")
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), self.options.datafile)
        prev_hash = node.getbestblockhash()
        with open(path) as f:
            blocks = json.load(f)
        n_blocks = len(blocks['timestamps'])
        assert_equal(n_blocks, 200)

        times, bits = [GENESIS_TIME], [GENESIS_N_BITS]
        for height in range(1, n_blocks + 1):
            # Each block's nBits must match an independent Python LWMA, and the
            # node's own view of the next block.
            expected = lwma_next_nbits(times, bits)
            assert_equal(node.getmininginfo()['next']['bits'], nbits_str(expected))
            prev_hash = self.mine(height, prev_hash, blocks, expected, node)
            times.append(blocks['timestamps'][height - 1])
            bits.append(expected)
            if height < AURA_LWMA_WINDOW:
                assert_equal(expected, GENESIS_N_BITS)

        assert_equal(node.getblockcount(), n_blocks)

        self.log.info("Difficulty rose after 90 blocks of history with blocks 5x too fast")
        mining_info = node.getmininginfo()
        assert_equal(mining_info['bestblockhash'], prev_hash)
        assert_equal(mining_info['bits'], nbits_str(bits[-1]))
        assert_equal(mining_info['target'], target_str(uint256_from_compact(bits[-1])))
        assert_approx(mining_info['difficulty'], difficulty(bits[-1]), difficulty(bits[-1]) * 1e-6)
        assert uint256_from_compact(bits[-1]) < AURA_POW_LIMIT // 2
        next_bits = lwma_next_nbits(times, bits)
        assert_equal(mining_info['next']['height'], n_blocks + 1)
        assert_equal(mining_info['next']['bits'], nbits_str(next_bits))
        assert_approx(mining_info['next']['difficulty'], difficulty(next_bits), difficulty(next_bits) * 1e-6)

        self.log.info("getblock RPC should show historical target")
        block_info = node.getblock(node.getblockhash(1))
        assert_equal(block_info['bits'], nbits_str(GENESIS_N_BITS))
        assert_equal(block_info['target'], target_str(uint256_from_compact(GENESIS_N_BITS)))

        self.log.info("A new node syncs the RandomX chain (headers first, one RandomX check per block)")
        self.connect_nodes(1, 0)
        self.sync_blocks()
        assert_equal(self.nodes[1].getbestblockhash(), prev_hash)

        self.log.info("The dev fund was paid in every block")
        cb = node.getblock(prev_hash, 2)['tx'][0]
        assert_equal(cb['vout'][1]['scriptPubKey']['hex'], DEV_FUND_SCRIPT)
        assert_equal(cb['vout'][1]['value'], 4)


if __name__ == '__main__':
    AuraLwmaTest(__file__).main()
