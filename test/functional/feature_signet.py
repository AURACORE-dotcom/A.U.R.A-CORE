#!/usr/bin/env python3
# Copyright (c) 2019-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test basic signet functionality"""

from decimal import Decimal
from os import path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.signet import SIGNET_DEFAULT_CHALLENGE, message_start
from test_framework.util import assert_equal, assert_raises_process_error


class SignetParams:
    def __init__(self, challenge=None):
        # Prune to prevent disk space warning on CI systems with limited space,
        # when using networks other than regtest.
        if challenge is None:
            self.challenge = SIGNET_DEFAULT_CHALLENGE
            self.shared_args = ["-prune=550"]
        else:
            self.challenge = challenge
            self.shared_args = ["-prune=550", f"-signetchallenge={challenge}"]

class SignetBasicTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 8
        self.setup_clean_chain = True
        self.signets = [
            SignetParams(challenge='52'), # OP_2 (AURA: OP_TRUE is already the default signet challenge)
            SignetParams(), # default challenge
            # a 2-of-2 challenge, which means it should fail
            SignetParams(challenge='522103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae'),
            # explicit default challenge
            SignetParams(challenge=SIGNET_DEFAULT_CHALLENGE),
            # explicit empty challenge, which is a distinct network from the default signet
            SignetParams(challenge=''),
        ]

        self.extra_args = [
            self.signets[0].shared_args, self.signets[0].shared_args,
            self.signets[1].shared_args, self.signets[1].shared_args,
            self.signets[2].shared_args, self.signets[2].shared_args,
            self.signets[3].shared_args, self.signets[4].shared_args,
        ]

    def setup_network(self):
        self.setup_nodes()

        # Setup the three signets, which are incompatible with each other
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 3)
        self.connect_nodes(4, 5)

    def run_test(self):
        self.log.info("basic tests using OP_TRUE challenge")

        self.log.info('getblockchaininfo')
        def check_getblockchaininfo(node_idx, signet_idx):
            blockchain_info = self.nodes[node_idx].getblockchaininfo()
            assert_equal(blockchain_info['chain'], 'signet')
            assert_equal(blockchain_info['signet_challenge'], self.signets[signet_idx].challenge)
        check_getblockchaininfo(node_idx=1, signet_idx=0)
        check_getblockchaininfo(node_idx=2, signet_idx=1)
        check_getblockchaininfo(node_idx=5, signet_idx=2)

        self.log.info('getmininginfo')
        def check_getmininginfo(node_idx, signet_idx):
            mining_info = self.nodes[node_idx].getmininginfo()
            assert_equal(mining_info['blocks'], 0)
            assert_equal(mining_info['chain'], 'signet')
            assert 'currentblocktx' not in mining_info
            assert 'currentblockweight' not in mining_info
            assert_equal(mining_info['networkhashps'], Decimal('0'))
            assert_equal(mining_info['pooledtx'], 0)
            assert_equal(mining_info['signet_challenge'], self.signets[signet_idx].challenge)
        check_getmininginfo(node_idx=0, signet_idx=0)
        check_getmininginfo(node_idx=3, signet_idx=1)
        check_getmininginfo(node_idx=4, signet_idx=2)

        self.generate(self.nodes[0], 1, sync_fun=self.no_op)

        self.log.info("pregenerated signet blocks check")

        # AURA: Bitcoin's pregenerated signet blocks don't apply. Mine on the
        # default (OP_TRUE) signet and check that the second node accepts them.
        # The default AURA signet only pays quantum-safe outputs: use witness v2 for OP_TRUE.
        op_true_desc = self.nodes[2].getdescriptorinfo("raw(52204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260)")["descriptor"]
        signet_hashes = self.generatetodescriptor(self.nodes[2], 10, op_true_desc, maxtries=10**9, sync_fun=self.no_op)
        signet_blocks = [self.nodes[2].getblock(h, 0) for h in signet_hashes]
        for block in signet_blocks:
            assert self.nodes[3].submitblock(block) in (None, 'duplicate')
        assert_equal(self.nodes[3].getblockcount(), 10)

        self.log.info("pregenerated signet blocks check (incompatible solution)")

        assert_equal(self.nodes[4].submitblock(signet_blocks[0]), 'bad-signet-blksig')

        def assert_node_datadir(node, expected_dirname):
            datadir = node.chain_path
            self.log.info(f"Checking node datadir: {datadir}")
            # check directory name
            assert_equal(path.basename(datadir), expected_dirname)
            # check if the directory exists
            assert datadir.is_dir()
            # check if the directory is being used
            rpc_log_path = node.getrpcinfo()['logpath']
            assert rpc_log_path.startswith(str(datadir))

        self.log.info("Test that the signet data directory with custom -signetchallenge uses network magic as suffix")
        assert_node_datadir(self.nodes[0], f"signet_{message_start(self.signets[0].challenge)}")
        assert_node_datadir(self.nodes[4], f"signet_{message_start(self.signets[2].challenge)}")

        self.log.info("Test that the main signet data directory is 'signet'")
        assert_node_datadir(self.nodes[3], "signet")

        self.log.info("Test that the signet data directory with -signetchallenge=SIGNET_DEFAULT_CHALLENGE is 'signet'")
        assert_node_datadir(self.nodes[6], "signet")

        self.log.info("Test that an explicit empty -signetchallenge= is a distinct network, not the default signet")
        assert_node_datadir(self.nodes[7], f"signet_{message_start(self.signets[4].challenge)}")

        self.test_cli_signetchallenge_hint()

        self.log.info("test that signet logs the network magic on node start")
        with self.nodes[0].assert_debug_log(["Signet derived magic (message start)"]):
            self.restart_node(0)
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(extra_args=["-signetchallenge=abc"], expected_msg="Error: -signetchallenge must be hex, not 'abc'.")
        self.nodes[0].assert_start_raises_init_error(extra_args=["-signetchallenge=abc"] * 2, expected_msg="Error: -signetchallenge cannot be multiple values.")


    def test_cli_signetchallenge_hint(self):
        if not self.is_cli_compiled():
            self.log.info("Skipping bitcoin-cli -signetchallenge hint test")
            return

        self.log.info("Test that bitcoin-cli hints about -signetchallenge on a signet RPC auth failure")
        hint = "Is your -signetchallenge correct for custom signets?"
        # test custom signet node (0) and default signet node (3)
        for node_idx in [0, 3]:
            node = self.nodes[node_idx]
            missing_cookie = node.datadir_path / "nonexistent.cookie"
            assert_raises_process_error(1, hint, node.cli(f"-rpccookiefile={missing_cookie}").getblockcount)


if __name__ == '__main__':
    SignetBasicTest(__file__).main()
