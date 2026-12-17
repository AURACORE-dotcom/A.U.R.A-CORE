#!/usr/bin/env python3
# Copyright (c) 2026 The AURA Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test -v2only ("encrypted only"): unencrypted v1 peers are refused.

node0: -v2only
node1: -v2transport=0 (an old node that can't encrypt)
node2: default (v2 with v1 fallback)
"""
import time

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, p2p_port


class P2PAuraV2OnlyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.extra_args = [["-v2transport=1", "-v2only=1"], ["-v2transport=0"], ["-v2transport=1"]]

    def setup_network(self):
        self.setup_nodes()

    def peers_with(self, node, other):
        subver = other.getnetworkinfo()["subversion"]
        return [p for p in node.getpeerinfo() if p["subver"] == subver]

    def run_test(self):
        node0, node1, node2 = self.nodes

        self.log.info("-v2only needs -v2transport")
        self.stop_node(0)
        node0.assert_start_raises_init_error(
            ["-v2only=1", "-v2transport=0"],
            "Error: Cannot set -v2only without -v2transport.",
            match=ErrorMatch.FULL_TEXT)
        self.start_node(0, ["-v2transport=1", "-v2only=1"])

        self.log.info("Inbound v2 (encrypted) peer is accepted")
        peer = node0.add_p2p_connection(P2PInterface(), supports_v2_p2p=True)
        assert_equal(node0.getpeerinfo()[-1]["transport_protocol_type"], "v2")
        node0.disconnect_p2ps()

        self.log.info("Inbound v1 (unencrypted) peer is refused")
        with node0.assert_debug_log(["refusing unencrypted v1 peer"]):
            peer = node0.add_p2p_connection(P2PInterface(), wait_for_verack=False, supports_v2_p2p=False)
            peer.wait_for_disconnect()
        assert_equal(node0.getconnectioncount(), 0)

        self.log.info("An old node (v1 only) can't connect in")
        with node0.assert_debug_log(["refusing unencrypted v1 peer"], timeout=10):
            node1.addnode(f"127.0.0.1:{p2p_port(0)}", "onetry")
        self.wait_until(lambda: not self.peers_with(node0, node1) and not self.peers_with(node1, node0))

        self.log.info("Outbound to an old node (v1 only) fails, with no unencrypted retry")
        with node0.assert_debug_log([], unexpected_msgs=["retrying with v1 transport"]):
            node0.addnode(f"127.0.0.1:{p2p_port(1)}", "onetry", True)
            time.sleep(3)
        assert not self.peers_with(node0, node1)

        self.log.info("Outbound to a v2 node is encrypted, even when v1 is asked for")
        node0.addnode(f"127.0.0.1:{p2p_port(2)}", "onetry", False)
        self.wait_until(lambda: self.peers_with(node0, node2))
        assert_equal(self.peers_with(node0, node2)[0]["transport_protocol_type"], "v2")
        assert_equal(self.peers_with(node2, node0)[0]["transport_protocol_type"], "v2")

        self.log.info("A v1.0-style node (v2 with v1 fallback) connects in, encrypted")
        self.disconnect_nodes(0, 2)
        node2.addnode(f"127.0.0.1:{p2p_port(0)}", "onetry")
        self.wait_until(lambda: self.peers_with(node0, node2))
        assert_equal(self.peers_with(node0, node2)[0]["transport_protocol_type"], "v2")

        self.log.info("With -v2only=0 (the opt-out), v1 peers still work")
        self.connect_nodes(2, 1, peer_advertises_v2=False)
        assert_equal(self.peers_with(node2, node1)[0]["transport_protocol_type"], "v1")


if __name__ == '__main__':
    P2PAuraV2OnlyTest(__file__).main()
