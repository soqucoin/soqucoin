#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The lines a node writes for a message it refuses with no score are in the net category.

Two nodes share a chain. Node 0 runs with default logging and node 1 with
-debug=net. One peer on each sends the same messages, one at a time. The node
refuses or ignores each of them, adds no score and keeps the peer connected.
The line it writes for the message must be absent from node 0's debug.log and
present once in node 1's.

The messages:
  - a header whose command field is invalid;
  - a header whose checksum does not match;
  - a ping with no payload, which is shorter than its parser reads;
  - an inv whose count is above the size limit;
  - an inv whose count is outside its shortest form;
  - a getblocktxn with an index above 65,535, a parse failure the handler
    does not name: it draws the same line as the two before it, and the
    printer for unexpected exceptions writes nothing;
  - a getblocktxn for a block the node does not hold;
  - a getdata for a block off the main chain of which the node holds only the
    header, so it will not serve it;
  - a headers message with a header timed at the median of its parent, which
    is refused with a score of 0;
  - a compact block with the same header.

Two of these lines are also written for a refusal that scores. A header whose
proof of work fails is refused with a score of 50, in a headers message and
in a compact block, each from a peer of its own. Its line must be present
once in both logs.

Every check runs before the test fails, so one run names each line that is in
the wrong place.
"""

import struct

from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import (
    CBlockHeader,
    CInv,
    NetworkThread,
    NodeConn,
    P2PHeaderAndShortIDs,
    SingleNodeConnCB,
    mininode_lock,
    msg_cmpctblock,
    msg_getdata,
    msg_headers,
    ser_uint256,
    sha256,
    uint256_from_compact,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    connect_nodes,
    log_filename,
    p2p_port,
    start_nodes,
    sync_blocks,
)


def framed(magic, command, payload, checksum=None):
    """One message as it goes on the wire."""
    if checksum is None:
        checksum = sha256(sha256(payload))[:4]
    return magic + command + b"\x00" * (12 - len(command)) + struct.pack("<I", len(payload)) + checksum + payload


class UnscoredLogLinesTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [[], ["-debug=net"]])
        connect_nodes(self.nodes[0], 1)
        self.is_network_split = False

    def log_text(self, i):
        with open(log_filename(self.options.tmpdir, i, "debug.log"), encoding="utf-8") as f:
            return f.read()

    def send_raw(self, i, raw, k=0):
        """Sends the bytes to node i from its peer k and returns what its log gained."""
        before = len(self.log_text(i))
        with mininode_lock:
            self.conns[k][i].sendbuf += raw
        assert self.peers[k][i].sync_with_ping()
        return self.log_text(i)[before:]

    def run_test(self):
        node = self.nodes[0]
        node.generate(3)
        sync_blocks(self.nodes)

        # Three peers on each node. Peer 0 sends the messages with no score.
        # Peers 1 and 2 send one scored message each: two scores of 50 would
        # drop a peer.
        self.peers = [[SingleNodeConnCB() for i in range(2)] for k in range(3)]
        self.conns = [[NodeConn('127.0.0.1', p2p_port(i), self.nodes[i], self.peers[k][i]) for i in range(2)]
                      for k in range(3)]
        for k in range(3):
            for i in range(2):
                self.peers[k][i].add_connection(self.conns[k][i])
        NetworkThread().start()
        for pair in self.peers:
            for peer in pair:
                peer.wait_for_verack()
        magic = self.conns[0][0].MAGIC_BYTES["regtest"]

        # A rival of the tip on its parent: the nodes take its header, which
        # carries the tip's work, and never its body. A side header below
        # the tip's work is not stored.
        parent = node.getblockhash(2)
        fork = create_block(int(parent, 16), create_coinbase(3), node.getblock(parent)["time"] + 1)
        fork.solve()
        fork_header = msg_headers()
        fork_header.headers = [CBlockHeader(fork)]
        for peer in self.peers[0]:
            peer.send_message(fork_header)
            assert peer.sync_with_ping()
        getdata = msg_getdata()
        getdata.inv = [CInv(2, fork.sha256)]

        # A block on the tip timed at the median of the eleven before it.
        tip = node.getblock(node.getbestblockhash())
        early = create_block(int(tip["hash"], 16), create_coinbase(4), tip["mediantime"])
        early.solve()
        early_header = msg_headers()
        early_header.headers = [CBlockHeader(early)]
        compact = P2PHeaderAndShortIDs()
        compact.header = CBlockHeader(early)

        # A block on the tip whose proof of work fails.
        unsolved = create_block(int(tip["hash"], 16), create_coinbase(4), tip["time"] + 1)
        unsolved.rehash()
        while unsolved.scrypt256 <= uint256_from_compact(unsolved.nBits):
            unsolved.nNonce += 1
            unsolved.rehash()
        unsolved_header = msg_headers()
        unsolved_header.headers = [CBlockHeader(unsolved)]
        unsolved_compact = P2PHeaderAndShortIDs()
        unsolved_compact.header = CBlockHeader(unsolved)

        # (the message, the lines the node writes for it)
        cases = [
            (framed(magic, b"\x01", b""),
             ["PROCESSMESSAGE: ERRORS IN HEADER"]),
            (framed(magic, b"ping", b"", checksum=b"\x00\x00\x00\x00"),
             ["ProcessMessages(ping, 0 bytes): CHECKSUM ERROR"]),
            (framed(magic, b"ping", b""),
             ["normally caused by a message being shorter than its stated length",
              "ProcessMessages(ping, 0 bytes) FAILED peer="]),
            (framed(magic, b"inv", b"\xfe\x00\x00\x00\x03"),
             ["ProcessMessages(inv, 5 bytes): Exception 'ReadCompactSize(): size too large"]),
            (framed(magic, b"inv", b"\xfd\x01\x00"),
             ["ProcessMessages(inv, 3 bytes): Exception 'non-canonical ReadCompactSize()"]),
            (framed(magic, b"getblocktxn", ser_uint256(1) + b"\x01" + b"\xfe\x00\x00\x01\x00"),
             ["ProcessMessages(getblocktxn, 38 bytes): Exception 'index overflowed 16 bits"]),
            (framed(magic, b"getblocktxn", ser_uint256(1) + b"\x00"),
             ["sent us a getblocktxn for a block we don't have"]),
            (framed(magic, b"getdata", getdata.serialize()),
             ["for old block that isn't in the main chain"]),
            (framed(magic, b"headers", early_header.serialize()),
             ["ERROR: invalid header received"]),
            (framed(magic, b"cmpctblock", msg_cmpctblock(compact).serialize()),
             ["sent us invalid header via cmpctblock"]),
        ]

        written_by_default = []
        missing_with_net = []
        for raw, lines in cases:
            default_log = self.send_raw(0, raw)
            net_log = self.send_raw(1, raw)
            for line in lines:
                if default_log.count(line) != 0:
                    written_by_default.append(line)
                if net_log.count(line) != 1:
                    missing_with_net.append(line)

        # None of these messages added a score.
        unscored = [[peer["banscore"] for peer in self.nodes[i].getpeerinfo()] for i in range(2)]

        # (the peer, the message, the line the node writes for its scored refusal)
        scored_cases = [
            (1, framed(magic, b"headers", unsolved_header.serialize()),
             "ERROR: invalid header received"),
            (2, framed(magic, b"cmpctblock", msg_cmpctblock(unsolved_compact).serialize()),
             "sent us invalid header via cmpctblock"),
        ]
        scored_line_counts = []
        for k, raw, line in scored_cases:
            scored_line_counts.append([self.send_raw(i, raw, k).count(line) for i in range(2)])
        scored = [sorted(peer["banscore"] for peer in self.nodes[i].getpeerinfo()) for i in range(2)]

        # The printer for unexpected exceptions wrote to neither log.
        assert_equal([self.log_text(i).count("EXCEPTION:") for i in range(2)], [0, 0])
        assert_equal(written_by_default, [])
        assert_equal(missing_with_net, [])
        assert_equal(unscored, [[0, 0, 0, 0], [0, 0, 0, 0]])
        assert_equal(scored, [[0, 0, 50, 50], [0, 0, 50, 50]])
        assert_equal(scored_line_counts, [[1, 1], [1, 1]])

        for pair in self.conns:
            for conn in pair:
                conn.disconnect_node()


if __name__ == '__main__':
    UnscoredLogLinesTest().main()
