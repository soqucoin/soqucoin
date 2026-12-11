Soqucoin Core 2.7.1
===================

Not released. This file collects the notes of the changes merged for it.

Relay at the height of witness version 6
----------------------------------------

From the tip whose next block is at the height of witness version 6 (block
131,000 on mainnet), a node on 2.7.0 refuses a spend of a version 6 output that
fails the version's rules and scores the peer that sent it, which disconnects
the peer and bans its address for 24 hours. A node on an earlier release runs
no rule of the version and relays such a spend, so it would be cut off from
upgraded nodes. A node on 2.7.1 refuses the spend with the same reason and no
score, as below the height, wherever the version's height is above 0; where the
height is 0 the score is unchanged. A peer that relays a block holding such a
spend is still scored. The node never relays the refused spend, from a
whitelisted peer included. No consensus rule changes.
