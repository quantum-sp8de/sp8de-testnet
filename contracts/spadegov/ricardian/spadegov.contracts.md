<h1 class="contract">propose</h1>

Submit an on-chain SP8DE governance proposal (`STANDARD_PARAM`, `TREASURY_GRANT`, `VENDOR_CA`, or `CONSTITUTIONAL`).
Requires at least `50,000.0000 SPX` combined governance stake and/or active `qrandom.para` hardware generator bond, and locks staked `SPX` through `voting_ends_at`.

<h1 class="contract">castvote</h1>

Cast or update a stake-weighted ballot (`1 = YES`, `2 = NO`, `3 = ABSTAIN`) on `proposal_id`.
Extends the voter's unstaking lock (`locked_until_sec`) through the close of the proposal's voting window so tokens cannot be unstaked and transferred to vote twice.

<h1 class="contract">finalizeprop</h1>

Evaluate quorum (`5%` standard / `10%` constitutional) and supermajority (`60%` standard / `66.67%` constitutional) after `voting_ends_at` has elapsed, queuing passed proposals into a mandatory `48-hour` execution timelock prior to `eosio.msig` execution.
