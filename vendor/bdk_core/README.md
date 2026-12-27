# BDK Core

This crate is a collection of core structures used by the bdk_chain, bdk_wallet, and bdk chain data source crates.

## This copy

bdk_core 0.6.4 as published on crates.io (bdk commit 5dc6e959), with one change:
`src/checkpoint.rs` carries the skip pointers of
[bitcoindevkit/bdk#2048](https://github.com/bitcoindevkit/bdk/pull/2048), so `CheckPoint::get`,
`range` and `floor_at` take a logarithmic number of steps where they walked back from the tip.
`CheckPoint`'s `Debug` output is kept as it was.

`tests/` is left out because it needs `bdk_testenv`. Its checkpoint cases are unit tests in
`src/checkpoint.rs`, next to tests that compare every lookup with the walk. Run them with
`cargo test -p bdk_core --lib`.

Drop this copy, and the `[patch.crates-io]` entry that selects it, once a bdk_core release that
bdk_wallet accepts has the skip pointers.
