use core::ops::RangeBounds;

use alloc::sync::Arc;
use bitcoin::BlockHash;

use crate::BlockId;

// The skip pointers below are a backport of bitcoindevkit/bdk#2048 ("feat(core): add skiplist to
// CheckPoint for faster traversal", merged to bdk master on 2026-05-15, not in a 0.6 release) to
// the non-generic `CheckPoint` of bdk_core 0.6.4. `skip_index`, `ancestor_by_index` and
// `walk_to_floor` are that PR's functions without the type parameter. Only `get`, `range` and
// `floor_at` use them; the PR's public `index`/`skip` accessors and iterator shortcuts are left
// out.

/// Returns the checkpoint index that index `i` should hold a skip pointer to.
///
/// Mirrors Bitcoin Core's `GetSkipHeight` (operating on checkpoint indices rather than block
/// heights, so sparse chains work). The chosen targets give skip distances that grow
/// exponentially as you walk back, yielding `O(log n)` traversal.
///
/// For `i < 2` returns `0` — `prev` already covers those distances trivially.
fn skip_index(i: u32) -> u32 {
    // Clears the lowest set bit of `n`. This is what unlocks the exponential skip range:
    // each call strips one trailing 1-bit, so the result lands at a power-of-two-aligned
    // index below `n`.
    fn invert_lowest_one(n: u32) -> u32 {
        // Wrapping sub so that `invert_lowest_one(0) == 0` (matches Bitcoin Core's signed-int
        // `n & (n-1)` semantics). The odd-i branch below relies on `invert_lowest_one(0) == 0`
        // when `i == 3`.
        n & n.wrapping_sub(1)
    }
    if i < 2 {
        return 0;
    }
    if i & 1 == 0 {
        return invert_lowest_one(i);
    }
    invert_lowest_one(invert_lowest_one(i - 1)) + 1
}

/// Walks back from `start` to the ancestor at `target` index, riding skip pointers in `O(log n)`.
///
/// Equivalent to Bitcoin Core's `CBlockIndex::GetAncestor`.
fn ancestor_by_index(start: &Arc<CPInner>, target: u32) -> Arc<CPInner> {
    debug_assert!(target <= start.index);
    let mut curr = start.clone();
    while curr.index > target {
        let skip_i = skip_index(curr.index);
        let skip_i_prev = skip_index(curr.index.saturating_sub(1));

        // Prev's skip is "strictly better" when it lands more than 2 indices below current's
        // skip AND still reaches `target`. In that case we'd rather take one step back via
        // `prev` and ride its longer skip next iteration.
        let prev_skip_strictly_better =
            skip_i > skip_i_prev.saturating_add(2) && skip_i_prev >= target;
        let use_skip = curr.skip.is_some()
            && (skip_i == target || (skip_i > target && !prev_skip_strictly_better));

        curr = if use_skip {
            curr.skip.clone().expect("checked above")
        } else {
            curr.prev
                .clone()
                .expect("walking toward smaller target requires prev")
        };
    }

    curr
}

/// Walks back from `current` to the highest checkpoint at or below `target_height`.
///
/// Internally rides skip pointers using Bitcoin Core's `GetAncestor` skip-vs-prev heuristic,
/// adapted to operate on heights so it works on sparse checkpoint chains.
///
/// Returns `None` only when the chain's base is itself above `target_height` (no ancestor exists
/// at or below the target).
fn walk_to_floor(current: &CheckPoint, target_height: u32) -> Option<CheckPoint> {
    let mut curr = current.clone();
    while curr.height() > target_height {
        let skip = curr.skip();
        let take_skip = match &skip {
            Some(skip_cp) if skip_cp.height() < target_height => false,
            Some(skip_cp) if skip_cp.height() == target_height => true,
            // Skip lands above target. Prefer prev's skip if it's a strictly bigger jump (lands
            // more than 2 heights lower than current's skip) that still reaches target.
            Some(skip_cp) => match curr.prev().and_then(|p| p.skip()) {
                Some(prev_skip_cp) => {
                    let prev_skip_h = prev_skip_cp.height();
                    let skip_gap = skip_cp.height().saturating_sub(prev_skip_h);
                    !(skip_gap > 2 && prev_skip_h >= target_height)
                }
                None => true,
            },
            None => false,
        };
        curr = if take_skip { skip? } else { curr.prev()? };
    }
    Some(curr)
}

/// A checkpoint is a node of a reference-counted linked list of [`BlockId`]s.
///
/// Checkpoints are cheaply cloneable and are useful to find the agreement point between two sparse
/// block chains.
#[derive(Debug, Clone)]
pub struct CheckPoint(Arc<CPInner>);

/// The internal contents of [`CheckPoint`].
#[derive(Clone)]
struct CPInner {
    /// Block id (hash and height).
    block: BlockId,
    /// Previous checkpoint (if any).
    prev: Option<Arc<CPInner>>,
    /// Skip pointer for fast traversals.
    skip: Option<Arc<CPInner>>,
    /// Index of this checkpoint (number of checkpoints from the first).
    index: u32,
}

/// Prints what the derived impl printed before the skip pointer was added. Following `skip` as
/// well as `prev` would print every ancestor many times over.
impl core::fmt::Debug for CPInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CPInner")
            .field("block", &self.block)
            .field("prev", &self.prev)
            .finish()
    }
}

/// When a `CPInner` is dropped we need to go back down the chain and manually remove any
/// no-longer referenced checkpoints. Letting the default rust dropping mechanism handle this
/// leads to recursive logic and stack overflows
///
/// https://github.com/bitcoindevkit/bdk/issues/1634
impl Drop for CPInner {
    fn drop(&mut self) {
        // Take out `prev` so its `drop` won't be called when this drop is finished
        let mut current = self.prev.take();
        while let Some(arc_node) = current {
            // Get rid of the Arc around `prev` if we're the only one holding a ref
            // So the `drop` on it won't be called when the `Arc` is dropped.
            //
            // FIXME: When MSRV > 1.70.0 this should use Arc::into_inner which actually guarantees
            // that no recursive drop calls can happen even with multiple threads.
            match Arc::try_unwrap(arc_node).ok() {
                Some(mut node) => {
                    // `node` is forgotten below, so its skip pointer must be released here.
                    // Its target is still held by the chain behind `node`, so this never
                    // recurses.
                    node.skip.take();
                    // Keep going backwards
                    current = node.prev.take();
                    // Don't call `drop` on `CPInner` since that risks it becoming recursive.
                    core::mem::forget(node);
                }
                None => break,
            }
        }
    }
}

impl PartialEq for CheckPoint {
    fn eq(&self, other: &Self) -> bool {
        let self_cps = self.iter().map(|cp| cp.block_id());
        let other_cps = other.iter().map(|cp| cp.block_id());
        self_cps.eq(other_cps)
    }
}

impl CheckPoint {
    /// Construct a new base block at the front of a linked list.
    pub fn new(block: BlockId) -> Self {
        Self(Arc::new(CPInner {
            block,
            prev: None,
            skip: None,
            index: 0,
        }))
    }

    /// Construct a checkpoint from a list of [`BlockId`]s in ascending height order.
    ///
    /// # Errors
    ///
    /// This method will error if any of the follow occurs:
    ///
    /// - The `blocks` iterator is empty, in which case, the error will be `None`.
    /// - The `blocks` iterator is not in ascending height order.
    /// - The `blocks` iterator contains multiple [`BlockId`]s of the same height.
    ///
    /// The error type is the last successful checkpoint constructed (if any).
    pub fn from_block_ids(
        block_ids: impl IntoIterator<Item = BlockId>,
    ) -> Result<Self, Option<Self>> {
        let mut blocks = block_ids.into_iter();
        let mut acc = CheckPoint::new(blocks.next().ok_or(None)?);
        for id in blocks {
            acc = acc.push(id).map_err(Some)?;
        }
        Ok(acc)
    }

    /// Construct a checkpoint from the given `header` and block `height`.
    ///
    /// If `header` is of the genesis block, the checkpoint won't have a [`prev`] node. Otherwise,
    /// we return a checkpoint linked with the previous block.
    ///
    /// [`prev`]: CheckPoint::prev
    pub fn from_header(header: &bitcoin::block::Header, height: u32) -> Self {
        let hash = header.block_hash();
        let this_block_id = BlockId { height, hash };

        let prev_height = match height.checked_sub(1) {
            Some(h) => h,
            None => return Self::new(this_block_id),
        };

        let prev_block_id = BlockId {
            height: prev_height,
            hash: header.prev_blockhash,
        };

        CheckPoint::new(prev_block_id)
            .push(this_block_id)
            .expect("must construct checkpoint")
    }

    /// Puts another checkpoint onto the linked list representing the blockchain.
    ///
    /// Returns an `Err(self)` if the block you are pushing on is not at a greater height that the
    /// one you are pushing on to.
    pub fn push(self, block: BlockId) -> Result<Self, Self> {
        if self.height() < block.height {
            let index = self.0.index + 1;
            // Wire the skip pointer to the ancestor at skip_index(index). This is what makes
            // traversal O(log n): each checkpoint carries one skip Arc to a deterministically
            // chosen ancestor, and the chosen distances grow exponentially as you walk back.
            let skip = Some(ancestor_by_index(&self.0, skip_index(index)));
            Ok(Self(Arc::new(CPInner {
                block,
                prev: Some(self.0),
                skip,
                index,
            })))
        } else {
            Err(self)
        }
    }

    /// Extends the checkpoint linked list by a iterator of block ids.
    ///
    /// Returns an `Err(self)` if there is block which does not have a greater height than the
    /// previous one.
    pub fn extend(self, blocks: impl IntoIterator<Item = BlockId>) -> Result<Self, Self> {
        let mut curr = self.clone();
        for block in blocks {
            curr = curr.push(block).map_err(|_| self.clone())?;
        }
        Ok(curr)
    }

    /// Get the [`BlockId`] of the checkpoint.
    pub fn block_id(&self) -> BlockId {
        self.0.block
    }

    /// Get the height of the checkpoint.
    pub fn height(&self) -> u32 {
        self.0.block.height
    }

    /// Get the block hash of the checkpoint.
    pub fn hash(&self) -> BlockHash {
        self.0.block.hash
    }

    /// Get the previous checkpoint in the chain
    pub fn prev(&self) -> Option<CheckPoint> {
        self.0.prev.clone().map(CheckPoint)
    }

    /// This checkpoint's skip ancestor, if one exists.
    fn skip(&self) -> Option<CheckPoint> {
        self.0.skip.clone().map(CheckPoint)
    }

    /// Iterate from this checkpoint in descending height.
    pub fn iter(&self) -> CheckPointIter {
        self.clone().into_iter()
    }

    /// Get checkpoint at `height`.
    ///
    /// Returns `None` if checkpoint at `height` does not exist`.
    pub fn get(&self, height: u32) -> Option<Self> {
        if self.height() < height {
            return None;
        }
        let floor = walk_to_floor(self, height)?;
        if floor.height() == height {
            Some(floor)
        } else {
            None
        }
    }

    /// Iterate checkpoints over a height range.
    ///
    /// Note that we always iterate checkpoints in reverse height order (iteration starts at tip
    /// height).
    pub fn range<R>(&self, range: R) -> impl Iterator<Item = CheckPoint>
    where
        R: RangeBounds<u32>,
    {
        let start_bound = range.start_bound().cloned();
        let end_bound = range.end_bound().cloned();

        // Find the highest checkpoint at or below the upper bound in `O(log n)`. For unbounded
        // upper, start at `self`; for an excluded `0`, the range is empty.
        let start = match end_bound {
            core::ops::Bound::Included(b) => walk_to_floor(self, b),
            core::ops::Bound::Excluded(b) => b.checked_sub(1).and_then(|b| walk_to_floor(self, b)),
            core::ops::Bound::Unbounded => Some(self.clone()),
        };

        start
            .into_iter()
            .flat_map(IntoIterator::into_iter)
            .take_while(move |cp| match start_bound {
                core::ops::Bound::Included(inc_bound) => cp.height() >= inc_bound,
                core::ops::Bound::Excluded(exc_bound) => cp.height() > exc_bound,
                core::ops::Bound::Unbounded => true,
            })
    }

    /// Returns the checkpoint at `height` if one exists, otherwise the nearest checkpoint at a
    /// lower height.
    ///
    /// This is equivalent to taking the "floor" of `height` over this checkpoint chain.
    ///
    /// Returns `None` if no checkpoint exists at or below the given height.
    pub fn floor_at(&self, height: u32) -> Option<Self> {
        self.range(..=height).next()
    }

    /// Returns the checkpoint located a number of heights below this one.
    ///
    /// This is a convenience wrapper for [`CheckPoint::floor_at`], subtracting `to_subtract` from
    /// the current height.
    ///
    /// - If a checkpoint exists exactly `offset` heights below, it is returned.
    /// - Otherwise, the nearest checkpoint *below that target height* is returned.
    ///
    /// Returns `None` if `to_subtract` is greater than the current height, or if there is no
    /// checkpoint at or below the target height.
    pub fn floor_below(&self, offset: u32) -> Option<Self> {
        self.floor_at(self.height().checked_sub(offset)?)
    }

    /// Inserts `block_id` at its height within the chain.
    ///
    /// The effect of `insert` depends on whether a height already exists. If it doesn't the
    /// `block_id` we inserted and all pre-existing blocks higher than it will be re-inserted after
    /// it. If the height already existed and has a conflicting block hash then it will be purged
    /// along with all block following it. The returned chain will have a tip of the `block_id`
    /// passed in. Of course, if the `block_id` was already present then this just returns `self`.
    ///
    /// # Panics
    ///
    /// This panics if called with a genesis block that differs from that of `self`.
    #[must_use]
    pub fn insert(self, block_id: BlockId) -> Self {
        let mut cp = self.clone();
        let mut tail = vec![];
        let base = loop {
            if cp.height() == block_id.height {
                if cp.hash() == block_id.hash {
                    return self;
                }
                assert_ne!(cp.height(), 0, "cannot replace genesis block");
                // if we have a conflict we just return the inserted block because the tail is by
                // implication invalid.
                tail = vec![];
                break cp.prev().expect("can't be called on genesis block");
            }

            if cp.height() < block_id.height {
                break cp;
            }

            tail.push(cp.block_id());
            cp = cp.prev().expect("will break before genesis block");
        };

        base.extend(core::iter::once(block_id).chain(tail.into_iter().rev()))
            .expect("tail is in order")
    }

    /// This method tests for `self` and `other` to have equal internal pointers.
    pub fn eq_ptr(&self, other: &Self) -> bool {
        Arc::as_ptr(&self.0) == Arc::as_ptr(&other.0)
    }
}

/// Iterates over checkpoints backwards.
pub struct CheckPointIter {
    current: Option<Arc<CPInner>>,
}

impl Iterator for CheckPointIter {
    type Item = CheckPoint;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.current.clone()?;
        self.current.clone_from(&current.prev);
        Some(CheckPoint(current))
    }
}

impl IntoIterator for CheckPoint {
    type Item = CheckPoint;
    type IntoIter = CheckPointIter;

    fn into_iter(self) -> Self::IntoIter {
        CheckPointIter {
            current: Some(self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use bitcoin::hashes::Hash;

    fn block(height: u32, tag: u32) -> BlockId {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&height.to_be_bytes());
        bytes[4..].copy_from_slice(&tag.to_be_bytes());
        BlockId {
            height,
            hash: Hash::hash(&bytes),
        }
    }

    /// Small deterministic generator, so the tests need no extra dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u32) -> u32 {
            (self.next() % n as u64) as u32
        }
    }

    /// `get` as bdk_core 0.6.4 computed it: walk back from the tip one checkpoint at a time.
    fn linear_get(cp: &CheckPoint, height: u32) -> Option<BlockId> {
        cp.iter()
            .skip_while(|c| c.height() > height)
            .take_while(|c| c.height() >= height)
            .next()
            .map(|c| c.block_id())
    }

    /// `range` as bdk_core 0.6.4 computed it.
    fn linear_range(cp: &CheckPoint, range: impl RangeBounds<u32>) -> Vec<BlockId> {
        let start_bound = range.start_bound().cloned();
        let end_bound = range.end_bound().cloned();
        cp.iter()
            .skip_while(move |cp| match end_bound {
                core::ops::Bound::Included(inc_bound) => cp.height() > inc_bound,
                core::ops::Bound::Excluded(exc_bound) => cp.height() >= exc_bound,
                core::ops::Bound::Unbounded => false,
            })
            .take_while(move |cp| match start_bound {
                core::ops::Bound::Included(inc_bound) => cp.height() >= inc_bound,
                core::ops::Bound::Excluded(exc_bound) => cp.height() > exc_bound,
                core::ops::Bound::Unbounded => true,
            })
            .map(|c| c.block_id())
            .collect()
    }

    fn ids(it: impl Iterator<Item = CheckPoint>) -> Vec<BlockId> {
        it.map(|c| c.block_id()).collect()
    }

    /// Every lookup on `cp` must answer what the linear walk answers.
    fn assert_matches_linear(cp: &CheckPoint, rng: &mut Rng) {
        let top = cp.height() + 3;
        // The index of every node is its distance from the first one, and its skip pointer
        // leads to the node the formula names.
        let nodes = cp.iter().collect::<Vec<_>>();
        for (i, node) in nodes.iter().rev().enumerate() {
            assert_eq!(node.0.index, i as u32);
            match &node.0.skip {
                Some(skip) => assert_eq!(skip.index, skip_index(i as u32)),
                None => assert_eq!(i, 0),
            }
        }
        for height in 0..=top {
            assert_eq!(cp.get(height).map(|c| c.block_id()), linear_get(cp, height));
            assert_eq!(
                cp.floor_at(height).map(|c| c.block_id()),
                linear_range(cp, ..=height).first().copied(),
            );
            assert_eq!(ids(cp.range(height..)), linear_range(cp, height..));
            assert_eq!(ids(cp.range(..height)), linear_range(cp, ..height));
            assert_eq!(ids(cp.range(..=height)), linear_range(cp, ..=height));
        }
        for _ in 0..200 {
            let a = rng.below(top + 1);
            let b = rng.below(top + 1);
            assert_eq!(ids(cp.range(a..b)), linear_range(cp, a..b));
            assert_eq!(ids(cp.range(a..=b)), linear_range(cp, a..=b));
            let excl = (core::ops::Bound::Excluded(a), core::ops::Bound::Included(b));
            assert_eq!(ids(cp.range(excl)), linear_range(cp, excl));
            // A lookup from a checkpoint in the middle of the chain, as
            // `LocalChain::is_block_in_chain` does.
            if let Some(mid) = cp.get(a) {
                assert_eq!(mid.get(b).map(|c| c.block_id()), linear_get(&mid, b));
                assert_eq!(
                    mid.floor_below(b).map(|c| c.block_id()),
                    a.checked_sub(b)
                        .and_then(|h| linear_range(&mid, ..=h).first().copied()),
                );
            }
        }
        assert_eq!(ids(cp.range(..)), linear_range(cp, ..));
    }

    #[test]
    fn skip_index_formula_table() {
        // skip_index(i) for i in 0..=32, matching Bitcoin Core's GetSkipHeight.
        let expected: [u32; 33] = [
            0, 0, 0, 1, 0, 1, 4, 1, 0, 1, 8, 1, 8, 1, 12, 9, 0, 1, 16, 1, 16, 1, 20, 17, 16, 1, 24,
            17, 24, 17, 28, 25, 0,
        ];
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(skip_index(i as u32), *want, "skip_index({i})");
        }
        for i in 2..100_000u32 {
            assert!(skip_index(i) < i);
        }
    }

    #[test]
    fn lookups_match_the_linear_walk() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..60u32 {
            // Dense, sparse and very sparse chains, with and without a block at height 0.
            let max_gap = [1, 1, 2, 7, 40][(round % 5) as usize];
            let len = 1 + rng.below(400);
            let mut height = if round % 3 == 0 { 0 } else { rng.below(50) };
            let mut blocks = vec![block(height, 0)];
            for _ in 1..len {
                height += 1 + rng.below(max_gap);
                blocks.push(block(height, 0));
            }
            let cp = CheckPoint::from_block_ids(blocks.iter().copied()).expect("ascending");
            assert_matches_linear(&cp, &mut rng);

            // The same chain built by `push` and `extend` is the same chain.
            let mut pushed = CheckPoint::new(blocks[0]);
            for b in &blocks[1..blocks.len() / 2] {
                pushed = pushed.push(*b).expect("ascending");
            }
            let pushed = pushed
                .extend(blocks[(blocks.len() / 2).max(1)..].iter().copied())
                .expect("ascending");
            assert_eq!(pushed, cp);
            assert_matches_linear(&pushed, &mut rng);
        }
    }

    #[test]
    fn inserts_and_forks_match_the_linear_walk() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for _ in 0..40 {
            let len = 2 + rng.below(300);
            let mut height = 0;
            let mut blocks = vec![block(0, 0)];
            for _ in 1..len {
                height += 1 + rng.below(4);
                blocks.push(block(height, 0));
            }
            let original = CheckPoint::from_block_ids(blocks.iter().copied()).expect("ascending");
            let mut cp = original.clone();
            for step in 0..30u32 {
                let at = 1 + rng.below(height + 5);
                let before = cp.clone();
                // A block that is already there, a new height, or a different block at a
                // height that is there (which drops everything above it).
                let id = match (step % 3, cp.get(at)) {
                    (0, Some(existing)) => existing.block_id(),
                    (1, _) => block(at, 0),
                    _ => block(at, 1 + step),
                };
                let expected = {
                    let mut kept = before.iter().map(|c| c.block_id()).collect::<Vec<_>>();
                    kept.reverse();
                    match kept.iter().position(|b| b.height == id.height) {
                        Some(i) if kept[i] == id => {}
                        Some(i) => {
                            kept.truncate(i);
                            kept.push(id);
                        }
                        None => {
                            let i = kept.iter().position(|b| b.height > id.height);
                            kept.insert(i.unwrap_or(kept.len()), id);
                        }
                    }
                    kept
                };
                cp = cp.insert(id);
                let mut got = cp.iter().map(|c| c.block_id()).collect::<Vec<_>>();
                got.reverse();
                assert_eq!(got, expected);
                assert_matches_linear(&cp, &mut rng);
                // The chain it was built from is untouched.
                assert_matches_linear(&before, &mut rng);
            }
            assert_matches_linear(&original, &mut rng);
        }
    }

    /// The two upstream cases of `tests/test_checkpoint.rs`, which need `bdk_testenv` there.
    #[test]
    fn insert_existing_and_first_few_non_existent() {
        let blocks = [block(0, 0), block(1, 0), block(2, 0), block(3, 0)];
        for i in 0..blocks.len() {
            let chain = CheckPoint::from_block_ids(blocks[..=i].iter().copied()).expect("valid");
            for j in 0..=i {
                let existing = chain.get(j as u32).expect("exists").block_id();
                assert_eq!(chain.clone().insert(existing), chain);
            }
        }
        let chain = CheckPoint::from_block_ids([block(0, 0), block(1, 0)]).expect("valid");
        assert_eq!(chain.get(2), None);
        assert_eq!(chain.get(u32::MAX), None);
        let later = CheckPoint::new(block(5, 0));
        assert_eq!(later.get(4), None);
        assert_eq!(later.floor_at(4), None);
        assert_eq!(ids(later.range(..5)), vec![]);
        assert_eq!(ids(later.range(..0)), vec![]);
    }

    #[test]
    fn long_chain_drops_without_recursion_or_leak() {
        const CHAIN_LEN: u32 = 300_000;
        let mut cp = CheckPoint::new(block(0, 0));
        for height in 1..=CHAIN_LEN {
            cp = cp.push(block(height, 0)).expect("ascending");
        }
        assert_eq!(
            cp.get(CHAIN_LEN / 2).map(|c| c.height()),
            Some(CHAIN_LEN / 2)
        );

        let genesis = cp.get(0).expect("genesis exists");
        let middle = cp.get(123_457).expect("exists");
        let weak_genesis = Arc::downgrade(&genesis.0);
        let weak_middle = Arc::downgrade(&middle.0);
        let weak_tip = Arc::downgrade(&cp.0);

        // Expected strong references to genesis: `genesis`, the `prev` of index 1, and the skip
        // pointer of every index whose skip target is 0.
        let skips_to_genesis = (1..=CHAIN_LEN).filter(|&i| skip_index(i) == 0).count();
        assert_eq!(Arc::strong_count(&genesis.0), 2 + skips_to_genesis);

        // A second chain that shares everything up to `middle`.
        let mut fork = middle.clone();
        for height in 123_458..200_000 {
            fork = fork.push(block(height, 1)).expect("ascending");
        }
        let weak_fork = Arc::downgrade(&fork.0);
        assert_eq!(
            fork.get(150_000).map(|c| c.block_id()),
            Some(block(150_000, 1))
        );
        assert_eq!(
            fork.get(100_000).map(|c| c.block_id()),
            Some(block(100_000, 0))
        );
        assert_eq!(
            cp.get(150_000).map(|c| c.block_id()),
            Some(block(150_000, 0))
        );

        drop(cp);
        assert!(weak_tip.upgrade().is_none(), "the tip is freed");
        assert!(
            weak_middle.upgrade().is_some(),
            "`middle` and `fork` still hold the shared part"
        );
        drop(middle);
        assert!(
            weak_middle.upgrade().is_some(),
            "`fork` still holds the shared part"
        );
        drop(fork);
        assert!(weak_fork.upgrade().is_none());
        assert!(
            weak_middle.upgrade().is_none(),
            "the shared part is freed with its last chain"
        );
        assert_eq!(Arc::strong_count(&genesis.0), 1, "only `genesis` is left");
        drop(genesis);
        assert!(weak_genesis.upgrade().is_none(), "nothing leaks");
    }

    #[test]
    fn debug_output_stays_linear() {
        let mut cp = CheckPoint::new(block(0, 0));
        for height in 1..=64 {
            cp = cp.push(block(height, 0)).expect("ascending");
        }
        let out = format!("{:?}", cp);
        assert_eq!(out.matches("CPInner").count(), 65);
        assert!(!out.contains("skip"));
        assert!(!out.contains("index"));
    }
}
