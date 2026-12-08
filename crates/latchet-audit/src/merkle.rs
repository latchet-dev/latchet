// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! RFC 6962 Merkle trees over the approval log entries.
//!
//! The tree is the one Certificate Transparency defines: a leaf is
//! `SHA-256(0x00 || payload)`, an internal node is
//! `SHA-256(0x01 || left || right)`, and the root of an empty tree is
//! `SHA-256("")`. Only the root and the consistency proof are needed here; the
//! log is append-only, so an inclusion proof has no use.

use ring::digest::{digest, SHA256};

use crate::error::LogError;

/// Length of every hash in the tree.
pub const HASH_LEN: usize = 32;
/// Prefix of a leaf hash input (RFC 6962 section 2.1).
pub const LEAF_PREFIX: u8 = 0x00;
/// Prefix of an internal node hash input (RFC 6962 section 2.1).
pub const NODE_PREFIX: u8 = 0x01;

/// The hash of one log entry.
pub fn leaf_hash(payload: &[u8]) -> [u8; HASH_LEN] {
    let mut input = Vec::with_capacity(1 + payload.len());
    input.push(LEAF_PREFIX);
    input.extend_from_slice(payload);
    hash(&input)
}

/// The hash of the concatenation of two child hashes.
pub fn node_hash(left: &[u8; HASH_LEN], right: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    let mut input = [0u8; 1 + 2 * HASH_LEN];
    input[0] = NODE_PREFIX;
    input[1..1 + HASH_LEN].copy_from_slice(left);
    input[1 + HASH_LEN..].copy_from_slice(right);
    hash(&input)
}

/// The root of the empty tree: `SHA-256("")`.
pub fn empty_root() -> [u8; HASH_LEN] {
    hash(&[])
}

/// The Merkle Tree Hash of an ordered list of leaf hashes.
pub fn root_hash(leaves: &[[u8; HASH_LEN]]) -> [u8; HASH_LEN] {
    let mut tree = MerkleAccumulator::new();
    for leaf in leaves {
        tree.push(*leaf);
    }
    tree.root()
}

/// An append-only tree that yields the same root as [root_hash].
///
/// It keeps one hash per completed perfect subtree, of strictly decreasing
/// size, so it holds at most one hash per bit of the leaf count. An append
/// merges only the subtrees it completes, and the root folds those few hashes
/// from the right; neither touches the earlier leaves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MerkleAccumulator {
    size: u64,
    subtrees: Vec<(u64, [u8; HASH_LEN])>,
}

impl MerkleAccumulator {
    /// The empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of leaves appended so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Appends one leaf hash.
    pub fn push(&mut self, leaf: [u8; HASH_LEN]) {
        self.size += 1;
        self.subtrees.push((1, leaf));
        while self.subtrees.len() >= 2 {
            let last = self.subtrees[self.subtrees.len() - 1];
            let previous = self.subtrees[self.subtrees.len() - 2];
            if last.0 != previous.0 {
                break;
            }
            self.subtrees.truncate(self.subtrees.len() - 2);
            self.subtrees
                .push((last.0 * 2, node_hash(&previous.1, &last.1)));
        }
    }

    /// The Merkle Tree Hash of every leaf appended so far.
    pub fn root(&self) -> [u8; HASH_LEN] {
        let mut subtrees = self.subtrees.iter().rev();
        let Some((_, last)) = subtrees.next() else {
            return empty_root();
        };
        subtrees.fold(*last, |right, (_, left)| node_hash(left, &right))
    }
}

/// The largest power of two strictly smaller than `n`, for `n >= 2`.
fn split_point(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut power = 1usize;
    while power * 2 < n {
        power *= 2;
    }
    power
}

/// The Merkle Tree Hash of `leaves[start..end]`.
fn range_root(leaves: &[[u8; HASH_LEN]], start: usize, end: usize) -> [u8; HASH_LEN] {
    root_hash(&leaves[start..end])
}

/// The RFC 6962 consistency proof `PROOF(m, D[n])`, with `0 < m < n`.
pub fn consistency_proof(
    leaves: &[[u8; HASH_LEN]],
    m: u64,
    n: u64,
) -> Result<Vec<[u8; HASH_LEN]>, LogError> {
    let m = usize::try_from(m).map_err(|_| LogError::ProofRange)?;
    let n = usize::try_from(n).map_err(|_| LogError::ProofRange)?;
    if m == 0 || m >= n || n > leaves.len() {
        return Err(LogError::ProofRange);
    }
    let mut proof = Vec::new();
    subproof(leaves, 0, m, n, true, &mut proof);
    Ok(proof)
}

fn subproof(
    leaves: &[[u8; HASH_LEN]],
    start: usize,
    m: usize,
    n: usize,
    known_root: bool,
    proof: &mut Vec<[u8; HASH_LEN]>,
) {
    if m == n {
        if !known_root {
            proof.push(range_root(leaves, start, start + m));
        }
        return;
    }
    let k = split_point(n);
    if m <= k {
        subproof(leaves, start, m, k, known_root, proof);
        proof.push(range_root(leaves, start + k, start + n));
    } else {
        subproof(leaves, start + k, m - k, n - k, false, proof);
        proof.push(range_root(leaves, start, start + k));
    }
}

/// Verifies an RFC 6962 consistency proof between two tree heads.
///
/// The algorithm is the one RFC 9162 section 2.1.4.2 gives; it is the same
/// verifier RFC 6962 defines because both describe the same tree.
pub fn verify_consistency(
    size1: u64,
    root1: &[u8; HASH_LEN],
    size2: u64,
    root2: &[u8; HASH_LEN],
    proof: &[[u8; HASH_LEN]],
) -> Result<(), LogError> {
    if size1 == 0 {
        // An empty tree is a prefix of every tree.
        return if proof.is_empty() {
            Ok(())
        } else {
            Err(LogError::Consistency)
        };
    }
    if size1 > size2 {
        return Err(LogError::Consistency);
    }
    if size1 == size2 {
        return if proof.is_empty() && root1 == root2 {
            Ok(())
        } else {
            Err(LogError::Consistency)
        };
    }
    if proof.is_empty() {
        return Err(LogError::Consistency);
    }
    // Step 2: a first tree whose size is a power of two has its root prepended.
    let mut path: Vec<[u8; HASH_LEN]> = Vec::with_capacity(proof.len() + 1);
    if size1.is_power_of_two() {
        path.push(*root1);
    }
    path.extend_from_slice(proof);

    let mut fn_value = size1 - 1;
    let mut sn_value = size2 - 1;
    while fn_value & 1 == 1 {
        fn_value >>= 1;
        sn_value >>= 1;
    }
    let mut first = path[0];
    let mut second = path[0];
    for value in path.iter().skip(1) {
        if sn_value == 0 {
            return Err(LogError::Consistency);
        }
        if fn_value & 1 == 1 || fn_value == sn_value {
            first = node_hash(value, &first);
            second = node_hash(value, &second);
            if fn_value & 1 == 0 {
                while fn_value & 1 == 0 && fn_value != 0 {
                    fn_value >>= 1;
                    sn_value >>= 1;
                }
            }
        } else {
            second = node_hash(&second, value);
        }
        fn_value >>= 1;
        sn_value >>= 1;
    }
    if sn_value != 0 || &first != root1 || &second != root2 {
        return Err(LogError::Consistency);
    }
    Ok(())
}

fn hash(input: &[u8]) -> [u8; HASH_LEN] {
    let digest = digest(&SHA256, input);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(digest.as_ref());
    out
}
