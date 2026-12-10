use crate::error::{Error, Result, field};
use crate::util;

pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    util::sha256(&[&[0u8][..], data])
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    util::sha256(&[&[1u8][..], left, right])
}

pub fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => util::sha256(&[]),
        1 => leaves[0],
        len => {
            let split = split_point(len);
            node_hash(&root(&leaves[..split]), &root(&leaves[split..]))
        }
    }
}

fn index_error(index: usize, len: usize) -> Error {
    field(
        "merkle.index",
        format!("index {index} out of range for {len} leaves"),
    )
}

pub fn proof(leaves: &[[u8; 32]], index: usize) -> Result<Vec<[u8; 32]>> {
    if index >= leaves.len() {
        return Err(index_error(index, leaves.len()));
    }
    let mut out = Vec::new();
    collect_proof(leaves, index, &mut out);
    Ok(out)
}

pub fn levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().is_some_and(|level| level.len() > 1) {
        let current = levels.last().unwrap();
        let mut next = Vec::with_capacity(current.len() / 2 + current.len() % 2);
        let mut index = 0;
        while index < current.len() {
            if index + 1 < current.len() {
                next.push(node_hash(&current[index], &current[index + 1]));
            } else {
                next.push(current[index]);
            }
            index += 2;
        }
        levels.push(next);
    }
    levels
}

pub fn proof_from_levels(levels: &[Vec<[u8; 32]>], index: usize) -> Result<Vec<[u8; 32]>> {
    let first_len = levels.first().map_or(0, Vec::len);
    if index >= first_len {
        return Err(index_error(index, first_len));
    }
    let mut out = Vec::new();
    let mut idx = index;
    for level in levels.iter().take(levels.len().saturating_sub(1)) {
        if level.len() <= 1 {
            break;
        }
        if idx % 2 == 1 {
            out.push(level[idx - 1]);
        } else if idx + 1 < level.len() {
            out.push(level[idx + 1]);
        }
        idx /= 2;
    }
    Ok(out)
}

pub fn verify_inclusion(
    leaf: [u8; 32],
    index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root: [u8; 32],
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let mut computed = leaf;
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    for sibling in proof {
        if fn_ & 1 == 1 || fn_ == sn {
            computed = node_hash(sibling, &computed);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            computed = node_hash(&computed, sibling);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && computed == root
}

fn split_point(len: usize) -> usize {
    let mut split = 1;
    while split * 2 < len {
        split *= 2;
    }
    split
}

fn collect_proof(leaves: &[[u8; 32]], index: usize, out: &mut Vec<[u8; 32]>) {
    if leaves.len() <= 1 {
        return;
    }
    let split = split_point(leaves.len());
    if index < split {
        collect_proof(&leaves[..split], index, out);
        out.push(root(&leaves[split..]));
    } else {
        collect_proof(&leaves[split..], index - split, out);
        out.push(root(&leaves[..split]));
    }
}
