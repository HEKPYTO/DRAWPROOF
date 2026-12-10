use std::collections::HashSet;
use std::path::Path;

use serde::Deserialize;

use crate::commitment::Commitment;
use crate::error::{Result, field};
use crate::files::{self, MAX_DOCUMENT_BYTES};
use crate::util;

/// Allowlist a signer owner configures for one signing window. This is
/// not caller authentication: anyone who can run the signer binary with
/// this file can request signing for a listed commitment.
pub struct CommitmentPolicy {
    allow_roots: HashSet<[u8; 32]>,
    allow_commitment_sha256: HashSet<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitmentPolicyFile {
    #[serde(default)]
    allow_roots: Option<Vec<String>>,
    #[serde(default)]
    allow_commitment_sha256: Option<Vec<String>>,
}

impl CommitmentPolicy {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = files::read_capped(path, MAX_DOCUMENT_BYTES, "commitment.policy")?;
        let file: CommitmentPolicyFile = serde_json::from_slice(&bytes)
            .map_err(|error| field("commitment.policy", format!("invalid JSON: {error}")))?;
        let allow_roots = validate_list(file.allow_roots, "commitment.policy.allow_roots")?;
        let allow_commitment_sha256 = validate_list(
            file.allow_commitment_sha256,
            "commitment.policy.allow_commitment_sha256",
        )?;
        if allow_roots.is_none() && allow_commitment_sha256.is_none() {
            return Err(field(
                "commitment.policy",
                "at least one of allow_roots or allow_commitment_sha256 is required",
            ));
        }
        Ok(Self {
            allow_roots: allow_roots.unwrap_or_default(),
            allow_commitment_sha256: allow_commitment_sha256.unwrap_or_default(),
        })
    }

    pub fn allows(&self, commitment: &Commitment) -> Result<bool> {
        let root = util::canonical::<32>(&commitment.root, "commitment.root")?;
        if self.allow_roots.contains(&root) {
            return Ok(true);
        }
        Ok(self.allow_commitment_sha256.contains(&commitment.sha256()?))
    }
}

fn validate_list(values: Option<Vec<String>>, path: &str) -> Result<Option<HashSet<[u8; 32]>>> {
    let Some(values) = values else {
        return Ok(None);
    };
    if values.is_empty() {
        return Err(field(path, "must not be empty when present"));
    }
    let mut entries = HashSet::new();
    for (position, value) in values.iter().enumerate() {
        let entry_path = format!("{path}[{position}]");
        let parsed = util::canonical::<32>(value, &entry_path)?;
        if !entries.insert(parsed) {
            return Err(field(
                path,
                format!("entry {position} duplicates an earlier entry"),
            ));
        }
    }
    Ok(Some(entries))
}
