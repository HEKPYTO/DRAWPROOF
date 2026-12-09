use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{Result, field};
use crate::util;

pub const GENESIS_DOMAIN: &str = "drawproof/v2/log-genesis";
pub const ENTRY_DOMAIN: &str = "drawproof/v2/log-entry";
pub const HEAD_DOMAIN: &str = "drawproof/v2/log-head";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub server: String,
    pub index: u64,
    pub signed_at_round: u64,
    pub commitment_sha256: String,
    pub prev_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogHead {
    pub len: u64,
    pub head_hash: String,
    pub signature: String,
}

pub fn genesis_hash(server: &str, public_key: &[u8; 32]) -> Result<[u8; 32]> {
    util::validate_name(server, "log.server")?;
    let text = format!(
        "{GENESIS_DOMAIN}\nserver={server}\npublic_key={}",
        hex::encode(public_key)
    );
    Ok(util::sha256(&[text.as_bytes()]))
}

pub fn entry_hash(entry: &LogEntry) -> Result<[u8; 32]> {
    validate_entry(entry, "log.entry")?;
    let text = format!(
        "{ENTRY_DOMAIN}\nserver={}\nindex={}\nsigned_at_round={}\ncommitment_sha256={}\nprev_hash={}",
        entry.server, entry.index, entry.signed_at_round, entry.commitment_sha256, entry.prev_hash
    );
    Ok(util::sha256(&[text.as_bytes()]))
}

pub fn head_message(server: &str, len: u64, head_hash: &[u8; 32]) -> Result<Vec<u8>> {
    util::validate_name(server, "log.server")?;
    Ok(format!(
        "{HEAD_DOMAIN}\nserver={server}\nlen={len}\nhead_hash={}",
        hex::encode(head_hash)
    )
    .into_bytes())
}

pub fn sign_head(
    key: &SigningKey,
    server: &str,
    len: u64,
    head_hash: &[u8; 32],
) -> Result<LogHead> {
    let message = head_message(server, len, head_hash)?;
    let signature = key.sign(&message);
    Ok(LogHead {
        len,
        head_hash: hex::encode(head_hash),
        signature: hex::encode(signature.to_bytes()),
    })
}

pub fn verify_head(server: &str, public_key: &[u8; 32], head: &LogHead) -> Result<()> {
    let head_hash = util::canonical::<32>(&head.head_hash, "log.head.head_hash")?;
    let signature_bytes = util::canonical::<64>(&head.signature, "log.head.signature")?;
    verify_head_signature(server, public_key, head.len, &head_hash, &signature_bytes)
}

fn verify_head_signature(
    server: &str,
    public_key: &[u8; 32],
    len: u64,
    head_hash: &[u8; 32],
    signature_bytes: &[u8; 64],
) -> Result<()> {
    let key = VerifyingKey::from_bytes(public_key)
        .map_err(|error| field("log.head.signature", error.to_string()))?;
    let message = head_message(server, len, head_hash)?;
    let signature = Signature::from_bytes(signature_bytes);
    key.verify_strict(&message, &signature)
        .map_err(|error| field("log.head.signature", error.to_string()))
}

fn validate_entry(entry: &LogEntry, path: &str) -> Result<()> {
    util::validate_name(&entry.server, &format!("{path}.server"))?;
    if entry.signed_at_round == 0 {
        return Err(field(
            &format!("{path}.signed_at_round"),
            "must be positive",
        ));
    }
    util::canonical::<32>(
        &entry.commitment_sha256,
        &format!("{path}.commitment_sha256"),
    )?;
    util::canonical::<32>(&entry.prev_hash, &format!("{path}.prev_hash"))?;
    Ok(())
}

pub fn verify_snapshot(
    server: &str,
    public_key: &[u8; 32],
    signed_at_round: u64,
    commitment_sha256: &str,
    log_index: u64,
    log_prev_hash: &str,
    log_entry_hash: &str,
    head: &LogHead,
) -> Result<()> {
    util::validate_name(server, "receipt.server")?;
    if signed_at_round == 0 {
        return Err(field("receipt.signed_at_round", "must be positive"));
    }
    util::canonical::<32>(commitment_sha256, "receipt.commitment_sha256")?;
    util::canonical::<32>(log_prev_hash, "receipt.log_prev_hash")?;
    let claimed_entry = util::canonical::<32>(log_entry_hash, "receipt.log_entry_hash")?;
    let claimed_head = util::canonical::<32>(&head.head_hash, "receipt.log_head_hash")?;
    let signature_bytes = util::canonical::<64>(&head.signature, "receipt.log_head_signature")?;
    let expected_len = log_index
        .checked_add(1)
        .ok_or_else(|| field("receipt.log_head_len", "overflow"))?;
    if head.len != expected_len {
        return Err(field(
            "receipt.log_head_len",
            "does not match log_index + 1",
        ));
    }
    let entry = LogEntry {
        server: server.to_string(),
        index: log_index,
        signed_at_round,
        commitment_sha256: commitment_sha256.to_string(),
        prev_hash: log_prev_hash.to_string(),
    };
    if entry_hash(&entry)? != claimed_entry {
        return Err(field(
            "receipt.log_entry_hash",
            "does not match recomputed entry hash",
        ));
    }
    if claimed_head != claimed_entry {
        return Err(field(
            "receipt.log_head_hash",
            "does not match log_entry_hash",
        ));
    }
    let key = VerifyingKey::from_bytes(public_key)
        .map_err(|error| field("receipt.log_head_signature", error.to_string()))?;
    let message = head_message(server, head.len, &claimed_head)?;
    let signature = Signature::from_bytes(&signature_bytes);
    key.verify_strict(&message, &signature)
        .map_err(|error| field("receipt.log_head_signature", error.to_string()))
}

pub fn audit(
    entries: &[LogEntry],
    server: &str,
    public_key: &[u8; 32],
    head: Option<&LogHead>,
) -> Result<()> {
    util::validate_name(server, "log.server")?;
    let mut prev_expected = hex::encode(genesis_hash(server, public_key)?);
    for (position, entry) in entries.iter().enumerate() {
        let path = format!("log.entries[{position}]");
        if entry.index != position as u64 {
            return Err(field(
                &format!("{path}.index"),
                format!("expected {position}, got {}", entry.index),
            ));
        }
        if entry.prev_hash != prev_expected {
            let reason = if position == 0 {
                "does not match genesis hash"
            } else {
                "does not match previous entry hash"
            };
            return Err(field(&format!("{path}.prev_hash"), reason));
        }
        if entry.server != server {
            return Err(field(
                &format!("{path}.server"),
                "does not match expected server",
            ));
        }
        validate_entry(entry, &path)?;
        prev_expected = hex::encode(entry_hash(entry)?);
    }
    if let Some(head) = head {
        if head.len != entries.len() as u64 {
            return Err(field(
                "log.head.len",
                format!("expected {}, got {}", entries.len(), head.len),
            ));
        }
        if head.head_hash != prev_expected {
            return Err(field(
                "log.head.head_hash",
                "does not match final entry hash",
            ));
        }
        verify_head(server, public_key, head)?;
    }
    Ok(())
}
