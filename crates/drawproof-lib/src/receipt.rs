use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::commitment::Commitment;
use crate::error::{Result, field};
use crate::log::{self, LogEntry, LogHead};
use crate::util;

const RECEIPT_DOMAIN: &str = "drawproof/v2/receipt";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub server: String,
    pub public_key: String,
    pub signature: String,
    pub signed_at_round: u64,
    pub commitment_sha256: String,
    pub log_index: u64,
    pub log_prev_hash: String,
    pub log_entry_hash: String,
    pub log_head_len: u64,
    pub log_head_hash: String,
    pub log_head_signature: String,
}

pub fn message(
    commitment: &Commitment,
    server: &str,
    signed_at_round: u64,
    entry: &LogEntry,
) -> Result<Vec<u8>> {
    util::validate_name(server, "receipt.server")?;
    if signed_at_round == 0 {
        return Err(field("receipt.signed_at_round", "must be positive"));
    }
    if entry.server != server {
        return Err(field("receipt.server", "does not match log entry server"));
    }
    if entry.signed_at_round != signed_at_round {
        return Err(field(
            "receipt.signed_at_round",
            "does not match log entry round",
        ));
    }
    let entry_hash = hex::encode(log::entry_hash(entry)?);
    let canonical = commitment.canonical_bytes()?;
    let mut out = Vec::with_capacity(RECEIPT_DOMAIN.len() + server.len() + canonical.len() + 160);
    out.extend_from_slice(RECEIPT_DOMAIN.as_bytes());
    out.extend_from_slice(b"\nserver=");
    out.extend_from_slice(server.as_bytes());
    out.extend_from_slice(b"\nsigned_at_round=");
    out.extend_from_slice(signed_at_round.to_string().as_bytes());
    out.extend_from_slice(b"\nlog_index=");
    out.extend_from_slice(entry.index.to_string().as_bytes());
    out.extend_from_slice(b"\nlog_prev_hash=");
    out.extend_from_slice(entry.prev_hash.as_bytes());
    out.extend_from_slice(b"\nlog_entry_hash=");
    out.extend_from_slice(entry_hash.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&canonical);
    Ok(out)
}

pub fn sign(
    commitment: &Commitment,
    key: &SigningKey,
    server: &str,
    signed_at_round: u64,
    entry: &LogEntry,
) -> Result<Receipt> {
    let commitment_sha256 = hex::encode(commitment.sha256()?);
    if entry.commitment_sha256 != commitment_sha256 {
        return Err(field(
            "receipt.commitment_sha256",
            "does not match log entry commitment hash",
        ));
    }
    let payload = message(commitment, server, signed_at_round, entry)?;
    let entry_hash = log::entry_hash(entry)?;
    let head_len = entry
        .index
        .checked_add(1)
        .ok_or_else(|| field("receipt.log_head_len", "overflow"))?;
    let head = log::sign_head(key, server, head_len, &entry_hash)?;
    let signature = key.sign(&payload);
    Ok(Receipt {
        server: server.to_string(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        signature: hex::encode(signature.to_bytes()),
        signed_at_round,
        commitment_sha256,
        log_index: entry.index,
        log_prev_hash: entry.prev_hash.clone(),
        log_entry_hash: hex::encode(entry_hash),
        log_head_len: head.len,
        log_head_hash: head.head_hash,
        log_head_signature: head.signature,
    })
}

pub fn verify(commitment: &Commitment, receipt: &Receipt) -> Result<()> {
    util::validate_name(&receipt.server, "receipt.server")?;
    if receipt.signed_at_round == 0 {
        return Err(field("receipt.signed_at_round", "must be positive"));
    }
    let public_key = util::canonical::<32>(&receipt.public_key, "receipt.public_key")?;
    let key = VerifyingKey::from_bytes(&public_key)
        .map_err(|error| field("receipt.public_key", error.to_string()))?;
    let signature_bytes = util::canonical::<64>(&receipt.signature, "receipt.signature")?;
    let head = LogHead {
        len: receipt.log_head_len,
        head_hash: receipt.log_head_hash.clone(),
        signature: receipt.log_head_signature.clone(),
    };
    let entry = LogEntry {
        server: receipt.server.clone(),
        index: receipt.log_index,
        signed_at_round: receipt.signed_at_round,
        commitment_sha256: receipt.commitment_sha256.clone(),
        prev_hash: receipt.log_prev_hash.clone(),
    };
    log::verify_snapshot(&public_key, &entry, &receipt.log_entry_hash, &head)?;
    let expected = commitment.sha256()?;
    let claimed = util::canonical::<32>(&receipt.commitment_sha256, "receipt.commitment_sha256")?;
    if claimed != expected {
        return Err(field(
            "receipt.commitment_sha256",
            "does not match the commitment",
        ));
    }
    let payload = message(commitment, &receipt.server, receipt.signed_at_round, &entry)?;
    let signature = Signature::from_bytes(&signature_bytes);
    key.verify_strict(&payload, &signature)
        .map_err(|error| field("receipt.signature", error.to_string()))
}
