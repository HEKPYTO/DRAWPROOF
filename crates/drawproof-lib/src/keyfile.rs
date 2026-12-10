use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::error::{Result, field};
use crate::{files, util};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub name: String,
    pub secret_key: String,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let mut secret = std::mem::take(&mut self.secret_key).into_bytes();
        util::zeroize_bytes(&mut secret);
    }
}

struct SeedBytes([u8; 32]);

impl SeedBytes {
    fn zeroize(&mut self) {
        util::zeroize_bytes(&mut self.0);
    }
}

impl Drop for SeedBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(unix)]
fn owner_matches(file_uid: u32, effective_uid: u32) -> bool {
    file_uid == effective_uid
}

impl KeyFile {
    pub fn signing_key(&self) -> Result<SigningKey> {
        util::validate_name(&self.name, "keyfile.name")?;
        let seed = SeedBytes(util::canonical::<32>(
            &self.secret_key,
            "keyfile.secret_key",
        )?);
        Ok(SigningKey::from_bytes(&seed.0))
    }
}

pub fn generate(name: &str) -> Result<KeyFile> {
    util::validate_name(name, "keyfile.name")?;
    let mut seed = SeedBytes([0u8; 32]);
    getrandom::fill(&mut seed.0).map_err(|error| {
        field(
            "keyfile.secret_key",
            format!("randomness source failed: {error}"),
        )
    })?;
    Ok(KeyFile {
        name: name.to_string(),
        secret_key: hex::encode(seed.0),
    })
}

pub fn write(path: &Path, key: &KeyFile) -> Result<()> {
    key.signing_key()?;
    let mut data = serde_json::to_vec_pretty(key)?;
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|error| field("keyfile", format!("{}: {error}", path.display())))?;
        file.write_all(&data)
            .map_err(|error| field("keyfile", format!("{}: {error}", path.display())))?;
        file.sync_all()
            .map_err(|error| field("keyfile", format!("{}: {error}", path.display())))
    })();
    util::zeroize_bytes(&mut data);
    result
}

pub fn load(path: &Path) -> Result<(String, SigningKey)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::metadata(path)
            .map_err(|error| field("keyfile", format!("{}: {error}", path.display())))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(field(
                "keyfile.permissions",
                format!("{} must not be group or world accessible", path.display()),
            ));
        }
        let effective_uid = unsafe { libc::geteuid() };
        if !owner_matches(metadata.uid(), effective_uid) {
            return Err(field(
                "keyfile.owner",
                format!("{} must be owned by the current user", path.display()),
            ));
        }
    }
    let mut data = files::read_capped(path, files::MAX_DOCUMENT_BYTES, "keyfile")?;
    let result = parse_key(&data);
    util::zeroize_bytes(&mut data);
    result
}

pub fn load_from_env(var: &str) -> Result<(String, SigningKey)> {
    if var.is_empty() {
        return Err(field(
            "keyfile.env",
            "environment variable name must not be empty",
        ));
    }
    let value = std::env::var(var).map_err(|error| match error {
        std::env::VarError::NotPresent => field(
            "keyfile.env",
            format!("environment variable {var} is not set"),
        ),
        std::env::VarError::NotUnicode(_) => field(
            "keyfile.env",
            format!("environment variable {var} is not valid Unicode"),
        ),
    })?;
    if value.trim().is_empty() {
        return Err(field(
            "keyfile.env",
            format!("environment variable {var} must not be empty"),
        ));
    }
    let mut data = value.into_bytes();
    if data.len() as u64 > files::MAX_DOCUMENT_BYTES {
        util::zeroize_bytes(&mut data);
        return Err(field(
            "keyfile.env",
            format!(
                "environment variable {var} exceeds {} bytes",
                files::MAX_DOCUMENT_BYTES
            ),
        ));
    }
    let result = parse_key(&data);
    util::zeroize_bytes(&mut data);
    result
}

fn parse_key(data: &[u8]) -> Result<(String, SigningKey)> {
    let mut key: KeyFile = serde_json::from_slice(data)
        .map_err(|error| field("keyfile", format!("invalid JSON: {error}")))?;
    let signing_key = key.signing_key()?;
    let name = std::mem::take(&mut key.name);
    Ok((name, signing_key))
}

#[cfg(test)]
mod tests {
    use super::SeedBytes;

    #[test]
    fn seed_bytes_zeroize_clears_every_byte() {
        let mut seed = SeedBytes([7u8; 32]);
        seed.zeroize();
        assert_eq!(seed.0, [0u8; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn owner_matches_accepts_same_owner_and_rejects_other() {
        use super::owner_matches;

        assert!(owner_matches(501, 501));
        assert!(!owner_matches(501, 0));
        assert!(!owner_matches(0, 501));
    }
}
