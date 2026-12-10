use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Result, field};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_DOCUMENT_BYTES: u64 = 4 * 1024;

pub fn read_capped(path: &Path, limit: u64, field_name: &str) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)
        .map_err(|error| field(field_name, format!("{}: {error}", path.display())))?;
    let mut body = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|error| field(field_name, format!("{}: {error}", path.display())))?;
    if body.len() as u64 > limit {
        return Err(field(
            field_name,
            format!("{} exceeds {limit} bytes", path.display()),
        ));
    }
    Ok(body)
}

pub fn write_atomic(path: &Path, bytes: &[u8], field_name: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let stem = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let mut attempts = 0;
    let (temp_path, mut file) = loop {
        attempts += 1;
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut randomness = [0u8; 8];
        getrandom::fill(&mut randomness)
            .map_err(|error| field(field_name, format!("{}: {error}", path.display())))?;
        let temp_path = parent.join(format!(
            ".{stem}.tmp-{}-{counter}-{}",
            std::process::id(),
            hex::encode(randomness)
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => break (temp_path, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {
                continue;
            }
            Err(error) => {
                return Err(field(field_name, format!("{}: {error}", path.display())));
            }
        }
    };
    let outcome = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = outcome {
        let _ = std::fs::remove_file(&temp_path);
        return Err(field(field_name, format!("{}: {error}", path.display())));
    }
    if let Err(error) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(field(field_name, format!("{}: {error}", path.display())));
    }
    #[cfg(unix)]
    {
        File::open(&parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|error| field(field_name, format!("{}: {error}", path.display())))?;
    }
    Ok(())
}
