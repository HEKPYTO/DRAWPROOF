use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use drawproof_lib::commitment::Commitment;
use drawproof_lib::files::{MAX_DOCUMENT_BYTES, read_capped};
use drawproof_lib::log::{self, LogEntry, LogHead};
use drawproof_lib::{beacon, commitment_policy, keyfile, receipt};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "drawproof-server",
    version,
    about = "Sign DRAWPROOF commitments before the selection round"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Sign(Sign),
    Audit(Audit),
}

#[derive(clap::Args)]
struct Sign {
    #[arg(long, required_unless_present = "key_env")]
    key: Option<PathBuf>,
    #[arg(long, conflicts_with = "key", required_unless_present = "key")]
    key_env: Option<String>,
    #[arg(long)]
    commitment: PathBuf,
    #[arg(long)]
    commitment_policy: Option<PathBuf>,
    #[arg(long, default_value = beacon::DEFAULT_URL)]
    beacon_url: String,
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    #[arg(long)]
    log: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct Audit {
    #[arg(long, required_unless_present = "key_env")]
    key: Option<PathBuf>,
    #[arg(long, conflicts_with = "key", required_unless_present = "key")]
    key_env: Option<String>,
    #[arg(long)]
    log: PathBuf,
    #[arg(long)]
    head: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct SignVerdict {
    verdict: &'static str,
    commitment_policy_applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    commitment_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_at_round: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selection_round: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct AuditVerdict {
    verdict: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    entries: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn print_json<T: Serialize>(value: &T) {
    println!("{}", serde_json::to_string(value).unwrap());
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code as i32),
        Err(error) => {
            eprintln!("error: {error:#}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<u8> {
    match Cli::parse().command {
        Command::Sign(args) => {
            let json = args.json;
            let policy_applied = args.commitment_policy.is_some();
            match sign(args) {
                Ok(()) => Ok(0),
                Err(error) if json => {
                    print_json(&SignVerdict {
                        verdict: "refused",
                        commitment_policy_applied: policy_applied,
                        commitment_sha256: None,
                        signed_at_round: None,
                        log_index: None,
                        selection_round: None,
                        server: None,
                        receipt: None,
                        error: Some(format!("{error:#}")),
                    });
                    Ok(1)
                }
                Err(error) => Err(error),
            }
        }
        Command::Audit(args) => {
            let json = args.json;
            match audit(args) {
                Ok(()) => Ok(0),
                Err(error) if json => {
                    print_json(&AuditVerdict {
                        verdict: "broken",
                        entries: None,
                        head_len: None,
                        head_hash: None,
                        error: Some(format!("{error:#}")),
                    });
                    Ok(1)
                }
                Err(error) => Err(error),
            }
        }
    }
}

struct LogLock {
    path: PathBuf,
}

impl Drop for LogLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

fn acquire_lock(log_path: &Path) -> Result<LogLock> {
    let lock_path = PathBuf::from(format!("{}.lock", log_path.display()));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fs::create_dir(&lock_path) {
            Ok(()) => return Ok(LogLock { path: lock_path }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if Instant::now() >= deadline {
                    bail!(
                        "log.lock: timed out waiting for {}; remove a stale lock only when no signer is running",
                        lock_path.display()
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("log.lock: cannot create {}", lock_path.display()));
            }
        }
    }
}

fn read_entries(
    log_path: &Path,
    server: &str,
    public_key: &[u8; 32],
    allow_missing: bool,
) -> Result<Vec<LogEntry>> {
    if !log_path.exists() {
        if allow_missing {
            return Ok(Vec::new());
        }
        bail!("log: {} not found", log_path.display());
    }
    let bytes =
        fs::read(log_path).with_context(|| format!("log: cannot read {}", log_path.display()))?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.last() != Some(&b'\n') {
        bail!(
            "log: partial last line in {}; truncate to the last good line and re-audit before resuming",
            log_path.display()
        );
    }
    let text = String::from_utf8(bytes).context("log: invalid utf8")?;
    let mut entries = Vec::new();
    for (position, line) in text.lines().enumerate() {
        if line.is_empty() {
            bail!("log: blank line {} in {}", position + 1, log_path.display());
        }
        let entry: LogEntry = serde_json::from_str(line)
            .with_context(|| format!("log: line {} is not a valid entry", position + 1))?;
        entries.push(entry);
    }
    log::audit(&entries, server, public_key, None)
        .map_err(|error| anyhow::anyhow!("log: {error}"))?;
    Ok(entries)
}

fn append_entry(log_path: &Path, entry: &LogEntry) -> Result<()> {
    let mut data = serde_json::to_vec(entry)?;
    data.push(b'\n');
    let mut options = OpenOptions::new();
    options.write(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(log_path)
        .with_context(|| format!("log: cannot open {}", log_path.display()))?;
    file.write_all(&data)
        .with_context(|| format!("log: cannot append to {}", log_path.display()))?;
    file.sync_all()
        .with_context(|| format!("log: cannot sync {}", log_path.display()))?;
    #[cfg(unix)]
    {
        let parent = log_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty());
        let dir = parent.unwrap_or_else(|| Path::new("."));
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("log: cannot sync directory {}", dir.display()))?;
    }
    Ok(())
}

fn sign(args: Sign) -> Result<()> {
    let (name, key) = match (&args.key, &args.key_env) {
        (Some(path), None) => keyfile::load(path)?,
        (None, Some(var)) => keyfile::load_from_env(var)?,
        _ => bail!("provide exactly one of --key and --key-env"),
    };
    let bytes = read_capped(&args.commitment, MAX_DOCUMENT_BYTES, "commitment")?;
    let commitment: Commitment =
        serde_json::from_slice(&bytes).context("commitment: invalid JSON")?;
    commitment.validate()?;
    if let Some(policy_path) = &args.commitment_policy {
        let policy = commitment_policy::CommitmentPolicy::load(policy_path)?;
        if !policy.allows(&commitment)? {
            bail!("commitment.policy: commitment is not allowlisted; refuse to sign");
        }
    }
    let timeout = Duration::from_secs(args.timeout);
    let latest = beacon::fetch_latest(&args.beacon_url, timeout)?;
    let selection = commitment
        .round
        .checked_add(2)
        .ok_or_else(|| anyhow::anyhow!("commitment.round: overflow"))?;
    if latest.round() >= selection {
        bail!(
            "commitment.round: selection round {selection} already emitted (latest {}); refuse to sign late",
            latest.round()
        );
    }
    if latest.round() < commitment.round {
        bail!(
            "receipt.signed_at_round: latest round {} predates commitment round {}; refuse to sign",
            latest.round(),
            commitment.round
        );
    }
    if beacon::fetch_round(&args.beacon_url, selection, timeout)?.is_some() {
        bail!(
            "commitment.round: selection round {selection} is already available; refuse to sign late"
        );
    }
    let public_key = key.verifying_key().to_bytes();
    let commitment_sha256 = hex::encode(commitment.sha256()?);
    let _lock = acquire_lock(&args.log)?;
    let entries = read_entries(&args.log, &name, &public_key, true)?;
    let entry = match entries
        .iter()
        .find(|entry| entry.commitment_sha256 == commitment_sha256)
    {
        Some(existing) => existing.clone(),
        None => {
            let prev_hash = match entries.last() {
                Some(last) => hex::encode(log::entry_hash(last)?),
                None => hex::encode(log::genesis_hash(&name, &public_key)?),
            };
            let entry = LogEntry {
                server: name.clone(),
                index: entries.len() as u64,
                signed_at_round: latest.round(),
                commitment_sha256: commitment_sha256.clone(),
                prev_hash,
            };
            append_entry(&args.log, &entry)?;
            entry
        }
    };
    let receipt = receipt::sign(&commitment, &key, &name, entry.signed_at_round, &entry)?;
    std::fs::write(&args.out, serde_json::to_vec_pretty(&receipt)?)
        .with_context(|| format!("receipt: cannot write {}", args.out.display()))?;
    if args.json {
        print_json(&SignVerdict {
            verdict: "signed",
            commitment_policy_applied: args.commitment_policy.is_some(),
            commitment_sha256: Some(commitment_sha256),
            signed_at_round: Some(entry.signed_at_round),
            log_index: Some(entry.index),
            selection_round: Some(selection),
            server: Some(name.clone()),
            receipt: Some(args.out.display().to_string()),
            error: None,
        });
    } else {
        println!("receipt: {}", args.out.display());
        println!("server: {name}");
        println!("signed at round: {}", entry.signed_at_round);
        println!("selection round: {selection}");
    }
    Ok(())
}

fn audit(args: Audit) -> Result<()> {
    let (name, key) = match (&args.key, &args.key_env) {
        (Some(path), None) => keyfile::load(path)?,
        (None, Some(var)) => keyfile::load_from_env(var)?,
        _ => bail!("provide exactly one of --key and --key-env"),
    };
    let public_key = key.verifying_key().to_bytes();
    let entries = read_entries(&args.log, &name, &public_key, false)?;
    let head = match &args.head {
        Some(path) => {
            let bytes = fs::read(path)
                .with_context(|| format!("log head: cannot read {}", path.display()))?;
            let head: LogHead = serde_json::from_slice(&bytes).context("log head: invalid JSON")?;
            Some(head)
        }
        None => None,
    };
    log::audit(&entries, &name, &public_key, head.as_ref())
        .map_err(|error| anyhow::anyhow!("log: {error}"))?;
    let head_hash = match entries.last() {
        Some(last) => hex::encode(log::entry_hash(last)?),
        None => hex::encode(log::genesis_hash(&name, &public_key)?),
    };
    if args.json {
        print_json(&AuditVerdict {
            verdict: "ok",
            entries: Some(entries.len()),
            head_len: Some(entries.len()),
            head_hash: Some(head_hash),
            error: None,
        });
    } else {
        println!("log: {} entries", entries.len());
        println!("head len: {}", entries.len());
        println!("head hash: {head_hash}");
    }
    Ok(())
}
