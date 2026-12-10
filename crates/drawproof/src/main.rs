use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use drawproof_lib::commitment::Commitment;
use drawproof_lib::files::{MAX_DOCUMENT_BYTES, read_capped, write_atomic};
use drawproof_lib::manifest::Manifest;
use drawproof_lib::{beacon, bundle, keyfile, log, receipt, report};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "drawproof",
    version,
    about = "Commit, draw, and verify a public-randomness sample"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Keygen(Keygen),
    Commit(Commit),
    Draw(Draw),
    Verify(Verify),
    Report(Report),
}

#[derive(Args)]
struct Keygen {
    #[arg(long)]
    name: String,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct Commit {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    k: u64,
    #[arg(long, default_value_t = 0)]
    lead_rounds: u64,
    #[arg(long, default_value = beacon::DEFAULT_URL)]
    beacon_url: String,
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct Draw {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    k: u64,
    #[arg(long)]
    signer_key: Option<PathBuf>,
    #[arg(
        long = "signer-key-env",
        alias = "key-env",
        conflicts_with = "signer_key"
    )]
    signer_key_env: Option<String>,
    #[arg(long = "receipt")]
    receipts: Vec<PathBuf>,
    #[arg(long)]
    commitment: Option<PathBuf>,
    #[arg(long, default_value_t = 1)]
    required: u64,
    #[arg(long, default_value = beacon::DEFAULT_URL)]
    beacon_url: String,
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    #[arg(long, default_value = "bundle.json")]
    out: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Verify {
    bundle: PathBuf,
    #[arg(long = "signer")]
    signers: Vec<String>,
    #[arg(long)]
    required: Option<u64>,
    #[arg(long)]
    allow_unpinned: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Report {
    bundle: PathBuf,
    #[arg(long, default_value = "report.html")]
    out: PathBuf,
    #[arg(long = "signer")]
    signers: Vec<String>,
    #[arg(long)]
    required: Option<u64>,
    #[arg(long)]
    allow_unpinned: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct VerifyVerdict {
    verdict: &'static str,
    policy_applied: bool,
    policy_signers: Option<u64>,
    required: u64,
    receipts_present: u64,
    timely_receipts: u64,
    sample_count: u64,
    commitment_sha256: String,
    beacon_round: u64,
    chain: String,
    n: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct RejectedVerdict {
    verdict: &'static str,
    policy_applied: bool,
    error: String,
}

#[derive(Serialize)]
struct DrawVerdict {
    verdict: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commitment_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    beacon_round: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timely_receipts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipts_present: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<u64>,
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
        Command::Keygen(args) => {
            keygen(args)?;
            Ok(0)
        }
        Command::Commit(args) => {
            commit(args)?;
            Ok(0)
        }
        Command::Draw(args) => {
            let json = args.json;
            match draw(args) {
                Ok(()) => Ok(0),
                Err(error) if json => {
                    print_json(&DrawVerdict {
                        verdict: "failed",
                        bundle: None,
                        root: None,
                        commitment_sha256: None,
                        beacon_round: None,
                        sample_count: None,
                        timely_receipts: None,
                        receipts_present: None,
                        required: None,
                        error: Some(format!("{error:#}")),
                    });
                    Ok(1)
                }
                Err(error) => Err(error),
            }
        }
        Command::Verify(args) => verify(args),
        Command::Report(args) => report(args),
    }
}

fn parse_signers(values: &[String]) -> Result<Vec<[u8; 32]>> {
    values
        .iter()
        .map(|value| {
            let bytes =
                hex::decode(value).map_err(|_| anyhow::anyhow!("policy.signer: invalid hex"))?;
            bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("policy.signer: expected 32 bytes"))
        })
        .collect()
}

enum CheckedBundle {
    Policy(bundle::VerifiedBundle),
    Unpinned(bundle::UnpinnedBundle),
}

fn verdict_for(
    checked: &CheckedBundle,
    verdict: &'static str,
    report: Option<String>,
    error: Option<String>,
) -> VerifyVerdict {
    let (
        chain,
        commitment_sha256,
        n,
        sample_count,
        beacon_round,
        timely,
        present,
        required,
        signers,
    ) = match checked {
        CheckedBundle::Policy(verified) => (
            &verified.chain,
            &verified.commitment_sha256,
            verified.commitment.n,
            verified.sample_count,
            verified.beacon_round,
            verified.timely_receipts,
            verified.receipts_present,
            verified.required,
            Some(verified.policy_signers),
        ),
        CheckedBundle::Unpinned(verified) => (
            &verified.chain,
            &verified.commitment_sha256,
            verified.commitment.n,
            verified.sample_count,
            verified.beacon_round,
            verified.timely_receipts,
            verified.receipts_present,
            verified.required,
            None,
        ),
    };
    VerifyVerdict {
        verdict,
        policy_applied: matches!(checked, CheckedBundle::Policy(_)),
        policy_signers: signers,
        required,
        receipts_present: present,
        timely_receipts: timely,
        sample_count,
        commitment_sha256: commitment_sha256.clone(),
        beacon_round,
        chain: chain.clone(),
        n,
        report,
        error,
    }
}

fn rejected_json(error: &anyhow::Error) -> u8 {
    print_json(&RejectedVerdict {
        verdict: "rejected",
        policy_applied: false,
        error: format!("{error:#}"),
    });
    1
}

fn verify_bundle(
    path: &std::path::Path,
    signers: &[String],
    required: Option<u64>,
) -> Result<CheckedBundle> {
    let signers = parse_signers(signers)?;
    if required.is_some() && signers.is_empty() {
        bail!("policy.required: --required needs at least one --signer");
    }
    let bundle = bundle::Bundle::load(path)?;
    if signers.is_empty() {
        return Ok(CheckedBundle::Unpinned(bundle::verify_unpinned(&bundle)?));
    }
    Ok(CheckedBundle::Policy(bundle::verify(
        &bundle, &signers, required,
    )?))
}

fn keygen(args: Keygen) -> Result<()> {
    let key = keyfile::generate(&args.name)?;
    keyfile::write(&args.out, &key)?;
    let public_key = hex::encode(key.signing_key()?.verifying_key().to_bytes());
    println!("key: {}", args.out.display());
    println!("server: {}", args.name);
    println!("public key: {public_key}");
    Ok(())
}

fn commit(args: Commit) -> Result<()> {
    let manifest = Manifest::load(&args.manifest)?;
    let timeout = Duration::from_secs(args.timeout);
    let latest = beacon::fetch_latest(&args.beacon_url, timeout)?;
    let round = latest
        .round()
        .checked_add(args.lead_rounds)
        .ok_or_else(|| anyhow::anyhow!("commitment.round: overflow"))?;
    let commitment = Commitment::new(
        manifest.root,
        manifest.len(),
        args.k,
        round,
        Commitment::random_nonce()?,
    );
    commitment.validate()?;
    write_atomic(
        &args.out,
        &serde_json::to_vec_pretty(&commitment)?,
        "commitment",
    )?;
    println!("commitment: {}", args.out.display());
    println!("registration round: {}", commitment.round);
    println!(
        "selection round: {}",
        commitment
            .round
            .checked_add(2)
            .ok_or_else(|| anyhow::anyhow!("commitment.round: overflow"))?
    );
    Ok(())
}

fn draw(args: Draw) -> Result<()> {
    if args.signer_key.is_none() && args.signer_key_env.is_none() && args.receipts.is_empty() {
        bail!("provide --signer-key, --signer-key-env, or at least one --receipt");
    }
    let manifest = Manifest::load(&args.manifest)?;
    let timeout = Duration::from_secs(args.timeout);
    let commitment = match &args.commitment {
        Some(path) => {
            let bytes = read_capped(path, MAX_DOCUMENT_BYTES, "commitment")?;
            serde_json::from_slice::<Commitment>(&bytes)?
        }
        None => {
            let latest = beacon::fetch_latest(&args.beacon_url, timeout)?;
            Commitment::new(
                manifest.root,
                manifest.len(),
                args.k,
                latest.round(),
                Commitment::random_nonce()?,
            )
        }
    };
    commitment.validate()?;
    if commitment.root != manifest.root_hex() {
        bail!("commitment.root: does not match the manifest");
    }
    if commitment.n != manifest.len() {
        bail!("commitment.n: does not match the manifest");
    }
    if commitment.k != args.k {
        bail!("commitment.k: does not match --k");
    }
    let mut receipts = Vec::new();
    for path in &args.receipts {
        let bytes = read_capped(path, MAX_DOCUMENT_BYTES, "receipt")?;
        receipts.push(serde_json::from_slice::<receipt::Receipt>(&bytes)?);
    }
    let available = receipts.len() as u64
        + u64::from(args.signer_key.is_some() || args.signer_key_env.is_some());
    if args.required == 0 || args.required > available {
        bail!(
            "bundle.required: need {} receipts, have {available}",
            args.required
        );
    }
    let local_key = match (&args.signer_key, &args.signer_key_env) {
        (Some(path), None) => Some(keyfile::load(path)?),
        (None, Some(var)) => Some(keyfile::load_from_env(var)?),
        (None, None) => None,
        (Some(_), Some(_)) => bail!("provide only one of --signer-key and --signer-key-env"),
    };
    if let Some((name, key)) = local_key {
        let latest = beacon::fetch_latest(&args.beacon_url, timeout)?;
        let selection = commitment
            .round
            .checked_add(2)
            .ok_or_else(|| anyhow::anyhow!("commitment.round: overflow"))?;
        if latest.round() >= selection {
            bail!(
                "receipt.signed_at_round: selection round {selection} already emitted; refuse to sign late"
            );
        }
        let genesis = log::genesis_hash(&name, &key.verifying_key().to_bytes())?;
        let entry = log::LogEntry {
            server: name.clone(),
            index: 0,
            signed_at_round: latest.round(),
            commitment_sha256: hex::encode(commitment.sha256()?),
            prev_hash: hex::encode(genesis),
        };
        receipts.push(receipt::sign(
            &commitment,
            &key,
            &name,
            latest.round(),
            &entry,
        )?);
    }
    let selection = commitment
        .round
        .checked_add(2)
        .ok_or_else(|| anyhow::anyhow!("commitment.round: overflow"))?;
    let beacon = beacon::wait_for_round(&args.beacon_url, selection, timeout)?;
    let built = bundle::build(&manifest, &commitment, &beacon, receipts, args.required)?;
    let verified = bundle::verify_unpinned(&built)?;
    built.save(&args.out)?;
    if args.json {
        print_json(&DrawVerdict {
            verdict: "drawn",
            bundle: Some(args.out.display().to_string()),
            root: Some(verified.commitment.root.clone()),
            commitment_sha256: Some(verified.commitment_sha256.clone()),
            beacon_round: Some(verified.beacon_round),
            sample_count: Some(verified.sample_count),
            timely_receipts: Some(verified.timely_receipts),
            receipts_present: Some(verified.receipts_present),
            required: Some(verified.required),
            error: None,
        });
    } else {
        println!("bundle: {}", args.out.display());
        println!("root: {}", verified.commitment.root);
        println!("beacon round: {}", verified.beacon_round);
        println!("sample: {}", verified.sample_count);
        println!(
            "receipts: {} timely, {} present, {} required",
            verified.timely_receipts, verified.receipts_present, verified.required
        );
    }
    Ok(())
}

fn verify(args: Verify) -> Result<u8> {
    let checked = match verify_bundle(&args.bundle, &args.signers, args.required) {
        Ok(checked) => checked,
        Err(error) if args.json => return Ok(rejected_json(&error)),
        Err(error) => return Err(error),
    };
    if args.json {
        let (verdict, error, code) = match &checked {
            CheckedBundle::Policy(_) => ("verified", None, 0),
            CheckedBundle::Unpinned(_) if args.allow_unpinned => ("unpinned", None, 0),
            CheckedBundle::Unpinned(_) => (
                "no_policy",
                Some(
                    "policy.required: no signer policy supplied; pass --signer HEX or --allow-unpinned for a local-only check"
                        .to_string(),
                ),
                3,
            ),
        };
        print_json(&verdict_for(&checked, verdict, None, error));
        return Ok(code);
    }
    match &checked {
        CheckedBundle::Policy(_) => println!("bundle is valid under the supplied signer policy"),
        CheckedBundle::Unpinned(_) => {
            println!("bundle is internally consistent; no signer policy supplied")
        }
    }
    let (chain, commitment_sha256, n, sample_count, beacon_round, timely, present, required) =
        match &checked {
            CheckedBundle::Policy(verified) => (
                &verified.chain,
                &verified.commitment_sha256,
                verified.commitment.n,
                verified.sample_count,
                verified.beacon_round,
                verified.timely_receipts,
                verified.receipts_present,
                verified.required,
            ),
            CheckedBundle::Unpinned(verified) => (
                &verified.chain,
                &verified.commitment_sha256,
                verified.commitment.n,
                verified.sample_count,
                verified.beacon_round,
                verified.timely_receipts,
                verified.receipts_present,
                verified.required,
            ),
        };
    println!("chain: {chain}");
    println!("commitment: {commitment_sha256}");
    println!("dataset: {n} items, sample: {sample_count}");
    println!("beacon round: {beacon_round}");
    println!("receipts: {timely} timely, {present} present, {required} required");
    match &checked {
        CheckedBundle::Policy(verified) => {
            println!(
                "signer policy: {} of {} allowlisted signers",
                verified.required, verified.policy_signers
            );
            Ok(0)
        }
        CheckedBundle::Unpinned(_) => {
            println!("signer policy: not supplied");
            if args.allow_unpinned {
                println!("warning: local-only check; not independent evidence");
                return Ok(0);
            }
            eprintln!(
                "error: policy.required: no signer policy supplied; pass --signer HEX or --allow-unpinned for a local-only check"
            );
            Ok(3)
        }
    }
}

fn report(args: Report) -> Result<u8> {
    let checked = match verify_bundle(&args.bundle, &args.signers, args.required) {
        Ok(checked) => checked,
        Err(error) if args.json => return Ok(rejected_json(&error)),
        Err(error) => return Err(error),
    };
    if args.json {
        return match &checked {
            CheckedBundle::Policy(verified) => {
                write_atomic(&args.out, report::html(verified).as_bytes(), "report")?;
                print_json(&verdict_for(
                    &checked,
                    "verified",
                    Some(args.out.display().to_string()),
                    None,
                ));
                Ok(0)
            }
            CheckedBundle::Unpinned(_) if !args.allow_unpinned => {
                print_json(&verdict_for(
                    &checked,
                    "no_policy",
                    None,
                    Some(
                        "policy.required: no signer policy supplied; pass --signer HEX or --allow-unpinned for a local-only report"
                            .to_string(),
                    ),
                ));
                Ok(3)
            }
            CheckedBundle::Unpinned(unpinned) => {
                write_atomic(
                    &args.out,
                    report::html_unpinned(unpinned).as_bytes(),
                    "report",
                )?;
                print_json(&verdict_for(
                    &checked,
                    "unpinned",
                    Some(args.out.display().to_string()),
                    None,
                ));
                Ok(0)
            }
        };
    }
    match &checked {
        CheckedBundle::Policy(verified) => {
            write_atomic(&args.out, report::html(verified).as_bytes(), "report")?;
            println!("report: {}", args.out.display());
        }
        CheckedBundle::Unpinned(unpinned) => {
            if !args.allow_unpinned {
                eprintln!(
                    "error: policy.required: no signer policy supplied; pass --signer HEX or --allow-unpinned for a local-only report"
                );
                return Ok(3);
            }
            write_atomic(
                &args.out,
                report::html_unpinned(unpinned).as_bytes(),
                "report",
            )?;
            println!(
                "report: {} (local-only; no signer policy supplied)",
                args.out.display()
            );
        }
    }
    Ok(0)
}
