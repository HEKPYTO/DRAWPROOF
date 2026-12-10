use std::fs;
use std::path::{Path, PathBuf};
use std::thread;

use assert_cmd::Command;
use drawproof_lib::{commitment::Commitment, keyfile, log};
use predicates::str::contains;
use serde_json::{Value, json};
use tiny_http::{Header, Response, Server};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn mock_latest(latest: u64, requests: usize) -> String {
    let server = Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        for _ in 0..requests {
            let request = server.recv().unwrap();
            let charge = request.url().rsplit('/').next().unwrap_or_default();
            if charge == "latest" {
                let bytes = fs::read(fixture(&format!("quicknet-{latest}.json"))).unwrap();
                let header =
                    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_data(bytes).with_header(header));
            } else {
                let _ = request.respond(Response::from_string("not found").with_status_code(404));
            }
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn mock_pair(latest: u64, target: u64) -> String {
    let server = Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        for _ in 0..2 {
            let request = server.recv().unwrap();
            let charge = request.url().rsplit('/').next().unwrap_or_default();
            let round = if charge == "latest" { latest } else { target };
            let bytes = fs::read(fixture(&format!("quicknet-{round}.json"))).unwrap();
            let header =
                Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
            let _ = request.respond(Response::from_data(bytes).with_header(header));
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[test]
fn sign_refuses_when_selection_round_is_fetchable() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let url = mock_pair(34_230_592, 34_230_594);
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--beacon-url",
            &url,
            "--timeout",
            "10",
            "--log",
            dir.path().join("signer.log").to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains("already available"));
    assert!(!dir.path().join("signer.log").exists());
}

fn write_key(dir: &std::path::Path) -> PathBuf {
    let path = dir.join("server.key");
    let generated = keyfile::generate("server-a").unwrap();
    keyfile::write(&path, &generated).unwrap();
    path
}

fn write_commitment(dir: &std::path::Path, round: u64) -> PathBuf {
    let path = dir.join("commitment.json");
    let commitment = Commitment::new([1u8; 32], 10, 3, round, [2u8; 32]);
    fs::write(&path, serde_json::to_vec(&commitment).unwrap()).unwrap();
    path
}

#[test]
fn sign_refuses_when_latest_predates_commitment_round() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_594);
    let out = dir.path().join("receipt.json");
    let url = mock_latest(34_230_592, 2);
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--beacon-url",
            &url,
            "--timeout",
            "10",
            "--log",
            dir.path().join("signer.log").to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains("predates commitment round"));
    assert!(!out.exists());
    assert!(!dir.path().join("signer.log").exists());
}

#[test]
fn sign_returns_a_bound_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let url = mock_latest(34_230_592, 2);
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--beacon-url",
            &url,
            "--timeout",
            "10",
            "--log",
            dir.path().join("signer.log").to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    let receipt: Value = serde_json::from_slice(&fs::read(out).unwrap()).unwrap();
    assert_eq!(receipt["server"], json!("server-a"));
    assert_eq!(receipt["signed_at_round"], json!(34_230_592));
}

#[test]
fn sign_from_env_matches_file_signature() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let file_out = dir.path().join("receipt-file.json");
    let file_log = dir.path().join("signer-file.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &file_out, &file_log)
        .assert()
        .success();
    let env_out = dir.path().join("receipt-env.json");
    let env_log = dir.path().join("signer-env.log");
    let url = mock_latest(34_230_592, 2);
    let contents = fs::read_to_string(&key).unwrap();
    sign_env_cmd(
        "DRAWPROOF_TEST_SIGNER_KEY",
        &commitment,
        &url,
        &env_log,
        &env_out,
    )
    .env("DRAWPROOF_TEST_SIGNER_KEY", &contents)
    .assert()
    .success();
    let file_receipt: Value = serde_json::from_slice(&fs::read(&file_out).unwrap()).unwrap();
    let env_receipt: Value = serde_json::from_slice(&fs::read(&env_out).unwrap()).unwrap();
    assert_eq!(env_receipt["signature"], file_receipt["signature"]);
    assert_eq!(env_receipt["public_key"], file_receipt["public_key"]);

    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "audit",
            "--key-env",
            "DRAWPROOF_TEST_SIGNER_KEY",
            "--log",
            env_log.to_str().unwrap(),
        ])
        .env("DRAWPROOF_TEST_SIGNER_KEY", &contents)
        .assert()
        .success();
}

#[test]
fn sign_key_and_key_env_conflict_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--key-env",
            "DRAWPROOF_TEST_SIGNER_KEY",
            "--commitment",
            dir.path().join("commitment.json").to_str().unwrap(),
            "--log",
            dir.path().join("signer.log").to_str().unwrap(),
            "--out",
            dir.path().join("receipt.json").to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(contains("--key-env"));
}

#[test]
fn sign_from_env_errors_name_var_without_echoing_value() {
    let dir = tempfile::tempdir().unwrap();
    let commitment = dir.path().join("commitment.json");
    let log_path = dir.path().join("signer.log");
    let out = dir.path().join("receipt.json");
    let url = "http://127.0.0.1:1";

    let missing = "DRAWPROOF_TEST_SIGNER_KEY_MISSING";
    let output = sign_env_cmd(missing, &commitment, url, &log_path, &out)
        .env_remove(missing)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(missing), "{stderr}");
    assert!(stderr.contains("is not set"), "{stderr}");

    let empty_var = "DRAWPROOF_TEST_SIGNER_KEY_EMPTY";
    let output = sign_env_cmd(empty_var, &commitment, url, &log_path, &out)
        .env(empty_var, "")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(empty_var), "{stderr}");
    assert!(stderr.contains("must not be empty"), "{stderr}");

    let marker = "zz-malformed-value-9f27zz";
    let bad_var = "DRAWPROOF_TEST_SIGNER_KEY_MALFORMED";
    let output = sign_env_cmd(bad_var, &commitment, url, &log_path, &out)
        .env(bad_var, marker)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("keyfile"), "{stderr}");
    assert!(!stderr.contains(marker), "{stderr}");
}

#[test]
fn sign_refuses_after_the_selection_round_exists() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_590);
    let out = dir.path().join("receipt.json");
    let url = mock_latest(34_230_592, 1);
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--beacon-url",
            &url,
            "--timeout",
            "10",
            "--log",
            dir.path().join("signer.log").to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains("selection round"));
}

fn write_commitment_as(dir: &Path, name: &str, round: u64, nonce: u8) -> PathBuf {
    let path = dir.join(name);
    let commitment = Commitment::new([1u8; 32], 10, 3, round, [nonce; 32]);
    fs::write(&path, serde_json::to_vec(&commitment).unwrap()).unwrap();
    path
}

fn read_entries(path: &Path) -> Vec<log::LogEntry> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sign_env_cmd(var: &str, commitment: &Path, url: &str, log_path: &Path, out: &Path) -> Command {
    let mut command = Command::cargo_bin("drawproof-server").unwrap();
    command.args([
        "sign",
        "--key-env",
        var,
        "--commitment",
        commitment.to_str().unwrap(),
        "--beacon-url",
        url,
        "--timeout",
        "10",
        "--log",
        log_path.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    command
}

fn sign_cmd(key: &Path, commitment: &Path, url: &str, out: &Path, log_path: &Path) -> Command {
    let mut command = Command::cargo_bin("drawproof-server").unwrap();
    command.args([
        "sign",
        "--key",
        key.to_str().unwrap(),
        "--commitment",
        commitment.to_str().unwrap(),
        "--beacon-url",
        url,
        "--timeout",
        "10",
        "--log",
        log_path.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    command
}

#[test]
fn sign_appends_entry_before_receipt_value_matches_log() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .success();
    let entries = read_entries(&log_path);
    assert_eq!(entries.len(), 1);
    let receipt: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    let (_, signing) = keyfile::load(&key).unwrap();
    let genesis = log::genesis_hash("server-a", &signing.verifying_key().to_bytes()).unwrap();
    assert_eq!(entries[0].prev_hash, hex_bytes(&genesis));
    assert_eq!(
        receipt["log_entry_hash"],
        json!(hex_bytes(&log::entry_hash(&entries[0]).unwrap()))
    );
    assert_eq!(receipt["log_head_hash"], receipt["log_entry_hash"]);
    assert_eq!(receipt["log_index"], json!(0));
    assert_eq!(receipt["log_head_len"], json!(1));
    assert_eq!(
        receipt["commitment_sha256"],
        json!(entries[0].commitment_sha256)
    );
}

#[test]
fn second_sign_increments_index_and_chains_prev() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let first = write_commitment_as(dir.path(), "c1.json", 34_230_592, 2);
    let second = write_commitment_as(dir.path(), "c2.json", 34_230_592, 3);
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 4);
    sign_cmd(&key, &first, &url, &dir.path().join("r1.json"), &log_path)
        .assert()
        .success();
    sign_cmd(&key, &second, &url, &dir.path().join("r2.json"), &log_path)
        .assert()
        .success();
    let entries = read_entries(&log_path);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].index, 1);
    assert_eq!(
        entries[1].prev_hash,
        hex_bytes(&log::entry_hash(&entries[0]).unwrap())
    );
    let receipt: Value =
        serde_json::from_slice(&fs::read(dir.path().join("r2.json")).unwrap()).unwrap();
    assert_eq!(receipt["log_index"], json!(1));
    assert_eq!(receipt["log_head_len"], json!(2));
}

#[test]
fn corrupt_tail_refuses_and_writes_no_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let first = write_commitment_as(dir.path(), "c1.json", 34_230_592, 2);
    let second = write_commitment_as(dir.path(), "c2.json", 34_230_592, 3);
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 4);
    sign_cmd(&key, &first, &url, &dir.path().join("r1.json"), &log_path)
        .assert()
        .success();
    fs::write(&log_path, "{\"bogus\":true}\n").unwrap();
    let before = fs::read(&log_path).unwrap();
    let out2 = dir.path().join("r2.json");
    sign_cmd(&key, &second, &url, &out2, &log_path)
        .assert()
        .failure();
    assert!(!out2.exists());
    assert_eq!(fs::read(&log_path).unwrap(), before);
}

#[test]
fn partial_last_line_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let first = write_commitment_as(dir.path(), "c1.json", 34_230_592, 2);
    let second = write_commitment_as(dir.path(), "c2.json", 34_230_592, 3);
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 4);
    sign_cmd(&key, &first, &url, &dir.path().join("r1.json"), &log_path)
        .assert()
        .success();
    let mut bytes = fs::read(&log_path).unwrap();
    bytes.extend_from_slice(b"{\"server\":\"server-a\",\"index\":1");
    fs::write(&log_path, &bytes).unwrap();
    let out2 = dir.path().join("r2.json");
    sign_cmd(&key, &second, &url, &out2, &log_path)
        .assert()
        .failure();
    assert!(!out2.exists());
    assert_eq!(fs::read(&log_path).unwrap(), bytes);
}

#[test]
fn retry_same_commitment_reissues_existing_entry() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 4);
    let out1 = dir.path().join("r1.json");
    let out2 = dir.path().join("r2.json");
    sign_cmd(&key, &commitment, &url, &out1, &log_path)
        .assert()
        .success();
    sign_cmd(&key, &commitment, &url, &out2, &log_path)
        .assert()
        .success();
    assert_eq!(read_entries(&log_path).len(), 1);
    assert_eq!(fs::read(&out1).unwrap(), fs::read(&out2).unwrap());
}

#[test]
fn receipt_out_unwritable_leaves_orphan_entry_no_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    let out = dir.path().join("missing").join("receipt.json");
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .failure();
    assert!(!out.exists());
    assert_eq!(read_entries(&log_path).len(), 1);
}

#[test]
fn parallel_signs_chain_stays_valid() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 8);
    let mut handles = Vec::new();
    for nonce in 10u8..14 {
        let commitment =
            write_commitment_as(dir.path(), &format!("c{nonce}.json"), 34_230_592, nonce);
        let out = dir.path().join(format!("r{nonce}.json"));
        let key = key.clone();
        let log_path = log_path.clone();
        let url = url.clone();
        handles.push(thread::spawn(move || {
            sign_cmd(&key, &commitment, &url, &out, &log_path)
                .assert()
                .success();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let entries = read_entries(&log_path);
    assert_eq!(entries.len(), 4);
    let mut indices: Vec<u64> = entries.iter().map(|entry| entry.index).collect();
    indices.sort_unstable();
    assert_eq!(indices, vec![0, 1, 2, 3]);
    let (_, signing) = keyfile::load(&key).unwrap();
    let mut tip_signature = String::new();
    for nonce in 10u8..14 {
        let receipt: Value =
            serde_json::from_slice(&fs::read(dir.path().join(format!("r{nonce}.json"))).unwrap())
                .unwrap();
        if receipt["log_index"] == json!(3) {
            tip_signature = receipt["log_head_signature"].as_str().unwrap().to_string();
        }
    }
    let last_hash = log::entry_hash(entries.last().unwrap()).unwrap();
    let head = log::LogHead {
        len: 4,
        head_hash: hex_bytes(&last_hash),
        signature: tip_signature,
    };
    log::audit(
        &entries,
        "server-a",
        &signing.verifying_key().to_bytes(),
        Some(&head),
    )
    .unwrap();
}

fn audit_cmd(key: &Path, log_path: &Path, head: Option<&Path>) -> Command {
    let mut command = Command::cargo_bin("drawproof-server").unwrap();
    command.args([
        "audit",
        "--key",
        key.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
    ]);
    if let Some(head) = head {
        command.args(["--head", head.to_str().unwrap()]);
    }
    command
}

#[test]
fn audit_subcommand_accepts_signed_chain_and_head() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .success();
    let receipt: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    let head_path = dir.path().join("head.json");
    let head = json!({
        "len": receipt["log_head_len"],
        "head_hash": receipt["log_head_hash"],
        "signature": receipt["log_head_signature"],
    });
    fs::write(&head_path, serde_json::to_vec(&head).unwrap()).unwrap();
    audit_cmd(&key, &log_path, Some(&head_path))
        .assert()
        .success()
        .stdout(contains("log: 1 entries"))
        .stdout(contains("head len: 1"));
    audit_cmd(&key, &log_path, None)
        .assert()
        .success()
        .stdout(contains("log: 1 entries"));
}

#[test]
fn audit_subcommand_rejects_broken_prev() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .success();
    let mut value: Value = serde_json::from_slice(&fs::read(&log_path).unwrap()).unwrap();
    value["prev_hash"] = json!("00".repeat(32));
    fs::write(&log_path, format!("{value}\n")).unwrap();
    audit_cmd(&key, &log_path, None)
        .assert()
        .failure()
        .stderr(contains("prev_hash"));
}

fn write_policy(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    path
}

fn assert_policy_refuses(dir: &Path, key: &Path, commitment: &Path, policy: &Path, stem: &str) {
    let out = dir.join(format!("{stem}.receipt.json"));
    let log_path = dir.join(format!("{stem}.log"));
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--commitment-policy",
            policy.to_str().unwrap(),
            "--beacon-url",
            "http://127.0.0.1:1",
            "--timeout",
            "10",
            "--log",
            log_path.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains("commitment.policy"));
    assert!(!out.exists());
    assert!(!log_path.exists());
}

#[test]
fn sign_with_policy_allows_allowlisted_root() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let policy = write_policy(
        dir.path(),
        "policy.json",
        &format!("{{\"allow_roots\":[\"{}\"]}}", hex_bytes(&[1u8; 32])),
    );
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--commitment-policy",
            policy.to_str().unwrap(),
            "--beacon-url",
            &url,
            "--timeout",
            "10",
            "--log",
            log_path.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(out.exists());
    assert_eq!(read_entries(&log_path).len(), 1);
}

#[test]
fn sign_with_policy_refuses_unlisted_root_without_side_effects() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let policy = write_policy(
        dir.path(),
        "policy.json",
        &format!("{{\"allow_roots\":[\"{}\"]}}", hex_bytes(&[9u8; 32])),
    );
    assert_policy_refuses(dir.path(), &key, &commitment, &policy, "fresh");

    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .success();
    let before = fs::read(&log_path).unwrap();
    let reissue_out = dir.path().join("reissue-receipt.json");
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--commitment-policy",
            policy.to_str().unwrap(),
            "--beacon-url",
            "http://127.0.0.1:1",
            "--timeout",
            "10",
            "--log",
            log_path.to_str().unwrap(),
            "--out",
            reissue_out.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(contains("commitment.policy"));
    assert!(!reissue_out.exists());
    assert_eq!(fs::read(&log_path).unwrap(), before);
}

#[test]
fn sign_with_policy_allows_allowlisted_commitment_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let bound = Commitment::new([1u8; 32], 10, 3, 34_230_592, [2u8; 32]);
    let policy = write_policy(
        dir.path(),
        "policy.json",
        &format!(
            "{{\"allow_commitment_sha256\":[\"{}\"]}}",
            hex_bytes(&bound.sha256().unwrap())
        ),
    );
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--commitment-policy",
            policy.to_str().unwrap(),
            "--beacon-url",
            &url,
            "--timeout",
            "10",
            "--log",
            log_path.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(out.exists());
    assert_eq!(read_entries(&log_path).len(), 1);
}

#[test]
fn sign_with_policy_refuses_mismatched_commitment_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let policy = write_policy(
        dir.path(),
        "policy.json",
        &format!(
            "{{\"allow_commitment_sha256\":[\"{}\"]}}",
            hex_bytes(&[7u8; 32])
        ),
    );
    assert_policy_refuses(dir.path(), &key, &commitment, &policy, "hash");
}

#[test]
fn sign_with_policy_rejects_empty_policy_file() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let policy = write_policy(dir.path(), "policy.json", "{}");
    assert_policy_refuses(dir.path(), &key, &commitment, &policy, "empty-object");
}

#[test]
fn sign_with_policy_rejects_empty_lists() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let only_empty = write_policy(dir.path(), "only-empty.json", "{\"allow_roots\":[]}");
    assert_policy_refuses(dir.path(), &key, &commitment, &only_empty, "only-empty");
    let mixed = write_policy(
        dir.path(),
        "mixed-empty.json",
        &format!(
            "{{\"allow_roots\":[],\"allow_commitment_sha256\":[\"{}\"]}}",
            hex_bytes(&[3u8; 32])
        ),
    );
    assert_policy_refuses(dir.path(), &key, &commitment, &mixed, "mixed-empty");
}

#[test]
fn sign_with_policy_rejects_malformed_policy() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let root = hex_bytes(&[1u8; 32]);
    let missing = dir.path().join("missing.json");
    assert_policy_refuses(dir.path(), &key, &commitment, &missing, "missing-file");
    let cases: [(&str, String); 6] = [
        ("bad-json", "{not json".to_string()),
        ("unknown-field", format!("{{\"roots\":[\"{root}\"]}}")),
        ("short-hex", "{\"allow_roots\":[\"abcd\"]}".to_string()),
        (
            "uppercase-hex",
            format!("{{\"allow_roots\":[\"{}\"]}}", "AB".repeat(32)),
        ),
        (
            "duplicate-entry",
            format!("{{\"allow_roots\":[\"{root}\",\"{root}\"]}}"),
        ),
        (
            "oversized",
            format!("{{\"allow_roots\":[\"{root}\"]}} {}", " ".repeat(4096)),
        ),
    ];
    for (stem, body) in cases {
        let policy = write_policy(dir.path(), &format!("{stem}.json"), &body);
        assert_policy_refuses(dir.path(), &key, &commitment, &policy, stem);
    }
}

fn stdout_json(output: &std::process::Output) -> Value {
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn sign_json_signed_summary() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    let mut command = sign_cmd(&key, &commitment, &url, &out, &log_path);
    command.arg("--json");
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let value = stdout_json(&output);
    let receipt: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(value["verdict"], json!("signed"));
    assert_eq!(value["commitment_policy_applied"], json!(false));
    assert_eq!(value["commitment_sha256"], receipt["commitment_sha256"]);
    assert_eq!(value["commitment_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(value["signed_at_round"], json!(34_230_592));
    assert_eq!(value["log_index"], json!(0));
    assert_eq!(value["selection_round"], json!(34_230_594));
    assert_eq!(value["server"], json!("server-a"));
    assert_eq!(value["receipt"], json!(out.to_str().unwrap()));
}

#[test]
fn sign_json_refused_by_policy() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let policy = write_policy(
        dir.path(),
        "policy.json",
        &format!("{{\"allow_roots\":[\"{}\"]}}", hex_bytes(&[9u8; 32])),
    );
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let output = Command::cargo_bin("drawproof-server")
        .unwrap()
        .args([
            "sign",
            "--json",
            "--key",
            key.to_str().unwrap(),
            "--commitment",
            commitment.to_str().unwrap(),
            "--commitment-policy",
            policy.to_str().unwrap(),
            "--beacon-url",
            "http://127.0.0.1:1",
            "--timeout",
            "10",
            "--log",
            log_path.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let value = stdout_json(&output);
    assert_eq!(value["verdict"], json!("refused"));
    assert_eq!(value["commitment_policy_applied"], json!(true));
    assert!(
        value["error"]
            .as_str()
            .unwrap()
            .contains("commitment.policy")
    );
    assert!(!out.exists());
    assert!(!log_path.exists());
}

#[test]
fn audit_json_ok_summary() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .success();
    let receipt: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    let mut command = audit_cmd(&key, &log_path, None);
    command.arg("--json");
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let value = stdout_json(&output);
    assert_eq!(value["verdict"], json!("ok"));
    assert_eq!(value["entries"], json!(1));
    assert_eq!(value["head_len"], json!(1));
    assert_eq!(value["head_hash"], receipt["log_head_hash"]);
}

#[test]
fn audit_json_broken_chain() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_key(dir.path());
    let commitment = write_commitment(dir.path(), 34_230_592);
    let out = dir.path().join("receipt.json");
    let log_path = dir.path().join("signer.log");
    let url = mock_latest(34_230_592, 2);
    sign_cmd(&key, &commitment, &url, &out, &log_path)
        .assert()
        .success();
    let mut value: Value = serde_json::from_slice(&fs::read(&log_path).unwrap()).unwrap();
    value["prev_hash"] = json!("00".repeat(32));
    fs::write(&log_path, format!("{value}\n")).unwrap();
    let mut command = audit_cmd(&key, &log_path, None);
    command.arg("--json");
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let value = stdout_json(&output);
    assert_eq!(value["verdict"], json!("broken"));
    assert!(value["error"].as_str().unwrap().contains("prev_hash"));
}
