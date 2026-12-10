use std::fs;
use std::path::PathBuf;

use drawproof_lib::{
    beacon, bundle, commitment::Commitment, derive, files, keyfile, log, manifest::Manifest,
    merkle, receipt, report,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

const ROOT: &str = "453d177f91e1a8557aceec50adc13f7d87601fa1dd203877160492b90a9cbcfb";
const NONCE: &str = "3cb175a043137ab5206fef13acf0df3f02aadc3f5cbc851068ba25cd45d4c35d";
const RANDOMNESS: &str = "9e6019434f1c7146624a7c4450f3dadae496260065974001747033bd7d8cfd13";
const REGISTRATION_ROUND: u64 = 34_230_592;
const BEACON_ROUND: u64 = 34_230_594;

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn verified_beacon() -> drand::VerifiedBeacon {
    let bytes = fs::read(fixture("quicknet-34230594.json")).unwrap();
    beacon::verify_json(&bytes, BEACON_ROUND).unwrap()
}

fn manifest(n: usize) -> Manifest {
    let lines: Vec<String> = (0..n)
        .map(|i| format!(r#"{{"id":"item-{i:03}","sha256":"{:064x}"}}"#, i + 1))
        .collect();
    Manifest::from_jsonl(lines.join("\n").as_bytes()).unwrap()
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn logged_receipt(
    c: &Commitment,
    key: &SigningKey,
    server: &str,
    round: u64,
) -> drawproof_lib::Result<receipt::Receipt> {
    let genesis = log::genesis_hash(server, &key.verifying_key().to_bytes())?;
    let entry = log_entry(
        server,
        0,
        round,
        &hex::encode(c.sha256()?),
        hex::encode(genesis),
    );
    receipt::sign(c, key, server, round, &entry)
}

fn fixed_commitment() -> Commitment {
    Commitment::new(hex32(ROOT), 10, 5, 100, hex32(NONCE))
}

fn working_bundle() -> bundle::Bundle {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let r = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    bundle::build(&m, &c, &b, vec![r], 1).unwrap()
}

fn tampered<F: Fn(&mut Value)>(b: &bundle::Bundle, mutate: F) -> String {
    let mut v = serde_json::to_value(b).unwrap();
    mutate(&mut v);
    let t: bundle::Bundle = serde_json::from_value(v).unwrap();
    bundle::verify_unpinned(&t).unwrap_err().to_string()
}

#[test]
fn commitment_golden() {
    let c = fixed_commitment();
    let bytes = c.canonical_bytes().unwrap();
    assert_eq!(
        bytes,
        b"drawproof/v1\nroot=453d177f91e1a8557aceec50adc13f7d87601fa1dd203877160492b90a9cbcfb\nn=10\nk=5\nround=100\nnonce=3cb175a043137ab5206fef13acf0df3f02aadc3f5cbc851068ba25cd45d4c35d".to_vec()
    );
    assert_eq!(
        hex::encode(c.sha256().unwrap()),
        "e596c1a6a894e2e712c401fb9d908da483683d8edc1aa31be4af76ab3774cae0"
    );
}

#[test]
fn commitment_rejects_short_hex() {
    let mut c = fixed_commitment();
    c.root = "00".to_string();
    let err = c.validate().unwrap_err().to_string();
    assert!(err.contains("commitment.root"), "{err}");
}

#[test]
fn derivation_matches_vectors() {
    let root = hex32(ROOT);
    let randomness = hex32(RANDOMNESS);
    assert_eq!(
        derive::indices(&randomness, &root, 10, 5).unwrap(),
        vec![6, 1, 2, 4, 3]
    );
    assert_eq!(
        derive::indices(&randomness, &root, 3, 2).unwrap(),
        vec![2, 0]
    );
    assert_eq!(
        derive::indices(&randomness, &root, 7, 7).unwrap(),
        vec![2, 3, 6, 5, 0, 1, 4]
    );
    assert_eq!(
        derive::indices(&randomness, &root, 1000, 10).unwrap(),
        vec![796, 381, 851, 992, 764, 483, 743, 2, 319, 202]
    );
}

#[test]
fn derivation_rejects_bad_bounds() {
    let root = hex32(ROOT);
    let randomness = hex32(RANDOMNESS);
    assert!(derive::indices(&randomness, &root, 0, 1).is_err());
    assert!(derive::indices(&randomness, &root, 3, 0).is_err());
    assert!(derive::indices(&randomness, &root, 3, 4).is_err());
}

#[test]
fn merkle_golden_and_proofs() {
    let leaves = [b"a".as_slice(), b"b".as_slice(), b"c".as_slice()]
        .iter()
        .map(|data| merkle::leaf_hash(data))
        .collect::<Vec<_>>();
    assert_eq!(
        hex::encode(merkle::root(&leaves)),
        "36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1"
    );
    for index in 0..leaves.len() {
        let proof = merkle::proof(&leaves, index).unwrap();
        assert!(merkle::verify_inclusion(
            leaves[index],
            index as u64,
            leaves.len() as u64,
            &proof,
            merkle::root(&leaves)
        ));
    }
}

#[test]
fn merkle_rejects_tampered_proof() {
    let leaves = [b"a".as_slice(), b"b".as_slice(), b"c".as_slice()]
        .iter()
        .map(|data| merkle::leaf_hash(data))
        .collect::<Vec<_>>();
    let root = merkle::root(&leaves);
    let mut proof = merkle::proof(&leaves, 1).unwrap();
    proof[0][0] ^= 0xff;
    assert!(!merkle::verify_inclusion(
        leaves[1],
        1,
        leaves.len() as u64,
        &proof,
        root
    ));
}

#[test]
fn manifest_sorts_and_hashes() {
    let m = Manifest::from_jsonl(
        br#"{"id":"b","sha256":"0000000000000000000000000000000000000000000000000000000000000002"}
{"id":"a","sha256":"0000000000000000000000000000000000000000000000000000000000000001"}"#,
    )
    .unwrap();
    assert_eq!(m.entries[0].id, "a");
    assert_eq!(m.entries[1].id, "b");
    assert_eq!(
        m.root,
        merkle::root(&[m.leaf(0).unwrap(), m.leaf(1).unwrap()])
    );
}

#[test]
fn manifest_and_merkle_reject_out_of_range_indices() {
    let m = manifest(3);
    let leaf_err = m.leaf(3).unwrap_err().to_string();
    assert!(leaf_err.contains("manifest.index"), "{leaf_err}");
    let proof_err = m.proof(3).unwrap_err().to_string();
    assert!(proof_err.contains("manifest.index"), "{proof_err}");
    assert!(m.leaf(2).is_ok());
    let proof = m.proof(2).unwrap();
    assert!(merkle::verify_inclusion(
        m.leaf(2).unwrap(),
        2,
        m.len(),
        &proof,
        m.root
    ));
    let one = manifest(1);
    assert!(one.leaf(0).is_ok());
    assert!(one.proof(0).unwrap().is_empty());
    assert!(one.leaf(1).is_err());
    assert!(one.proof(1).is_err());
    let leaves: Vec<[u8; 32]> = (0..3u8).map(|byte| merkle::leaf_hash(&[byte])).collect();
    let levels = merkle::levels(&leaves);
    let merkle_err = merkle::proof(&leaves, 3).unwrap_err().to_string();
    assert!(merkle_err.contains("merkle.index"), "{merkle_err}");
    assert!(merkle::proof(&leaves, 2).is_ok());
    assert!(merkle::proof(&[], 0).is_err());
    assert!(merkle::proof_from_levels(&levels, 3).is_err());
    assert!(merkle::proof_from_levels(&levels, 2).is_ok());
    assert!(merkle::proof_from_levels(&[], 0).is_err());
}

#[test]
fn manifest_rejects_duplicates() {
    let err = Manifest::from_jsonl(
        br#"{"id":"a","sha256":"0000000000000000000000000000000000000000000000000000000000000001"}
{"id":"a","sha256":"0000000000000000000000000000000000000000000000000000000000000002"}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("manifest"), "{err}");
}

#[test]
fn manifest_rejects_bad_hash() {
    let err = Manifest::from_jsonl(br#"{"id":"a","sha256":"00"}"#)
        .unwrap_err()
        .to_string();
    assert!(err.contains("manifest"), "{err}");
}

#[test]
fn beacon_fixture_verifies_offline() {
    let bytes = fs::read(fixture("quicknet-34230594.json")).unwrap();
    let verified = beacon::verify_json(&bytes, BEACON_ROUND).unwrap();
    assert_eq!(verified.round(), BEACON_ROUND);
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        hex::encode(verified.randomness()),
        raw["randomness"].as_str().unwrap()
    );
}

#[test]
fn beacon_rejects_tampered_signature() {
    let bytes = fs::read(fixture("quicknet-34230594.json")).unwrap();
    let mut raw: Value = serde_json::from_slice(&bytes).unwrap();
    raw["signature"] = json!("00");
    let err = beacon::verify_json(&serde_json::to_vec(&raw).unwrap(), BEACON_ROUND)
        .unwrap_err()
        .to_string();
    assert!(err.contains("beacon.signature"), "{err}");
}

#[test]
fn receipt_roundtrip_and_tamper() {
    let c = fixed_commitment();
    let r = logged_receipt(&c, &signing_key(), "server-a", 99).unwrap();
    receipt::verify(&c, &r).unwrap();
    let mut wrong_server = r.clone();
    wrong_server.server = "server-b".to_string();
    assert!(receipt::verify(&c, &wrong_server).is_err());
    let mut wrong_round = r.clone();
    wrong_round.signed_at_round = 101;
    assert!(receipt::verify(&c, &wrong_round).is_err());
}

#[test]
fn receipt_rejects_wrong_commitment() {
    let c = fixed_commitment();
    let r = logged_receipt(&c, &signing_key(), "server-a", 99).unwrap();
    let mut other = c.clone();
    other.nonce = "11".repeat(32);
    let err = receipt::verify(&other, &r).unwrap_err().to_string();
    assert!(err.contains("receipt"), "{err}");
}

#[test]
fn bundle_build_and_verify() {
    let b = working_bundle();
    let key = signing_key().verifying_key().to_bytes();
    let verified = bundle::verify(&b, &[key], Some(1)).unwrap();
    assert_eq!(verified.sample_count, 5);
    assert_eq!(verified.receipts_present, 1);
    assert_eq!(verified.timely_receipts, 1);
    assert_eq!(verified.beacon_round, BEACON_ROUND);
    assert_eq!(verified.required, 1);
}

type Case = (&'static str, fn(&mut Value));

#[test]
fn bundle_rejects_each_tampered_field() {
    let b = working_bundle();
    let cases: Vec<Case> = vec![
        ("version", |v| v["version"] = json!("other")),
        ("chain.hash", |v| v["chain"]["hash"] = json!("00")),
        ("chain.public_key", |v| {
            v["chain"]["public_key"] = json!("00")
        }),
        ("chain.network", |v| v["chain"]["network"] = json!("other")),
        ("commitment.root", |v| v["commitment"]["root"] = json!("00")),
        ("sample", |v| v["commitment"]["n"] = json!(11)),
        ("sample.length", |v| v["commitment"]["k"] = json!(6)),
        ("beacon.round", |v| v["commitment"]["round"] = json!(1)),
        ("commitment.nonce", |v| {
            v["commitment"]["nonce"] = json!("00")
        }),
        ("beacon.round", |v| v["beacon"]["round"] = json!(1)),
        ("beacon.signature", |v| {
            v["beacon"]["signature"] = json!("00")
        }),
        ("beacon.randomness", |v| {
            v["beacon"]["randomness"] = json!("00")
        }),
        ("bundle.required", |v| v["required"] = json!(2)),
        ("receipt.public_key", |v| {
            v["receipts"][0]["public_key"] = json!("00")
        }),
        ("receipt.signature", |v| {
            v["receipts"][0]["signature"] = json!("00")
        }),
        ("receipt.log_entry_hash", |v| {
            v["receipts"][0]["signed_at_round"] = json!(BEACON_ROUND)
        }),
        ("receipt.log_entry_hash", |v| {
            v["receipts"][0]["server"] = json!("server-b")
        }),
        ("receipt.commitment_sha256", |v| {
            v["receipts"][0]["commitment_sha256"] = json!("00")
        }),
        ("receipt.log_head_len", |v| {
            v["receipts"][0]["log_index"] = json!(9)
        }),
        ("receipt.log_entry_hash", |v| {
            v["receipts"][0]["log_prev_hash"] = json!("00".repeat(32))
        }),
        ("receipt.log_entry_hash", |v| {
            v["receipts"][0]["log_entry_hash"] = json!("00".repeat(32))
        }),
        ("receipt.log_head_len", |v| {
            v["receipts"][0]["log_head_len"] = json!(9)
        }),
        ("receipt.log_head_hash", |v| {
            v["receipts"][0]["log_head_hash"] = json!("00".repeat(32))
        }),
        ("receipt.log_head_signature", |v| {
            v["receipts"][0]["log_head_signature"] = json!("00".repeat(64))
        }),
        ("sample.index", |v| v["sample"][0]["index"] = json!(9)),
        ("sample.proof", |v| {
            v["sample"][0]["item_id"] = json!("evil")
        }),
        ("sample.item_hash", |v| {
            v["sample"][0]["item_hash"] = json!("00")
        }),
        ("sample.proof", |v| v["sample"][0]["proof"][0] = json!("00")),
    ];
    for (field, mutate) in cases {
        let err = tampered(&b, mutate);
        assert!(err.contains(field), "{field}: {err}");
    }
}

#[test]
fn report_escapes_server_name() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let r = logged_receipt(
        &c,
        &signing_key(),
        "<script>alert(1)</script>",
        BEACON_ROUND - 1,
    )
    .unwrap();
    let built = bundle::build(&m, &c, &b, vec![r], 1).unwrap();
    let verified = bundle::verify_unpinned(&built).unwrap();
    let html = report::html_unpinned(&verified);
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("Internally consistent"));
    assert!(html.contains("No signer policy was supplied"));
}

#[test]
fn keyfile_roundtrip_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.key");
    let generated = keyfile::generate("server-a").unwrap();
    keyfile::write(&path, &generated).unwrap();
    let (name, key) = keyfile::load(&path).unwrap();
    assert_eq!(name, "server-a");
    assert_eq!(
        hex::encode(key.verifying_key().to_bytes()),
        hex::encode(generated.signing_key().unwrap().verifying_key().to_bytes())
    );
    assert!(keyfile::write(&path, &generated).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
}

#[test]
#[ignore = "requires network access to api.drand.sh"]
fn live_quicknet_beacon_verifies() {
    let verified =
        beacon::fetch_latest(beacon::DEFAULT_URL, std::time::Duration::from_secs(20)).unwrap();
    assert!(verified.round() > 0);
}

#[test]
fn capped_reader_rejects_oversized_documents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    fs::write(&path, b"0123456789").unwrap();
    let err = files::read_capped(&path, 4, "bundle")
        .unwrap_err()
        .to_string();
    assert!(err.contains("bundle"), "{err}");
    assert!(files::read_capped(&path, 10, "bundle").is_ok());
}

#[test]
fn atomic_write_replaces_destination_without_litter() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("out.json");
    fs::write(&path, b"old-content").unwrap();
    files::write_atomic(&path, b"new-content", "test").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new-content");
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["out.json"]);
}

#[test]
#[cfg(unix)]
fn atomic_write_failure_leaves_destination_intact() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("out.json");
    fs::write(&path, b"old-content").unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let result = files::write_atomic(&path, b"new-content", "test");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(result.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"old-content");
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["out.json"]);
}

#[test]
fn bundle_save_overwrite_roundtrips_without_litter() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    let built = working_bundle();
    built.save(&path).unwrap();
    let first = fs::read(&path).unwrap();
    built.save(&path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), first);
    assert!(bundle::Bundle::load(&path).is_ok());
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["bundle.json"]);
}

#[test]
fn scale_100k_load_build_verify_within_budget() {
    let lines: Vec<String> = (0..100_000)
        .map(|i| format!(r#"{{"id":"item-{i:03}","sha256":"{:064x}"}}"#, i + 1))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("manifest.jsonl");
    fs::write(&path, lines.join("\n")).unwrap();
    let start = std::time::Instant::now();
    let m = Manifest::load(&path).unwrap();
    assert_eq!(m.len(), 100_000);
    let c = Commitment::new(m.root, m.len(), 10, REGISTRATION_ROUND, hex32(NONCE));
    let receipts: Vec<receipt::Receipt> = [1u8, 2, 3]
        .iter()
        .map(|seed| {
            let key = SigningKey::from_bytes(&[*seed; 32]);
            let server = format!("server-{seed}");
            logged_receipt(&c, &key, &server, BEACON_ROUND - 1).unwrap()
        })
        .collect();
    let keys: Vec<[u8; 32]> = [1u8, 2, 3]
        .iter()
        .map(|seed| {
            SigningKey::from_bytes(&[*seed; 32])
                .verifying_key()
                .to_bytes()
        })
        .collect();
    let built = bundle::build(&m, &c, &verified_beacon(), receipts, 3).unwrap();
    let verified = bundle::verify(&built, &keys, Some(3)).unwrap();
    assert_eq!(verified.sample_count, 10);
    assert_eq!(verified.receipts_present, 3);
    assert_eq!(verified.timely_receipts, 3);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(120),
        "100k load build verify exceeded 120s"
    );
}

#[test]
fn bundle_rejects_duplicate_receipt_keys() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let first = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    let second = logged_receipt(&c, &signing_key(), "server-b", BEACON_ROUND - 1).unwrap();
    let err = bundle::build(&m, &c, &b, vec![first, second], 1)
        .unwrap_err()
        .to_string();
    assert!(err.contains("receipt.public_key"), "{err}");
}

#[test]
fn single_item_bundle_verifies() {
    let m = manifest(1);
    let c = Commitment::new(m.root, 1, 1, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let r = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    let built = bundle::build(&m, &c, &b, vec![r], 1).unwrap();
    let key = signing_key().verifying_key().to_bytes();
    let verified = bundle::verify(&built, &[key], Some(1)).unwrap();
    assert_eq!(verified.sample_count, 1);
    assert!(built.sample[0].proof.is_empty());
}

#[test]
fn policy_requires_allowlisted_signers() {
    let b = working_bundle();
    let key = signing_key().verifying_key().to_bytes();
    let verified = bundle::verify(&b, &[key], None).unwrap();
    assert_eq!(verified.policy_signers, 1);
    assert_eq!(verified.required, 1);
    let html = report::html(&verified);
    assert!(html.contains("Verified."));
    assert!(html.contains("allowlisted signers"));
    let other = SigningKey::from_bytes(&[8u8; 32])
        .verifying_key()
        .to_bytes();
    let err = bundle::verify(&b, &[other], Some(1))
        .unwrap_err()
        .to_string();
    assert!(err.contains("policy.required"), "{err}");
    let err = bundle::verify(&b, &[key], Some(2)).unwrap_err().to_string();
    assert!(err.contains("policy.required"), "{err}");
}

#[test]
fn late_receipt_is_not_timely() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let r = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND).unwrap();
    let err = bundle::build(&m, &c, &b, vec![r], 1)
        .unwrap_err()
        .to_string();
    assert!(err.contains("bundle.required"), "{err}");
}

#[test]
fn receipt_before_commitment_round_is_not_timely() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let r = logged_receipt(&c, &signing_key(), "server-a", REGISTRATION_ROUND - 1).unwrap();
    let err = bundle::build(&m, &c, &b, vec![r], 1)
        .unwrap_err()
        .to_string();
    assert!(err.contains("bundle.required"), "{err}");
}

#[test]
fn receipt_at_commitment_round_is_timely() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let r = logged_receipt(&c, &signing_key(), "server-a", REGISTRATION_ROUND).unwrap();
    let built = bundle::build(&m, &c, &b, vec![r], 1).unwrap();
    let key = signing_key().verifying_key().to_bytes();
    let verified = bundle::verify(&built, &[key], Some(1)).unwrap();
    assert_eq!(verified.timely_receipts, 1);
    assert!(verified.receipts[0].timely);
}

#[test]
fn verify_rejects_receipt_before_commitment_round() {
    let mut b = working_bundle();
    let r = logged_receipt(
        &b.commitment.clone(),
        &signing_key(),
        "server-a",
        REGISTRATION_ROUND - 1,
    )
    .unwrap();
    b.receipts = vec![r];
    let key = signing_key().verifying_key().to_bytes();
    let err = bundle::verify(&b, &[key], Some(1)).unwrap_err().to_string();
    assert!(err.contains("policy.required"), "{err}");
}

#[test]
fn policy_ignores_non_allowlisted_receipts() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let first = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    let second_key = SigningKey::from_bytes(&[8u8; 32]);
    let second = logged_receipt(&c, &second_key, "server-b", BEACON_ROUND - 1).unwrap();
    let built = bundle::build(&m, &c, &b, vec![first, second], 1).unwrap();
    let allowed = signing_key().verifying_key().to_bytes();
    let verified = bundle::verify(&built, &[allowed], Some(1)).unwrap();
    assert_eq!(verified.timely_receipts, 1);
    assert!(verified.receipts[0].counted);
    assert!(verified.receipts[0].timely);
    assert!(!verified.receipts[1].counted);
    assert!(!verified.receipts[1].timely);
    assert!(report::html(&verified).contains("<td><code>no</code></td>"));
}

fn log_entry(
    server: &str,
    index: u64,
    round: u64,
    commitment_sha256: &str,
    prev_hash: String,
) -> log::LogEntry {
    log::LogEntry {
        server: server.to_string(),
        index,
        signed_at_round: round,
        commitment_sha256: commitment_sha256.to_string(),
        prev_hash,
    }
}

fn golden_chain() -> Vec<log::LogEntry> {
    let key = signing_key();
    let genesis = log::genesis_hash("server-a", &key.verifying_key().to_bytes()).unwrap();
    let hashes = ["11".repeat(32), "22".repeat(32), "33".repeat(32)];
    let mut chain = Vec::new();
    let mut prev = hex::encode(genesis);
    for (i, commitment_sha256) in hashes.iter().enumerate() {
        let entry = log_entry("server-a", i as u64, 99 + i as u64, commitment_sha256, prev);
        prev = hex::encode(log::entry_hash(&entry).unwrap());
        chain.push(entry);
    }
    chain
}

fn golden_head(key: &SigningKey, chain: &[log::LogEntry]) -> log::LogHead {
    let last = log::entry_hash(chain.last().unwrap()).unwrap();
    log::sign_head(key, "server-a", chain.len() as u64, &last).unwrap()
}

#[test]
fn log_golden() {
    let genesis = log::genesis_hash("server-a", &[0x11u8; 32]).unwrap();
    assert_eq!(
        hex::encode(genesis),
        "6d1321409cba955a2e871f46b80b2df8d4f0f8164d10546beabe4ba9bc9fc848"
    );
    let entry = log_entry(
        "server-a",
        0,
        99,
        "e596c1a6a894e2e712c401fb9d908da483683d8edc1aa31be4af76ab3774cae0",
        hex::encode(genesis),
    );
    assert_eq!(
        hex::encode(log::entry_hash(&entry).unwrap()),
        "7b44df980f327a571d7186f55150f648603b06e4ebdabdfa110d401eb7c22b1c"
    );
}

#[test]
fn audit_accepts_golden_chain() {
    let key = signing_key();
    let pubkey = key.verifying_key().to_bytes();
    let chain = golden_chain();
    let head = golden_head(&key, &chain);
    log::audit(&chain, "server-a", &pubkey, Some(&head)).unwrap();
    let genesis = log::genesis_hash("server-a", &pubkey).unwrap();
    let empty_head = log::sign_head(&key, "server-a", 0, &genesis).unwrap();
    log::audit(&[], "server-a", &pubkey, Some(&empty_head)).unwrap();
    log::audit(&chain, "server-a", &pubkey, None).unwrap();
}

#[test]
fn audit_rejects_broken_prev() {
    let key = signing_key();
    let chain = {
        let mut chain = golden_chain();
        chain[1].prev_hash = "00".repeat(32);
        chain
    };
    let err = log::audit(&chain, "server-a", &key.verifying_key().to_bytes(), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("prev_hash"), "{err}");
}

#[test]
fn audit_rejects_wrong_genesis_server() {
    let key = signing_key();
    let chain = golden_chain();
    let err = log::audit(&chain, "server-b", &key.verifying_key().to_bytes(), None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("prev_hash") || err.contains("genesis"),
        "{err}"
    );
}

#[test]
fn audit_rejects_head_from_other_key() {
    let key = signing_key();
    let chain = golden_chain();
    let other = SigningKey::from_bytes(&[8u8; 32]);
    let head = golden_head(&other, &chain);
    let err = log::audit(
        &chain,
        "server-a",
        &key.verifying_key().to_bytes(),
        Some(&head),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("signature"), "{err}");
}

#[test]
fn audit_rejects_index_gap() {
    let key = signing_key();
    let chain = {
        let mut chain = golden_chain();
        chain.remove(1);
        chain
    };
    let err = log::audit(&chain, "server-a", &key.verifying_key().to_bytes(), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("index"), "{err}");
}

#[test]
fn receipt_v2_golden() {
    let c = fixed_commitment();
    let key = signing_key();
    let r = logged_receipt(&c, &key, "server-a", 99).unwrap();
    receipt::verify(&c, &r).unwrap();
    assert_eq!(r.log_index, 0);
    assert_eq!(r.log_head_len, 1);
    assert_eq!(r.log_head_hash, r.log_entry_hash);
    assert_eq!(
        r.log_prev_hash,
        "faee77540d09a1eaedb7ed6f779c7a1724e69f4ee1eee60d31c5ff11efaa8fa9"
    );
    assert_eq!(
        r.log_entry_hash,
        "d9facded73b259470dc284f4248297b7f9970abdffd6798716beb6da2cfaebf3"
    );
    assert_eq!(
        r.log_head_signature,
        "e56f10ff21cf5548a12484e7aab9d2a9fb9606482283d698b0ea2b6b9326f96b43689b485928716135784821860d099a5ca4f2620f5ac9743dc026732bffff0c"
    );
    assert_eq!(
        r.signature,
        "58ea087dfe8015faf1defadbfcf1e9fe8287a45cda76c0c32b089d8ca7af269146579b7d3bd3e6ce890c46a8e37bd80b022a0554127ef43498bc230f71400a05"
    );
    let entry = log_entry(
        "server-a",
        r.log_index,
        99,
        &r.commitment_sha256,
        r.log_prev_hash.clone(),
    );
    let canonical = String::from_utf8(c.canonical_bytes().unwrap()).unwrap();
    let expected = format!(
        "drawproof/v2/receipt\nserver=server-a\nsigned_at_round=99\nlog_index=0\nlog_prev_hash={}\nlog_entry_hash={}\n{canonical}",
        r.log_prev_hash, r.log_entry_hash
    );
    assert_eq!(
        receipt::message(&c, "server-a", 99, &entry).unwrap(),
        expected.into_bytes()
    );
}

#[test]
fn bundle_v1_rejected() {
    let b = working_bundle();
    assert_eq!(b.version, "drawproof/v2");
    let err = tampered(&b, |v| v["version"] = json!("drawproof/v1"));
    assert!(err.contains("bundle.version"), "{err}");
    let mut v = serde_json::to_value(&b).unwrap();
    for field in [
        "log_index",
        "log_prev_hash",
        "log_entry_hash",
        "log_head_len",
        "log_head_hash",
        "log_head_signature",
    ] {
        v["receipts"][0].as_object_mut().unwrap().remove(field);
    }
    assert!(serde_json::from_value::<bundle::Bundle>(v).is_err());
}

#[test]
fn tampered_log_fields_rejected() {
    let c = fixed_commitment();
    let key = signing_key();
    let r = logged_receipt(&c, &key, "server-a", 99).unwrap();
    let mut wrong_index = r.clone();
    wrong_index.log_index = 7;
    assert!(
        receipt::verify(&c, &wrong_index)
            .unwrap_err()
            .to_string()
            .contains("receipt.log_head_len")
    );
    let mut wrong_head_len = r.clone();
    wrong_head_len.log_head_len = 2;
    assert!(
        receipt::verify(&c, &wrong_head_len)
            .unwrap_err()
            .to_string()
            .contains("receipt.log_head_len")
    );
    let mut forked = r.clone();
    let other = SigningKey::from_bytes(&[8u8; 32]);
    let entry_bytes = hex32(&r.log_entry_hash);
    let head = log::sign_head(&other, "server-a", 1, &entry_bytes).unwrap();
    forked.log_head_signature = head.signature;
    assert!(
        receipt::verify(&c, &forked)
            .unwrap_err()
            .to_string()
            .contains("receipt.log_head_signature")
    );
}

#[test]
fn build_refuses_bad_log_snapshot() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let mut r = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    r.log_head_hash = "00".repeat(32);
    let err = bundle::build(&m, &c, &b, vec![r], 1)
        .unwrap_err()
        .to_string();
    assert!(err.contains("receipt.log_head_hash"), "{err}");
}

fn variant_manifest(variant: u64) -> Manifest {
    let lines: Vec<String> = (0..10)
        .map(|i| {
            let value = if i == 9 { 1000 + variant } else { i + 1 };
            format!(r#"{{"id":"item-{i:03}","sha256":"{value:064x}"}}"#)
        })
        .collect();
    Manifest::from_jsonl(lines.join("\n").as_bytes()).unwrap()
}

#[test]
fn cherry_pick_all_variants_verify_and_audit_exposes_count() {
    let key = signing_key();
    let pubkey = key.verifying_key().to_bytes();
    let genesis = log::genesis_hash("server-a", &pubkey).unwrap();
    let beacon_proof = verified_beacon();
    let mut entries = Vec::new();
    let mut prev = hex::encode(genesis);
    let mut bundles = Vec::new();
    for variant in 0..3u64 {
        let m = variant_manifest(variant);
        let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
        let entry = log_entry(
            "server-a",
            variant,
            BEACON_ROUND - 1,
            &hex::encode(c.sha256().unwrap()),
            prev,
        );
        prev = hex::encode(log::entry_hash(&entry).unwrap());
        entries.push(entry.clone());
        let r = receipt::sign(&c, &key, "server-a", BEACON_ROUND - 1, &entry).unwrap();
        bundles.push(bundle::build(&m, &c, &beacon_proof, vec![r], 1).unwrap());
    }
    for bundle in &bundles {
        let verified = bundle::verify(bundle, &[pubkey], Some(1)).unwrap();
        assert_eq!(verified.timely_receipts, 1);
    }
    let last_hash = log::entry_hash(entries.last().unwrap()).unwrap();
    let head = log::sign_head(&key, "server-a", 3, &last_hash).unwrap();
    log::audit(&entries, "server-a", &pubkey, Some(&head)).unwrap();
    let in_window = entries
        .iter()
        .filter(|entry| {
            entry.signed_at_round >= REGISTRATION_ROUND && entry.signed_at_round < BEACON_ROUND
        })
        .count();
    assert_eq!(in_window, 3);
}

#[test]
fn log_loss_bundle_still_verifies_but_audit_evidence_gone() {
    let b = working_bundle();
    let key = signing_key().verifying_key().to_bytes();
    bundle::verify(&b, &[key], Some(1)).unwrap();
    let key = signing_key();
    let receipt = &b.receipts[0];
    let head = log::LogHead {
        len: receipt.log_head_len,
        head_hash: receipt.log_head_hash.clone(),
        signature: receipt.log_head_signature.clone(),
    };
    let err = log::audit(
        &[],
        "server-a",
        &key.verifying_key().to_bytes(),
        Some(&head),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("len"), "{err}");
}

#[test]
fn unallowlisted_log_receipt_not_counted() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let allowed = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    let other_key = SigningKey::from_bytes(&[8u8; 32]);
    let other = logged_receipt(&c, &other_key, "server-b", BEACON_ROUND - 1).unwrap();
    let built = bundle::build(&m, &c, &b, vec![allowed, other], 1).unwrap();
    let pubkey = signing_key().verifying_key().to_bytes();
    let verified = bundle::verify(&built, &[pubkey], Some(1)).unwrap();
    assert_eq!(verified.timely_receipts, 1);
    assert!(verified.receipts[0].counted && verified.receipts[0].timely);
    assert!(!verified.receipts[1].counted && !verified.receipts[1].timely);
}

#[test]
fn allowlisted_bad_head_rejected_even_when_quorum_met_elsewhere() {
    let m = manifest(10);
    let c = Commitment::new(m.root, m.len(), 5, REGISTRATION_ROUND, hex32(NONCE));
    let b = verified_beacon();
    let good = logged_receipt(&c, &signing_key(), "server-a", BEACON_ROUND - 1).unwrap();
    let mut built = bundle::build(&m, &c, &b, vec![good], 1).unwrap();
    let other_key = SigningKey::from_bytes(&[8u8; 32]);
    let mut bad = logged_receipt(&c, &other_key, "server-b", BEACON_ROUND - 1).unwrap();
    let wrong_key = SigningKey::from_bytes(&[9u8; 32]);
    let entry_hash = hex32(&bad.log_entry_hash);
    let head = log::sign_head(&wrong_key, "server-b", 1, &entry_hash).unwrap();
    bad.log_head_signature = head.signature;
    built.receipts.push(bad);
    let pubkey = signing_key().verifying_key().to_bytes();
    let err = bundle::verify(&built, &[pubkey], Some(1))
        .unwrap_err()
        .to_string();
    assert!(err.contains("receipt.log_head_signature"), "{err}");
}

#[test]
fn verify_requires_signer_policy() {
    let b = working_bundle();
    let err = bundle::verify(&b, &[], None).unwrap_err().to_string();
    assert!(err.contains("policy"), "{err}");
    let err = bundle::verify(&b, &[], Some(1)).unwrap_err().to_string();
    assert!(err.contains("policy"), "{err}");
}

#[test]
fn beacon_rejects_remote_http_url() {
    let err = beacon::fetch_round(
        "http://10.255.255.1:81",
        1,
        std::time::Duration::from_millis(200),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("beacon.url"), "{err}");
}

#[test]
fn beacon_rejects_remote_http_latest_url() {
    let err = beacon::fetch_latest(
        "http://10.255.255.1:81",
        std::time::Duration::from_millis(200),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("beacon.url"), "{err}");
}

#[test]
fn beacon_rejects_userinfo_url() {
    let err = beacon::fetch_latest(
        "https://user:pass@10.255.255.1:81",
        std::time::Duration::from_millis(200),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("beacon.url"), "{err}");
    assert!(!err.contains("pass"), "{err}");
}

#[test]
fn beacon_rejects_garbage_scheme_url() {
    let err = beacon::fetch_round(
        "ftp://127.0.0.1:9",
        1,
        std::time::Duration::from_millis(200),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("beacon.url"), "{err}");
    let err = beacon::fetch_round("10.255.255.1:81", 1, std::time::Duration::from_millis(200))
        .unwrap_err()
        .to_string();
    assert!(err.contains("beacon.url"), "{err}");
}

#[test]
fn beacon_accepts_https_url() {
    let err = beacon::fetch_round("https://127.0.0.1:1", 1, std::time::Duration::from_secs(2))
        .unwrap_err()
        .to_string();
    assert!(err.contains("beacon.fetch"), "{err}");
    assert!(!err.contains("beacon.url"), "{err}");
}

#[test]
fn beacon_accepts_loopback_http_url() {
    let err = beacon::fetch_round("http://127.0.0.1:1", 1, std::time::Duration::from_secs(2))
        .unwrap_err()
        .to_string();
    assert!(err.contains("beacon.fetch"), "{err}");
    assert!(!err.contains("beacon.url"), "{err}");
}

#[test]
fn beacon_fetch_error_redacts_token_from_url() {
    let err = beacon::fetch_latest(
        "http://127.0.0.1:1/?token=TOPSECRET",
        std::time::Duration::from_secs(2),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("beacon.fetch"), "{err}");
    assert!(!err.contains("TOPSECRET"), "{err}");
    assert!(!err.contains("token="), "{err}");
    assert!(err.contains("127.0.0.1:1"), "{err}");
}

#[test]
fn beacon_fetch_error_redacts_path_secret_from_url() {
    let err = beacon::fetch_round(
        "https://127.0.0.1:1/PATHSECRET",
        1,
        std::time::Duration::from_secs(2),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("beacon.fetch"), "{err}");
    assert!(!err.contains("PATHSECRET"), "{err}");
}
