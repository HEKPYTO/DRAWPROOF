use std::fs;
use std::path::PathBuf;

use drawproof_lib::{
    beacon, bundle, commitment::Commitment, keyfile, keyfile::KeyFile, log, manifest::Manifest,
    merkle, receipt,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
const NONCE: &str = "3cb175a043137ab5206fef13acf0df3f02aadc3f5cbc851068ba25cd45d4c35d";
const REGISTRATION_ROUND: u64 = 34_230_592;
const BEACON_ROUND: u64 = 34_230_594;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_be_bytes()[..chunk.len()]);
        }
    }
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn seeded_leaves(n: usize, seed: u64) -> Vec<[u8; 32]> {
    let mut rng = Rng(seed ^ (n as u64).wrapping_mul(SEED));
    (0..n)
        .map(|index| {
            let mut data = Vec::with_capacity(24);
            data.extend_from_slice(&seed.to_be_bytes());
            data.extend_from_slice(&(index as u64).to_be_bytes());
            let mut tail = [0u8; 16];
            rng.fill(&mut tail);
            data.extend_from_slice(&tail);
            merkle::leaf_hash(&data)
        })
        .collect()
}

fn spec_leaf(id: &str, hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0u8]);
    hasher.update(b"drawproof/v1/item");
    hasher.update((id.len() as u32).to_be_bytes());
    hasher.update(id.as_bytes());
    hasher.update(hash);
    hasher.finalize().into()
}

fn spec_root(entries: &[(String, String)]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|(id, sha)| spec_leaf(id, &hex32(sha)))
        .collect();
    merkle::root(&leaves)
}

#[test]
fn merkle_valid_proofs_from_both_constructions_up_to_130() {
    for n in 0..=130usize {
        let leaves = seeded_leaves(n, SEED);
        let root = merkle::root(&leaves);
        let levels = merkle::levels(&leaves);
        if n == 0 {
            assert_eq!(levels, vec![Vec::<[u8; 32]>::new()], "n={n}");
            assert!(
                !merkle::verify_inclusion(
                    leaves.first().copied().unwrap_or([0u8; 32]),
                    0,
                    0,
                    &[],
                    root
                ),
                "n=0 must reject"
            );
            continue;
        }
        assert_eq!(
            levels.last().and_then(|level| level.first()).copied(),
            Some(root),
            "n={n} levels root"
        );
        for index in 0..n {
            for (kind, proof) in [
                ("proof", merkle::proof(&leaves, index).unwrap()),
                (
                    "levels",
                    merkle::proof_from_levels(&levels, index).unwrap(),
                ),
            ] {
                assert!(
                    merkle::verify_inclusion(leaves[index], index as u64, n as u64, &proof, root),
                    "n={n} index={index} {kind} valid proof rejected"
                );
            }
        }
    }
}

#[test]
fn merkle_tamper_is_rejected_up_to_130() {
    for n in 1..=130usize {
        let leaves = seeded_leaves(n, SEED ^ 0xa5a5);
        let root = merkle::root(&leaves);
        let levels = merkle::levels(&leaves);
        for index in 0..n {
            let proofs = [
                merkle::proof(&leaves, index).unwrap(),
                merkle::proof_from_levels(&levels, index).unwrap(),
            ];
            for (kind, proof) in proofs.iter().enumerate() {
                let mut bad_leaf = leaves[index];
                bad_leaf[index % 32] ^= 0x01;
                assert!(
                    !merkle::verify_inclusion(bad_leaf, index as u64, n as u64, proof, root),
                    "n={n} index={index} kind={kind} leaf tamper accepted"
                );
                assert!(
                    !merkle::verify_inclusion(
                        leaves[index],
                        index as u64 + 1,
                        n as u64,
                        proof,
                        root
                    ),
                    "n={n} index={index} kind={kind} index+1 accepted"
                );
                if index > 0 {
                    assert!(
                        !merkle::verify_inclusion(
                            leaves[index],
                            index as u64 - 1,
                            n as u64,
                            proof,
                            root
                        ),
                        "n={n} index={index} kind={kind} index-1 accepted"
                    );
                }
                for node in 0..proof.len() {
                    let mut tampered = proof.clone();
                    tampered[node][(index + node) % 32] ^= 0x80;
                    assert!(
                        !merkle::verify_inclusion(
                            leaves[index],
                            index as u64,
                            n as u64,
                            &tampered,
                            root
                        ),
                        "n={n} index={index} kind={kind} proof node {node} tamper accepted"
                    );
                }
            }
        }
    }
}

#[test]
fn manifest_generated_valid_matches_reference() {
    let unicode_ids = ["café", "lambda-λ", "日本語", "emoji-😀", "naïve"];
    for trial in 0..24u64 {
        let mut rng = Rng(SEED ^ trial.wrapping_mul(0x2545_F491_4F6C_DD1D));
        let n = 1 + rng.below(20) as usize;
        let mut expected: Vec<(String, String)> = Vec::new();
        let mut lines: Vec<String> = Vec::new();
        for i in 0..n {
            let mut hash = [0u8; 32];
            rng.fill(&mut hash);
            let sha_lower = hex::encode(hash);
            let sha = match rng.below(3) {
                0 => sha_lower.clone(),
                1 => sha_lower.to_uppercase(),
                _ => sha_lower
                    .chars()
                    .enumerate()
                    .map(|(pos, ch)| {
                        if pos % 2 == 0 {
                            ch.to_ascii_uppercase()
                        } else {
                            ch
                        }
                    })
                    .collect(),
            };
            let id = match rng.below(5) {
                0 => format!("item-{trial}-{i}-{}", rng.next_u64()),
                1 => format!("id with spaces {i}"),
                2 => format!("quote\"back\\slash-{i}"),
                3 => format!("{}-{i}", unicode_ids[(rng.below(5)) as usize]),
                _ => format!("punct.,:;[]{}-!-{i}", "()"),
            };
            let quoted = serde_json::to_string(&id).unwrap();
            let line = match rng.below(4) {
                0 => format!(r#"{{"id":{quoted},"sha256":"{sha}"}}"#),
                1 => format!(r#"{{ "id" : {quoted} , "sha256" : "{sha}" }}"#),
                2 => format!(r#"{{"sha256":"{sha}","id":{quoted}}}"#),
                _ => format!("\t{{\"id\":{quoted},\"sha256\":\"{sha}\"}}  "),
            };
            lines.push(line);
            expected.push((id, sha_lower));
        }
        let separator = if trial % 5 == 4 { "\r\n" } else { "\n" };
        let mut text = lines.join(separator);
        if trial % 3 == 0 {
            text.push_str(separator);
            text.push_str("   ");
            text.push_str(separator);
        }
        let manifest = Manifest::from_jsonl(text.as_bytes()).unwrap_or_else(|e| {
            panic!(
                "trial={trial} seed={} valid manifest rejected: {e}",
                SEED ^ trial
            )
        });
        expected.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let got: Vec<(String, String)> = manifest
            .entries
            .iter()
            .map(|entry| (entry.id.clone(), entry.sha256.clone()))
            .collect();
        assert_eq!(got, expected, "trial={trial}");
        assert_eq!(manifest.len() as usize, n, "trial={trial}");
        assert_eq!(manifest.root, spec_root(&expected), "trial={trial} root");
        for (index, (id, sha)) in expected.iter().enumerate() {
            let leaf = spec_leaf(id, &hex32(sha));
            assert_eq!(
                manifest.leaf(index).unwrap(),
                leaf,
                "trial={trial} index={index} leaf"
            );
            let proof = manifest.proof(index).unwrap();
            assert!(
                merkle::verify_inclusion(
                    leaf,
                    index as u64,
                    manifest.len(),
                    &proof,
                    manifest.root
                ),
                "trial={trial} index={index} manifest proof rejected"
            );
        }
    }
}

fn manifest_line(id: &str, sha: &str) -> String {
    format!(r#"{{"id":"{id}","sha256":"{sha}"}}"#)
}

#[test]
fn manifest_malformed_is_rejected_never_panics() {
    let h = "00".repeat(32);
    let long_ok = "x".repeat(1024);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("only-blank", b"\n\n  \n".to_vec()),
        ("truncated-object", br#"{"id":"a""#.to_vec()),
        (
            "truncated-sha",
            format!(r#"{{"id":"a","sha256":"{}"#, "0".repeat(40)).into_bytes(),
        ),
        (
            "truncated-second-line",
            format!(
                "{}\n{{\"id\":\"b\",\"sha256\":\"00\"",
                manifest_line("a", &h)
            )
            .into_bytes(),
        ),
        ("sha-63", manifest_line("a", &"0".repeat(63)).into_bytes()),
        ("sha-65", manifest_line("a", &"0".repeat(65)).into_bytes()),
        (
            "sha-nonhex",
            manifest_line("a", &"g".repeat(64)).into_bytes(),
        ),
        ("sha-empty", manifest_line("a", "").into_bytes()),
        ("id-empty", manifest_line("", &h).into_bytes()),
        ("id-1025", manifest_line(&"x".repeat(1025), &h).into_bytes()),
        (
            "control-escape",
            format!(r#"{{"id":"a\u0001b","sha256":"{h}"}}"#).into_bytes(),
        ),
        (
            "del-escape",
            format!(r#"{{"id":"a\u007fb","sha256":"{h}"}}"#).into_bytes(),
        ),
        (
            "newline-escape",
            format!(r#"{{"id":"a\nb","sha256":"{h}"}}"#).into_bytes(),
        ),
        (
            "raw-control",
            format!(r#"{{"id":"a{}b","sha256":"{h}"}}"#, '\u{1}').into_bytes(),
        ),
        (
            "raw-del",
            format!(r#"{{"id":"a{}b","sha256":"{h}"}}"#, '\u{7f}').into_bytes(),
        ),
        (
            "raw-nul",
            format!(r#"{{"id":"a{}b","sha256":"{h}"}}"#, '\0').into_bytes(),
        ),
        (
            "invalid-utf8",
            b"{\"id\":\"\xff\",\"sha256\":\"00\"}".to_vec(),
        ),
        (
            "bom",
            format!("\u{feff}{}", manifest_line("a", &h)).into_bytes(),
        ),
        ("missing-sha", br#"{"id":"a"}"#.to_vec()),
        ("missing-id", format!(r#"{{"sha256":"{h}"}}"#).into_bytes()),
        (
            "extra-field",
            format!(r#"{{"id":"a","sha256":"{h}","x":1}}"#).into_bytes(),
        ),
        (
            "duplicate-field",
            format!(r#"{{"id":"a","id":"b","sha256":"{h}"}}"#).into_bytes(),
        ),
        (
            "id-number",
            format!(r#"{{"id":1,"sha256":"{h}"}}"#).into_bytes(),
        ),
        (
            "sha-null",
            r#"{"id":"a","sha256":null}"#.to_string().into_bytes(),
        ),
        (
            "trailing-comma",
            format!(r#"{{"id":"a","sha256":"{h}",}}"#).into_bytes(),
        ),
        (
            "trailing-garbage",
            format!("{} xyz", manifest_line("a", &h)).into_bytes(),
        ),
        (
            "two-objects-one-line",
            format!("{}{}", manifest_line("a", &h), manifest_line("b", &h)).into_bytes(),
        ),
        (
            "single-quotes",
            format!("{{'id':'a','sha256':'{h}'}}").into_bytes(),
        ),
        (
            "dup-adjacent",
            format!(
                "{}\n{}",
                manifest_line("a", &h),
                manifest_line("a", &"11".repeat(32))
            )
            .into_bytes(),
        ),
        (
            "dup-nonadjacent",
            format!(
                "{}\n{}\n{}",
                manifest_line("b", &h),
                manifest_line("a", &h),
                manifest_line("b", &"11".repeat(32))
            )
            .into_bytes(),
        ),
    ];
    for (name, bytes) in &cases {
        assert!(
            Manifest::from_jsonl(bytes).is_err(),
            "case={name} malformed manifest accepted"
        );
    }
    let ok = Manifest::from_jsonl(manifest_line(&long_ok, &h).as_bytes()).unwrap();
    assert_eq!(ok.entries[0].id.len(), 1024);
    let valid = format!(
        "{}\n{}\n{}",
        manifest_line("a", &h),
        manifest_line("b", &"11".repeat(32)),
        manifest_line("c", &"22".repeat(32))
    );
    let mut rng = Rng(SEED ^ 0xabcdef);
    let interesting = [
        b'"', b'\\', b'{', b'}', b',', b':', 0, 1, 0x7f, 0xff, b'\n', b'g',
    ];
    for case in 0..400u64 {
        let mut mutated = valid.as_bytes().to_vec();
        match rng.below(3) {
            0 => {
                let at = rng.below(mutated.len() as u64) as usize;
                mutated.truncate(at);
            }
            1 => {
                let at = rng.below(mutated.len() as u64) as usize;
                mutated[at] ^= 1u8 << rng.below(8);
            }
            _ => {
                let at = rng.below(mutated.len() as u64) as usize;
                mutated[at] = interesting[rng.below(interesting.len() as u64) as usize];
            }
        }
        if let Ok(parsed) = Manifest::from_jsonl(&mutated) {
            assert!(
                parsed
                    .entries
                    .windows(2)
                    .all(|pair| pair[0].id < pair[1].id),
                "case={case} seed={} unsorted or duplicate accepted",
                SEED ^ 0xabcdef
            );
            let entries: Vec<(String, String)> = parsed
                .entries
                .iter()
                .map(|entry| (entry.id.clone(), entry.sha256.clone()))
                .collect();
            assert_eq!(
                parsed.root,
                spec_root(&entries),
                "case={case} mutated accepted with wrong root"
            );
        }
    }
}

type AcceptedCase<'a> = (&'a str, String, Vec<(String, String)>);

#[test]
fn manifest_fastpath_and_fallback_agree() {
    let h = "ab".repeat(32);
    let accepted: Vec<AcceptedCase<'_>> = vec![
        (
            "canonical",
            manifest_line("a", &h),
            vec![("a".into(), h.clone())],
        ),
        (
            "spaced",
            format!(r#"{{  "id"  :  "a"  ,  "sha256"  :  "{h}"  }}"#),
            vec![("a".into(), h.clone())],
        ),
        (
            "tabbed",
            format!("\t{{\"id\":\t\"a\",\"sha256\":\t\"{h}\"}}\t"),
            vec![("a".into(), h.clone())],
        ),
        (
            "uppercase-sha",
            manifest_line("a", &h.to_uppercase()),
            vec![("a".into(), h.clone())],
        ),
        (
            "mixedcase-sha",
            manifest_line("a", &"aB".repeat(32)),
            vec![("a".into(), h.clone())],
        ),
        (
            "reversed-fields",
            format!(r#"{{"sha256":"{h}","id":"a"}}"#),
            vec![("a".into(), h.clone())],
        ),
        (
            "escaped-quote",
            format!(r#"{{"id":"a\"b","sha256":"{h}"}}"#),
            vec![("a\"b".into(), h.clone())],
        ),
        (
            "escaped-backslash",
            format!(r#"{{"id":"a\\b","sha256":"{h}"}}"#),
            vec![("a\\b".into(), h.clone())],
        ),
        (
            "unicode-escape",
            format!(r#"{{"id":"caf\u00e9","sha256":"{h}"}}"#),
            vec![("café".into(), h.clone())],
        ),
        (
            "unicode-raw",
            format!(r#"{{"id":"café-λ","sha256":"{h}"}}"#),
            vec![("café-λ".into(), h.clone())],
        ),
        (
            "blank-lines-skipped",
            format!("{}\n\n{}\n", manifest_line("b", &h), manifest_line("a", &h)),
            vec![("a".into(), h.clone()), ("b".into(), h.clone())],
        ),
        (
            "crlf",
            format!("{}\r\n{}", manifest_line("a", &h), manifest_line("b", &h)),
            vec![("a".into(), h.clone()), ("b".into(), h.clone())],
        ),
    ];
    for (name, input, expected) in &accepted {
        let parsed = Manifest::from_jsonl(input.as_bytes())
            .unwrap_or_else(|e| panic!("case={name} expected acceptance: {e}"));
        let got: Vec<(String, String)> = parsed
            .entries
            .iter()
            .map(|entry| (entry.id.clone(), entry.sha256.clone()))
            .collect();
        assert_eq!(&got, expected, "case={name}");
        assert_eq!(parsed.root, spec_root(expected), "case={name} root");
    }
    let rejected: Vec<(&str, String)> = vec![
        ("missing-field", r#"{"id":"a"}"#.into()),
        (
            "extra-field",
            format!(r#"{{"id":"a","sha256":"{h}","z":0}}"#),
        ),
        (
            "control-in-id",
            format!(r#"{{"id":"a\tb","sha256":"{h}"}}"#).replace("\\t", "\\u0009"),
        ),
    ];
    for (name, input) in &rejected {
        assert!(
            Manifest::from_jsonl(input.as_bytes()).is_err(),
            "case={name} accepted"
        );
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn working_bundle_bytes() -> Vec<u8> {
    let lines: Vec<String> = (0..10)
        .map(|i| format!(r#"{{"id":"item-{i:03}","sha256":"{:064x}"}}"#, i + 1))
        .collect();
    let manifest = Manifest::from_jsonl(lines.join("\n").as_bytes()).unwrap();
    let commitment = Commitment::new(
        manifest.root,
        manifest.len(),
        5,
        REGISTRATION_ROUND,
        hex32(NONCE),
    );
    let beacon_proof = beacon::verify_json(
        &fs::read(fixture("quicknet-34230594.json")).unwrap(),
        BEACON_ROUND,
    )
    .unwrap();
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let genesis = log::genesis_hash("server-a", &key.verifying_key().to_bytes()).unwrap();
    let entry = log::LogEntry {
        server: "server-a".to_string(),
        index: 0,
        signed_at_round: BEACON_ROUND - 1,
        commitment_sha256: hex::encode(commitment.sha256().unwrap()),
        prev_hash: hex::encode(genesis),
    };
    let receipt = receipt::sign(&commitment, &key, "server-a", BEACON_ROUND - 1, &entry).unwrap();
    let bundle = bundle::build(&manifest, &commitment, &beacon_proof, vec![receipt], 1).unwrap();
    bundle::verify_unpinned(&bundle).unwrap();
    serde_json::to_vec(&bundle).unwrap()
}

fn mutate(rng: &mut Rng, bytes: &[u8]) -> Vec<u8> {
    let interesting = [
        b'"', b'\\', b'{', b'}', b'[', b']', b',', b':', 0, 1, 0x7f, 0xff, b'0', b'g',
    ];
    let mut mutated = bytes.to_vec();
    let rounds = 1 + rng.below(3) as usize;
    for _ in 0..rounds {
        let at = rng.below(mutated.len() as u64) as usize;
        mutated[at] = if rng.below(2) == 0 {
            mutated[at] ^ (1u8 << rng.below(8))
        } else {
            interesting[rng.below(interesting.len() as u64) as usize]
        };
    }
    mutated
}

#[test]
fn bundle_mutations_never_panic() {
    let bytes = working_bundle_bytes();
    for pos in 0..bytes.len() {
        if let Ok(parsed) = serde_json::from_slice::<bundle::Bundle>(&bytes[..pos]) {
            let _ = bundle::verify_unpinned(&parsed);
        }
    }
    let mut rng = Rng(SEED ^ 0xdead_beef);
    let dir = tempfile::tempdir().unwrap();
    let mut load_checks = 0usize;
    for case in 0..400u64 {
        let mutated = mutate(&mut rng, &bytes);
        let parsed = serde_json::from_slice::<bundle::Bundle>(&mutated);
        if let Ok(bundle) = &parsed {
            let _ = bundle::verify_unpinned(bundle);
        }
        if case % 17 == 0 {
            let path = dir.path().join("bundle.json");
            fs::write(&path, &mutated).unwrap();
            assert_eq!(
                bundle::Bundle::load(&path).is_ok(),
                parsed.is_ok(),
                "case={case} seed={} load/parse disagree",
                SEED ^ 0xdead_beef
            );
            load_checks += 1;
        }
    }
    assert_eq!(load_checks, 24);
}

#[test]
fn keyfile_mutations_never_panic_and_hex_bounds() {
    let generated = keyfile::generate("server-a").unwrap();
    let bytes = serde_json::to_vec(&generated).unwrap();
    for pos in 0..bytes.len() {
        if let Ok(parsed) = serde_json::from_slice::<KeyFile>(&bytes[..pos]) {
            let _ = parsed.signing_key();
        }
    }
    let mut rng = Rng(SEED ^ 0xabcdef01);
    let dir = tempfile::tempdir().unwrap();
    let mut load_checks = 0usize;
    for case in 0..400u64 {
        let mutated = mutate(&mut rng, &bytes);
        let parsed = serde_json::from_slice::<KeyFile>(&mutated);
        if let Ok(key) = &parsed {
            let _ = key.signing_key();
        }
        if case % 25 == 0 {
            let path = dir.path().join("key.json");
            fs::write(&path, &mutated).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let _ = keyfile::load(&path);
            load_checks += 1;
        }
    }
    assert_eq!(load_checks, 16);
    let valid_hex = "ab".repeat(32);
    for (secret, ok) in [
        ("", false),
        ("ab", false),
        (&"a".repeat(62), false),
        (&"a".repeat(63), false),
        (&valid_hex, true),
        (&"a".repeat(65), false),
        (&"a".repeat(66), false),
        (&"a".repeat(128), false),
        (&"g".repeat(64), false),
        (&valid_hex.to_uppercase(), false),
        (&"aB".repeat(32), false),
    ] {
        let key = KeyFile {
            name: "server-a".to_string(),
            secret_key: secret.to_string(),
        };
        assert_eq!(
            key.signing_key().is_ok(),
            ok,
            "secret len={} value={secret}",
            secret.len()
        );
    }
    for name in ["", &"n".repeat(129), "bad\u{1}name"] {
        let key = KeyFile {
            name: name.to_string(),
            secret_key: valid_hex.clone(),
        };
        assert!(key.signing_key().is_err(), "name={name:?} accepted");
    }
    let at_cap = KeyFile {
        name: "n".repeat(128),
        secret_key: valid_hex,
    };
    assert!(at_cap.signing_key().is_ok());
}
