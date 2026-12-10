use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, field};
use crate::{files, merkle, util};

const LEAF_DOMAIN: &[u8] = b"drawproof/v1/item";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub sha256: String,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub entries: Vec<Entry>,
    pub root: [u8; 32],
    levels: Vec<Vec<[u8; 32]>>,
}

impl Manifest {
    pub fn from_jsonl(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|error| field("manifest", format!("not UTF-8: {error}")))?;
        let mut parsed: Vec<(Entry, [u8; 32])> = Vec::new();
        for (line_index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let number = line_index + 1;
            let (entry, hash) = match scan_canonical(line) {
                Some(scanned) => scanned,
                None => {
                    let mut entry: Entry = serde_json::from_str(line).map_err(|error| {
                        field(
                            &format!("manifest.line{number}"),
                            format!("invalid JSON: {error}"),
                        )
                    })?;
                    util::validate_id(&entry.id, &format!("manifest.line{number}.id"))?;
                    let hash =
                        util::fixed::<32>(&entry.sha256, &format!("manifest.line{number}.sha256"))?;
                    entry.sha256 = hex::encode(hash);
                    (entry, hash)
                }
            };
            parsed.push((entry, hash));
        }
        if parsed.is_empty() {
            return Err(field("manifest", "has no entries"));
        }
        parsed.sort_by(|left, right| left.0.id.as_bytes().cmp(right.0.id.as_bytes()));
        for pair in parsed.windows(2) {
            if pair[0].0.id == pair[1].0.id {
                return Err(field(
                    "manifest",
                    format!("duplicate id {:?}", pair[0].0.id),
                ));
            }
        }
        let leaves: Vec<[u8; 32]> = parsed
            .iter()
            .map(|(entry, hash)| leaf_hash(&entry.id, hash))
            .collect();
        let levels = merkle::levels(&leaves);
        let root = levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or_else(|| merkle::root(&leaves));
        let entries = parsed.into_iter().map(|(entry, _)| entry).collect();
        Ok(Self {
            entries,
            root,
            levels,
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = files::read_capped(path, files::MAX_MANIFEST_BYTES, "manifest")?;
        Self::from_jsonl(&bytes)
    }

    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root)
    }

    fn check_index(&self, index: usize) -> Result<()> {
        let len = self.levels.first().map_or(0, Vec::len);
        if index >= len {
            return Err(field(
                "manifest.index",
                format!("index {index} out of range for {len} leaves"),
            ));
        }
        Ok(())
    }

    pub fn leaf(&self, index: usize) -> Result<[u8; 32]> {
        self.check_index(index)?;
        Ok(self.levels[0][index])
    }

    pub fn proof(&self, index: usize) -> Result<Vec<[u8; 32]>> {
        self.check_index(index)?;
        merkle::proof_from_levels(&self.levels, index)
    }
}

fn scan_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn scan_expect(bytes: &[u8], pos: &mut usize, byte: u8) -> Option<()> {
    if bytes.get(*pos) == Some(&byte) {
        *pos += 1;
        Some(())
    } else {
        None
    }
}

fn scan_token<'a>(line: &'a str, bytes: &[u8], pos: &mut usize) -> Option<&'a str> {
    scan_expect(bytes, pos, b'"')?;
    let start = *pos;
    while *pos < bytes.len() {
        let byte = bytes[*pos];
        if byte == b'"' {
            let token = &line[start..*pos];
            *pos += 1;
            return Some(token);
        }
        if byte == b'\\' || byte < 0x20 || byte == 0x7f || byte >= 0x80 {
            return None;
        }
        *pos += 1;
    }
    None
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn scan_canonical(line: &str) -> Option<(Entry, [u8; 32])> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    scan_expect(bytes, &mut pos, b'{')?;
    scan_ws(bytes, &mut pos);
    if scan_token(line, bytes, &mut pos)? != "id" {
        return None;
    }
    scan_ws(bytes, &mut pos);
    scan_expect(bytes, &mut pos, b':')?;
    scan_ws(bytes, &mut pos);
    let id = scan_token(line, bytes, &mut pos)?;
    if id.is_empty() || id.len() > util::MAX_ID_LEN {
        return None;
    }
    scan_ws(bytes, &mut pos);
    scan_expect(bytes, &mut pos, b',')?;
    scan_ws(bytes, &mut pos);
    if scan_token(line, bytes, &mut pos)? != "sha256" {
        return None;
    }
    scan_ws(bytes, &mut pos);
    scan_expect(bytes, &mut pos, b':')?;
    scan_ws(bytes, &mut pos);
    let sha = scan_token(line, bytes, &mut pos)?;
    scan_ws(bytes, &mut pos);
    scan_expect(bytes, &mut pos, b'}')?;
    if pos != bytes.len() || sha.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (index, pair) in hash.iter_mut().enumerate() {
        let hi = hex_nibble(sha.as_bytes()[index * 2])?;
        let lo = hex_nibble(sha.as_bytes()[index * 2 + 1])?;
        *pair = (hi << 4) | lo;
    }
    let sha256 = if sha.bytes().any(|byte| byte.is_ascii_uppercase()) {
        sha.to_ascii_lowercase()
    } else {
        sha.to_string()
    };
    Some((
        Entry {
            id: id.to_string(),
            sha256,
        },
        hash,
    ))
}

pub(crate) fn leaf_hash(id: &str, hash: &[u8; 32]) -> [u8; 32] {
    let id_bytes = id.as_bytes();
    let length = (id_bytes.len() as u32).to_be_bytes();
    util::sha256(&[&[0u8][..], LEAF_DOMAIN, &length, id_bytes, hash])
}
