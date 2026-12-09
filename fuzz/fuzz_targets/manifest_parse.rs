#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = drawproof_lib::manifest::Manifest::from_jsonl(data) {
        let _ = manifest.root_hex();
    }
});
