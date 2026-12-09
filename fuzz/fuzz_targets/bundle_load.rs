#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = serde_json::from_slice::<drawproof_lib::bundle::Bundle>(data) {
        let _serialized = serde_json::to_vec(&bundle);
    }
});
