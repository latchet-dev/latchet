#![no_main]

use latchet_proto::relay_stats::RelayStatsSnapshot;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(snapshot) = RelayStatsSnapshot::decode(data) {
        if let Ok(encoded) = snapshot.encode() {
            assert_eq!(
                RelayStatsSnapshot::decode(&encoded).expect("re-decode"),
                snapshot
            );
        }
    }
});
