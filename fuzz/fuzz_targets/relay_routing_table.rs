#![no_main]

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::relay::{relay_network_id, relay_wire_id};
use latchet_proto::relay_stats::RelayServiceClass;
use latchet_proto::routing_table::{ForwardFlowQuery, RoutingTable};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let local = NodeId::from_bytes([0; 32]);
    let _ = RoutingTable::verify_file(data, &[local], local, 0);
    if let Ok(mut table) = RoutingTable::decode_payload(data) {
        let encoded = table
            .encode_payload()
            .expect("decoded routing table re-encodes");
        assert_eq!(
            RoutingTable::decode_payload(&encoded).expect("re-decode"),
            table
        );

        let sender_net = relay_network_id(NetworkId::from_bytes([1; 16]));
        let exit = table
            .forward
            .first()
            .map(|r| relay_wire_id(r.exit))
            .unwrap_or([2; 8]);
        let query = ForwardFlowQuery {
            exit,
            cp: 0,
            service_class: RelayServiceClass::Interactive,
            sender_network: sender_net,
            src: local,
            dst: NodeId::from_bytes([3; 32]),
        };
        let _ = table.select_forward_path(&query, |_, _| true);
        let tag = table.transit.first().map(|r| r.tag).unwrap_or(1);
        let _ = table.lookup_transit(tag, 2, exit, |_, _| true);
        table.canonicalize();
        let _ = table.encode_payload();
    }
});
