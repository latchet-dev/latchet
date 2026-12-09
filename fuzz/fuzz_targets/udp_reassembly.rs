#![no_main]
//! Drives UDP reassembly with multiple wire frames, flow IDs, and time steps.

use std::time::{Duration, Instant};

use latchet_core::udp_reassembly::{Flow, Outcome, Reassembler};
use latchet_proto::{
    limits::MAX_UDP_PAYLOAD,
    session::{UdpDatagram, UdpFragment},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let mut reassembly = Reassembler::default();
    let mut flows = [Flow::default(), Flow::default()];
    let mut now = Instant::now();
    while let Some((header, rest)) = data.split_at_checked(8) {
        let chunk = usize::from(header[7]).min(rest.len());
        let (payload, tail) = rest.split_at(chunk);
        data = tail;
        now += Duration::from_millis(u64::from(header[0]) * 4);
        for flow in &mut flows {
            reassembly.expire(flow, now.into());
        }
        let flow = &mut flows[usize::from(header[1] & 1)];
        let frame = if header[1] & 2 == 0 {
            UdpDatagram::decode(payload)
        } else {
            UdpDatagram::new(
                0,
                false,
                Some(UdpFragment {
                    packet: u64::from(header[2]),
                    offset: u16::from_be_bytes([header[3], header[4]]),
                    total: u16::from_be_bytes([header[5], header[6]]),
                }),
                payload,
            )
        };
        if let Ok(frame) = frame {
            if let Outcome::Complete(packet) = reassembly.push(flow, &frame, now.into()) {
                assert!(packet.len() <= MAX_UDP_PAYLOAD);
                if let Some(fragment) = frame.fragment() {
                    assert_eq!(packet.len(), usize::from(fragment.total));
                    let start = usize::from(fragment.offset);
                    assert_eq!(
                        &packet[start..start + frame.payload().len()],
                        frame.payload()
                    );
                } else {
                    assert_eq!(packet, frame.payload());
                }
            }
        }
    }
});
