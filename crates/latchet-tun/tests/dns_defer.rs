use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use latchet_proto::policy::Proto;
use latchet_tun::dns::{self, Records};
use latchet_tun::rewrite::{
    PeerFuture, PeerStream, RewriteConfig, RewriteHost, RewriteTarget, RewriteTerminator,
};
use latchet_tun::{Config, Stack};

fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|s| !s.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    out
}

fn ipv4_udp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn ipv4_tcp_syn(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let total_len: u16 = 40;
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5
    pkt[33] = 0x02; // SYN
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
    // TCP checksum with pseudo-header
    let mut pseudo = Vec::with_capacity(32);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6, 0, 20]);
    pseudo.extend_from_slice(&pkt[20..40]);
    let tcp_csum = internet_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn stack_defers_refused_udp_dns_and_bypasses_defer_tcp_for_dns_port() {
    let src = Ipv4Addr::new(100, 64, 0, 1);
    let dns_addr = Ipv4Addr::new(100, 64, 0, 2);
    let mut config = Config::new(src, 10);
    config.dns = Some(dns_addr);
    let mut stack = Stack::new(config).expect("stack");
    stack.set_dns_records(Records::empty());
    stack.set_defer_dns(true);
    stack.set_defer_tcp(true);

    // Non-mesh UDP DNS query is deferred to take_dns_event() instead of immediate REFUSED.
    let q = build_query(0x1122, "example.com");
    let pkt = ipv4_udp_packet(src, 55000, dns_addr, dns::PORT, &q);
    stack.ingest(&pkt, 1);
    let mut out = Vec::new();
    stack.poll(1, &mut |p| out.push(p.to_vec()));
    assert!(
        out.is_empty(),
        "refused DNS query should be deferred, not answered synchronously"
    );
    let (ev_src, ev_port, ev_query) = stack.take_dns_event().expect("deferred dns event");
    assert_eq!(ev_src, src);
    assert_eq!(ev_port, 55000);
    assert_eq!(ev_query, q);

    // Injecting the reply via udp_dns_reply emits the response packet.
    let reply_pkt = latchet_tun::stack::udp_dns_reply(
        dns_addr,
        ev_src,
        ev_port,
        &dns::servfail_reply(&ev_query).unwrap(),
    )
    .expect("udp_dns_reply");
    stack.inject_packet(reply_pkt);
    stack.poll(2, &mut |p| out.push(p.to_vec()));
    assert_eq!(out.len(), 1);

    // TCP SYN to (dns_addr, 53) bypasses defer_tcp (no TcpConnect event).
    let syn = ipv4_tcp_syn(src, 55001, dns_addr, dns::PORT);
    stack.ingest(&syn, 3);
    stack.poll(3, &mut |p| out.push(p.to_vec()));
    assert!(
        stack.take_tcp_connect_event().is_none(),
        "TCP port 53 to dns_address must bypass defer_tcp"
    );
}

struct MockDnsHost {
    dns_addr: Ipv4Addr,
    answer: Vec<u8>,
}

impl RewriteHost for MockDnsHost {
    fn resolve(&self, _address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
        None
    }
    fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        Box::pin(async { Err(std::io::Error::other("refused")) })
    }
    fn open_udp(
        &self,
        _target: RewriteTarget,
        _port: u16,
    ) -> PeerFuture<latchet_tun::rewrite::UdpAssociation> {
        Box::pin(async { Err(std::io::Error::other("refused")) })
    }
    fn serve_udp(&self, destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        if destination == SocketAddr::new(IpAddr::V4(self.dns_addr), dns::PORT) {
            // Simulate local responder returning REFUSED for non-mesh names
            let mut reply = payload.to_vec();
            if reply.len() >= 12 {
                reply[2] |= 0x80;
                reply[3] = (reply[3] & 0xf0) | dns::RCODE_REFUSED;
            }
            return Some(reply);
        }
        None
    }
    fn forward_dns(
        &self,
        destination: SocketAddr,
        _payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        if destination == SocketAddr::new(IpAddr::V4(self.dns_addr), dns::PORT) {
            let answer = self.answer.clone();
            return Some(Box::pin(async move { Ok(answer) }));
        }
        None
    }
}

#[tokio::test]
async fn rewrite_terminator_forwards_refused_dns_asynchronously() {
    let nic = Ipv4Addr::new(100, 64, 0, 1);
    let dns_addr = Ipv4Addr::new(100, 64, 0, 2);
    let mut cfg = RewriteConfig::new(nic);
    cfg.listen_address = Ipv4Addr::LOCALHOST;
    let q = build_query(0x4242, "example.com");
    let mut fake_answer = q.clone();
    fake_answer[2] |= 0x80; // QR=1, NOERROR
    let host = Arc::new(MockDnsHost {
        dns_addr,
        answer: fake_answer.clone(),
    });
    let mut term =
        RewriteTerminator::new(cfg, host, tokio::runtime::Handle::current()).expect("term");

    let pkt = ipv4_udp_packet(nic, 54321, dns_addr, dns::PORT, &q);
    term.ingest(&pkt, 1);
    let mut out = Vec::new();
    term.poll(1, &mut |p| out.push(p.to_vec()));
    assert!(
        out.is_empty(),
        "should not emit synchronous REFUSED when forward_dns is active"
    );

    // Yield to let spawned forward_dns task send Message::DnsReply
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    term.poll(2, &mut |p| out.push(p.to_vec()));
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0][28..], fake_answer.as_slice());
}
