//! The packet interface the device layer implements.
//!
//! The stack reads IP packets from and writes IP packets to this interface. A
//! Linux TUN device is one implementation; a test harness that replays packets
//! is another. Neither the stack nor this trait knows which one is in use.

use tokio::io::{AsyncRead, AsyncWrite};

/// A bidirectional stream of IP packets.
///
/// Implementations must preserve packet boundaries: a read returns exactly one
/// IP packet and a write sends exactly one IP packet. A TUN device behaves
/// this way natively. Implementations must be cancel safe for reads: dropping
/// a pending read must not lose a packet that has not been returned yet.
pub trait IpPacketIo: AsyncRead + AsyncWrite + Send + Unpin {}
