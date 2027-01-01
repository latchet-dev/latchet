//! Every limit of the device link, the local socket and child start-up.

use std::time::Duration;

/// Devices one gateway serves; the delegation may allow fewer.
pub const MAX_DEVICES: usize = 256;
/// Claims that wait for a person.
pub const MAX_PENDING_CLAIMS: usize = 16;
/// Claims that wait for a person from one source address.
pub const MAX_PENDING_CLAIMS_PER_ADDRESS: usize = 4;
/// How long a pending claim lives after the last claim request.
pub const PENDING_LIFETIME: Duration = Duration::from_secs(600);
/// Longest time claim mode stays open.
pub const MAX_CLAIM_MODE: Duration = Duration::from_secs(600);
/// Shortest time between two claim requests of one device.
pub const CLAIM_INTERVAL: Duration = Duration::from_secs(5);
/// Sessions one device holds at a time.
pub const SESSIONS_PER_DEVICE: usize = 2;
/// TLS handshakes in progress on the whole gateway.
pub const MAX_HANDSHAKES: usize = 128;
/// TLS handshakes in progress from one source address.
pub const MAX_HANDSHAKES_PER_ADDRESS: usize = 4;
/// Time a TLS handshake may take.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time the request may take after the handshake.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest request.
pub const MAX_REQUEST_LEN: usize = 258;
/// Largest certificate of either side.
pub const MAX_CERTIFICATE_LEN: usize = 1024;
/// Plaintext bytes in one TLS record the gateway sends.
pub const MAX_RECORD_PLAINTEXT: usize = 4096;
/// Ports one device publishes.
pub const MAX_PUBLISHED_PORTS: usize = 4;
/// Forwards one machine without a key has.
pub const MAX_FORWARDS: usize = 4;
/// Connections one machine without a key gets at a time, and as many it opens.
pub const MACHINE_CONNECTIONS: usize = 64;
/// How long a parsed ARP snapshot stays fresh for outbound hardware checks.
pub const ARP_SNAPSHOT_TTL: Duration = Duration::from_secs(2);
/// Maximum number of `--from` source ranges allowed on `--listen`.
pub const MAX_FROM: usize = 16;
/// Idle time before the first TCP keepalive probe.
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
/// Time between TCP keepalive probes.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Unanswered probes before the connection is dropped.
pub const KEEPALIVE_PROBES: u32 = 3;
/// Time sent bytes may stay unacknowledged before the connection is dropped,
/// which keepalive alone does not notice while there is data to send.
pub const USER_TIMEOUT: Duration = Duration::from_secs(90);
/// How often a relaying session looks for a failed socket it is not reading.
pub const SOCKET_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Time the child node's dial may take. A device waits at least
/// [MIN_DEVICE_DIAL_WAIT] for the status byte, so the answer comes first.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// The shortest time a device waits for the status byte of a dial.
pub const MIN_DEVICE_DIAL_WAIT: Duration = Duration::from_secs(30);
/// Child nodes that start at the same time.
pub const CONCURRENT_STARTS: usize = 8;
/// Longest wait between two attempts to start a node.
pub const MAX_START_BACKOFF: Duration = Duration::from_secs(60);
/// Admission window of a child join key, which is used at once.
pub const CHILD_ADMISSION: Duration = Duration::from_secs(60);
/// Largest request on the local socket.
pub const MAX_LOCAL_REQUEST: usize = 4096;
/// Largest answer on the local socket.
pub const MAX_LOCAL_ANSWER: usize = 1024 * 1024;
/// Local commands served at the same time.
pub const MAX_LOCAL_CONNECTIONS: usize = 8;
/// Time a local command has to send its request.
pub const LOCAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Shortest time between two writes of a device's address to its record.
pub const ADDRESS_WRITE_INTERVAL: Duration = Duration::from_secs(600);
/// Largest device record file.
pub const MAX_RECORD_FILE: usize = 4096;
/// Open files the gateway needs when it serves as many devices as it can:
/// about 16 for each device's node and sessions, the connections to and from a
/// machine without a key, of which one from it takes two, two for each
/// unfinished handshake, and its own.
pub const OPEN_FILES_NEEDED: u64 =
    (MAX_DEVICES * (16 + 3 * MACHINE_CONNECTIONS) + MAX_HANDSHAKES * 2 + 64) as u64;

// The gateway answers a dial well before the device stops waiting.
const _: () = assert!(DIAL_TIMEOUT.as_secs() * 2 <= MIN_DEVICE_DIAL_WAIT.as_secs());
