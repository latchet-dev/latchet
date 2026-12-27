//! Product and protocol names, documented in `NAMING.md`.

use std::net::Ipv4Addr;

/// The offset of the address that answers DNS queries in system level access
/// mode, as it sits in the default local block.
///
/// The host sends queries for the network suffix to this address and routes it
/// into the virtual interface, so the address is answered locally. Only its
/// offset inside the chosen block is fixed.
pub const DNS_OVERLAY_ADDR: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 53);

/// The address the local proxy's DNS gives for a private name when TUN mode is
/// off.
///
/// No route leads to it, so a program that connects to it by address instead of
/// asking the proxy by name reaches nothing; the private network is reached
/// through the proxy, by name. It is next to [DNS_OVERLAY_ADDR].
pub const LOCAL_PROXY_PLACEHOLDER_ADDR: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 254);

/// Subnet, in the default local block, whose addresses represent relays in TUN
/// traceroute replies.
pub const RELAY_ROUTE_IPV4_CIDR: &str = "100.127.0.0/24";

/// Subnet TUN mode draws its local-only addresses from in the default local
/// block: the top half of `100.127.0.0/16`. Names the resolver maps onto a
/// route and the identities of rewritten connections live here. It is not in
/// `198.18.0.0/15`, which proxy tools use for their own fake addresses.
pub const MAPPED_IPV4_CIDR: &str = "100.127.128.0/17";

/// The /16 blocks TUN mode can hold its local-only IPv4 addresses in, in order
/// of preference. A node takes the first block that no route, interface
/// address or firewall rule on the host already uses, and keeps it across
/// restarts; another VPN or proxy tool on the same host then never has to give
/// way. The proxy-tool ranges are candidates too: when such a tool runs, its
/// routes rule them out.
pub const LOCAL_BLOCK_CANDIDATES: [&str; 4] = [
    "100.127.0.0/16",
    "198.19.0.0/16",
    "198.18.0.0/16",
    "10.213.0.0/16",
];

/// The public name TUN mode looks up through the system resolver to find a DNS
/// server that answers with fake-ip addresses: a router running a proxy tool
/// in that mode hands out addresses in `198.18.0.0/15` for every public name
/// and routes them itself, so a block there would take the host's traffic.
pub const FAKE_IP_PROBE_NAME: &str = "example.com";

/// Host part of the TUN adapter's own address inside the chosen local block.
pub const LOCAL_BLOCK_SELF_HOST: [u8; 2] = [1, 1];

/// Unique local IPv6 prefix TUN mode keeps for its own local-only use.
pub const LOCAL_RESERVED_IPV6_CIDR: &str = "fd81:a0f3:8d5a::/48";

/// True when `address` is in [MAPPED_IPV4_CIDR].
pub fn is_mapped_range_address(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 100 && octets[1] == 127 && octets[2] >= 128
}

/// True when `address` is in the `100.127.255.0/24` block around the DNS
/// address. Nothing local is allocated there.
pub fn is_dns_block_address(address: Ipv4Addr) -> bool {
    address.octets()[..3] == [100, 127, 255]
}

/// The representative overlay address of one relay.
///
/// The first byte of the host part is derived from the relay id and is stable
/// across nodes and runs, so every member prints the same hop address for a
/// relay.
pub fn relay_representative_address(relay: &str) -> Ipv4Addr {
    let mut hash: u32 = 2_166_136_261;
    for byte in relay.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    Ipv4Addr::new(100, 127, 0, (hash % 254 + 1) as u8)
}

/// True when `address` is in the relay representative subnet.
pub fn is_relay_representative_address(address: Ipv4Addr) -> bool {
    address.octets()[..3] == [100, 127, 0]
}

/// Product name.
pub const PRODUCT_NAME: &str = "Latchet";
/// Command line binary and daemon.
pub const BINARY_NAME: &str = "latchet";
/// Rust SDK crate name.
pub const RUST_SDK_CRATE: &str = "latchet";
/// Python distribution and import name.
pub const PYTHON_PACKAGE: &str = "latchet";
/// npm package name.
pub const NODE_PACKAGE: &str = "latchet";
/// GitHub organization hosting the public repositories.
pub const GITHUB_ORG: &str = "latchet-dev";
/// The repository Latchet is developed in: SDKs, CLI, protocol, control
/// server and relay, lab, documentation and agent kit.
pub const REPO_LATCHET: &str = "https://github.com/latchet-dev/latchet";
/// Archived repository of the control server and relay; they are developed
/// in [`REPO_LATCHET`].
pub const REPO_SERVER: &str = "https://github.com/latchet-dev/latchet-server";
/// Go SDK module repository, a mirror generated from [`REPO_LATCHET`].
pub const REPO_GO: &str = "https://github.com/latchet-dev/latchet-go";
/// Documentation repository, a mirror generated from [`REPO_LATCHET`].
pub const REPO_DOCS: &str = "https://github.com/latchet-dev/latchet-docs";
/// Agent kit repository, a mirror generated from [`REPO_LATCHET`].
pub const REPO_SKILLS: &str = "https://github.com/latchet-dev/latchet-skills";
/// Official container image name.
pub const CONTAINER_IMAGE: &str = "ghcr.io/latchet-dev/latchet";
/// Control server container image name.
pub const SERVER_IMAGE: &str = "ghcr.io/latchet-dev/latchet-server";
/// Standalone relay container image name.
pub const RELAY_IMAGE: &str = "ghcr.io/latchet-dev/latchet-relay";
/// Official Helm chart OCI repository reference.
pub const HELM_CHART_OCI: &str = "oci://ghcr.io/latchet-dev/charts/latchet";
/// Suffix of node names inside a network.
pub const DOMAIN_SUFFIX: &str = "latchet.internal";
/// Release download and installer site base URL.
pub const DOWNLOAD_URL: &str = "https://get.latchet.dev";
/// Sign-in site of the hosted service, where `latchet login` sends the user.
pub const LOGIN_URL: &str = "https://app.latchet.dev";
/// Environment variable that points `latchet login` at another sign-in site.
pub const LOGIN_SERVER_ENV: &str = "LATCHET_LOGIN_SERVER";
/// Name of the agent skill archive served beside the installers.
pub const SKILL_ARCHIVE: &str = "latchet-skill.tar.gz";
/// Documentation site base URL.
pub const DOCS_URL: &str = "https://docs.latchet.dev";
/// Prefix of a join key.
pub const JOIN_TOKEN_PREFIX: &str = "latchet1.";
/// Prefix of a short join key.
pub const SHORT_JOIN_KEY_PREFIX: &str = "latchet1_";
/// Path of the discovery document a short join key points at.
pub const JOIN_DISCOVERY_PATH: &str = "/.well-known/latchet-join";
/// Environment variable that carries a join key.
pub const JOIN_TOKEN_ENV: &str = "LATCHET_JOIN";
/// QUIC application protocol name.
pub const ALPN: &[u8] = b"latchet/1";
/// ALPN of the control channel; a connection that does not negotiate it is
/// closed.
///
/// The name identifies the framing and the `register` exchange, which stay the
/// same in every protocol version, so two sides of different versions always
/// reach `register` and learn which of them to upgrade.
pub const CONTROL_ALPN: &[u8] = b"latchet-ctl/1";
/// ALPN of the TCP relay fallback; a connection that does not negotiate it is
/// closed.
pub const RELAY_ALPN: &[u8] = b"latchet-relay/1";
/// Wire protocol version. Both sides of a control connection must speak
/// exactly this version.
pub const PROTOCOL_VERSION: u16 = 2;
/// Control plane TCP port.
pub const DEFAULT_CONTROL_PORT: u16 = 7300;
/// Relay UDP and TCP port.
pub const DEFAULT_RELAY_PORT: u16 = 7301;
/// Signature context for relay authentication.
pub const RELAY_AUTH_CONTEXT: &[u8] = b"latchet-relay-auth";
/// Signature context for a relay authentication reply.
pub const RELAY_AUTH_OK_CONTEXT: &[u8] = b"latchet-relay-ok/1";
/// Signature context for the announced next server key.
///
/// A server signs `prefix || key || at` when it announces the key that will
/// replace it, so a signature over the same bytes cannot be reused as a relay
/// ticket, a lock object or any other signed value.
pub const SERVER_KEY_NEXT_PREFIX: &[u8] = b"latchet-server-key-next/1";
/// Node state file that records an announced next server key.
pub const SERVER_KEY_NEXT_FILE: &str = "server-key-next.json";
/// Node private key file name.
pub const NODE_KEY_FILE: &str = "node.key";
/// Node state file name.
pub const STATE_FILE: &str = "state.json";
/// Node preferences file name: what the local administrator switched on.
pub const NODE_CONFIG_FILE: &str = "node-config.json";
/// File that keeps which local address TUN mode gave each peer name, so a
/// restart gives every name the same address.
pub const LOCAL_NAMES_FILE: &str = "local-names.txt";
/// File that holds the ports and forwards the `expose` and `forward` commands
/// added, restored at the next start.
pub const PUBLISHED_FILE: &str = "published.json";
/// File that holds the port and token of the token protected proxy
/// (`latchet proxy`), so its address survives a restart.
pub const PROXY_FILE: &str = "proxy.json";
/// File that lists the networks a machine is in besides the first one, whose
/// files are in the state directory itself. It exists only while there are any.
pub const NETWORKS_FILE: &str = "networks.json";
/// Directory with one directory for each network in [`NETWORKS_FILE`].
pub const NETWORKS_DIR: &str = "networks";
/// File that keeps which names and addresses a network last had on this
/// machine, so that no other network takes them while it is away. Written only
/// on a machine in several networks.
pub const CLAIMS_FILE: &str = "claims.json";
/// File that keeps which network each name in [`LOCAL_NAMES_FILE`] belongs to,
/// written only on a machine in several networks.
pub const LOCAL_NAMES_OWNERS_FILE: &str = "local-names-owners.txt";
/// Server policy file name.
pub const POLICY_FILE: &str = "policy.json";
/// Server admin socket file name.
pub const ADMIN_SOCKET_FILE: &str = "admin.sock";
/// CLI to daemon socket file name.
pub const DAEMON_SOCKET_FILE: &str = "daemon.sock";
/// Advisory lock file held by an embedded SDK process while running with a
/// persistent state directory.
pub const SDK_LOCK_FILE: &str = "sdk.lock";
/// Metadata file holding the process id of the SDK process that holds
/// [`SDK_LOCK_FILE`]. Kept separate from the lock file so Windows mandatory
/// file locks do not prevent the CLI from reading the PID.
pub const SDK_PID_FILE: &str = "sdk.pid";
/// Approval log signing key file name in the server data directory.
pub const AUDIT_KEY_FILE: &str = "audit.key";
/// Approval log leaves file name in the server data directory.
pub const AUDIT_LEAVES_FILE: &str = "audit-leaves.bin";
/// Approval log checkpoint file name in the server data directory.
pub const AUDIT_CHECKPOINT_FILE: &str = "audit-checkpoint.txt";
/// Suffix of an approval log checkpoint origin, after the network id.
///
/// A checkpoint's origin is `<network id>/latchet-approvals`, so an auditor can
/// tell which network a log belongs to before the signature is checked.
pub const AUDIT_ORIGIN_SUFFIX: &str = "/latchet-approvals";
/// Leaves file name inside an exported approval log directory.
pub const AUDIT_EXPORT_LEAVES_FILE: &str = "leaves.bin";
/// Checkpoint file name inside an exported approval log directory.
pub const AUDIT_EXPORT_CHECKPOINT_FILE: &str = "checkpoint.txt";
/// Type prefix of a cross-organisation authorization object.
pub const CROSS_ORG_AUTHORIZATION_TYPE_PREFIX: &[u8] = b"latchet-cross-org-authorization-1";
/// Type prefix of a cross-organisation revocation object.
pub const CROSS_ORG_REVOCATION_TYPE_PREFIX: &[u8] = b"latchet-cross-org-revocation-1";
/// File name suffix of a signed cross-organisation authorization object.
pub const CROSS_ORG_AUTHORIZATION_FILE_SUFFIX: &str = "coa";
/// File name suffix of a signed cross-organisation revocation object.
pub const CROSS_ORG_REVOCATION_FILE_SUFFIX: &str = "corev";
/// File in the server data directory holding the pinned customer authorization
/// key's public half, 64 lowercase hex characters.
pub const CROSS_ORG_CUSTOMER_KEY_FILE: &str = "cross-org-customer-key.pub";
/// File in the server data directory holding the pinned vendor authorization
/// key's public half, 64 lowercase hex characters.
pub const CROSS_ORG_VENDOR_KEY_FILE: &str = "cross-org-vendor-key.pub";

/// Download site base this build sends people to: the one named at build time
/// in `LATCHET_DOWNLOAD_URL` (a staging build points at the staging site, where
/// its own release is), else [DOWNLOAD_URL].
pub const fn download_base() -> &'static str {
    match option_env!("LATCHET_DOWNLOAD_URL") {
        Some(url) => url,
        None => DOWNLOAD_URL,
    }
}

/// Documentation site base this build sends people to: the one named at build
/// time in `LATCHET_DOCS_URL`, else [DOCS_URL].
pub const fn docs_base() -> &'static str {
    match option_env!("LATCHET_DOCS_URL") {
        Some(url) => url,
        None => DOCS_URL,
    }
}

/// Sign-in site base this build sends `latchet login` to: the one named at
/// build time in `LATCHET_LOGIN_URL` (a staging build points at the staging
/// sign-in site, where its accounts are), else [LOGIN_URL].
pub const fn login_base() -> &'static str {
    match option_env!("LATCHET_LOGIN_URL") {
        Some(url) => url,
        None => LOGIN_URL,
    }
}

/// Product version of this workspace.
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Short git commit identifier of this build, or `"unknown"`.
pub const BUILD_COMMIT: &str = env!("LATCHET_BUILD_COMMIT");

/// Product version paired with the short commit for CLI version banners.
pub const VERSION_WITH_COMMIT: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("LATCHET_BUILD_COMMIT"),
    ")"
);

/// NUL-terminated FFI version string (`latchet-ffi <version> (<commit>)`).
pub const FFI_VERSION_CSTR: &str = concat!(
    "latchet-ffi ",
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("LATCHET_BUILD_COMMIT"),
    ")\0"
);

/// NUL-terminated build commit string for C ABI callers.
pub const BUILD_COMMIT_CSTR: &str = concat!(env!("LATCHET_BUILD_COMMIT"), "\0");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_version_and_commit_metadata_are_valid() {
        let version = std::hint::black_box(PRODUCT_VERSION);
        let commit = std::hint::black_box(BUILD_COMMIT);
        let with_commit = std::hint::black_box(VERSION_WITH_COMMIT);
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
        assert!(!commit.is_empty());
        assert!(commit.len() <= 8, "the build commit has one fixed length");
        assert!(commit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')));
        assert_eq!(with_commit, format!("{version} ({commit})"));
        assert!(std::hint::black_box(FFI_VERSION_CSTR).ends_with('\0'));
        assert!(std::hint::black_box(BUILD_COMMIT_CSTR).ends_with('\0'));
    }

    #[test]
    fn public_repository_and_image_constants_match_org() {
        for url in [REPO_LATCHET, REPO_SERVER, REPO_GO, REPO_DOCS, REPO_SKILLS] {
            assert!(url.starts_with("https://github.com/latchet-dev/"), "{url}");
        }
        assert_eq!(GITHUB_ORG, "latchet-dev");
        assert_eq!(CONTAINER_IMAGE, "ghcr.io/latchet-dev/latchet");
        assert_eq!(SERVER_IMAGE, "ghcr.io/latchet-dev/latchet-server");
        assert_eq!(RELAY_IMAGE, "ghcr.io/latchet-dev/latchet-relay");
        assert_eq!(HELM_CHART_OCI, "oci://ghcr.io/latchet-dev/charts/latchet");
        assert_eq!(DOWNLOAD_URL, "https://get.latchet.dev");
        assert_eq!(DOCS_URL, "https://docs.latchet.dev");
        assert_eq!(
            login_base(),
            option_env!("LATCHET_LOGIN_URL").unwrap_or(LOGIN_URL)
        );
    }
}
