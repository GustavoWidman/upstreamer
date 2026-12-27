//! The key exchange groups of both sides, and which one the server takes.
//!
//! A handshake uses X25519MLKEM768 if the client has it, else the classical group the client
//! lists first, for which it has sent a key share. rustls alone would take P-384 from any client
//! that has it: most of those send a share of X25519 or P-256, so each would be asked for
//! another ClientHello, a round trip more, and P-384 costs the server over twice the CPU of
//! everything else in the handshake.

use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SupportedKxGroup};
use rustls::{Error, NamedGroup, ProtocolVersion};
use std::cell::Cell;

/// What the upstream client offers, in its order. rustls sends shares of the first
/// post-quantum and the first classical group.
pub(super) fn client() -> Vec<&'static dyn SupportedKxGroup> {
    vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1]
}

pub(super) fn server() -> Vec<&'static dyn SupportedKxGroup> {
    vec![X25519MLKEM768, X25519, SECP256R1, &P384]
}

thread_local! {
    /// Whether the client whose hello this thread is answering lists P-384 before the other
    /// classical groups the server has.
    static P384_FIRST: Cell<bool> = const { Cell::new(false) };
}

/// Notes the order of a client's groups. The certificate resolver calls it: rustls resolves
/// the certificate and then picks the group, in one call.
pub(super) fn offered(groups: Option<&[NamedGroup]>) {
    use NamedGroup::{X25519, secp256r1, secp384r1};
    let first = groups
        .unwrap_or_default()
        .iter()
        .find(|group| matches!(group, X25519 | secp256r1 | secp384r1));
    P384_FIRST.set(first == Some(&secp384r1));
}

/// P-384 for the clients that prefer it. For any other the server does not have it.
#[derive(Debug)]
struct P384;

impl SupportedKxGroup for P384 {
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        P384_FIRST.get() && SECP384R1.usable_for_version(version)
    }

    fn name(&self) -> NamedGroup {
        SECP384R1.name()
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        SECP384R1.start()
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        SECP384R1.start_and_complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn fips(&self) -> bool {
        SECP384R1.fips()
    }
}
