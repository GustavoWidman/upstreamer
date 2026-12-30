pub(crate) mod h1;
pub(crate) mod h2;
pub(crate) mod h3;
mod head;
mod huffman;
mod qpack;
pub(crate) mod trailers;

use crate::exchange::Exchange;
use crate::msg::{Status, spells};
use crate::observe::{self, Started};
use crate::runtime::{Core, CoreSnapshot};

struct InProgress<'a> {
    core: &'a Core,
    snap: &'a CoreSnapshot,
    ex: Option<Box<Exchange>>,
    answered: Option<(Option<Started>, Status)>,
    sent: u64,
}

impl Drop for InProgress<'_> {
    fn drop(&mut self) {
        let Some(ex) = self.ex.take() else {
            return;
        };
        if let Some((Some(log), status)) = self.answered.take() {
            observe::finish(self.core, self.snap, &ex, log, status, self.sent);
        }
        self.core.exchanges.put(ex);
    }
}

/// Whether an origin that reads one spelling of a name for another could take `name` for a field
/// that says where a message ends. Such an origin and this proxy would split a connection into
/// different requests.
fn framing_alias(name: &[u8]) -> bool {
    let (framing, hyphen): (&[u8], usize) = match name.len() {
        14 => (b"content-length", 7),
        17 => (b"transfer-encoding", 8),
        _ => return false,
    };
    name[hyphen] != b'-' && spells(name, framing)
}

fn parse_length(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0u64, |length, &b| {
        b.is_ascii_digit()
            .then(|| length.checked_mul(10)?.checked_add(u64::from(b - b'0')))?
    })
}
