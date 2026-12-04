//! Interim responses on their way from an origin to the client: the 103 Early Hints (RFC 8297)
//! that a proxy step with `earlyHints` passes on ahead of the final response.

use crate::msg::{Known, ResponseHead};
use crate::proto::h2::H2Interim;
use crate::proto::h3::H3Interim;

/// The most interim responses one request passes on.
pub(crate) const MAX: u8 = 8;

/// Where the interim responses of a request go, and how many went.
pub(crate) struct Interim<'a> {
    to: To<'a>,
    sent: u8,
}

enum To<'a> {
    /// HTTP/1.1, or an answer that is final only. Some HTTP/1.1 clients mishandle 1xx
    /// (RFC 8297 section 3), and browsers act on early hints over HTTP/2 and HTTP/3 only.
    None,
    H2(H2Interim<'a>),
    H3(H3Interim<'a>),
}

impl<'a> Interim<'a> {
    pub fn none() -> Interim<'a> {
        Interim {
            to: To::None,
            sent: 0,
        }
    }

    pub fn h2(stream: H2Interim<'a>) -> Interim<'a> {
        Interim {
            to: To::H2(stream),
            sent: 0,
        }
    }

    pub fn h3(stream: H3Interim<'a>) -> Interim<'a> {
        Interim {
            to: To::H3(stream),
            sent: 0,
        }
    }

    /// Whether the client takes interim responses at all.
    pub fn takes(&self) -> bool {
        !matches!(self.to, To::None)
    }

    /// Interim responses sent so far.
    pub fn sent(&self) -> u8 {
        self.sent
    }

    /// Sends `head` ahead of the final response. False when it did not go out: the client
    /// takes none, its stream is gone, or the head is larger than it accepts.
    pub async fn send(&mut self, head: &ResponseHead) -> bool {
        let sent = match &mut self.to {
            To::None => false,
            To::H2(stream) => stream.send(head),
            To::H3(stream) => stream.send(head).await,
        };
        self.sent += u8::from(sent);
        sent
    }
}

/// The size of the field section `head` goes out as: `:status` and each field that is not
/// for one hop, every one counting its name, its value and 32 bytes (RFC 9113 section 6.5.2,
/// RFC 9114 section 4.2.2).
pub(crate) fn field_section(head: &ResponseHead) -> usize {
    let status = ":status".len() + 3 + 32;
    head.fields
        .live()
        .filter(|&(_, _, tag)| !tag.hop_by_hop() && tag != Known::ContentLength)
        .map(|(name, value, _)| name.len() + value.len() + 32)
        .sum::<usize>()
        + status
}
