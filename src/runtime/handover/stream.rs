use super::wire::{
    Count, Idle, MAX_BUFFER, MAX_NAME, Malformed, Reader, Sink, put_addr, put_bytes, put_idle,
};
use crate::forward::flow::Stage;
use std::net::SocketAddr;

/// Apart from the version of a tunnel's message, which comes on the same channel.
pub(crate) const VERSION: u8 = 2;

/// A forward's connection without its two sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stream<'a> {
    pub listener: SocketAddr,
    pub origin: &'a str,
    pub to_origin: Half<'a>,
    pub to_client: Half<'a>,
    pub idle: Option<Idle>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Half<'a> {
    pub held: &'a [u8],
    pub stage: Stage,
}

const OPEN: u8 = 0;
const ENDED: u8 = 1;
const CLOSED: u8 = 2;

impl<'a> Stream<'a> {
    pub fn encode(&self) -> Result<Vec<u8>, Malformed> {
        let mut len = Count(0);
        self.write(&mut len)?;
        let mut out = Vec::with_capacity(len.0);
        self.write(&mut out)?;
        Ok(out)
    }

    fn write(&self, out: &mut impl Sink) -> Result<(), Malformed> {
        out.put(&[VERSION]);
        put_addr(out, self.listener);
        put_bytes(out, self.origin.as_bytes(), MAX_NAME, "origin")?;
        self.to_origin.write(out, "bytes for the origin")?;
        self.to_client.write(out, "bytes for the client")?;
        put_idle(out, self.idle)
    }

    pub fn decode(message: &'a [u8]) -> Result<Stream<'a>, Malformed> {
        let mut input = Reader::new(message);
        match input.u8()? {
            VERSION => {}
            version => return Err(Malformed::Version(version)),
        }
        let stream = Stream {
            listener: input.addr("listener address")?,
            origin: input.str(MAX_NAME, "origin")?,
            to_origin: Half::read(&mut input, "bytes for the origin")?,
            to_client: Half::read(&mut input, "bytes for the client")?,
            idle: input.idle()?,
        };
        input.end()?;
        Ok(stream)
    }
}

impl<'a> Half<'a> {
    fn write(&self, out: &mut impl Sink, part: &'static str) -> Result<(), Malformed> {
        out.put(&[match self.stage {
            Stage::Open => OPEN,
            Stage::Ended => ENDED,
            Stage::Closed if self.held.is_empty() => CLOSED,
            Stage::Closed | Stage::Refused | Stage::Lost => {
                return Err(Malformed::Invalid("stage"));
            }
        }]);
        put_bytes(out, self.held, MAX_BUFFER, part)
    }

    fn read(input: &mut Reader<'a>, part: &'static str) -> Result<Half<'a>, Malformed> {
        let stage = match input.u8()? {
            OPEN => Stage::Open,
            ENDED => Stage::Ended,
            CLOSED => Stage::Closed,
            _ => return Err(Malformed::Invalid("stage")),
        };
        let held = input.bytes(MAX_BUFFER, part)?;
        if stage == Stage::Closed && !held.is_empty() {
            return Err(Malformed::Invalid("stage"));
        }
        Ok(Half { held, stage })
    }
}

#[cfg(any(test, feature = "internals"))]
pub(super) mod harness {
    use super::*;
    use crate::runtime::handover::tunnel::MAX_MESSAGE;

    pub fn input(data: &[u8]) {
        let Ok(stream) = Stream::decode(data) else {
            return;
        };
        assert!(data.len() <= MAX_MESSAGE);
        let encoded = stream.encode().expect("what decodes has an encoding");
        assert!(encoded[..] == *data, "one encoding per connection");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::Duration;

    fn sample<'a>() -> Stream<'a> {
        Stream {
            listener: "[fe80::1%3]:5432".parse().unwrap(),
            origin: "db.internal:5432",
            to_origin: Half {
                held: b"",
                stage: Stage::Closed,
            },
            to_client: Half {
                held: b"rows",
                stage: Stage::Open,
            },
            idle: Some(Idle {
                after: Duration::from_secs(300),
                left: Duration::from_secs(120),
            }),
        }
    }

    #[test]
    fn a_connection_decodes_to_what_was_encoded() {
        let ended = Stream {
            listener: "0.0.0.0:22".parse().unwrap(),
            to_origin: Half {
                held: b"exit",
                stage: Stage::Ended,
            },
            idle: None,
            ..sample()
        };
        for stream in [sample(), ended] {
            let message = stream.encode().unwrap();
            assert_eq!(Stream::decode(&message).unwrap(), stream);
        }
    }

    #[test]
    fn a_message_cut_anywhere_is_truncated_and_a_longer_one_has_trailing_bytes() {
        let mut message = sample().encode().unwrap();
        for len in 0..message.len() {
            assert_eq!(
                Stream::decode(&message[..len]),
                Err(Malformed::Truncated),
                "cut at {len}"
            );
        }
        message.push(0);
        assert_eq!(Stream::decode(&message), Err(Malformed::Trailing));
    }

    #[test]
    fn values_a_connection_cannot_have_are_refused() {
        let with = |held, stage| Stream {
            to_client: Half { held, stage },
            ..sample()
        };
        let invalid = Err(Malformed::Invalid("stage"));
        assert_eq!(with(b"more", Stage::Closed).encode(), invalid);
        assert_eq!(with(b"", Stage::Refused).encode(), invalid);
        let long = vec![0; MAX_BUFFER + 1];
        assert_eq!(
            with(&long, Stage::Open).encode(),
            Err(Malformed::TooLong("bytes for the client"))
        );

        let message = sample().encode().unwrap();
        let at = |offset: usize, value: u8| {
            let mut changed = message.clone();
            changed[offset] = value;
            Stream::decode(&changed).unwrap_err()
        };
        let stage = 1 + 1 + 16 + 4 + 2 + 4 + sample().origin.len();
        assert_eq!(at(0, 1), Malformed::Version(1));
        assert_eq!(at(1, 5), Malformed::Invalid("listener address"));
        assert_eq!(at(stage, 3), Malformed::Invalid("stage"));
        assert_eq!(at(stage + 5, CLOSED), Malformed::Invalid("stage"));
    }

    proptest! {
        #[test]
        fn a_damaged_message_is_an_error_or_another_connection(
            changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
            cut in proptest::option::of(any::<prop::sample::Index>()),
        ) {
            let mut message = sample().encode().unwrap();
            for (at, value) in changes {
                let at = at.index(message.len());
                message[at] = value;
            }
            if let Some(cut) = cut {
                message.truncate(cut.index(message.len()));
            }
            harness::input(&message);
        }
    }
}
