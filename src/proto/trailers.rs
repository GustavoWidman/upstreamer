use super::framing_alias;
use super::head::{self, Wire};
use crate::msg::{Fields, Known};

/// RFC 9113 sections 8.1 and 8.2, RFC 9114 sections 4.1.2 and 4.2.
pub(super) struct Trailers {
    wire: Wire,
    fields: Option<Box<Fields>>,
    room: usize,
    malformed: bool,
}

impl Trailers {
    pub fn new(wire: Wire, max: usize) -> Trailers {
        Trailers {
            wire,
            fields: None,
            room: max,
            malformed: false,
        }
    }

    pub fn field(&mut self, name: &[u8], value: &[u8], guarded: bool) {
        if self.malformed {
            return;
        }
        let room = self.room.checked_sub(name.len() + value.len() + 32);
        self.malformed = room.is_none()
            || !head::token(name)
            || !head::clean(self.wire, value)
            || head::connection_specific(name, value);
        if !self.malformed {
            self.room = room.unwrap_or_default();
            let tag = Known::from_lowercase(name);
            // A server that merges trailers into the head would read another end of the message.
            if tag == Known::ContentLength || framing_alias(name) {
                return;
            }
            let fields = self.fields.get_or_insert_default();
            fields.push_lowercase(name, tag, value, true);
            if guarded {
                fields.guard_last();
            }
        }
    }

    pub fn finish(self) -> Option<Option<Box<Fields>>> {
        (!self.malformed).then_some(self.fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trailer_that_reads_as_framing_is_dropped_or_refused() {
        for wire in [Wire::H2, Wire::H3] {
            for name in [
                "content-length",
                "content_length",
                "transfer_encoding",
                "transfer.encoding",
            ] {
                let mut trailers = Trailers::new(wire, 1024);
                trailers.field(b"checksum", b"abc", false);
                trailers.field(name.as_bytes(), b"5", false);
                let fields = trailers.finish().unwrap().unwrap();
                let names: Vec<_> = fields.live().map(|(name, ..)| name).collect();
                assert_eq!(names, [b"checksum"], "{name}");
            }
            let mut trailers = Trailers::new(wire, 1024);
            trailers.field(b"transfer-encoding", b"chunked", false);
            assert!(trailers.finish().is_none());
        }
    }
}
