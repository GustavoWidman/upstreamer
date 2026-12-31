use super::framing_alias;
use super::head::{self, Limits, Wire};
use crate::msg::{Fields, Known};

/// RFC 9113 sections 8.1 and 8.2, RFC 9114 sections 4.1.2 and 4.2.
pub(super) struct Trailers {
    wire: Wire,
    left: Limits,
    fields: Option<Box<Fields>>,
    malformed: bool,
}

impl Trailers {
    pub fn new(wire: Wire, limits: Limits) -> Trailers {
        Trailers {
            wire,
            left: limits,
            fields: None,
            malformed: false,
        }
    }

    pub fn field(&mut self, name: &[u8], value: &[u8], guarded: bool) {
        if self.malformed {
            return;
        }
        let fields = self.left.fields.checked_sub(1);
        let size = self.left.size.checked_sub(name.len() + value.len() + 32);
        let (Some(fields), Some(size)) = (fields, size) else {
            self.malformed = true;
            return;
        };
        self.left = Limits { fields, size };
        self.malformed = !head::token(name)
            || !head::clean(self.wire, value)
            || head::connection_specific(name, value);
        if !self.malformed {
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

    const LIMITS: Limits = Limits {
        fields: 3,
        size: 1024,
    };

    #[test]
    fn a_trailer_that_reads_as_framing_is_dropped_or_refused() {
        for wire in [Wire::H2, Wire::H3] {
            for name in [
                "content-length",
                "content_length",
                "transfer_encoding",
                "transfer.encoding",
            ] {
                let mut trailers = Trailers::new(wire, LIMITS);
                trailers.field(b"checksum", b"abc", false);
                trailers.field(name.as_bytes(), b"5", false);
                let fields = trailers.finish().unwrap().unwrap();
                let names: Vec<_> = fields.live().map(|(name, ..)| name).collect();
                assert_eq!(names, [b"checksum"], "{name}");
            }
            let mut trailers = Trailers::new(wire, LIMITS);
            trailers.field(b"transfer-encoding", b"chunked", false);
            assert!(trailers.finish().is_none());
        }
    }

    #[test]
    fn every_trailer_counts_towards_the_field_limit() {
        for wire in [Wire::H2, Wire::H3] {
            for last in ["checksum", "content-length"] {
                let mut trailers = Trailers::new(wire, LIMITS);
                trailers.field(b"content-length", b"5", false);
                trailers.field(b"a", b"1", false);
                trailers.field(b"b", b"2", false);
                assert_eq!(trailers.finish().unwrap().unwrap().live().count(), 2);

                let mut trailers = Trailers::new(wire, LIMITS);
                for name in ["content-length", "a", "b", last] {
                    trailers.field(name.as_bytes(), b"5", false);
                }
                assert!(trailers.finish().is_none(), "{last}");
            }
        }
    }
}
