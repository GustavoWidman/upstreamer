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
            let fields = self.fields.get_or_insert_default();
            fields.push_lowercase(name, Known::from_lowercase(name), value, true);
            if guarded {
                fields.guard_last();
            }
        }
    }

    pub fn finish(self) -> Option<Option<Box<Fields>>> {
        (!self.malformed).then_some(self.fields)
    }
}
